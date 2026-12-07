//! AES-256-GCM sealing with a random 96-bit nonce and explicit associated data.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use zeroize::Zeroizing;

use super::CryptoError;

pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

/// Associated data for a stored secret. Binding the row ID, purpose and key
/// version makes ciphertext non-relocatable between rows.
pub fn secret_aad(id: &str, purpose: &str, key_version: u32) -> Vec<u8> {
    format!("kigi/secret/v1|{id}|{purpose}|{key_version}").into_bytes()
}

fn ephemeral_aad(purpose: &str) -> Vec<u8> {
    format!("kigi/ephemeral/v1|{purpose}").into_bytes()
}

/// Nonce plus ciphertext (the 16-byte tag is appended to the ciphertext).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBox {
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl SealedBox {
    /// `nonce || ciphertext` in one buffer.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(NONCE_LEN + self.ciphertext.len());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() < NONCE_LEN + TAG_LEN {
            return Err(CryptoError::Decrypt);
        }
        let (nonce, ciphertext) = bytes.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| CryptoError::Decrypt)?;
        Ok(Self {
            nonce,
            ciphertext: ciphertext.to_vec(),
        })
    }
}

/// An AES-256-GCM key ready for sealing and opening.
#[derive(Clone)]
pub struct Sealer {
    cipher: Aes256Gcm,
}

impl std::fmt::Debug for Sealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sealer(<redacted>)")
    }
}

impl Sealer {
    pub fn new(key: &[u8; 32]) -> Self {
        let key = aes_gcm::Key::<Aes256Gcm>::from(*key);
        Self {
            cipher: Aes256Gcm::new(&key),
        }
    }

    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<SealedBox, CryptoError> {
        let nonce_bytes: [u8; NONCE_LEN] = super::random_array();
        let nonce = Nonce::from(nonce_bytes);
        let ciphertext = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::Encrypt)?;
        Ok(SealedBox {
            nonce: nonce_bytes,
            ciphertext,
        })
    }

    pub fn open(&self, sealed: &SealedBox, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        self.open_parts(&sealed.nonce, &sealed.ciphertext, aad)
    }

    pub fn open_parts(
        &self,
        nonce: &[u8],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| CryptoError::Decrypt)?;
        let nonce = Nonce::from(nonce);
        self.cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| CryptoError::Decrypt)
    }

    /// Seals short-lived data (cookies) into URL-safe base64 text.
    pub fn seal_ephemeral(&self, purpose: &str, plaintext: &[u8]) -> Result<String, CryptoError> {
        let sealed = self.seal(plaintext, &ephemeral_aad(purpose))?;
        Ok(URL_SAFE_NO_PAD.encode(sealed.to_bytes()))
    }

    /// Opens text produced by [`Sealer::seal_ephemeral`] with the same purpose.
    pub fn open_ephemeral(
        &self,
        purpose: &str,
        token: &str,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let raw = URL_SAFE_NO_PAD
            .decode(token.as_bytes())
            .map_err(|_| CryptoError::Decrypt)?;
        let sealed = SealedBox::from_bytes(&raw)?;
        self.open(&sealed, &ephemeral_aad(purpose))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sealer() -> Sealer {
        Sealer::new(&[3u8; 32])
    }

    #[test]
    fn roundtrip_with_aad() {
        let aad = secret_aad("sec-1", "backend_api_key", 1);
        let sealed = sealer().seal(b"sk-live-123", &aad).expect("seal");
        assert_ne!(sealed.ciphertext, b"sk-live-123");
        let opened = sealer().open(&sealed, &aad).expect("open");
        assert_eq!(opened.as_slice(), b"sk-live-123");
    }

    #[test]
    fn moving_ciphertext_to_another_row_fails() {
        let sealed = sealer()
            .seal(b"secret", &secret_aad("row-a", "backend_api_key", 1))
            .expect("seal");
        let other_row = secret_aad("row-b", "backend_api_key", 1);
        assert!(matches!(
            sealer().open(&sealed, &other_row),
            Err(CryptoError::Decrypt)
        ));
        let other_purpose = secret_aad("row-a", "oidc_client_secret", 1);
        assert!(sealer().open(&sealed, &other_purpose).is_err());
        let other_version = secret_aad("row-a", "backend_api_key", 2);
        assert!(sealer().open(&sealed, &other_version).is_err());
    }

    #[test]
    fn tampering_and_wrong_key_fail() {
        let aad = b"ctx";
        let mut sealed = sealer().seal(b"payload", aad).expect("seal");
        sealed.ciphertext[0] ^= 1;
        assert!(sealer().open(&sealed, aad).is_err());
        let sealed = sealer().seal(b"payload", aad).expect("seal");
        assert!(Sealer::new(&[4u8; 32]).open(&sealed, aad).is_err());
    }

    #[test]
    fn nonces_are_unique() {
        let a = sealer().seal(b"x", b"").expect("seal");
        let b = sealer().seal(b"x", b"").expect("seal");
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.ciphertext, b.ciphertext);
    }

    #[test]
    fn ephemeral_tokens_are_purpose_bound() {
        let token = sealer()
            .seal_ephemeral("oidc_state", b"state-data")
            .expect("seal");
        let opened = sealer().open_ephemeral("oidc_state", &token).expect("open");
        assert_eq!(opened.as_slice(), b"state-data");
        assert!(sealer().open_ephemeral("other", &token).is_err());
        assert!(sealer().open_ephemeral("oidc_state", "garbage!").is_err());
    }
}
