//! FIPS 203 hybrid KEM (`X25519 + ML-KEM-768` or `ML-KEM-1024`) that wraps
//! the AES-256-GCM data encryption key (DEK).
//!
//! KEK = HKDF-SHA-512(ikm = ss_mlkem || ss_x25519,
//!                    salt = ct_x25519 || pk_x25519,
//!                    info = "kigi/pq-hybrid-kem/v1")
//!
//! where `ct_x25519` is the ephemeral X25519 public key and `pk_x25519` the
//! recipient's static X25519 public key. The DEK is sealed under the KEK with
//! AES-256-GCM, bound to the KEM level and recipient fingerprint.

use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::config::PqKemLevel;
use crate::crypto::seal::{NONCE_LEN, SealedBox, Sealer};
use crate::crypto::{CryptoError, base64_bytes, random_array};

pub const HYBRID_KEM_INFO: &[u8] = b"kigi/pq-hybrid-kem/v1";
const ENVELOPE_VERSION: u8 = 1;
const MLKEM_SEED_LEN: usize = 64;
const PRIVATE_LEN: usize = MLKEM_SEED_LEN + 32;

macro_rules! mlkem_level {
    ($module:ident, $param:ty) => {
        mod $module {
            use ml_kem::{Decapsulate, Encapsulate, KeyExport};
            use zeroize::{Zeroize, Zeroizing};

            use crate::crypto::CryptoError;

            fn decapsulation_key(seed: &[u8; 64]) -> ml_kem::DecapsulationKey<$param> {
                ml_kem::DecapsulationKey::<$param>::from_seed(ml_kem::Seed::from(*seed))
            }

            pub(super) fn public_key(seed: &[u8; 64]) -> Vec<u8> {
                decapsulation_key(seed)
                    .encapsulation_key()
                    .to_bytes()
                    .to_vec()
            }

            pub(super) fn encapsulate(
                public: &[u8],
            ) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), CryptoError> {
                let key = ml_kem::Key::<ml_kem::EncapsulationKey<$param>>::try_from(public)
                    .map_err(|_| CryptoError::InvalidKey("ml-kem public key length".into()))?;
                let key = ml_kem::EncapsulationKey::<$param>::new(&key)
                    .map_err(|_| CryptoError::InvalidKey("ml-kem public key".into()))?;
                let (ciphertext, mut shared) = key.encapsulate_with_rng(&mut rand::rng());
                let mut out = Zeroizing::new([0u8; 32]);
                out.copy_from_slice(shared.as_slice());
                shared.as_mut_slice().zeroize();
                Ok((ciphertext.to_vec(), out))
            }

            pub(super) fn decapsulate(
                seed: &[u8; 64],
                ciphertext: &[u8],
            ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
                let ciphertext = ml_kem::Ciphertext::<$param>::try_from(ciphertext)
                    .map_err(|_| CryptoError::InvalidEnvelope("ml-kem ciphertext length".into()))?;
                let mut shared = decapsulation_key(seed).decapsulate(&ciphertext);
                let mut out = Zeroizing::new([0u8; 32]);
                out.copy_from_slice(shared.as_slice());
                shared.as_mut_slice().zeroize();
                Ok(out)
            }
        }
    };
}

mlkem_level!(level768, ml_kem::MlKem768);
mlkem_level!(level1024, ml_kem::MlKem1024);

fn mlkem_public(level: PqKemLevel, seed: &[u8; 64]) -> Vec<u8> {
    match level {
        PqKemLevel::MlKem768 => level768::public_key(seed),
        PqKemLevel::MlKem1024 => level1024::public_key(seed),
    }
}

fn mlkem_encapsulate(
    level: PqKemLevel,
    public: &[u8],
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), CryptoError> {
    match level {
        PqKemLevel::MlKem768 => level768::encapsulate(public),
        PqKemLevel::MlKem1024 => level1024::encapsulate(public),
    }
}

fn mlkem_decapsulate(
    level: PqKemLevel,
    seed: &[u8; 64],
    ciphertext: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    match level {
        PqKemLevel::MlKem768 => level768::decapsulate(seed, ciphertext),
        PqKemLevel::MlKem1024 => level1024::decapsulate(seed, ciphertext),
    }
}

fn combine(
    ss_mlkem: &[u8; 32],
    ss_x25519: &[u8; 32],
    ct_x25519: &[u8; 32],
    pk_x25519: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(ss_mlkem);
    ikm[32..].copy_from_slice(ss_x25519);
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(ct_x25519);
    salt[32..].copy_from_slice(pk_x25519);
    let hkdf = Hkdf::<Sha512>::new(Some(&salt), ikm.as_slice());
    let mut kek = Zeroizing::new([0u8; 32]);
    hkdf.expand(HYBRID_KEM_INFO, kek.as_mut_slice())
        .map_err(|_| CryptoError::KeyDerivation)?;
    Ok(kek)
}

fn dek_aad(level: PqKemLevel, fingerprint: &str) -> Vec<u8> {
    format!("kigi/pq-dek/v1|{}|{fingerprint}", level.hybrid_name()).into_bytes()
}

/// Public half of a hybrid KEM keypair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridPublicKey {
    pub level: PqKemLevel,
    #[serde(with = "base64_bytes")]
    pub mlkem: Vec<u8>,
    #[serde(with = "base64_bytes")]
    pub x25519: Vec<u8>,
}

impl HybridPublicKey {
    /// 128-bit BLAKE3 fingerprint over level and both public keys, in hex.
    pub fn fingerprint_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(self.level.hybrid_name().as_bytes());
        hasher.update(&self.mlkem);
        hasher.update(&self.x25519);
        hex::encode(&hasher.finalize().as_bytes()[..16])
    }

    fn x25519_array(&self) -> Result<[u8; 32], CryptoError> {
        self.x25519
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidKey("x25519 public key length".into()))
    }

    /// Encapsulates to this key and seals `dek` under the derived KEK.
    pub fn wrap_dek(&self, dek: &[u8; 32]) -> Result<HybridDekEnvelope, CryptoError> {
        let recipient = self.x25519_array()?;
        let (mlkem_ciphertext, ss_mlkem) = mlkem_encapsulate(self.level, &self.mlkem)?;
        let ephemeral = EphemeralSecret::random_from_rng(&mut rand::rng());
        let ephemeral_public = PublicKey::from(&ephemeral);
        let shared = ephemeral.diffie_hellman(&PublicKey::from(recipient));
        if !shared.was_contributory() {
            return Err(CryptoError::InvalidKey(
                "x25519 public key is low order".into(),
            ));
        }
        let kek = combine(
            &ss_mlkem,
            shared.as_bytes(),
            ephemeral_public.as_bytes(),
            &recipient,
        )?;
        let fingerprint = self.fingerprint_hex();
        let sealed = Sealer::new(&kek).seal(dek, &dek_aad(self.level, &fingerprint))?;
        Ok(HybridDekEnvelope {
            version: ENVELOPE_VERSION,
            level: self.level,
            kek_fingerprint: fingerprint,
            mlkem_ciphertext,
            x25519_ephemeral: ephemeral_public.as_bytes().to_vec(),
            nonce: sealed.nonce.to_vec(),
            wrapped_dek: sealed.ciphertext,
        })
    }
}

/// A DEK wrapped to a hybrid KEM public key. Safe to store in plain text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridDekEnvelope {
    pub version: u8,
    pub level: PqKemLevel,
    pub kek_fingerprint: String,
    #[serde(with = "base64_bytes")]
    pub mlkem_ciphertext: Vec<u8>,
    #[serde(with = "base64_bytes")]
    pub x25519_ephemeral: Vec<u8>,
    #[serde(with = "base64_bytes")]
    pub nonce: Vec<u8>,
    #[serde(with = "base64_bytes")]
    pub wrapped_dek: Vec<u8>,
}

/// Hybrid KEM keypair (the key encryption key, KEK).
pub struct HybridKemKeypair {
    level: PqKemLevel,
    mlkem_seed: Zeroizing<[u8; 64]>,
    x25519: StaticSecret,
    public: HybridPublicKey,
}

impl std::fmt::Debug for HybridKemKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridKemKeypair")
            .field("level", &self.level)
            .field("fingerprint", &self.public.fingerprint_hex())
            .finish_non_exhaustive()
    }
}

impl HybridKemKeypair {
    pub fn generate(level: PqKemLevel) -> Self {
        let mut private = Zeroizing::new([0u8; PRIVATE_LEN]);
        private.copy_from_slice(&random_array::<PRIVATE_LEN>());
        Self::from_parts(level, &private)
    }

    fn from_parts(level: PqKemLevel, private: &[u8; PRIVATE_LEN]) -> Self {
        let mut seed = Zeroizing::new([0u8; MLKEM_SEED_LEN]);
        seed.copy_from_slice(&private[..MLKEM_SEED_LEN]);
        let mut x25519_bytes = [0u8; 32];
        x25519_bytes.copy_from_slice(&private[MLKEM_SEED_LEN..]);
        let x25519 = StaticSecret::from(x25519_bytes);
        x25519_bytes.zeroize();
        let public = HybridPublicKey {
            level,
            mlkem: mlkem_public(level, &seed),
            x25519: PublicKey::from(&x25519).as_bytes().to_vec(),
        };
        Self {
            level,
            mlkem_seed: seed,
            x25519,
            public,
        }
    }

    /// Restores a keypair from [`HybridKemKeypair::private_bytes`].
    pub fn from_private_bytes(level: PqKemLevel, bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut private = Zeroizing::new([0u8; PRIVATE_LEN]);
        if bytes.len() != PRIVATE_LEN {
            return Err(CryptoError::InvalidKey("hybrid private key length".into()));
        }
        private.copy_from_slice(bytes);
        Ok(Self::from_parts(level, &private))
    }

    /// `mlkem_seed (64) || x25519_secret (32)`. Seal before storing.
    pub fn private_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(PRIVATE_LEN));
        out.extend_from_slice(self.mlkem_seed.as_slice());
        out.extend_from_slice(self.x25519.as_bytes());
        out
    }

    pub fn level(&self) -> PqKemLevel {
        self.level
    }

    pub fn public(&self) -> &HybridPublicKey {
        &self.public
    }

    pub fn fingerprint_hex(&self) -> String {
        self.public.fingerprint_hex()
    }

    pub fn wrap_dek(&self, dek: &[u8; 32]) -> Result<HybridDekEnvelope, CryptoError> {
        self.public.wrap_dek(dek)
    }

    pub fn unwrap_dek(
        &self,
        envelope: &HybridDekEnvelope,
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        if envelope.version != ENVELOPE_VERSION {
            return Err(CryptoError::InvalidEnvelope("unsupported version".into()));
        }
        if envelope.level != self.level {
            return Err(CryptoError::InvalidEnvelope("kem level mismatch".into()));
        }
        let fingerprint = self.fingerprint_hex();
        if envelope.kek_fingerprint != fingerprint {
            return Err(CryptoError::InvalidEnvelope(
                "kek fingerprint mismatch".into(),
            ));
        }
        let ephemeral: [u8; 32] = envelope
            .x25519_ephemeral
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidEnvelope("x25519 ephemeral length".into()))?;
        let nonce: [u8; NONCE_LEN] = envelope
            .nonce
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidEnvelope("nonce length".into()))?;
        let ss_mlkem = mlkem_decapsulate(self.level, &self.mlkem_seed, &envelope.mlkem_ciphertext)?;
        let shared = self.x25519.diffie_hellman(&PublicKey::from(ephemeral));
        if !shared.was_contributory() {
            return Err(CryptoError::InvalidEnvelope(
                "x25519 ephemeral is low order".into(),
            ));
        }
        let recipient = self.public.x25519_array()?;
        let kek = combine(&ss_mlkem, shared.as_bytes(), &ephemeral, &recipient)?;
        let sealed = SealedBox {
            nonce,
            ciphertext: envelope.wrapped_dek.clone(),
        };
        let dek = Sealer::new(&kek).open(&sealed, &dek_aad(self.level, &fingerprint))?;
        let mut out = Zeroizing::new([0u8; 32]);
        if dek.len() != 32 {
            return Err(CryptoError::InvalidEnvelope("dek length".into()));
        }
        out.copy_from_slice(&dek);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(level: PqKemLevel) {
        let keypair = HybridKemKeypair::generate(level);
        let dek = random_array::<32>();
        let envelope = keypair.wrap_dek(&dek).expect("wrap");
        assert_eq!(envelope.level, level);
        assert_eq!(envelope.wrapped_dek.len(), 32 + 16);
        let unwrapped = keypair.unwrap_dek(&envelope).expect("unwrap");
        assert_eq!(*unwrapped, dek);

        let restored =
            HybridKemKeypair::from_private_bytes(level, &keypair.private_bytes()).expect("restore");
        assert_eq!(restored.public(), keypair.public());
        assert_eq!(*restored.unwrap_dek(&envelope).expect("unwrap"), dek);

        let json = serde_json::to_string(&envelope).expect("serialize");
        let parsed: HybridDekEnvelope = serde_json::from_str(&json).expect("parse");
        assert_eq!(parsed, envelope);
    }

    #[test]
    fn mlkem768_roundtrip() {
        roundtrip(PqKemLevel::MlKem768);
    }

    #[test]
    fn mlkem1024_roundtrip() {
        roundtrip(PqKemLevel::MlKem1024);
    }

    #[test]
    fn key_sizes_match_fips_203() {
        let k768 = HybridKemKeypair::generate(PqKemLevel::MlKem768);
        assert_eq!(k768.public().mlkem.len(), 1184);
        let env = k768.wrap_dek(&[1u8; 32]).expect("wrap");
        assert_eq!(env.mlkem_ciphertext.len(), 1088);
        let k1024 = HybridKemKeypair::generate(PqKemLevel::MlKem1024);
        assert_eq!(k1024.public().mlkem.len(), 1568);
        let env = k1024.wrap_dek(&[1u8; 32]).expect("wrap");
        assert_eq!(env.mlkem_ciphertext.len(), 1568);
    }

    #[test]
    fn tampering_is_detected() {
        let keypair = HybridKemKeypair::generate(PqKemLevel::MlKem768);
        let envelope = keypair.wrap_dek(&[9u8; 32]).expect("wrap");

        let mut bad = envelope.clone();
        bad.mlkem_ciphertext[10] ^= 0x01;
        assert!(
            keypair.unwrap_dek(&bad).is_err(),
            "ml-kem ciphertext tamper"
        );

        let mut bad = envelope.clone();
        bad.x25519_ephemeral[3] ^= 0x01;
        assert!(keypair.unwrap_dek(&bad).is_err(), "x25519 ephemeral tamper");

        let mut bad = envelope.clone();
        bad.wrapped_dek[0] ^= 0x01;
        assert!(keypair.unwrap_dek(&bad).is_err(), "wrapped dek tamper");

        let mut bad = envelope.clone();
        bad.nonce[0] ^= 0x01;
        assert!(keypair.unwrap_dek(&bad).is_err(), "nonce tamper");

        let mut bad = envelope.clone();
        bad.level = PqKemLevel::MlKem1024;
        assert!(keypair.unwrap_dek(&bad).is_err(), "level swap");

        let other = HybridKemKeypair::generate(PqKemLevel::MlKem768);
        assert!(other.unwrap_dek(&envelope).is_err(), "wrong recipient");
    }

    #[test]
    fn rotation_produces_independent_envelopes() {
        let old_kek = HybridKemKeypair::generate(PqKemLevel::MlKem768);
        let new_kek = HybridKemKeypair::generate(PqKemLevel::MlKem1024);
        let old_dek = random_array::<32>();
        let new_dek = random_array::<32>();
        let old_env = old_kek.wrap_dek(&old_dek).expect("wrap");
        let new_env = new_kek.wrap_dek(&new_dek).expect("wrap");
        assert_ne!(old_env.kek_fingerprint, new_env.kek_fingerprint);
        assert_eq!(*old_kek.unwrap_dek(&old_env).expect("old"), old_dek);
        assert_eq!(*new_kek.unwrap_dek(&new_env).expect("new"), new_dek);
        assert!(new_kek.unwrap_dek(&old_env).is_err());
    }

    #[test]
    fn rejects_low_order_x25519_public_key() {
        let keypair = HybridKemKeypair::generate(PqKemLevel::MlKem768);
        let mut public = keypair.public().clone();
        public.x25519 = vec![0u8; 32];
        assert!(public.wrap_dek(&[1u8; 32]).is_err());
    }
}
