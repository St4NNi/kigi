//! Cryptography: master key and HKDF subkeys, AES-256-GCM sealing, the hybrid
//! post-quantum KEM envelope, ML-DSA-65 audit signing, post-quantum TLS,
//! Argon2id passwords and token generation.

pub mod keys;
pub mod password;
pub mod pq;
pub mod seal;
pub mod token;

use rand::Rng;

pub use keys::{KeyPurpose, KeyRing, MasterKey, MasterKeySource, SubKey};
pub use password::PasswordHasher;
pub use pq::{
    HybridDekEnvelope, HybridKemKeypair, HybridPublicKey, PqAuditSigner, PqTlsPosture,
    build_pq_client_tls_config, build_pq_server_tls_config, install_pq_crypto_provider,
    pq_tls_posture,
};
pub use seal::{SealedBox, Sealer, secret_aad};

/// Errors from cryptographic operations. Messages never contain key material.
#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("master key: {0}")]
    MasterKey(String),
    #[error("key derivation failed")]
    KeyDerivation,
    #[error("encryption failed")]
    Encrypt,
    #[error("decryption failed (wrong key, wrong context or tampered data)")]
    Decrypt,
    #[error("invalid key material: {0}")]
    InvalidKey(String),
    #[error("invalid envelope: {0}")]
    InvalidEnvelope(String),
    #[error("signature operation failed")]
    Signature,
    #[error("password hashing failed: {0}")]
    Password(String),
    #[error("tls configuration: {0}")]
    Tls(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// Fills `buf` from the thread-local CSPRNG (ChaCha12 seeded from the OS).
pub fn fill_random(buf: &mut [u8]) {
    rand::rng().fill_bytes(buf);
}

/// `N` random bytes from the CSPRNG.
pub fn random_array<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    fill_random(&mut out);
    out
}

/// Serde helper: `Vec<u8>` as standard base64 text.
pub mod base64_bytes {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        STANDARD
            .decode(text.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}
