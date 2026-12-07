//! FIPS 204 `ML-DSA-65` signer for audit log entry hashes.

use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::crypto::{CryptoError, random_array};

/// Domain separation context passed to ML-DSA (FIPS 204 `ctx`).
pub const AUDIT_SIGNATURE_CONTEXT: &[u8] = b"kigi/audit/v1";
pub const AUDIT_SIGNATURE_ALGORITHM: &str = "ML-DSA-65";

/// ML-DSA-65 keypair restored from a 32-byte seed.
pub struct PqAuditSigner {
    signing_key: SigningKey<MlDsa65>,
    seed: Zeroizing<[u8; 32]>,
    verifying_key: Vec<u8>,
    key_id: String,
}

impl std::fmt::Debug for PqAuditSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqAuditSigner")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

/// Key identifier: `mldsa65-` plus a 64-bit BLAKE3 fingerprint of the public key.
pub fn key_id_for(verifying_key: &[u8]) -> String {
    let digest = blake3::hash(verifying_key);
    format!("mldsa65-{}", hex::encode(&digest.as_bytes()[..8]))
}

impl PqAuditSigner {
    pub fn generate() -> Self {
        let seed = Zeroizing::new(random_array::<32>());
        Self::from_seed(&seed)
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let xi = Zeroizing::new(ml_dsa::Seed::from(*seed));
        let signing_key = SigningKey::<MlDsa65>::from_seed(&xi);
        let verifying_key = signing_key.expanded_key().verifying_key().encode().to_vec();
        let key_id = key_id_for(&verifying_key);
        Self {
            signing_key,
            seed: Zeroizing::new(*seed),
            verifying_key,
            key_id,
        }
    }

    /// The 32-byte seed. Seal it before storing.
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Encoded verifying key (1952 bytes for ML-DSA-65).
    pub fn verifying_key(&self) -> &[u8] {
        &self.verifying_key
    }

    /// Hedged (randomized) ML-DSA-65 signature over a 32-byte entry hash.
    pub fn sign_hash(&self, hash: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
        let signature = self
            .signing_key
            .expanded_key()
            .sign_randomized(hash, AUDIT_SIGNATURE_CONTEXT, &mut rand::rng())
            .map_err(|_| CryptoError::Signature)?;
        Ok(signature.encode().to_vec())
    }

    pub fn verify_hash(&self, hash: &[u8; 32], signature: &[u8]) -> bool {
        verify_audit_signature(&self.verifying_key, hash, signature)
    }
}

/// Verifies a signature with a stored encoded verifying key.
pub fn verify_audit_signature(verifying_key: &[u8], hash: &[u8; 32], signature: &[u8]) -> bool {
    let Ok(encoded) = EncodedVerifyingKey::<MlDsa65>::try_from(verifying_key) else {
        return false;
    };
    let key = VerifyingKey::<MlDsa65>::decode(&encoded);
    let Ok(signature) = Signature::<MlDsa65>::try_from(signature) else {
        return false;
    };
    key.verify_with_context(hash, AUDIT_SIGNATURE_CONTEXT, &signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let signer = PqAuditSigner::generate();
        let hash = *blake3::hash(b"entry").as_bytes();
        let signature = signer.sign_hash(&hash).expect("sign");
        assert_eq!(signature.len(), 3309);
        assert_eq!(signer.verifying_key().len(), 1952);
        assert!(signer.verify_hash(&hash, &signature));
        assert!(signer.key_id().starts_with("mldsa65-"));
    }

    #[test]
    fn tampered_hash_or_signature_fails() {
        let signer = PqAuditSigner::generate();
        let hash = *blake3::hash(b"entry").as_bytes();
        let signature = signer.sign_hash(&hash).expect("sign");
        let mut other = hash;
        other[0] ^= 1;
        assert!(!signer.verify_hash(&other, &signature));
        let mut bad = signature.clone();
        bad[100] ^= 1;
        assert!(!signer.verify_hash(&hash, &bad));
        assert!(!signer.verify_hash(&hash, &signature[..10]));
        let stranger = PqAuditSigner::generate();
        assert!(!stranger.verify_hash(&hash, &signature));
    }

    #[test]
    fn seed_restores_same_key() {
        let signer = PqAuditSigner::generate();
        let restored = PqAuditSigner::from_seed(signer.seed());
        assert_eq!(restored.key_id(), signer.key_id());
        assert_eq!(restored.verifying_key(), signer.verifying_key());
        let hash = [5u8; 32];
        let signature = restored.sign_hash(&hash).expect("sign");
        assert!(verify_audit_signature(
            signer.verifying_key(),
            &hash,
            &signature
        ));
    }
}
