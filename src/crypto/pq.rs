//! Post-quantum building blocks.
//!
//! - [`tls`]: process-wide rustls provider with hybrid `X25519MLKEM768` key
//!   exchange preferred, plus client/server config builders.
//! - [`kem`]: FIPS 203 hybrid `X25519 + ML-KEM-768/1024` envelope that wraps
//!   the 256-bit data encryption key.
//! - [`dsa`]: FIPS 204 `ML-DSA-65` signer for the audit log hash chain.

pub mod dsa;
pub mod kem;
pub mod tls;

pub use dsa::{
    AUDIT_SIGNATURE_ALGORITHM, AUDIT_SIGNATURE_CONTEXT, PqAuditSigner, verify_audit_signature,
};
pub use kem::{HYBRID_KEM_INFO, HybridDekEnvelope, HybridKemKeypair, HybridPublicKey};
pub use tls::{
    PqTlsPosture, build_pq_client_tls_config, build_pq_client_tls_config_with_roots,
    build_pq_server_tls_config, install_pq_crypto_provider, pq_tls_posture, provider_for_mode,
};
