use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use super::audit::AuditVerificationReport;
use crate::config::PqKemLevel;
use crate::crypto::PqTlsPosture;
use crate::error::AppError;

/// At-rest secret protection status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqEnvelopeStatus {
    /// The DEK is wrapped with the hybrid KEM.
    pub enabled: bool,
    pub kem_level: Option<PqKemLevel>,
    /// For example `x25519-mlkem768`.
    pub algorithm: Option<String>,
    pub kek_fingerprint: Option<String>,
    /// Version of the active data encryption key (0 = classical master-derived key).
    pub dek_version: u32,
    pub dek_created_at: Option<i64>,
    pub secrets_total: u64,
    /// Secrets not yet sealed under the active DEK.
    pub secrets_on_old_keys: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqAuditStatus {
    pub enabled: bool,
    /// `ML-DSA-65`.
    pub algorithm: String,
    pub key_id: Option<String>,
    pub entries_total: u64,
    pub entries_signed: u64,
}

/// `GET /api/admin/security/pq`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqStatus {
    pub tls: PqTlsPosture,
    pub envelope: PqEnvelopeStatus,
    pub audit: PqAuditStatus,
}

/// `POST /api/admin/security/pq/rotate-dek`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DekRotationReport {
    pub previous_version: u32,
    pub new_version: u32,
    pub kek_fingerprint: String,
    pub kem_level: PqKemLevel,
    pub secrets_rewrapped: u64,
    pub rotated_at: i64,
}

/// Post-quantum posture, DEK rotation and audit verification for the Admin
/// UI and CLI. Implemented in stage 0 by `db::security::DbPqSecurity`.
#[async_trait]
pub trait PqSecurityManager: Send + Sync {
    async fn status(&self) -> Result<PqStatus, AppError>;

    /// New hybrid KEK and DEK; every secret is re-encrypted in one transaction.
    async fn rotate_dek(&self) -> Result<DekRotationReport, AppError>;

    async fn verify_audit(&self) -> Result<AuditVerificationReport, AppError>;
}
