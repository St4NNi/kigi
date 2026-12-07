//! `PqSecurityManager` over the secret store and the audit sink.

use std::sync::Arc;

use async_trait::async_trait;

use super::{DbAuditSink, DbSecretStore};
use crate::config::TlsConfig;
use crate::crypto::pq_tls_posture;
use crate::error::AppError;
use crate::state::{
    AuditSink, AuditVerificationReport, DekRotationReport, PqSecurityManager, PqStatus,
};

#[derive(Debug, Clone)]
pub struct DbPqSecurity {
    secrets: Arc<DbSecretStore>,
    audit: Arc<DbAuditSink>,
    tls: TlsConfig,
}

impl DbPqSecurity {
    pub fn new(secrets: Arc<DbSecretStore>, audit: Arc<DbAuditSink>, tls: TlsConfig) -> Self {
        Self {
            secrets,
            audit,
            tls,
        }
    }
}

#[async_trait]
impl PqSecurityManager for DbPqSecurity {
    async fn status(&self) -> Result<PqStatus, AppError> {
        Ok(PqStatus {
            tls: pq_tls_posture(&self.tls),
            envelope: self.secrets.pq_status().await?,
            audit: self.audit.status().await?,
        })
    }

    async fn rotate_dek(&self) -> Result<DekRotationReport, AppError> {
        self.secrets.rotate_dek().await
    }

    async fn verify_audit(&self) -> Result<AuditVerificationReport, AppError> {
        self.audit.verify_chain().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::FixedClock;
    use crate::config::CryptoConfig;
    use crate::crypto::MasterKey;
    use crate::db::Db;

    #[tokio::test]
    async fn status_reports_all_three_layers() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let ring = MasterKey::from_bytes([1u8; 32]).key_ring().expect("ring");
        let clock = Arc::new(FixedClock::at_default());
        let crypto = CryptoConfig::default();
        let secrets = Arc::new(
            DbSecretStore::open(db.clone(), &ring, &crypto, clock.clone())
                .await
                .expect("secrets"),
        );
        let audit = Arc::new(
            DbAuditSink::open(db, &ring, &crypto, clock)
                .await
                .expect("audit"),
        );
        let security = DbPqSecurity::new(secrets, audit, TlsConfig::default());
        let status = security.status().await.expect("status");
        assert_eq!(
            status.tls.preferred_group.as_deref(),
            Some("X25519MLKEM768")
        );
        assert!(status.envelope.enabled);
        assert!(status.audit.enabled);
        let rotated = security.rotate_dek().await.expect("rotate");
        assert_eq!(rotated.new_version, 2);
        assert!(security.verify_audit().await.expect("verify").valid);
    }
}
