//! Shared application state and the cross-workstream contracts.
//!
//! Every slice talks to the others only through the traits re-exported here,
//! so each slice compiles and tests against fakes. Concrete implementations
//! are wired together in `bootstrap`.

mod audit;
mod catalog;
mod inference;
mod quota;
mod secrets;
mod security;
mod tools;

use std::sync::Arc;

pub use audit::{
    AuditActor, AuditActorKind, AuditEvent, AuditOutcome, AuditPage, AuditQuery, AuditRecord,
    AuditSink, AuditVerificationReport,
};
pub use catalog::{
    CallContext, CatalogModel, ModelCatalog, ModelPricing, PriceTier, RouteTarget, RoutedEmbedding,
    RoutedStream,
};
pub use inference::{Inference, InferenceContext, InferenceStream, McpMode, TokenCount};
pub use quota::{
    AdmissionPermit, QuotaGate, ReservationRequest, SettledUsage, UsageEndpoint, UsageGuard,
    UsageOutcome, UsageStatus,
};
pub use secrets::{SecretPurpose, SecretStore};
pub use security::{
    DekRotationReport, PqAuditStatus, PqEnvelopeStatus, PqSecurityManager, PqStatus,
};
pub use tools::{ToolContent, ToolDescriptor, ToolHub, ToolInvocation, ToolOutput};

use crate::clock::Clock;
use crate::config::Config;
use crate::crypto::{KeyRing, PasswordHasher, Sealer};
use crate::db::Db;
use crate::net::HttpClientFactory;
use crate::providers::ProviderFactory;

/// Cheap to clone; every field is shared.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub clock: Arc<dyn Clock>,
    pub db: Db,
    /// Master-key-derived subkeys (API key pepper, cookie sealing, ...).
    pub keys: Arc<KeyRing>,
    /// Seals OIDC state / PKCE cookies (`keys.oidc_cookie`).
    pub cookie_sealer: Sealer,
    pub passwords: PasswordHasher,
    /// Guarded PQ-TLS outbound HTTP clients.
    pub http: HttpClientFactory,
    pub providers: ProviderFactory,
    pub secrets: Arc<dyn SecretStore>,
    pub audit: Arc<dyn AuditSink>,
    pub pq: Arc<dyn PqSecurityManager>,
    pub catalog: Arc<dyn ModelCatalog>,
    pub quota: Arc<dyn QuotaGate>,
    pub inference: Arc<dyn Inference>,
    pub tools: Arc<dyn ToolHub>,
    /// Unix seconds when the process started.
    pub started_at: i64,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("listen", &self.config.server.listen)
            .field("started_at", &self.started_at)
            .finish_non_exhaustive()
    }
}
