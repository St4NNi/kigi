use std::any::Any;
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use super::catalog::{CatalogModel, RouteTarget};
use crate::auth::principal::Principal;
use crate::error::AppError;
use crate::ids::{RequestId, UsageEventId};
use crate::llm::Usage;

/// The endpoint a usage event belongs to (`usage_events.endpoint`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageEndpoint {
    Chat,
    Completions,
    Embeddings,
    Messages,
    CountTokens,
    PortalChat,
    Mcp,
}

impl UsageEndpoint {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chat => "chat",
            Self::Completions => "completions",
            Self::Embeddings => "embeddings",
            Self::Messages => "messages",
            Self::CountTokens => "count_tokens",
            Self::PortalChat => "portal_chat",
            Self::Mcp => "mcp",
        }
    }
}

/// `usage_events.status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageStatus {
    Pending,
    Completed,
    Failed,
    Cancelled,
    /// Never settled by its request; charged the input estimate only.
    Orphaned,
}

impl UsageStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Orphaned => "orphaned",
        }
    }
}

/// Holds rate-limit and concurrency slots for the life of a request.
#[derive(Default)]
pub struct AdmissionPermit {
    guards: Vec<Box<dyn Any + Send + Sync>>,
}

impl AdmissionPermit {
    pub fn none() -> Self {
        Self::default()
    }

    /// Keeps `guard` (for example an `OwnedSemaphorePermit`) alive until drop.
    pub fn hold(mut self, guard: impl Any + Send + Sync) -> Self {
        self.guards.push(Box::new(guard));
        self
    }

    pub fn len(&self) -> usize {
        self.guards.len()
    }

    pub fn is_empty(&self) -> bool {
        self.guards.is_empty()
    }
}

impl std::fmt::Debug for AdmissionPermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AdmissionPermit({} guards)", self.guards.len())
    }
}

/// Input to the atomic budget reservation.
#[derive(Debug, Clone)]
pub struct ReservationRequest {
    pub principal: Arc<Principal>,
    pub request_id: RequestId,
    pub endpoint: UsageEndpoint,
    pub model: CatalogModel,
    /// Estimated prompt tokens (the quota estimator's output).
    pub estimated_input_tokens: u64,
    /// Output tokens to reserve for (request max_tokens or policy/model cap).
    pub max_output_tokens: u64,
    pub client_ip: Option<IpAddr>,
}

/// How a reserved request ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageOutcome {
    /// `Completed`, `Failed` or `Cancelled`.
    pub status: UsageStatus,
    pub usage: Usage,
    /// Usage was estimated locally because the upstream reported none.
    pub usage_estimated: bool,
    pub target: Option<RouteTarget>,
    pub error_code: Option<String>,
    pub latency_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettledUsage {
    pub usage_event_id: UsageEventId,
    pub status: UsageStatus,
    pub cost_nusd: i64,
    pub usage: Usage,
}

/// A pending reservation. Settle it exactly once. Dropping it unsettled
/// schedules settlement as `cancelled`, charging the last recorded progress
/// or, before any progress, the input estimate.
#[async_trait]
pub trait UsageGuard: Send + Sync {
    fn usage_event_id(&self) -> &UsageEventId;

    /// Reserved amount in nano-USD.
    fn reserved_nusd(&self) -> i64;

    /// Usage delivered so far, charged if the guard is dropped unsettled.
    fn record_progress(&self, _usage: Usage, _usage_estimated: bool, _target: Option<RouteTarget>) {
    }

    async fn settle(self: Box<Self>, outcome: UsageOutcome) -> Result<SettledUsage, AppError>;
}

/// Rate limits, concurrency limits and budgets. Implemented by the quota
/// workstream.
#[async_trait]
pub trait QuotaGate: Send + Sync {
    /// In-memory RPM / concurrency admission for an authenticated principal.
    /// Fails with `RateLimited` or `QuotaExceeded { period: Concurrent }`.
    async fn admit(
        &self,
        principal: &Principal,
        client_ip: Option<IpAddr>,
    ) -> Result<AdmissionPermit, AppError>;

    /// Per-IP limit for unauthenticated endpoints (login, setup, OIDC).
    async fn check_ip(&self, ip: IpAddr) -> Result<(), AppError>;

    /// Inserts a `pending` usage event and reserves budget atomically
    /// (`BEGIN IMMEDIATE`) across user and API key day/month windows.
    async fn reserve(&self, request: ReservationRequest) -> Result<Box<dyn UsageGuard>, AppError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permit_holds_guards() {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = semaphore.clone().try_acquire_owned().expect("permit");
        let admission = AdmissionPermit::none().hold(permit);
        assert_eq!(semaphore.available_permits(), 0);
        assert_eq!(admission.len(), 1);
        drop(admission);
        assert_eq!(semaphore.available_permits(), 1);
    }
}
