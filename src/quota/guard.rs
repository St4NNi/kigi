//! `state::UsageGuard` implementation (settle on drop).
//! Owned by the quota, pricing and usage workstream.

use std::sync::Arc;

use async_trait::async_trait;
use tokio_util::task::TaskTracker;

use super::budget::settle_event;
use super::limiter::Limiter;
use crate::clock::Clock;
use crate::db::Db;
use crate::error::AppError;
use crate::ids::UsageEventId;
use crate::llm::Usage;
use crate::state::{ModelPricing, SettledUsage, UsageGuard, UsageOutcome, UsageStatus};

/// Everything needed to settle one reservation.
pub(crate) struct Settler {
    pub(crate) db: Db,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) limiter: Arc<Limiter>,
    pub(crate) tasks: TaskTracker,
    pub(crate) pricing: ModelPricing,
}

impl Settler {
    async fn settle(
        &self,
        id: &UsageEventId,
        outcome: &UsageOutcome,
    ) -> Result<SettledUsage, AppError> {
        let now = self.clock.now_unix();
        let (settled, fresh) = settle_event(&self.db, now, id, outcome, &self.pricing).await?;
        if let Some(event) = fresh {
            self.limiter.record_tokens(
                &event.user_id,
                event.api_key_id.as_ref(),
                settled.usage.total_tokens(),
            );
        }
        Ok(settled)
    }
}

/// A pending reservation. Dropping it unsettled (for example when the client
/// disconnects mid-stream) settles it as `cancelled`, charging the input
/// estimate, so reservations never leak and aborted requests are not free.
pub struct DbUsageGuard {
    id: UsageEventId,
    reserved_nusd: i64,
    estimated_input_tokens: u64,
    settler: Option<Settler>,
}

impl DbUsageGuard {
    pub(crate) fn new(
        id: UsageEventId,
        reserved_nusd: i64,
        estimated_input_tokens: u64,
        settler: Settler,
    ) -> Self {
        Self {
            id,
            reserved_nusd,
            estimated_input_tokens,
            settler: Some(settler),
        }
    }

    fn abandoned_outcome(&self) -> UsageOutcome {
        UsageOutcome {
            status: UsageStatus::Cancelled,
            usage: Usage {
                input_tokens: self.estimated_input_tokens,
                ..Usage::default()
            },
            usage_estimated: true,
            target: None,
            error_code: None,
            latency_ms: None,
        }
    }
}

impl std::fmt::Debug for DbUsageGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbUsageGuard")
            .field("id", &self.id)
            .field("reserved_nusd", &self.reserved_nusd)
            .field("settled", &self.settler.is_none())
            .finish()
    }
}

#[async_trait]
impl UsageGuard for DbUsageGuard {
    fn usage_event_id(&self) -> &UsageEventId {
        &self.id
    }

    fn reserved_nusd(&self) -> i64 {
        self.reserved_nusd
    }

    async fn settle(mut self: Box<Self>, outcome: UsageOutcome) -> Result<SettledUsage, AppError> {
        let settler = self
            .settler
            .as_ref()
            .ok_or_else(|| AppError::internal("usage guard already settled"))?;
        // The settler stays in place until the commit succeeded: if this
        // future is dropped or fails, `Drop` still settles the reservation.
        let settled = settler.settle(&self.id, &outcome).await?;
        self.settler = None;
        Ok(settled)
    }
}

impl Drop for DbUsageGuard {
    fn drop(&mut self) {
        let Some(settler) = self.settler.take() else {
            return;
        };
        let id = self.id.clone();
        let outcome = self.abandoned_outcome();
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            tracing::warn!(usage_event_id = %id, "usage guard dropped outside a runtime; the sweeper will settle it");
            return;
        };
        let tasks = settler.tasks.clone();
        tasks.spawn_on(
            async move {
                if let Err(err) = settler.settle(&id, &outcome).await {
                    tracing::warn!(usage_event_id = %id, error = ?err, "settling a dropped usage guard failed");
                }
            },
            &runtime,
        );
    }
}
