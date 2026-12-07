//! Orphaned reservation sweeper.
//! Owned by the quota, pricing and usage workstream.
//!
//! A reservation stays `pending` only if its request never settled, for
//! example after a crash. The sweeper settles it as `orphaned`, charging the
//! input estimate with zero output, and releases the reserved budget.

use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

use super::budget::settle_event;
use crate::clock::Clock;
use crate::config::QuotaConfig;
use crate::db::Db;
use crate::db::usage::{self, to_i64};
use crate::error::AppError;
use crate::llm::Usage;
use crate::state::{ModelPricing, UsageOutcome, UsageStatus};

const BATCH: u32 = 100;

/// Settles every `pending` event older than `max_age_secs` as `orphaned`.
/// Returns how many events this call settled.
pub async fn sweep_orphaned(
    db: &Db,
    clock: &dyn Clock,
    max_age_secs: u64,
) -> Result<u64, AppError> {
    let cutoff = clock.now_unix().saturating_sub(to_i64(max_age_secs));
    let mut settled = 0;
    loop {
        let rows = usage::pending_before(&db.read, cutoff, BATCH).await?;
        let more = rows.len() == BATCH as usize;
        for row in rows {
            let pricing = match &row.model_id {
                Some(model_id) => usage::model_pricing(&db.read, model_id).await?,
                None => ModelPricing::free(),
            };
            let outcome = UsageOutcome {
                status: UsageStatus::Orphaned,
                usage: Usage {
                    input_tokens: u64::try_from(row.estimated_input_tokens).unwrap_or(0),
                    ..Usage::default()
                },
                usage_estimated: true,
                target: None,
                error_code: None,
                latency_ms: None,
            };
            let (_, fresh) =
                settle_event(db, clock.now_unix(), &row.id, &outcome, &pricing).await?;
            if fresh.is_some() {
                settled += 1;
            }
        }
        if !more {
            return Ok(settled);
        }
    }
}

/// Runs [`sweep_orphaned`] every `sweep_interval_secs` (first run at once)
/// for reservations older than `reservation_timeout_secs`. Abort the handle
/// on shutdown; an interrupted sweep rolls back.
pub fn spawn_sweeper(db: Db, clock: Arc<dyn Clock>, config: &QuotaConfig) -> JoinHandle<()> {
    let every = Duration::from_secs(config.sweep_interval_secs.max(1));
    let max_age_secs = config.reservation_timeout_secs;
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(every);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            match sweep_orphaned(&db, clock.as_ref(), max_age_secs).await {
                Ok(0) => {}
                Ok(count) => tracing::info!(count, "settled orphaned usage reservations"),
                Err(err) => tracing::warn!(error = ?err, "orphaned reservation sweep failed"),
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::FixedClock;
    use crate::error::{QuotaPeriod, QuotaScope};
    use crate::quota::budget::QuotaService;
    use crate::quota::budget::testing::*;
    use crate::state::QuotaGate;

    #[tokio::test]
    async fn orphaned_reservations_are_charged_the_input_estimate() {
        let db = Db::in_memory_for_tests().await.expect("db");
        add_user(&db, "u1").await;
        let model = add_model(&db, "m", ONE_USD_PER_MTOK).await;
        let clock = Arc::new(FixedClock::new(T0));
        let service = QuotaService::new(db.clone(), clock.clone(), &QuotaConfig::default());
        let principal = principal("u1", None, Some(100_000_000));
        let old = service
            .reserve(request(&principal, &model, 2_000, 4_000))
            .await
            .expect("reserve");
        let old_id = old.usage_event_id().to_string();
        // Simulate a crash: the guard never settles and never drops.
        std::mem::forget(old);
        clock.advance(600);
        let young = service
            .reserve(request(&principal, &model, 10, 10))
            .await
            .expect("reserve");
        clock.advance(400);

        assert_eq!(
            sweep_orphaned(&db, clock.as_ref(), 900)
                .await
                .expect("sweep"),
            1
        );
        assert_eq!(
            crate::quota::budget::testing::event_status(&db, &old_id).await,
            ("orphaned".to_owned(), 2_000_000, 2_000, true)
        );
        let day = window(&db, QuotaScope::User, "u1", QuotaPeriod::Day, T0)
            .await
            .expect("day");
        // Only the young reservation is still held.
        assert_eq!(
            (day.spent_nusd, day.reserved_nusd),
            (2_000_000, young.reserved_nusd())
        );
        let rollup: (i64, i64, i64) = sqlx::query_as(
            "SELECT requests, failed_requests, output_tokens FROM usage_daily WHERE user_id = 'u1'",
        )
        .fetch_one(&db.read)
        .await
        .expect("rollup");
        assert_eq!(rollup, (1, 1, 0));
        assert_eq!(
            sweep_orphaned(&db, clock.as_ref(), 900)
                .await
                .expect("sweep"),
            0
        );
        drop(young);
        service.wait_settlements().await;
    }
}
