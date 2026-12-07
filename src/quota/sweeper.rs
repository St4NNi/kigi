//! Orphaned reservation sweeper.
//! Owned by the quota, pricing and usage workstream.
//!
//! A reservation stays `pending` only if its request never settled, for
//! example after a crash. Once its lease expired and no request in this
//! process still holds it, the sweeper settles it as `orphaned`, charging
//! the input estimate with zero output at the prices booked when it was
//! reserved, and releases the reserved budget.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

use super::budget::settle_event;
use super::guard::ActiveSet;
use crate::clock::Clock;
use crate::config::QuotaConfig;
use crate::db::Db;
use crate::db::usage::{self, PendingRow, to_i64};
use crate::error::AppError;
use crate::ids::UsageEventId;
use crate::llm::Usage;
use crate::state::{ModelPricing, UsageOutcome, UsageStatus};

const BATCH: u32 = 100;

/// The prices booked at reservation, or the model's current prices for
/// events reserved before snapshots were stored.
async fn orphan_pricing(db: &Db, row: &PendingRow) -> Result<ModelPricing, AppError> {
    if let Some(snapshot) = &row.pricing_snapshot {
        match serde_json::from_str(snapshot) {
            Ok(pricing) => return Ok(pricing),
            Err(err) => {
                tracing::warn!(usage_event_id = %row.id, error = %err, "unreadable pricing snapshot");
            }
        }
    }
    match &row.model_id {
        Some(model_id) => usage::model_pricing(&db.read, model_id).await,
        None => Ok(ModelPricing::free()),
    }
}

/// Settles every `pending` event whose lease expired (without a lease: older
/// than `max_age_secs`) as `orphaned`. Returns how many events this call
/// settled.
pub async fn sweep_orphaned(
    db: &Db,
    clock: &dyn Clock,
    max_age_secs: u64,
) -> Result<u64, AppError> {
    sweep_orphaned_with_active(db, clock, max_age_secs, &Mutex::new(HashSet::new())).await
}

/// [`sweep_orphaned`], skipping events in `active_ids`: reservations of
/// requests still running in this process, however long they take.
pub async fn sweep_orphaned_with_active(
    db: &Db,
    clock: &dyn Clock,
    max_age_secs: u64,
    active_ids: &Mutex<HashSet<UsageEventId>>,
) -> Result<u64, AppError> {
    let now = clock.now_unix();
    let mut settled = 0;
    let mut cursor: Option<(i64, UsageEventId)> = None;
    loop {
        let after = cursor.as_ref().map(|(at, id)| (*at, id));
        let rows =
            usage::pending_expired(&db.read, now, to_i64(max_age_secs), after, BATCH).await?;
        let more = rows.len() == BATCH as usize;
        if let Some(last) = rows.last() {
            cursor = Some((last.created_at, last.id.clone()));
        }
        for row in rows {
            let live = active_ids
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains(&row.id);
            if live {
                continue;
            }
            let pricing = orphan_pricing(db, &row).await?;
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
/// on shutdown; an interrupted sweep rolls back. Prefer
/// [`super::budget::QuotaService::spawn_sweeper`], which also spares
/// requests still running in this process.
pub fn spawn_sweeper(db: Db, clock: Arc<dyn Clock>, config: &QuotaConfig) -> JoinHandle<()> {
    spawn_with_active(db, clock, config, Arc::new(Mutex::new(HashSet::new())))
}

pub(crate) fn spawn_with_active(
    db: Db,
    clock: Arc<dyn Clock>,
    config: &QuotaConfig,
    active: ActiveSet,
) -> JoinHandle<()> {
    let every = Duration::from_secs(config.sweep_interval_secs.max(1));
    let max_age_secs = config.reservation_timeout_secs;
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(every);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let swept = sweep_orphaned_with_active(&db, clock.as_ref(), max_age_secs, &active);
            match swept.await {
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

    #[tokio::test]
    async fn live_requests_are_spared_and_orphans_keep_their_booked_prices() {
        let db = Db::in_memory_for_tests().await.expect("db");
        add_user(&db, "u1").await;
        let model = add_model(&db, "m", ONE_USD_PER_MTOK).await;
        let clock = Arc::new(FixedClock::new(T0));
        let service = QuotaService::new(db.clone(), clock.clone(), &QuotaConfig::default());
        let principal = principal("u1", None, Some(100_000_000));
        let slow = service
            .reserve(request(&principal, &model, 2_000, 4_000))
            .await
            .expect("reserve");
        let mut lost = Vec::new();
        for _ in 0..2 {
            let guard = service
                .reserve(request(&principal, &model, 1_000, 1_000))
                .await
                .expect("reserve");
            let id = guard.usage_event_id().clone();
            // A crashed process: never settled, and no longer running here.
            std::mem::forget(guard);
            service.active.lock().expect("active").remove(&id);
            lost.push(id);
        }
        // Reserved before pricing snapshots and leases were stored.
        sqlx::query(
            "UPDATE usage_events SET pricing_snapshot = NULL, lease_expires_at = NULL WHERE id = ?",
        )
        .bind(&lost[1])
        .execute(&db.write)
        .await
        .expect("legacy row");
        sqlx::query(
            "UPDATE model_prices SET input_micro_usd_per_mtok = 3000000, \
             output_micro_usd_per_mtok = 3000000 WHERE model_id = 'm'",
        )
        .execute(&db.write)
        .await
        .expect("price change");

        let sweep = || sweep_orphaned_with_active(&db, clock.as_ref(), 900, &service.active);
        clock.advance(899);
        assert_eq!(sweep().await.expect("sweep"), 0, "leases still running");
        clock.advance(10 * 900);
        assert_eq!(sweep().await.expect("sweep"), 2);
        let status = |id: &UsageEventId| {
            let (db, id) = (&db, id.to_string());
            async move { event_status(db, &id).await }
        };
        assert_eq!(
            status(&lost[0]).await,
            ("orphaned".to_owned(), 1_000_000, 1_000, true),
            "charged at the price booked when reserved"
        );
        assert_eq!(
            status(&lost[1]).await,
            ("orphaned".to_owned(), 3_000_000, 1_000, true),
            "no snapshot: current prices"
        );
        let slow_id = slow.usage_event_id().clone();
        assert_eq!(status(&slow_id).await.0, "pending");

        let outcome = UsageOutcome {
            status: UsageStatus::Completed,
            usage: Usage {
                input_tokens: 2_000,
                output_tokens: 100,
                ..Usage::default()
            },
            usage_estimated: false,
            target: None,
            error_code: None,
            latency_ms: None,
        };
        let settled = slow.settle(outcome).await.expect("settle");
        assert_eq!(settled.status, UsageStatus::Completed);
        assert!(service.active.lock().expect("active").is_empty());
        assert_eq!(sweep().await.expect("sweep"), 0);
    }
}
