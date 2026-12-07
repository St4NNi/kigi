//! `usage_events` and `usage_daily` repository.
//! Owned by the quota, pricing and usage workstream.

use sqlx::{SqliteConnection, SqliteExecutor};

use crate::error::AppError;
use crate::ids::{ApiKeyId, BackendId, ModelId, RequestId, RouteId, UsageEventId, UserId};
use crate::llm::Usage;
use crate::state::{ModelPricing, PriceTier, UsageStatus};

/// Largest page of usage events.
pub const MAX_PAGE: u32 = 200;
pub const DEFAULT_PAGE: u32 = 50;

pub(crate) fn to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn to_u64(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

/// A new `pending` usage event.
#[derive(Debug, Clone)]
pub struct PendingEvent<'a> {
    pub id: &'a UsageEventId,
    pub request_id: &'a RequestId,
    pub user_id: &'a UserId,
    pub api_key_id: Option<&'a ApiKeyId>,
    pub model_id: &'a ModelId,
    pub model_name: &'a str,
    pub endpoint: &'static str,
    pub estimated_input_tokens: u64,
    pub reserved_output_tokens: u64,
    pub reserved_nusd: i64,
    pub client_ip: Option<String>,
    pub created_at: i64,
}

/// Inserts a pending event. An unknown `model_id` is stored as NULL.
pub async fn insert_pending(
    conn: &mut SqliteConnection,
    event: &PendingEvent<'_>,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO usage_events (id, request_id, user_id, api_key_id, model_id, model_name, \
         endpoint, status, estimated_input_tokens, reserved_output_tokens, reserved_nusd, \
         client_ip, created_at, settled_at) \
         VALUES (?, ?, ?, ?, (SELECT id FROM models WHERE id = ?), ?, ?, 'pending', ?, ?, ?, ?, ?, NULL)",
    )
    .bind(event.id)
    .bind(event.request_id)
    .bind(event.user_id)
    .bind(event.api_key_id)
    .bind(event.model_id)
    .bind(event.model_name)
    .bind(event.endpoint)
    .bind(to_i64(event.estimated_input_tokens))
    .bind(to_i64(event.reserved_output_tokens))
    .bind(event.reserved_nusd)
    .bind(event.client_ip.as_deref())
    .bind(event.created_at)
    .execute(conn)
    .await?;
    Ok(())
}

/// The final state of a usage event.
#[derive(Debug, Clone)]
pub struct Settlement<'a> {
    pub status: UsageStatus,
    pub usage: &'a Usage,
    pub usage_estimated: bool,
    pub cost_nusd: i64,
    pub backend_id: Option<&'a BackendId>,
    pub route_id: Option<&'a RouteId>,
    pub upstream_model: Option<&'a str>,
    pub error_code: Option<&'a str>,
    pub latency_ms: Option<u64>,
    pub settled_at: i64,
}

/// What settlement needs to know about the reservation.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct SettledEvent {
    pub user_id: UserId,
    pub api_key_id: Option<ApiKeyId>,
    pub model_name: String,
    pub created_at: i64,
    pub reserved_nusd: i64,
}

/// Moves a `pending` event to its final state. Returns `None` when the event
/// is unknown or already settled, which makes settlement idempotent.
pub async fn mark_settled(
    conn: &mut SqliteConnection,
    id: &UsageEventId,
    settlement: &Settlement<'_>,
) -> Result<Option<SettledEvent>, AppError> {
    let usage = settlement.usage;
    Ok(sqlx::query_as(
        "UPDATE usage_events SET status = ?, input_tokens = ?, output_tokens = ?, \
         cache_read_tokens = ?, cache_write_tokens = ?, reasoning_tokens = ?, \
         usage_estimated = ?, cost_nusd = ?, \
         backend_id = (SELECT id FROM backends WHERE id = ?), \
         route_id = (SELECT id FROM model_routes WHERE id = ?), \
         upstream_model = ?, error_code = ?, latency_ms = ?, settled_at = ? \
         WHERE id = ? AND status = 'pending' \
         RETURNING user_id, api_key_id, model_name, created_at, reserved_nusd",
    )
    .bind(settlement.status.as_str())
    .bind(to_i64(usage.input_tokens))
    .bind(to_i64(usage.output_tokens))
    .bind(to_i64(usage.cache_read_input_tokens))
    .bind(to_i64(usage.cache_creation_input_tokens))
    .bind(to_i64(usage.reasoning_tokens))
    .bind(settlement.usage_estimated)
    .bind(settlement.cost_nusd)
    .bind(settlement.backend_id)
    .bind(settlement.route_id)
    .bind(settlement.upstream_model)
    .bind(settlement.error_code)
    .bind(settlement.latency_ms.map(to_i64))
    .bind(settlement.settled_at)
    .bind(id)
    .fetch_optional(conn)
    .await?)
}

/// Status, cost and usage as stored.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct StoredOutcome {
    pub status: String,
    pub cost_nusd: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
    pub reasoning_tokens: i64,
}

impl StoredOutcome {
    pub fn usage(&self) -> Usage {
        Usage {
            input_tokens: to_u64(self.input_tokens),
            output_tokens: to_u64(self.output_tokens),
            cache_read_input_tokens: to_u64(self.cache_read_tokens),
            cache_creation_input_tokens: to_u64(self.cache_write_tokens),
            reasoning_tokens: to_u64(self.reasoning_tokens),
        }
    }

    pub fn status(&self) -> UsageStatus {
        match self.status.as_str() {
            "completed" => UsageStatus::Completed,
            "failed" => UsageStatus::Failed,
            "cancelled" => UsageStatus::Cancelled,
            "orphaned" => UsageStatus::Orphaned,
            _ => UsageStatus::Pending,
        }
    }
}

pub async fn stored_outcome<'e>(
    executor: impl SqliteExecutor<'e>,
    id: &UsageEventId,
) -> Result<Option<StoredOutcome>, AppError> {
    Ok(sqlx::query_as(
        "SELECT status, cost_nusd, input_tokens, output_tokens, cache_read_tokens, \
         cache_write_tokens, reasoning_tokens FROM usage_events WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(executor)
    .await?)
}

/// One settled request to add to the daily roll-up.
#[derive(Debug, Clone)]
pub struct DailyDelta<'a> {
    /// `YYYY-MM-DD` (UTC).
    pub day: &'a str,
    pub user_id: &'a UserId,
    pub api_key_id: Option<&'a ApiKeyId>,
    pub model_name: &'a str,
    pub failed: bool,
    pub usage: &'a Usage,
    pub cost_nusd: i64,
}

pub async fn add_daily(
    conn: &mut SqliteConnection,
    delta: &DailyDelta<'_>,
) -> Result<(), AppError> {
    let usage = delta.usage;
    sqlx::query(
        "INSERT INTO usage_daily (day, user_id, api_key_id, model_name, requests, failed_requests, \
         input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, cost_nusd) \
         VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT (day, user_id, api_key_id, model_name) DO UPDATE SET \
         requests = requests + 1, failed_requests = failed_requests + excluded.failed_requests, \
         input_tokens = input_tokens + excluded.input_tokens, \
         output_tokens = output_tokens + excluded.output_tokens, \
         cache_read_tokens = cache_read_tokens + excluded.cache_read_tokens, \
         cache_write_tokens = cache_write_tokens + excluded.cache_write_tokens, \
         cost_nusd = cost_nusd + excluded.cost_nusd",
    )
    .bind(delta.day)
    .bind(delta.user_id)
    .bind(delta.api_key_id.map_or("", ApiKeyId::as_str))
    .bind(delta.model_name)
    .bind(i64::from(delta.failed))
    .bind(to_i64(usage.input_tokens))
    .bind(to_i64(usage.output_tokens))
    .bind(to_i64(usage.cache_read_input_tokens))
    .bind(to_i64(usage.cache_creation_input_tokens))
    .bind(delta.cost_nusd)
    .execute(conn)
    .await?;
    Ok(())
}

/// A reservation the sweeper may settle.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct PendingRow {
    pub id: UsageEventId,
    pub model_id: Option<ModelId>,
    pub estimated_input_tokens: i64,
}

/// Oldest pending events created before `cutoff`.
pub async fn pending_before<'e>(
    executor: impl SqliteExecutor<'e>,
    cutoff: i64,
    limit: u32,
) -> Result<Vec<PendingRow>, AppError> {
    Ok(sqlx::query_as(
        "SELECT id, model_id, estimated_input_tokens FROM usage_events \
         WHERE status = 'pending' AND created_at < ? ORDER BY created_at, id LIMIT ?",
    )
    .bind(cutoff)
    .bind(i64::from(limit))
    .fetch_all(executor)
    .await?)
}

#[derive(sqlx::FromRow)]
struct PriceRow {
    min_input_tokens: i64,
    input_micro_usd_per_mtok: i64,
    output_micro_usd_per_mtok: i64,
    cache_read_micro_usd_per_mtok: i64,
    cache_write_micro_usd_per_mtok: i64,
}

/// Current price tiers of a model (empty when free or unknown).
pub async fn model_pricing<'e>(
    executor: impl SqliteExecutor<'e>,
    model_id: &ModelId,
) -> Result<ModelPricing, AppError> {
    let rows: Vec<PriceRow> = sqlx::query_as(
        "SELECT min_input_tokens, input_micro_usd_per_mtok, output_micro_usd_per_mtok, \
         cache_read_micro_usd_per_mtok, cache_write_micro_usd_per_mtok FROM model_prices \
         WHERE model_id = ? ORDER BY min_input_tokens",
    )
    .bind(model_id)
    .fetch_all(executor)
    .await?;
    Ok(ModelPricing {
        tiers: rows
            .into_iter()
            .map(|row| PriceTier {
                min_input_tokens: to_u64(row.min_input_tokens),
                input_micro_usd_per_mtok: row.input_micro_usd_per_mtok,
                output_micro_usd_per_mtok: row.output_micro_usd_per_mtok,
                cache_read_micro_usd_per_mtok: row.cache_read_micro_usd_per_mtok,
                cache_write_micro_usd_per_mtok: row.cache_write_micro_usd_per_mtok,
            })
            .collect(),
    })
}
