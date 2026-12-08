//! `usage_events` and `usage_daily` repository.
//! Owned by the quota, pricing and usage workstream.

use serde::Serialize;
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
    /// Until then the sweeper leaves the event alone.
    pub lease_expires_at: i64,
    /// `ModelPricing` JSON the orphan sweeper charges with.
    pub pricing_snapshot: &'a str,
}

/// Inserts a pending event. An unknown `model_id` is stored as NULL.
pub async fn insert_pending(
    conn: &mut SqliteConnection,
    event: &PendingEvent<'_>,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO usage_events (id, request_id, user_id, api_key_id, model_id, model_name, \
         endpoint, status, estimated_input_tokens, reserved_output_tokens, reserved_nusd, \
         client_ip, created_at, settled_at, lease_expires_at, pricing_snapshot) \
         VALUES (?, ?, ?, ?, (SELECT id FROM models WHERE id = ?), ?, ?, 'pending', ?, ?, ?, ?, ?, \
         NULL, ?, ?)",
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
    .bind(event.lease_expires_at)
    .bind(event.pricing_snapshot)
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
    pub created_at: i64,
    pub pricing_snapshot: Option<String>,
}

/// Oldest pending events whose lease expired by `now`, after the `(created_at,
/// id)` cursor. Events without a lease expire `max_age_secs` after creation.
pub async fn pending_expired<'e>(
    executor: impl SqliteExecutor<'e>,
    now: i64,
    max_age_secs: i64,
    after: Option<(i64, &UsageEventId)>,
    limit: u32,
) -> Result<Vec<PendingRow>, AppError> {
    let (after_at, after_id) = after.map_or((i64::MIN, ""), |(at, id)| (at, id.as_str()));
    Ok(sqlx::query_as(
        "SELECT id, model_id, estimated_input_tokens, created_at, pricing_snapshot \
         FROM usage_events WHERE status = 'pending' \
         AND COALESCE(lease_expires_at, created_at + ?) <= ? AND (created_at, id) > (?, ?) \
         ORDER BY created_at, id LIMIT ?",
    )
    .bind(max_age_secs)
    .bind(now)
    .bind(after_at)
    .bind(after_id)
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

/// The sums every usage aggregate reports.
macro_rules! sums {
    () => {
        "COALESCE(SUM(requests), 0) AS requests, \
         COALESCE(SUM(failed_requests), 0) AS failed_requests, \
         COALESCE(SUM(input_tokens), 0) AS input_tokens, \
         COALESCE(SUM(output_tokens), 0) AS output_tokens, \
         COALESCE(SUM(cache_read_tokens), 0) AS cache_read_tokens, \
         COALESCE(SUM(cache_write_tokens), 0) AS cache_write_tokens, \
         COALESCE(SUM(cost_nusd), 0) AS cost_nusd"
    };
}

/// Settled usage summed over a period.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub struct UsageTotals {
    pub requests: i64,
    pub failed_requests: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
    pub cost_nusd: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub struct DailyUsage {
    /// `YYYY-MM-DD` (UTC).
    pub day: String,
    pub requests: i64,
    pub failed_requests: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cost_nusd: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub struct ModelUsage {
    pub model_name: String,
    pub requests: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cost_nusd: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub struct UserUsage {
    pub user_id: UserId,
    /// Empty when the user has been deleted.
    pub login: String,
    pub display_name: String,
    pub requests: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cost_nusd: i64,
}

/// Totals from `from_day` to `to_day` (both inclusive), for one user or everyone.
pub async fn totals<'e>(
    executor: impl SqliteExecutor<'e>,
    user_id: Option<&UserId>,
    from_day: &str,
    to_day: &str,
) -> Result<UsageTotals, AppError> {
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        sums!(),
        " FROM usage_daily WHERE day >= ?1 AND day <= ?3 AND (?2 IS NULL OR user_id = ?2)"
    ))
    .bind(from_day)
    .bind(user_id)
    .bind(to_day)
    .fetch_one(executor)
    .await?)
}

/// One entry per day with usage, oldest first.
pub async fn daily<'e>(
    executor: impl SqliteExecutor<'e>,
    user_id: Option<&UserId>,
    from_day: &str,
    to_day: &str,
) -> Result<Vec<DailyUsage>, AppError> {
    Ok(sqlx::query_as(concat!(
        "SELECT day, ",
        sums!(),
        " FROM usage_daily WHERE day >= ?1 AND day <= ?3 AND (?2 IS NULL OR user_id = ?2) \
         GROUP BY day ORDER BY day"
    ))
    .bind(from_day)
    .bind(user_id)
    .bind(to_day)
    .fetch_all(executor)
    .await?)
}

/// Usage per model, most expensive first.
pub async fn by_model<'e>(
    executor: impl SqliteExecutor<'e>,
    user_id: Option<&UserId>,
    from_day: &str,
    to_day: &str,
) -> Result<Vec<ModelUsage>, AppError> {
    Ok(sqlx::query_as(concat!(
        "SELECT model_name, ",
        sums!(),
        " FROM usage_daily WHERE day >= ?1 AND day <= ?3 AND (?2 IS NULL OR user_id = ?2) \
         GROUP BY model_name ORDER BY cost_nusd DESC, requests DESC, model_name"
    ))
    .bind(from_day)
    .bind(user_id)
    .bind(to_day)
    .fetch_all(executor)
    .await?)
}

/// Usage per user, most expensive first.
pub async fn by_user<'e>(
    executor: impl SqliteExecutor<'e>,
    from_day: &str,
    to_day: &str,
) -> Result<Vec<UserUsage>, AppError> {
    Ok(sqlx::query_as(
        "SELECT d.user_id AS user_id, COALESCE(u.login, '') AS login, \
         COALESCE(u.display_name, '') AS display_name, \
         COALESCE(SUM(d.requests), 0) AS requests, \
         COALESCE(SUM(d.input_tokens), 0) AS input_tokens, \
         COALESCE(SUM(d.output_tokens), 0) AS output_tokens, \
         COALESCE(SUM(d.cost_nusd), 0) AS cost_nusd \
         FROM usage_daily d LEFT JOIN users u ON u.id = d.user_id \
         WHERE d.day >= ? AND d.day <= ? GROUP BY d.user_id \
         ORDER BY cost_nusd DESC, requests DESC, d.user_id",
    )
    .bind(from_day)
    .bind(to_day)
    .fetch_all(executor)
    .await?)
}

/// Settled usage of one backend. `in_flight` and `live_tokens_per_sec` come
/// from the router, not the database.
#[derive(Debug, Clone, PartialEq, Serialize, sqlx::FromRow)]
pub struct BackendUsageBreakdown {
    pub backend_id: BackendId,
    /// Empty when the backend has been deleted.
    pub backend_name: String,
    pub is_local: bool,
    pub requests: i64,
    pub failed_requests: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cost_nusd: i64,
    /// Mean output speed of completed calls, including time to first token.
    pub avg_tokens_per_sec: Option<f64>,
    /// Mean latency of completed calls.
    pub avg_latency_ms: Option<f64>,
    #[sqlx(skip)]
    pub in_flight: u32,
    #[sqlx(skip)]
    pub live_tokens_per_sec: f64,
}

/// Settled usage per backend for events created at or after `since_ts` and
/// before `until_ts`, most output first. Events without a backend are left out.
pub async fn by_backend<'e>(
    executor: impl SqliteExecutor<'e>,
    since_ts: i64,
    until_ts: i64,
) -> Result<Vec<BackendUsageBreakdown>, AppError> {
    Ok(sqlx::query_as(
        "SELECT e.backend_id AS backend_id, COALESCE(b.name, '') AS backend_name, \
         COALESCE(b.is_local, 0) AS is_local, COUNT(*) AS requests, \
         COALESCE(SUM(e.status IN ('failed', 'orphaned')), 0) AS failed_requests, \
         COALESCE(SUM(e.input_tokens), 0) AS input_tokens, \
         COALESCE(SUM(e.output_tokens), 0) AS output_tokens, \
         COALESCE(SUM(e.cost_nusd), 0) AS cost_nusd, \
         AVG(CASE WHEN e.status = 'completed' AND e.output_tokens > 0 AND e.latency_ms > 0 \
         THEN e.output_tokens * 1000.0 / e.latency_ms END) AS avg_tokens_per_sec, \
         AVG(CASE WHEN e.status = 'completed' THEN e.latency_ms END) AS avg_latency_ms \
         FROM usage_events e LEFT JOIN backends b ON b.id = e.backend_id \
         WHERE e.backend_id IS NOT NULL AND e.status != 'pending' AND e.created_at >= ? \
         AND e.created_at < ? \
         GROUP BY e.backend_id ORDER BY output_tokens DESC, requests DESC, e.backend_id",
    )
    .bind(since_ts)
    .bind(until_ts)
    .fetch_all(executor)
    .await?)
}

/// One usage event as listed in the portal and admin console.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub struct UsageEventRecord {
    pub id: UsageEventId,
    pub request_id: RequestId,
    pub user_id: UserId,
    pub api_key_id: Option<ApiKeyId>,
    pub model_name: String,
    pub backend_id: Option<BackendId>,
    pub upstream_model: Option<String>,
    pub endpoint: String,
    pub status: String,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
    pub reasoning_tokens: i64,
    pub usage_estimated: bool,
    pub cost_nusd: i64,
    pub error_code: Option<String>,
    pub latency_ms: Option<i64>,
    pub created_at: i64,
    pub settled_at: Option<i64>,
}

/// Filters for a newest-first page of usage events.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EventQuery {
    pub user_id: Option<UserId>,
    pub model_name: Option<String>,
    pub status: Option<UsageStatus>,
    /// Return events with `id < before_id` (IDs are time-ordered UUIDv7).
    pub before_id: Option<UsageEventId>,
    /// Return events created at or after `since`.
    pub since: Option<i64>,
    /// Return events created before `until`.
    pub until: Option<i64>,
    /// 0 means [`DEFAULT_PAGE`]; larger values are capped at [`MAX_PAGE`].
    pub limit: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EventPage {
    pub items: Vec<UsageEventRecord>,
    /// Pass as `before_id` for the next page; `None` at the end.
    pub next_before_id: Option<UsageEventId>,
}

pub async fn list_events<'e>(
    executor: impl SqliteExecutor<'e>,
    query: &EventQuery,
) -> Result<EventPage, AppError> {
    let limit = match query.limit {
        0 => DEFAULT_PAGE,
        n => n.min(MAX_PAGE),
    };
    let mut items: Vec<UsageEventRecord> = sqlx::query_as(
        "SELECT id, request_id, user_id, api_key_id, model_name, backend_id, upstream_model, \
         endpoint, status, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, \
         reasoning_tokens, usage_estimated, cost_nusd, error_code, latency_ms, created_at, \
         settled_at FROM usage_events \
         WHERE (?1 IS NULL OR id < ?1) AND (?2 IS NULL OR user_id = ?2) \
         AND (?3 IS NULL OR model_name = ?3) AND (?4 IS NULL OR status = ?4) \
         AND (?5 IS NULL OR created_at >= ?5) AND (?6 IS NULL OR created_at < ?6) \
         ORDER BY id DESC LIMIT ?7",
    )
    .bind(query.before_id.as_ref())
    .bind(query.user_id.as_ref())
    .bind(query.model_name.as_deref())
    .bind(query.status.map(UsageStatus::as_str))
    .bind(query.since)
    .bind(query.until)
    .bind(i64::from(limit) + 1)
    .fetch_all(executor)
    .await?;
    let next_before_id = if items.len() > limit as usize {
        items.truncate(limit as usize);
        items.last().map(|event| event.id.clone())
    } else {
        None
    };
    Ok(EventPage {
        items,
        next_before_id,
    })
}
