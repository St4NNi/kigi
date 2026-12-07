//! Atomic `BEGIN IMMEDIATE` budget reservation and idempotent settlement.
//! Owned by the quota, pricing and usage workstream.

use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Datelike};
use tokio_util::task::TaskTracker;

use super::guard::DbUsageGuard;
use super::limiter::{KeyLimits, Limiter};
use super::pricing;
use crate::auth::principal::Principal;
use crate::clock::Clock;
use crate::config::QuotaConfig;
use crate::db::Db;
use crate::db::budgets::{self, ApiKeyLimits, WindowKey};
use crate::db::usage::{self, DailyDelta, PendingEvent, SettledEvent, Settlement};
use crate::error::{AppError, QuotaPeriod, QuotaScope};
use crate::ids::UsageEventId;
use crate::state::{
    AdmissionPermit, ModelPricing, QuotaGate, ReservationRequest, SettledUsage, UsageGuard,
    UsageOutcome, UsageStatus,
};

pub const DAY_SECS: i64 = 86_400;

/// Start of the UTC day (`00:00:00Z`) containing `unix`.
pub fn day_start(unix: i64) -> i64 {
    unix - unix.rem_euclid(DAY_SECS)
}

/// Start of the UTC month (`YYYY-MM-01T00:00:00Z`) containing `unix`.
pub fn month_start(unix: i64) -> i64 {
    DateTime::from_timestamp(unix, 0)
        .and_then(|at| at.date_naive().with_day(1))
        .and_then(|date| date.and_hms_opt(0, 0, 0))
        .map_or_else(|| day_start(unix), |start| start.and_utc().timestamp())
}

/// The UTC day of `unix` as `YYYY-MM-DD`.
pub fn day_label(unix: i64) -> String {
    let day = day_start(unix);
    DateTime::from_timestamp(day, 0).map_or_else(
        || "1970-01-01".to_owned(),
        |at| at.format("%Y-%m-%d").to_string(),
    )
}

/// User day and month windows, then API key day and month windows.
fn window_keys<'a>(user_id: &'a str, api_key_id: Option<&'a str>, at: i64) -> Vec<WindowKey<'a>> {
    let mut scopes = vec![(QuotaScope::User, user_id)];
    scopes.extend(api_key_id.map(|key| (QuotaScope::ApiKey, key)));
    scopes
        .into_iter()
        .flat_map(|(scope, scope_id)| {
            [
                (QuotaPeriod::Day, day_start(at)),
                (QuotaPeriod::Month, month_start(at)),
            ]
            .map(|(period, window_start)| WindowKey {
                scope,
                scope_id,
                period,
                window_start,
            })
        })
        .collect()
}

fn budget_limit(
    key: &WindowKey<'_>,
    principal: &Principal,
    api_key: Option<&ApiKeyLimits>,
) -> Option<i64> {
    match (key.scope, key.period) {
        (QuotaScope::User, QuotaPeriod::Day) => principal.policy.daily_budget_nusd,
        (QuotaScope::User, _) => principal.policy.monthly_budget_nusd,
        (_, QuotaPeriod::Day) => api_key.and_then(|limits| limits.daily_budget_nusd),
        (_, _) => api_key.and_then(|limits| limits.monthly_budget_nusd),
    }
}

fn budget_exceeded(key: &WindowKey<'_>) -> AppError {
    let period = if key.period == QuotaPeriod::Day {
        "daily"
    } else {
        "monthly"
    };
    let owner = if key.scope == QuotaScope::User {
        "user"
    } else {
        "API key"
    };
    AppError::QuotaExceeded {
        scope: key.scope,
        period: key.period,
        message: format!("the {period} budget of this {owner} is exhausted"),
    }
}

/// Settles a pending event exactly once, in one `BEGIN IMMEDIATE`
/// transaction. Returns the stored result, plus the reservation when this
/// call did the settlement (`None` when it was already settled).
pub(crate) async fn settle_event(
    db: &Db,
    now: i64,
    id: &UsageEventId,
    outcome: &UsageOutcome,
    pricing: &ModelPricing,
) -> Result<(SettledUsage, Option<SettledEvent>), AppError> {
    let status = match outcome.status {
        UsageStatus::Pending => UsageStatus::Failed,
        other => other,
    };
    let cost_nusd = pricing::usage_cost_nusd(&outcome.usage, pricing);
    let target = outcome.target.as_ref();
    let settlement = Settlement {
        status,
        usage: &outcome.usage,
        usage_estimated: outcome.usage_estimated,
        cost_nusd,
        backend_id: target.map(|t| &t.backend_id),
        route_id: target.map(|t| &t.route_id),
        upstream_model: target.map(|t| t.upstream_model.as_str()),
        error_code: outcome.error_code.as_deref(),
        latency_ms: outcome.latency_ms,
        settled_at: now,
    };
    let mut tx = db.begin_immediate().await?;
    let Some(event) = usage::mark_settled(&mut tx, id, &settlement).await? else {
        let stored = usage::stored_outcome(&mut *tx, id).await?;
        tx.rollback().await?;
        let stored = stored.ok_or_else(|| AppError::not_found("usage event"))?;
        let settled = SettledUsage {
            usage_event_id: id.clone(),
            status: stored.status(),
            cost_nusd: stored.cost_nusd,
            usage: stored.usage(),
        };
        return Ok((settled, None));
    };
    // The windows the reservation was made in, even if settlement happens
    // after midnight.
    let api_key = event.api_key_id.as_ref().map(|key| key.as_str());
    for key in window_keys(event.user_id.as_str(), api_key, event.created_at) {
        budgets::release_and_charge(&mut tx, key, event.reserved_nusd, cost_nusd, now).await?;
    }
    let day = day_label(event.created_at);
    let delta = DailyDelta {
        day: &day,
        user_id: &event.user_id,
        api_key_id: event.api_key_id.as_ref(),
        model_name: &event.model_name,
        failed: matches!(status, UsageStatus::Failed | UsageStatus::Orphaned),
        usage: &outcome.usage,
        cost_nusd,
    };
    usage::add_daily(&mut tx, &delta).await?;
    tx.commit().await?;
    let settled = SettledUsage {
        usage_event_id: id.clone(),
        status,
        cost_nusd,
        usage: outcome.usage,
    };
    Ok((settled, Some(event)))
}

/// Database-backed [`QuotaGate`]: in-memory rate and concurrency limits plus
/// atomic budget reservations.
pub struct QuotaService {
    db: Db,
    clock: Arc<dyn Clock>,
    limiter: Arc<Limiter>,
    settlements: TaskTracker,
}

impl std::fmt::Debug for QuotaService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuotaService")
            .field("limiter", &self.limiter)
            .finish_non_exhaustive()
    }
}

impl QuotaService {
    pub fn new(db: Db, clock: Arc<dyn Clock>, config: &QuotaConfig) -> Self {
        let limiter = Arc::new(Limiter::new(clock.clone(), config.ip_requests_per_minute));
        Self {
            db,
            clock,
            limiter,
            settlements: TaskTracker::new(),
        }
    }

    pub fn limiter(&self) -> &Arc<Limiter> {
        &self.limiter
    }

    /// Waits until every settlement started by a dropped guard has finished.
    /// Call on shutdown (and in tests).
    pub async fn wait_settlements(&self) {
        self.settlements.close();
        self.settlements.wait().await;
        self.settlements.reopen();
    }
}

fn limit_u32(value: Option<i64>) -> Option<u32> {
    value.map(|v| u32::try_from(v.max(0)).unwrap_or(u32::MAX))
}

#[async_trait]
impl QuotaGate for QuotaService {
    async fn admit(
        &self,
        principal: &Principal,
        _client_ip: Option<IpAddr>,
    ) -> Result<AdmissionPermit, AppError> {
        let limits = match principal.api_key_id() {
            Some(key_id) => {
                let row = budgets::api_key_limits(&self.db.read, key_id)
                    .await?
                    .ok_or(AppError::Unauthorized)?;
                KeyLimits {
                    rpm_limit: limit_u32(row.rpm_limit),
                    tpm_limit: limit_u32(row.tpm_limit),
                }
            }
            None => KeyLimits::default(),
        };
        self.limiter.admit(principal, limits)
    }

    async fn check_ip(&self, ip: IpAddr) -> Result<(), AppError> {
        self.limiter.check_ip(ip)
    }

    async fn reserve(&self, request: ReservationRequest) -> Result<Box<dyn UsageGuard>, AppError> {
        let now = self.clock.now_unix();
        let principal = &request.principal;
        let amount = pricing::reservation_nusd(
            request.estimated_input_tokens,
            request.max_output_tokens,
            &request.model.pricing,
        );
        let id = UsageEventId::new_v7();
        let key_id = principal.api_key_id();

        let mut tx = self.db.begin_immediate().await?;
        // Key limits are read inside the transaction so concurrent edits
        // and revocations are respected.
        let key_limits = match key_id {
            Some(key_id) => Some(
                budgets::api_key_limits(&mut *tx, key_id)
                    .await?
                    .filter(|row| row.user_id == principal.user_id.as_str() && row.is_usable(now))
                    .ok_or(AppError::Unauthorized)?,
            ),
            None => None,
        };
        let keys = window_keys(
            principal.user_id.as_str(),
            key_id.map(|key| key.as_str()),
            now,
        );
        for key in keys {
            let limit = budget_limit(&key, principal, key_limits.as_ref());
            budgets::upsert_limit(&mut tx, key, limit, now).await?;
            if !budgets::try_reserve(&mut tx, key, amount, now).await? {
                tx.rollback().await?;
                return Err(budget_exceeded(&key));
            }
        }
        let event = PendingEvent {
            id: &id,
            request_id: &request.request_id,
            user_id: &principal.user_id,
            api_key_id: key_id,
            model_id: &request.model.id,
            model_name: &request.model.name,
            endpoint: request.endpoint.as_str(),
            estimated_input_tokens: request.estimated_input_tokens,
            reserved_output_tokens: request.max_output_tokens,
            reserved_nusd: amount,
            client_ip: request.client_ip.map(|ip| ip.to_string()),
            created_at: now,
        };
        usage::insert_pending(&mut tx, &event).await?;
        tx.commit().await?;

        Ok(Box::new(DbUsageGuard::new(
            id,
            amount,
            request.estimated_input_tokens,
            super::guard::Settler {
                db: self.db.clone(),
                clock: self.clock.clone(),
                limiter: self.limiter.clone(),
                tasks: self.settlements.clone(),
                pricing: request.model.pricing.clone(),
            },
        )))
    }
}
