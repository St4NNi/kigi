//! Atomic `BEGIN IMMEDIATE` budget reservation and idempotent settlement.
//! Owned by the quota, pricing and usage workstream.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Datelike};
use tokio_util::task::TaskTracker;

use super::guard::{ActiveReservation, ActiveSet, DbUsageGuard};
use super::limiter::{KeyLimits, Limiter, TpmLimits};
use super::pricing;
use crate::auth::principal::Principal;
use crate::clock::Clock;
use crate::config::QuotaConfig;
use crate::db::Db;
use crate::db::budgets::{self, ApiKeyLimits, WindowKey};
use crate::db::usage::{self, DailyDelta, PendingEvent, SettledEvent, Settlement, to_i64};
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
    /// Reservations of requests still running here; never orphaned.
    pub(super) active: ActiveSet,
    config: QuotaConfig,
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
            active: Arc::new(Mutex::new(HashSet::new())),
            config: config.clone(),
        }
    }

    /// Runs the orphan sweeper (see [`super::sweeper::spawn_sweeper`]), which
    /// never settles a reservation of a request still running here. Abort
    /// the handle on shutdown.
    pub fn spawn_sweeper(&self) -> tokio::task::JoinHandle<()> {
        super::sweeper::spawn_with_active(
            self.db.clone(),
            self.clock.clone(),
            &self.config,
            self.active.clone(),
        )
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
                // A key revoked, expired or disabled since authentication
                // must not pass, also not from a cached principal.
                let now = self.clock.now_unix();
                let row = budgets::api_key_limits(&self.db.read, key_id)
                    .await?
                    .filter(|row| row.user_id == principal.user_id.as_str() && row.is_usable(now))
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
        // Concurrent requests cannot all pass against the same TPM allowance.
        let tpm = TpmLimits {
            user: principal.policy.tpm_limit,
            api_key: key_limits.as_ref().and_then(|row| limit_u32(row.tpm_limit)),
        };
        let estimated_tokens = request
            .estimated_input_tokens
            .saturating_add(request.max_output_tokens);
        let tpm = match self
            .limiter
            .reserve_tpm(&principal.user_id, key_id, estimated_tokens, tpm)
        {
            Ok(tpm) => tpm,
            Err(err) => {
                tx.rollback().await?;
                return Err(err);
            }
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
        let pricing_snapshot = serde_json::to_string(&request.model.pricing)
            .map_err(|err| AppError::internal(format!("pricing snapshot: {err}")))?;
        let lease = to_i64(self.config.reservation_timeout_secs);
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
            lease_expires_at: now.saturating_add(lease),
            pricing_snapshot: &pricing_snapshot,
        };
        usage::insert_pending(&mut tx, &event).await?;
        // Held from before the commit until settlement finished.
        let active = ActiveReservation::new(self.active.clone(), id.clone());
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
                _active: active,
                _tpm: tpm,
            },
        )))
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use crate::auth::principal::{
        AuthVia, KeyScope, PolicySnapshot, Principal, UserRole, UserStatus,
    };
    use crate::db::Db;
    use crate::db::budgets::{self, BudgetWindow, WindowKey};
    use crate::error::{QuotaPeriod, QuotaScope};
    use crate::ids::{ApiKeyId, ModelId, PolicyId, RequestId, UserId};
    use crate::llm::ModelKind;
    use crate::state::{CatalogModel, ModelPricing, PriceTier, ReservationRequest, UsageEndpoint};

    /// 2026-01-01T00:00:00Z.
    pub const T0: i64 = 1_767_225_600;
    /// $1 per million tokens.
    pub const ONE_USD_PER_MTOK: i64 = 1_000_000;

    pub async fn add_user(db: &Db, id: &str) {
        sqlx::query("INSERT INTO users (id, login, display_name, created_at, updated_at) VALUES (?, ?, ?, 0, 0)")
            .bind(id)
            .bind(id)
            .bind(id.to_uppercase())
            .execute(&db.write)
            .await
            .expect("insert user");
    }

    pub async fn add_key(db: &Db, id: &str, user: &str, daily: Option<i64>) {
        sqlx::query(
            "INSERT INTO api_keys (id, user_id, name, digest, display_hint, daily_budget_nusd, created_at, updated_at) \
             VALUES (?, ?, 'key', randomblob(32), 'kigi_...', ?, 0, 0)",
        )
        .bind(id)
        .bind(user)
        .bind(daily)
        .execute(&db.write)
        .await
        .expect("insert key");
    }

    /// Stores a model priced at `price` micro-USD per 1M input and output tokens.
    pub async fn add_model(db: &Db, id: &str, price: i64) -> CatalogModel {
        sqlx::query("INSERT INTO models (id, name, created_at, updated_at) VALUES (?, ?, 0, 0)")
            .bind(id)
            .bind(id)
            .execute(&db.write)
            .await
            .expect("insert model");
        sqlx::query(
            "INSERT INTO model_prices (id, model_id, input_micro_usd_per_mtok, output_micro_usd_per_mtok, created_at) \
             VALUES (?, ?, ?, ?, 0)",
        )
        .bind(format!("{id}-price"))
        .bind(id)
        .bind(price)
        .bind(price)
        .execute(&db.write)
        .await
        .expect("insert price");
        CatalogModel {
            id: ModelId::from(id),
            name: id.to_owned(),
            display_name: id.to_owned(),
            description: String::new(),
            kind: ModelKind::Chat,
            capabilities: Vec::new(),
            context_window: None,
            max_output_tokens: None,
            is_local: false,
            loaded: false,
            available: true,
            pricing: ModelPricing {
                tiers: vec![PriceTier {
                    input_micro_usd_per_mtok: price,
                    output_micro_usd_per_mtok: price,
                    ..PriceTier::default()
                }],
            },
        }
    }

    pub fn principal(user: &str, key: Option<&str>, daily: Option<i64>) -> Arc<Principal> {
        let via = match key {
            Some(key) => AuthVia::ApiKey {
                key_id: ApiKeyId::from(key),
                scopes: BTreeSet::from([KeyScope::Inference]),
                model_patterns: Vec::new(),
                mcp_servers: Vec::new(),
            },
            None => AuthVia::Session {
                session_hash: [0; 32],
                csrf_token: "csrf".into(),
            },
        };
        Arc::new(Principal {
            user_id: UserId::from(user),
            login: user.to_owned(),
            display_name: user.to_uppercase(),
            role: UserRole::User,
            status: UserStatus::Active,
            policy: Arc::new(PolicySnapshot {
                id: PolicyId::from(crate::ids::DEFAULT_POLICY_ID),
                name: "default".into(),
                model_patterns: vec!["*".into()],
                max_api_keys: 10,
                api_key_max_ttl_secs: None,
                rpm_limit: None,
                tpm_limit: None,
                max_concurrency: None,
                max_output_tokens: None,
                daily_budget_nusd: daily,
                monthly_budget_nusd: None,
                mcp_enabled: true,
            }),
            via,
        })
    }

    pub fn request(
        principal: &Arc<Principal>,
        model: &CatalogModel,
        input: u64,
        output: u64,
    ) -> ReservationRequest {
        ReservationRequest {
            principal: principal.clone(),
            request_id: RequestId::new_v7(),
            endpoint: UsageEndpoint::Chat,
            model: model.clone(),
            estimated_input_tokens: input,
            max_output_tokens: output,
            client_ip: None,
        }
    }

    pub async fn window(
        db: &Db,
        scope: QuotaScope,
        id: &str,
        period: QuotaPeriod,
        start: i64,
    ) -> Option<BudgetWindow> {
        let key = WindowKey {
            scope,
            scope_id: id,
            period,
            window_start: start,
        };
        budgets::get_window(&db.read, key).await.expect("window")
    }

    pub async fn event_status(db: &Db, id: &str) -> (String, i64, i64, bool) {
        sqlx::query_as("SELECT status, cost_nusd, input_tokens, usage_estimated FROM usage_events WHERE id = ?")
            .bind(id)
            .fetch_one(&db.read)
            .await
            .expect("event")
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use crate::clock::FixedClock;
    use crate::config::DatabaseConfig;
    use crate::llm::Usage;

    fn outcome(input: u64, output: u64) -> UsageOutcome {
        UsageOutcome {
            status: UsageStatus::Completed,
            usage: Usage {
                input_tokens: input,
                output_tokens: output,
                ..Usage::default()
            },
            usage_estimated: false,
            target: None,
            error_code: None,
            latency_ms: Some(12),
        }
    }

    #[test]
    fn window_starts_are_utc_day_and_month() {
        let mid_jan = T0 + 14 * DAY_SECS + 3_600;
        assert_eq!(day_start(mid_jan), T0 + 14 * DAY_SECS);
        assert_eq!(month_start(mid_jan), T0);
        assert_eq!(day_label(mid_jan), "2026-01-15");
        // 2026-03-01 is 59 days after 2026-01-01.
        assert_eq!(month_start(T0 + 59 * DAY_SECS + 5), T0 + 59 * DAY_SECS);
        assert_eq!(month_start(T0 + 59 * DAY_SECS - 1), T0 + 31 * DAY_SECS);
        assert_eq!(day_start(-1), -DAY_SECS);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn parallel_reservations_never_overspend() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = DatabaseConfig {
            path: dir.path().join("kigi.db"),
            read_pool_size: 4,
        };
        let db = Db::open(&config).await.expect("open");
        add_user(&db, "u1").await;
        let model = add_model(&db, "m", ONE_USD_PER_MTOK).await;
        // Each reservation is 1000 + 1000 tokens at $1/M plus 2 nUSD rounding.
        let limit = 3 * 2_000_002;
        let clock = Arc::new(FixedClock::new(T0 + 3_600));
        let service = Arc::new(QuotaService::new(
            db.clone(),
            clock,
            &QuotaConfig::default(),
        ));
        let principal = principal("u1", None, Some(limit));

        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..20 {
            let service = service.clone();
            let request = request(&principal, &model, 1_000, 1_000);
            tasks.spawn(async move { service.reserve(request).await });
        }
        let mut guards = Vec::new();
        let mut exceeded = 0;
        while let Some(result) = tasks.join_next().await {
            match result.expect("join") {
                Ok(guard) => guards.push(guard),
                Err(AppError::QuotaExceeded {
                    scope: QuotaScope::User,
                    period: QuotaPeriod::Day,
                    ..
                }) => exceeded += 1,
                Err(other) => panic!("unexpected error: {other:?}"),
            }
        }
        assert_eq!((guards.len(), exceeded), (3, 17));
        let day = window(&db, QuotaScope::User, "u1", QuotaPeriod::Day, T0)
            .await
            .expect("day window");
        assert_eq!(day.reserved_nusd, limit);
        assert!(day.spent_nusd + day.reserved_nusd <= limit);
        let pending: (i64,) =
            sqlx::query_as("SELECT count(*) FROM usage_events WHERE status = 'pending'")
                .fetch_one(&db.read)
                .await
                .expect("count");
        assert_eq!(pending.0, 3);

        for guard in guards {
            let settled = guard.settle(outcome(500, 500)).await.expect("settle");
            assert_eq!(settled.cost_nusd, 1_000_000);
        }
        let day = window(&db, QuotaScope::User, "u1", QuotaPeriod::Day, T0)
            .await
            .expect("day window");
        assert_eq!((day.spent_nusd, day.reserved_nusd), (3_000_000, 0));
        db.close().await;
    }

    #[tokio::test]
    async fn settlement_after_midnight_uses_the_reserved_windows() {
        let db = Db::in_memory_for_tests().await.expect("db");
        add_user(&db, "u1").await;
        let model = add_model(&db, "m", ONE_USD_PER_MTOK).await;
        // 2026-01-31T23:59:50Z: the request ends in another day and month.
        let jan31 = T0 + 30 * DAY_SECS;
        let clock = Arc::new(FixedClock::new(jan31 + DAY_SECS - 10));
        let service = QuotaService::new(db.clone(), clock.clone(), &QuotaConfig::default());
        let principal = principal("u1", None, Some(10_000_000));
        let guard = service
            .reserve(request(&principal, &model, 1_000, 1_000))
            .await
            .expect("reserve");
        clock.advance(20);
        let settled = guard.settle(outcome(800, 400)).await.expect("settle");
        assert_eq!(settled.cost_nusd, 1_200_000);

        let day = window(&db, QuotaScope::User, "u1", QuotaPeriod::Day, jan31)
            .await
            .expect("jan 31");
        assert_eq!((day.spent_nusd, day.reserved_nusd), (1_200_000, 0));
        let month = window(&db, QuotaScope::User, "u1", QuotaPeriod::Month, T0)
            .await
            .expect("january");
        assert_eq!((month.spent_nusd, month.reserved_nusd), (1_200_000, 0));
        let feb1 = jan31 + DAY_SECS;
        assert!(
            window(&db, QuotaScope::User, "u1", QuotaPeriod::Day, feb1)
                .await
                .is_none()
        );
        assert!(
            window(&db, QuotaScope::User, "u1", QuotaPeriod::Month, feb1)
                .await
                .is_none()
        );
        let rollup: (String, i64, i64) =
            sqlx::query_as("SELECT day, requests, cost_nusd FROM usage_daily WHERE user_id = 'u1'")
                .fetch_one(&db.read)
                .await
                .expect("rollup");
        assert_eq!(rollup, ("2026-01-31".to_owned(), 1, 1_200_000));
    }

    #[tokio::test]
    async fn dropped_guard_charges_the_input_estimate() {
        let db = Db::in_memory_for_tests().await.expect("db");
        add_user(&db, "u1").await;
        let model = add_model(&db, "m", ONE_USD_PER_MTOK).await;
        let service = QuotaService::new(
            db.clone(),
            Arc::new(FixedClock::new(T0)),
            &QuotaConfig::default(),
        );
        let principal = principal("u1", None, Some(10_000_000));
        let guard = service
            .reserve(request(&principal, &model, 1_000, 3_000))
            .await
            .expect("reserve");
        assert_eq!(guard.reserved_nusd(), 4_000_002);
        let id = guard.usage_event_id().to_string();
        drop(guard);
        service.wait_settlements().await;

        assert_eq!(
            event_status(&db, &id).await,
            ("cancelled".to_owned(), 1_000_000, 1_000, true)
        );
        let day = window(&db, QuotaScope::User, "u1", QuotaPeriod::Day, T0)
            .await
            .expect("day");
        assert_eq!((day.spent_nusd, day.reserved_nusd), (1_000_000, 0));
    }

    #[tokio::test]
    async fn settlement_is_idempotent() {
        let db = Db::in_memory_for_tests().await.expect("db");
        add_user(&db, "u1").await;
        let model = add_model(&db, "m", ONE_USD_PER_MTOK).await;
        let service = QuotaService::new(
            db.clone(),
            Arc::new(FixedClock::new(T0)),
            &QuotaConfig::default(),
        );
        let guard = service
            .reserve(request(&principal("u1", None, None), &model, 100, 100))
            .await
            .expect("reserve");
        let id = guard.usage_event_id().clone();
        guard.settle(outcome(100, 50)).await.expect("settle");
        let (again, fresh) = settle_event(&db, T0 + 5, &id, &outcome(9_999, 9_999), &model.pricing)
            .await
            .expect("second settle");
        assert!(fresh.is_none());
        assert_eq!(
            (again.status, again.cost_nusd),
            (UsageStatus::Completed, 150_000)
        );
        let day = window(&db, QuotaScope::User, "u1", QuotaPeriod::Day, T0)
            .await
            .expect("day");
        assert_eq!((day.spent_nusd, day.reserved_nusd), (150_000, 0));
    }

    #[tokio::test]
    async fn admission_rechecks_the_key_and_its_user() {
        let db = Db::in_memory_for_tests().await.expect("db");
        add_user(&db, "u1").await;
        add_key(&db, "k1", "u1", None).await;
        add_key(&db, "k2", "u1", None).await;
        let model = add_model(&db, "m", ONE_USD_PER_MTOK).await;
        let service = QuotaService::new(
            db.clone(),
            Arc::new(FixedClock::new(T0)),
            &QuotaConfig::default(),
        );
        let set = |sql: &'static str| sqlx::query(sql).execute(&db.write);
        let first = principal("u1", Some("k1"), None);
        let second = principal("u1", Some("k2"), None);
        service.admit(&first, None).await.expect("valid key");
        let unauthorized = |result: Result<AdmissionPermit, AppError>| {
            matches!(result, Err(AppError::Unauthorized))
        };

        set("UPDATE api_keys SET revoked_at = 1767225599 WHERE id = 'k1'")
            .await
            .expect("revoke");
        assert!(unauthorized(service.admit(&first, None).await));
        // A revocation due later (rotation grace) still admits.
        set("UPDATE api_keys SET revoked_at = 1767225660 WHERE id = 'k2'")
            .await
            .expect("grace");
        service.admit(&second, None).await.expect("grace period");
        set("UPDATE api_keys SET revoked_at = NULL, expires_at = 1767225600 WHERE id = 'k2'")
            .await
            .expect("expire");
        assert!(unauthorized(service.admit(&second, None).await));
        set("UPDATE api_keys SET expires_at = NULL WHERE id = 'k2'")
            .await
            .expect("renew");
        service.admit(&second, None).await.expect("renewed");
        let foreign = principal("u2", Some("k2"), None);
        assert!(unauthorized(service.admit(&foreign, None).await));

        set("UPDATE users SET status = 'disabled' WHERE id = 'u1'")
            .await
            .expect("disable");
        assert!(unauthorized(service.admit(&second, None).await));
        let Err(err) = service.reserve(request(&second, &model, 1, 1)).await else {
            panic!("a disabled user must not reserve");
        };
        assert!(matches!(err, AppError::Unauthorized));
    }

    #[tokio::test]
    async fn api_key_budgets_and_revocation_are_enforced() {
        let db = Db::in_memory_for_tests().await.expect("db");
        add_user(&db, "u1").await;
        add_key(&db, "k1", "u1", Some(3_000_000)).await;
        let model = add_model(&db, "m", ONE_USD_PER_MTOK).await;
        let service = QuotaService::new(
            db.clone(),
            Arc::new(FixedClock::new(T0)),
            &QuotaConfig::default(),
        );
        let keyed = principal("u1", Some("k1"), None);
        let first = service
            .reserve(request(&keyed, &model, 1_000, 1_000))
            .await
            .expect("first");
        let Err(err) = service.reserve(request(&keyed, &model, 1_000, 1_000)).await else {
            panic!("the key budget must be exhausted");
        };
        assert!(matches!(
            err,
            AppError::QuotaExceeded {
                scope: QuotaScope::ApiKey,
                period: QuotaPeriod::Day,
                ..
            }
        ));
        // A failed reservation leaves no trace in the user window.
        let user_day = window(&db, QuotaScope::User, "u1", QuotaPeriod::Day, T0)
            .await
            .expect("user day");
        assert_eq!(user_day.reserved_nusd, first.reserved_nusd());

        sqlx::query("UPDATE api_keys SET revoked_at = ? WHERE id = 'k1'")
            .bind(T0 - 1)
            .execute(&db.write)
            .await
            .expect("revoke");
        let Err(err) = service.reserve(request(&keyed, &model, 1, 1)).await else {
            panic!("a revoked key must not reserve");
        };
        assert!(matches!(err, AppError::Unauthorized));
        drop(first);
        service.wait_settlements().await;
    }
}
