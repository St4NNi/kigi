//! `GET /api/portal/usage`.
//! Owned by the quota, pricing and usage workstream.
//!
//! Every query here is scoped to the session's own user.

use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};

use crate::api::dto::quota::{
    BudgetGauge, BudgetGauges, PortalUsageResponse, UsageDaysQuery, UsageEventsPage,
    UsageEventsQuery, event_range,
};
use crate::api::{ApiError, RequireSession};
use crate::auth::principal::Principal;
use crate::db::Db;
use crate::db::budgets::{self, WindowKey};
use crate::db::usage::{self, EventQuery};
use crate::error::{AppError, QuotaPeriod, QuotaScope};
use crate::quota::budget::{day_start, month_start};
use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/portal/usage", get(summary))
        .route("/api/portal/usage/events", get(events))
}

async fn gauge(
    db: &Db,
    principal: &Principal,
    period: QuotaPeriod,
    window_start: i64,
) -> Result<BudgetGauge, AppError> {
    let key = WindowKey {
        scope: QuotaScope::User,
        scope_id: principal.user_id.as_str(),
        period,
        window_start,
    };
    let stored = budgets::get_window(&db.read, key)
        .await?
        .unwrap_or_default();
    // The current policy limit, even before the window's next reservation.
    let limit_nusd = match period {
        QuotaPeriod::Day => principal.policy.daily_budget_nusd,
        _ => principal.policy.monthly_budget_nusd,
    };
    Ok(BudgetGauge {
        window_start,
        limit_nusd,
        ..stored
    })
}

/// The personal usage dashboard of `principal`.
pub async fn personal_summary(
    db: &Db,
    principal: &Principal,
    now: i64,
    query: UsageDaysQuery,
) -> Result<PortalUsageResponse, AppError> {
    let user = Some(&principal.user_id);
    let range = query.resolve(now)?;
    let (from, to) = (range.from_day.as_str(), range.to_day.as_str());
    Ok(PortalUsageResponse {
        budgets: BudgetGauges {
            daily: gauge(db, principal, QuotaPeriod::Day, day_start(now)).await?,
            monthly: gauge(db, principal, QuotaPeriod::Month, month_start(now)).await?,
        },
        totals: usage::totals(&db.read, user, from, to).await?,
        daily: usage::daily(&db.read, user, from, to).await?,
        by_model: usage::by_model(&db.read, user, from, to).await?,
    })
}

/// A page of `principal`'s own usage events, newest first.
pub async fn personal_events(
    db: &Db,
    principal: &Principal,
    now: i64,
    query: UsageEventsQuery,
) -> Result<UsageEventsPage, AppError> {
    let range = event_range(query.from, query.to, now)?;
    let query = EventQuery {
        user_id: Some(principal.user_id.clone()),
        before_id: query.before_id,
        limit: query.limit.unwrap_or(usage::DEFAULT_PAGE),
        since: range.as_ref().map(|range| range.since_ts),
        until: range.map(|range| range.until_ts),
        ..EventQuery::default()
    };
    usage::list_events(&db.read, &query).await
}

async fn summary(
    State(state): State<AppState>,
    RequireSession(principal): RequireSession,
    query: Result<Query<UsageDaysQuery>, QueryRejection>,
) -> Result<Json<PortalUsageResponse>, ApiError> {
    let Query(query) = query.map_err(|e| AppError::bad_request(e.body_text()))?;
    let now = state.clock.now_unix();
    Ok(Json(
        personal_summary(&state.db, &principal, now, query).await?,
    ))
}

async fn events(
    State(state): State<AppState>,
    RequireSession(principal): RequireSession,
    query: Result<Query<UsageEventsQuery>, QueryRejection>,
) -> Result<Json<UsageEventsPage>, ApiError> {
    let Query(query) = query.map_err(|e| AppError::bad_request(e.body_text()))?;
    let now = state.clock.now_unix();
    Ok(Json(
        personal_events(&state.db, &principal, now, query).await?,
    ))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::clock::FixedClock;
    use crate::config::QuotaConfig;
    use crate::llm::Usage;
    use crate::quota::budget::QuotaService;
    use crate::quota::budget::testing::*;
    use crate::state::{QuotaGate, UsageOutcome, UsageStatus};

    async fn spend(
        service: &QuotaService,
        principal: &Arc<Principal>,
        model: &crate::state::CatalogModel,
        input: u64,
    ) {
        let guard = service
            .reserve(request(principal, model, input, 100))
            .await
            .expect("reserve");
        guard
            .settle(UsageOutcome {
                status: UsageStatus::Completed,
                usage: Usage {
                    input_tokens: input,
                    output_tokens: 10,
                    ..Usage::default()
                },
                usage_estimated: false,
                target: None,
                error_code: None,
                latency_ms: None,
            })
            .await
            .expect("settle");
    }

    #[tokio::test]
    async fn users_only_see_their_own_usage() {
        let db = Db::in_memory_for_tests().await.expect("db");
        add_user(&db, "alice").await;
        add_user(&db, "bob").await;
        let model = add_model(&db, "m", ONE_USD_PER_MTOK).await;
        let service = QuotaService::new(
            db.clone(),
            Arc::new(FixedClock::new(T0)),
            &QuotaConfig::default(),
        );
        let alice = principal("alice", None, Some(50_000_000));
        let bob = principal("bob", None, None);
        for _ in 0..3 {
            spend(&service, &alice, &model, 1_000).await;
        }
        spend(&service, &bob, &model, 9_000).await;
        // Bob holds an open reservation, too.
        let pending = service
            .reserve(request(&bob, &model, 1, 1))
            .await
            .expect("reserve");

        let summary = personal_summary(&db, &alice, T0 + 60, UsageDaysQuery::default())
            .await
            .expect("summary");
        assert_eq!(summary.totals.requests, 3);
        assert_eq!(summary.totals.input_tokens, 3_000);
        assert_eq!(summary.budgets.daily.limit_nusd, Some(50_000_000));
        assert_eq!(summary.budgets.daily.spent_nusd, summary.totals.cost_nusd);
        assert_eq!(summary.budgets.daily.reserved_nusd, 0);
        assert_eq!(summary.daily.len(), 1);
        assert_eq!(summary.by_model.len(), 1);
        assert_eq!(summary.by_model[0].requests, 3);

        let page = personal_events(
            &db,
            &alice,
            T0 + 60,
            UsageEventsQuery {
                limit: Some(2),
                ..UsageEventsQuery::default()
            },
        )
        .await
        .expect("events");
        assert_eq!(page.items.len(), 2);
        assert!(page.items.iter().all(|e| e.user_id.as_str() == "alice"));
        let rest = personal_events(
            &db,
            &alice,
            T0 + 60,
            UsageEventsQuery {
                limit: Some(2),
                before_id: page.next_before_id.clone(),
                ..UsageEventsQuery::default()
            },
        )
        .await
        .expect("next page");
        assert_eq!(rest.items.len(), 1);
        assert!(rest.next_before_id.is_none());
        assert_eq!(rest.items[0].user_id.as_str(), "alice");

        // Even a cursor taken from Bob's newest event only yields Alice's rows.
        let foreign = personal_events(
            &db,
            &alice,
            T0 + 60,
            UsageEventsQuery {
                limit: Some(50),
                before_id: Some(crate::ids::UsageEventId::from("ffffffff")),
                ..UsageEventsQuery::default()
            },
        )
        .await
        .expect("foreign cursor");
        assert_eq!(foreign.items.len(), 3);
        assert!(foreign.items.iter().all(|e| e.user_id.as_str() == "alice"));

        let bob_view = personal_summary(&db, &bob, T0 + 60, UsageDaysQuery::default())
            .await
            .expect("bob");
        assert_eq!(bob_view.totals.requests, 1);
        assert_eq!(bob_view.budgets.daily.limit_nusd, None);
        assert_eq!(
            bob_view.budgets.daily.reserved_nusd,
            pending.reserved_nusd()
        );
        // Alice's usage lies on 2026-01-01 and only counts in ranges that cover it.
        for (from, to, requests) in [
            ("2026-01-01", "2026-01-01", 3_usize),
            ("2026-01-02", "2026-01-05", 0),
            ("2025-12-01", "2025-12-31", 0),
        ] {
            let days = UsageDaysQuery {
                from: Some(from.into()),
                to: Some(to.into()),
                ..UsageDaysQuery::default()
            };
            let summary = personal_summary(&db, &alice, T0 + 60, days)
                .await
                .expect("range");
            assert_eq!(summary.totals.requests, requests as i64, "{from}..{to}");
            let events = UsageEventsQuery {
                from: Some(from.into()),
                to: Some(to.into()),
                ..UsageEventsQuery::default()
            };
            let page = personal_events(&db, &alice, T0 + 60, events)
                .await
                .expect("events");
            assert_eq!(page.items.len(), requests, "{from}..{to}");
        }
        drop(pending);
        service.wait_settlements().await;
    }

    #[test]
    fn routes_build() {
        let _ = routes();
    }
}
