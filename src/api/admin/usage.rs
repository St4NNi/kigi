//! `/api/admin/usage/*`.
//! Owned by the quota, pricing and usage workstream.

use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};

use crate::api::dto::quota::{
    AdminUsageEventsQuery, AdminUsageSummary, UsageDaysQuery, UsageEventsPage,
};
use crate::api::{ApiError, RequireAdmin};
use crate::db::Db;
use crate::db::usage::{self, EventQuery};
use crate::error::AppError;
use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/admin/usage/summary", get(summary))
        .route("/api/admin/usage/events", get(events))
}

/// Usage of all users over the requested period.
pub async fn global_summary(
    db: &Db,
    now: i64,
    query: UsageDaysQuery,
) -> Result<AdminUsageSummary, AppError> {
    let since = query.since_day(now);
    Ok(AdminUsageSummary {
        totals: usage::totals(&db.read, None, &since).await?,
        daily: usage::daily(&db.read, None, &since).await?,
        by_model: usage::by_model(&db.read, None, &since).await?,
        by_user: usage::by_user(&db.read, &since).await?,
    })
}

async fn summary(
    State(state): State<AppState>,
    RequireAdmin(_admin): RequireAdmin,
    query: Result<Query<UsageDaysQuery>, QueryRejection>,
) -> Result<Json<AdminUsageSummary>, ApiError> {
    let Query(query) = query.map_err(|e| AppError::bad_request(e.body_text()))?;
    let now = state.clock.now_unix();
    Ok(Json(global_summary(&state.db, now, query).await?))
}

async fn events(
    State(state): State<AppState>,
    RequireAdmin(_admin): RequireAdmin,
    query: Result<Query<AdminUsageEventsQuery>, QueryRejection>,
) -> Result<Json<UsageEventsPage>, ApiError> {
    let Query(query) = query.map_err(|e| AppError::bad_request(e.body_text()))?;
    let query = EventQuery {
        user_id: query.user_id,
        model_name: query.model,
        status: query.status,
        before_id: query.before_id,
        limit: query.limit.unwrap_or(usage::DEFAULT_PAGE),
    };
    Ok(Json(usage::list_events(&state.db.read, &query).await?))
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

    #[tokio::test]
    async fn summary_covers_all_users_and_events_filter() {
        let db = Db::in_memory_for_tests().await.expect("db");
        add_user(&db, "alice").await;
        add_user(&db, "bob").await;
        let model = add_model(&db, "m", ONE_USD_PER_MTOK).await;
        let service = QuotaService::new(
            db.clone(),
            Arc::new(FixedClock::new(T0)),
            &QuotaConfig::default(),
        );
        for (user, status) in [
            ("alice", UsageStatus::Completed),
            ("bob", UsageStatus::Failed),
            ("bob", UsageStatus::Completed),
        ] {
            let guard = service
                .reserve(request(&principal(user, None, None), &model, 1_000, 10))
                .await
                .expect("reserve");
            let outcome = UsageOutcome {
                status,
                usage: Usage {
                    input_tokens: 1_000,
                    ..Usage::default()
                },
                usage_estimated: false,
                target: None,
                error_code: None,
                latency_ms: None,
            };
            guard.settle(outcome).await.expect("settle");
        }

        let summary = global_summary(&db, T0, UsageDaysQuery { days: Some(7) })
            .await
            .expect("summary");
        assert_eq!(
            (summary.totals.requests, summary.totals.failed_requests),
            (3, 1)
        );
        assert_eq!(summary.by_user.len(), 2);
        assert_eq!(summary.by_user[0].login, "bob");
        assert_eq!(summary.by_user[0].display_name, "BOB");
        assert_eq!(summary.by_user[0].requests, 2);

        let failed = usage::list_events(
            &db.read,
            &EventQuery {
                status: Some(UsageStatus::Failed),
                ..EventQuery::default()
            },
        )
        .await
        .expect("failed events");
        assert_eq!(failed.items.len(), 1);
        assert_eq!(failed.items[0].user_id.as_str(), "bob");
        let alice = usage::list_events(
            &db.read,
            &EventQuery {
                user_id: Some("alice".into()),
                model_name: Some("m".into()),
                ..EventQuery::default()
            },
        )
        .await
        .expect("alice events");
        assert_eq!(alice.items.len(), 1);
        assert_eq!(alice.items[0].status, "completed");
    }

    #[test]
    fn routes_build() {
        let _ = routes();
        let _ = super::super::policies::routes();
    }
}
