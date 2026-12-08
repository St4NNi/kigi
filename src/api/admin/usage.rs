//! `/api/admin/usage/*`.
//! Owned by the quota, pricing and usage workstream.

use std::sync::Arc;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Extension, Json, Router};

use crate::api::dto::quota::{
    AdminUsageEventsQuery, AdminUsageSummary, UsageDaysQuery, UsageEventsPage, event_range,
};
use crate::api::{ApiError, RequireAdmin};
use crate::db::Db;
use crate::db::usage::{self, EventQuery};
use crate::error::AppError;
use crate::router::catalog::RouterCatalog;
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
    let range = query.resolve(now)?;
    let (from, to) = (range.from_day.as_str(), range.to_day.as_str());
    Ok(AdminUsageSummary {
        totals: usage::totals(&db.read, None, from, to).await?,
        daily: usage::daily(&db.read, None, from, to).await?,
        by_model: usage::by_model(&db.read, None, from, to).await?,
        by_user: usage::by_user(&db.read, from, to).await?,
        by_backend: usage::by_backend(&db.read, range.since_ts, range.until_ts).await?,
    })
}

async fn summary(
    State(state): State<AppState>,
    RequireAdmin(_admin): RequireAdmin,
    router: Option<Extension<Arc<RouterCatalog>>>,
    query: Result<Query<UsageDaysQuery>, QueryRejection>,
) -> Result<Json<AdminUsageSummary>, ApiError> {
    let Query(query) = query.map_err(|e| AppError::bad_request(e.body_text()))?;
    let now = state.clock.now_unix();
    let mut summary = global_summary(&state.db, now, query).await?;
    if let Some(Extension(router)) = router {
        for backend in &mut summary.by_backend {
            let live = router.throughput(&backend.backend_id);
            backend.in_flight = live.in_flight;
            backend.live_tokens_per_sec = live.live_tokens_per_sec;
        }
    }
    Ok(Json(summary))
}

async fn events(
    State(state): State<AppState>,
    RequireAdmin(_admin): RequireAdmin,
    query: Result<Query<AdminUsageEventsQuery>, QueryRejection>,
) -> Result<Json<UsageEventsPage>, ApiError> {
    let Query(query) = query.map_err(|e| AppError::bad_request(e.body_text()))?;
    let range = event_range(query.from, query.to, state.clock.now_unix())?;
    let query = EventQuery {
        user_id: query.user_id,
        model_name: query.model,
        status: query.status,
        before_id: query.before_id,
        since: range.as_ref().map(|range| range.since_ts),
        until: range.map(|range| range.until_ts),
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

        let week = UsageDaysQuery {
            days: Some(7),
            ..UsageDaysQuery::default()
        };
        let summary = global_summary(&db, T0, week).await.expect("summary");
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

    #[tokio::test]
    async fn summary_breaks_usage_down_per_backend() {
        use axum::http::StatusCode;
        use serde_json::json;

        use crate::api::admin::backends::send;
        use crate::auth::principal::UserRole;
        use crate::net::NetworkScope;
        use crate::quota::budget::DAY_SECS;
        use crate::router::catalog::testing::{Harness, principal};
        use crate::state::ModelCatalog;

        let h = Harness::new().await;
        add_user(&h.db, "alice").await;
        let gpu = h.backend("gpu", NetworkScope::Loopback).await;
        let cloud = h.backend("cloud", NetworkScope::Public).await;
        h.reload().await;
        let since = T0 - 6 * DAY_SECS;
        // (backend, status, output tokens, latency, created at)
        let rows = [
            (Some(&gpu.id), "completed", 100, Some(1_000), T0),
            (Some(&gpu.id), "completed", 300, Some(1_000), T0),
            (Some(&gpu.id), "failed", 0, Some(50), T0),
            (Some(&gpu.id), "pending", 0, None, T0),
            (Some(&gpu.id), "completed", 999, Some(1), since - 1),
            (Some(&cloud.id), "completed", 10, Some(500), since),
            (None, "completed", 7, Some(100), T0),
        ];
        for (index, (backend, status, output, latency, created)) in rows.into_iter().enumerate() {
            sqlx::query(
                "INSERT INTO usage_events (id, request_id, user_id, model_name, endpoint, \
                 status, input_tokens, output_tokens, cost_nusd, backend_id, latency_ms, \
                 created_at, settled_at) VALUES (?, ?, 'alice', 'm', 'chat', ?, 10, ?, 5, ?, ?, ?, ?)",
            )
            .bind(format!("event-{index}"))
            .bind(format!("request-{index}"))
            .bind(status)
            .bind(output)
            .bind(backend)
            .bind(latency)
            .bind(created)
            .bind((status != "pending").then_some(created))
            .execute(&h.db.write)
            .await
            .expect("event");
        }
        let _slot = h.router.runtime(&gpu.id).try_acquire().expect("slot");
        h.router.record_output_tokens(&gpu.id, 50);

        let app = routes()
            .with_state(h.app_state().await)
            .layer(axum::Extension(h.router.clone()));
        let admin = principal(UserRole::Admin, &["*"]);
        let uri = "/api/admin/usage/summary?days=7";
        let (status, summary) = send(&app, "GET", uri, None, admin).await;
        assert_eq!(status, StatusCode::OK, "{summary}");
        assert_eq!(
            summary["by_backend"],
            json!([
                {
                    "backend_id": gpu.id, "backend_name": "gpu", "is_local": true,
                    "requests": 3, "failed_requests": 1, "input_tokens": 30,
                    "output_tokens": 400, "cost_nusd": 15, "avg_tokens_per_sec": 200.0,
                    "avg_latency_ms": 1000.0, "in_flight": 1, "live_tokens_per_sec": 50.0,
                },
                {
                    "backend_id": cloud.id, "backend_name": "cloud", "is_local": false,
                    "requests": 1, "failed_requests": 0, "input_tokens": 10,
                    "output_tokens": 10, "cost_nusd": 5, "avg_tokens_per_sec": 20.0,
                    "avg_latency_ms": 500.0, "in_flight": 0, "live_tokens_per_sec": 0.0,
                },
            ])
        );
    }

    #[tokio::test]
    async fn custom_range_bounds_summary_and_events() {
        use axum::http::StatusCode;

        use crate::api::admin::backends::send;
        use crate::auth::principal::UserRole;
        use crate::net::NetworkScope;
        use crate::quota::budget::DAY_SECS;
        use crate::router::catalog::testing::{Harness, principal};

        let h = Harness::new().await;
        add_user(&h.db, "alice").await;
        let gpu = h.backend("gpu", NetworkScope::Loopback).await;
        let days = [
            "2025-12-30",
            "2025-12-31",
            "2026-01-01",
            "2026-01-02",
            "2026-01-03",
        ];
        for (index, day) in days.into_iter().enumerate() {
            sqlx::query(
                "INSERT INTO usage_daily (day, user_id, model_name, requests) \
                 VALUES (?, 'alice', 'm', ?)",
            )
            .bind(day)
            .bind(1_i64 << index)
            .execute(&h.db.write)
            .await
            .expect("daily");
        }
        // Before, at the start, at the end and after 2025-12-31 to 2026-01-02.
        let times = [
            T0 - DAY_SECS - 1,
            T0 - DAY_SECS,
            T0 + 2 * DAY_SECS - 1,
            T0 + 2 * DAY_SECS,
        ];
        for (index, created) in times.into_iter().enumerate() {
            sqlx::query(
                "INSERT INTO usage_events (id, request_id, user_id, model_name, endpoint, \
                 status, backend_id, created_at, settled_at) \
                 VALUES (?, ?, 'alice', 'm', 'chat', 'completed', ?, ?, ?)",
            )
            .bind(format!("event-{index}"))
            .bind(format!("request-{index}"))
            .bind(&gpu.id)
            .bind(created)
            .bind(created)
            .execute(&h.db.write)
            .await
            .expect("event");
        }
        let app = routes().with_state(h.app_state().await);
        let admin = principal(UserRole::Admin, &["*"]);
        let get = async |uri: String| send(&app, "GET", &uri, None, admin.clone()).await;

        let range = "from=2025-12-31&to=2026-01-02";
        let (status, summary) = get(format!("/api/admin/usage/summary?{range}")).await;
        assert_eq!(status, StatusCode::OK, "{summary}");
        assert_eq!(summary["totals"]["requests"], 2 + 4 + 8);
        assert_eq!(summary["daily"].as_array().map(Vec::len), Some(3));
        assert_eq!(summary["by_backend"][0]["requests"], 2);
        let (status, events) = get(format!("/api/admin/usage/events?{range}")).await;
        assert_eq!(status, StatusCode::OK, "{events}");
        let ids: Vec<_> = events["items"]
            .as_array()
            .expect("items")
            .iter()
            .filter_map(|event| event["id"].as_str())
            .collect();
        assert_eq!(ids, ["event-2", "event-1"]);

        // Only `from` ends today (2026-01-01); only `to` starts `days` days earlier.
        let (_, open_end) = get("/api/admin/usage/summary?from=2025-12-31".into()).await;
        assert_eq!(open_end["totals"]["requests"], 2 + 4);
        assert_eq!(open_end["by_backend"][0]["requests"], 1);
        let (_, open_start) = get("/api/admin/usage/summary?days=2&to=2025-12-31".into()).await;
        assert_eq!(open_start["totals"]["requests"], 1 + 2);

        for query in [
            "from=2026-01-03&to=2026-01-02",
            "from=2026-13-01",
            "from=2024-12-31&to=2026-01-01",
        ] {
            for path in ["summary", "events"] {
                let (status, body) = get(format!("/api/admin/usage/{path}?{query}")).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{path}?{query}: {body}");
            }
        }
    }

    #[test]
    fn routes_build() {
        let _ = routes();
        let _ = super::super::policies::routes();
    }
}
