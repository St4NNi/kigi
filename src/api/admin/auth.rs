//! `GET/PUT /api/admin/auth/settings`: the global API key lifetime limit.

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;

use crate::api::authn::{ApiJson, audit_event, record_audit};
use crate::api::errors::ApiError;
use crate::api::extract::{RequestContext, RequireAdmin};
use crate::auth::apikey::{self, AuthSettings};
use crate::state::{AppState, AuditOutcome};

pub fn routes() -> Router<AppState> {
    Router::new().route("/api/admin/auth/settings", get(read).put(write))
}

async fn read(
    State(state): State<AppState>,
    RequireAdmin(_): RequireAdmin,
) -> Result<Json<AuthSettings>, ApiError> {
    Ok(Json(AuthSettings::load(&state).await?))
}

/// Saves the limit. It applies to keys created or rotated from now on.
async fn write(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    ApiJson(request): ApiJson<AuthSettings>,
) -> Result<Json<AuthSettings>, ApiError> {
    let settings = request.validated()?;
    settings.save(&state).await?;
    apikey::invalidate_all();
    let event = audit_event(&admin, &ctx, "auth_settings.update", AuditOutcome::Success)
        .target("settings", apikey::SETTINGS_KEY)
        .details(json!({ "api_key_max_ttl_secs": settings.api_key_max_ttl_secs }));
    record_audit(&state, event).await;
    Ok(Json(settings))
}

#[cfg(test)]
mod tests {
    use axum::http::Method;
    use serde_json::{Value, json};

    use crate::api::authn::http_testing::{Browser, Reply, call, sign_in};
    use crate::auth::principal::UserRole;
    use crate::auth::session::testing;
    use crate::config::Config;
    use crate::state::{AppState, AuditQuery};

    const PATH: &str = "/api/admin/auth/settings";
    const SIX_MONTHS: i64 = 180 * 86_400;

    async fn put(state: &AppState, browser: &Browser, body: Value) -> Reply {
        call(state, Method::PUT, PATH, Some(browser), Some(body)).await
    }

    #[tokio::test]
    async fn settings_roundtrip_clear_and_audit() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let admin = testing::user(state, "root", UserRole::Admin).await;
        let browser = sign_in(state, &admin).await;
        let read = call(state, Method::GET, PATH, Some(&browser), None).await;
        assert_eq!(read.status, 200);
        assert_eq!(read.json, json!({ "api_key_max_ttl_secs": null }));

        let saved = put(
            state,
            &browser,
            json!({ "api_key_max_ttl_secs": SIX_MONTHS }),
        )
        .await;
        assert_eq!(saved.status, 200, "{:?}", saved.json);
        assert_eq!(saved.json["api_key_max_ttl_secs"], SIX_MONTHS);
        let read = call(state, Method::GET, PATH, Some(&browser), None).await;
        assert_eq!(read.json["api_key_max_ttl_secs"], SIX_MONTHS);

        let cleared = put(state, &browser, json!({ "api_key_max_ttl_secs": null })).await;
        assert_eq!(cleared.status, 200);
        let read = call(state, Method::GET, PATH, Some(&browser), None).await;
        assert_eq!(read.json["api_key_max_ttl_secs"], Value::Null);

        let audit = state
            .audit
            .list(AuditQuery {
                limit: 10,
                action_prefix: Some("auth_settings.update".into()),
                ..AuditQuery::default()
            })
            .await
            .expect("audit");
        assert_eq!(audit.items.len(), 2);
    }

    #[tokio::test]
    async fn invalid_values_are_rejected() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let admin = testing::user(state, "root", UserRole::Admin).await;
        let browser = sign_in(state, &admin).await;
        assert_eq!(
            put(state, &browser, json!({ "api_key_max_ttl_secs": 3600 }))
                .await
                .status,
            200
        );
        let cases = [
            json!({ "api_key_max_ttl_secs": 0 }),
            json!({ "api_key_max_ttl_secs": -86400 }),
            json!({ "api_key_max_ttl_secs": "90d" }),
            json!({ "api_key_max_ttl_secs": 3600, "other": true }),
        ];
        for body in cases {
            let reply = put(state, &browser, body.clone()).await;
            assert_eq!(reply.status, 400, "{body} -> {:?}", reply.json);
        }
        let read = call(state, Method::GET, PATH, Some(&browser), None).await;
        assert_eq!(read.json["api_key_max_ttl_secs"], 3600, "nothing changed");
        let forged = put(
            state,
            &browser.without_csrf(),
            json!({ "api_key_max_ttl_secs": 60 }),
        )
        .await;
        assert_eq!(forged.status, 403);
    }

    #[tokio::test]
    async fn a_saved_value_replaces_the_configured_one() {
        let mut config = Config::default();
        config.auth.api_key_max_ttl_secs = Some(SIX_MONTHS);
        let ctx = testing::state_with(config).await;
        let state = &ctx.state;
        let admin = testing::user(state, "root", UserRole::Admin).await;
        let browser = sign_in(state, &admin).await;
        let read = call(state, Method::GET, PATH, Some(&browser), None).await;
        assert_eq!(read.json["api_key_max_ttl_secs"], SIX_MONTHS, "seeded");

        let saved = put(state, &browser, json!({ "api_key_max_ttl_secs": 86400 })).await;
        assert_eq!(saved.status, 200);
        let read = call(state, Method::GET, PATH, Some(&browser), None).await;
        assert_eq!(read.json["api_key_max_ttl_secs"], 86400);

        let cleared = put(state, &browser, json!({ "api_key_max_ttl_secs": null })).await;
        assert_eq!(cleared.status, 200);
        let read = call(state, Method::GET, PATH, Some(&browser), None).await;
        assert_eq!(
            read.json["api_key_max_ttl_secs"],
            Value::Null,
            "a saved null clears the configured limit"
        );
    }
}
