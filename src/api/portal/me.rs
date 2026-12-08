//! `GET /api/portal/me` and `POST /api/portal/me/password`.

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;

use crate::api::authn::{ApiJson, audit_event, record_audit};
use crate::api::dto::identity::{ChangePasswordRequest, MeResponse, PolicySummary, UserSummary};
use crate::api::errors::ApiError;
use crate::api::extract::{RequestContext, RequireSession};
use crate::auth::principal::AuthVia;
use crate::auth::session::AuthMethod;
use crate::auth::{apikey, local};
use crate::db::{sessions, users};
use crate::error::AppError;
use crate::state::{AppState, AuditOutcome};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/portal/me", get(me))
        .route("/api/portal/me/password", post(change_password))
}

fn session_hash(via: &AuthVia) -> Result<&[u8; 32], AppError> {
    match via {
        AuthVia::Session { session_hash, .. } => Ok(session_hash),
        AuthVia::ApiKey { .. } => Err(AppError::forbidden("a browser session is required")),
    }
}

async fn me(
    State(state): State<AppState>,
    RequireSession(principal): RequireSession,
) -> Result<Json<MeResponse>, ApiError> {
    let user = users::get(&state.db, &principal.user_id)
        .await?
        .ok_or(AppError::Unauthorized)?;
    let now = state.clock.now_unix();
    let method = sessions::find_active(&state.db, session_hash(&principal.via)?, now)
        .await?
        .map_or(AuthMethod::Local, |session| session.auth_method());
    // The console shows the key lifetime limit that applies, global or policy.
    let mut policy = PolicySummary::from(principal.policy.as_ref());
    policy.api_key_max_ttl_secs = apikey::max_ttl_for(&state, &principal.policy).await?;
    Ok(Json(MeResponse {
        user: UserSummary::new(&user, &principal.policy.id, method),
        policy,
        csrf_token: principal.csrf_token().unwrap_or_default().to_owned(),
    }))
}

/// Changes the password and signs out every other session of the user.
async fn change_password(
    State(state): State<AppState>,
    RequireSession(principal): RequireSession,
    ctx: RequestContext,
    ApiJson(request): ApiJson<ChangePasswordRequest>,
) -> Result<StatusCode, ApiError> {
    let changed = local::change_password(
        &state,
        &principal.user_id,
        &request.current_password,
        &request.new_password,
        session_hash(&principal.via)?,
    )
    .await;
    let revoked = match changed {
        Ok(revoked) => revoked,
        Err(err) => {
            let event = audit_event(
                &principal,
                &ctx,
                "user.password_change",
                AuditOutcome::Failure,
            )
            .target("user", principal.user_id.as_str())
            .details(json!({ "reason": err.code() }));
            record_audit(&state, event).await;
            return Err(err.into());
        }
    };
    let event = audit_event(
        &principal,
        &ctx,
        "user.password_change",
        AuditOutcome::Success,
    )
    .target("user", principal.user_id.as_str())
    .details(json!({ "sessions_revoked": revoked }));
    record_audit(&state, event).await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use axum::http::Method;
    use serde_json::{Value, json};

    use crate::api::authn::http_testing::{call, sign_in};
    use crate::auth::apikey::AuthSettings;
    use crate::auth::principal::UserRole;
    use crate::auth::session::testing::{self, PASSWORD, T0};
    use crate::db::policies;
    use crate::ids::{DEFAULT_POLICY_ID, PolicyId};

    #[tokio::test]
    async fn me_returns_profile_policy_and_csrf() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let user = testing::user(state, "vera", UserRole::User).await;
        let browser = sign_in(state, &user).await;
        let me = call(state, Method::GET, "/api/portal/me", Some(&browser), None).await;
        assert_eq!(me.status, 200);
        assert_eq!(me.json["user"]["id"], user.id.as_str());
        assert_eq!(me.json["user"]["email"], "vera@example.org");
        assert_eq!(me.json["user"]["status"], "active");
        assert_eq!(me.json["user"]["auth_method"], "local");
        assert_eq!(me.json["policy"]["id"], "policy_default");
        assert_eq!(me.json["policy"]["rpm_limit"], 120);
        assert_eq!(me.json["policy"]["mcp_enabled"], true);
        assert_eq!(me.json["csrf_token"].as_str(), browser.csrf.as_deref());
        let anonymous = call(state, Method::GET, "/api/portal/me", None, None).await;
        assert_eq!(anonymous.status, 401);
        assert_eq!(anonymous.json["error"]["code"], "unauthorized");
    }

    #[tokio::test]
    async fn me_returns_the_tighter_key_lifetime_limit() {
        const DAY: i64 = 86_400;
        let ctx = testing::state().await;
        let state = &ctx.state;
        let user = testing::user(state, "xena", UserRole::User).await;
        let browser = sign_in(state, &user).await;
        let limit = || async {
            let me = call(state, Method::GET, "/api/portal/me", Some(&browser), None).await;
            me.json["policy"]["api_key_max_ttl_secs"].clone()
        };
        assert_eq!(limit().await, Value::Null);
        let global = |max: i64| AuthSettings {
            api_key_max_ttl_secs: Some(max),
        };
        global(180 * DAY).save(state).await.expect("save");
        assert_eq!(limit().await, 180 * DAY, "global limit only");
        let id = PolicyId::from(DEFAULT_POLICY_ID);
        policies::update(&state.db, T0, &id, |fields| {
            fields.api_key_max_ttl_secs = Some(30 * DAY);
        })
        .await
        .expect("policy");
        assert_eq!(limit().await, 30 * DAY, "the policy limit is tighter");
        global(DAY).save(state).await.expect("save");
        assert_eq!(limit().await, DAY, "the global limit is tighter");
    }

    #[tokio::test]
    async fn password_change_keeps_only_the_current_session() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let user = testing::user(state, "walt", UserRole::User).await;
        let current = sign_in(state, &user).await;
        let other = sign_in(state, &user).await;
        let body = json!({
            "current_password": PASSWORD,
            "new_password": "an entirely new secret",
        });
        let path = "/api/portal/me/password";
        let forged = call(
            state,
            Method::POST,
            path,
            Some(&current.without_csrf()),
            Some(body.clone()),
        )
        .await;
        assert_eq!(forged.status, 403);
        let wrong = json!({
            "current_password": "not my password",
            "new_password": "an entirely new secret",
        });
        let denied = call(state, Method::POST, path, Some(&current), Some(wrong)).await;
        assert_eq!(denied.status, 403);
        let changed = call(state, Method::POST, path, Some(&current), Some(body)).await;
        assert_eq!(changed.status, 204);
        let still = call(state, Method::GET, "/api/portal/me", Some(&current), None).await;
        assert_eq!(still.status, 200);
        let gone = call(state, Method::GET, "/api/portal/me", Some(&other), None).await;
        assert_eq!(gone.status, 401);
        let login = json!({ "login": "walt", "password": "an entirely new secret" });
        let again = call(state, Method::POST, "/auth/login", None, Some(login)).await;
        assert_eq!(again.status, 200);
    }
}
