//! `/api/admin/users`: account management with explicit DTOs. Role, status
//! and password changes revoke the user's sessions; the last active admin
//! can be neither demoted, disabled nor deleted. Every change is audited.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use serde_json::json;

use crate::api::authn::{ApiJson, audit_event, record_audit};
use crate::api::dto::identity::{
    AdminUserSummary, CreateUserRequest, RevokedResponse, UpdateUserRequest, UserResponse,
    UsersResponse,
};
use crate::api::errors::ApiError;
use crate::api::extract::{RequestContext, RequireAdmin};
use crate::auth::apikey;
use crate::auth::local::{
    validate_display_name, validate_email, validate_login, validate_password,
};
use crate::db::sessions;
use crate::db::users::{self, NewUser, UserPatch};
use crate::error::AppError;
use crate::ids::{PolicyId, UserId};
use crate::state::{AppState, AuditOutcome};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/admin/users", get(list).post(create))
        .route("/api/admin/users/{id}", patch(update).delete(remove))
        .route(
            "/api/admin/users/{id}/revoke-sessions",
            post(revoke_sessions),
        )
}

async fn ensure_policy(state: &AppState, policy: Option<&PolicyId>) -> Result<(), AppError> {
    match policy {
        Some(policy) if !users::policy_exists(&state.db, policy).await? => {
            Err(AppError::bad_request("unknown policy_id"))
        }
        _ => Ok(()),
    }
}

async fn summary(state: &AppState, id: &UserId) -> Result<AdminUserSummary, AppError> {
    let now = state.clock.now_unix();
    let row = users::get_with_keys(&state.db, id, now)
        .await?
        .ok_or_else(|| AppError::not_found("user"))?;
    let default_policy = users::default_policy_id(&state.db).await?;
    Ok(AdminUserSummary::new(&row, &default_policy))
}

async fn list(
    State(state): State<AppState>,
    RequireAdmin(_): RequireAdmin,
) -> Result<Json<UsersResponse>, ApiError> {
    let now = state.clock.now_unix();
    let default_policy = users::default_policy_id(&state.db).await?;
    let rows = users::list_with_keys(&state.db, now).await?;
    Ok(Json(UsersResponse {
        users: rows
            .iter()
            .map(|row| AdminUserSummary::new(row, &default_policy))
            .collect(),
    }))
}

async fn create(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    ApiJson(request): ApiJson<CreateUserRequest>,
) -> Result<Response, ApiError> {
    let login = validate_login(&request.login)?;
    let display_name = validate_display_name(&request.display_name, &login)?;
    let email = validate_email(request.email.as_deref())?;
    validate_password(&state.config.auth, &request.password)?;
    ensure_policy(&state, request.policy_id.as_ref()).await?;
    let hash = state
        .passwords
        .hash(&request.password)
        .await
        .map_err(AppError::from)?;
    let user = users::insert(
        &state.db,
        &NewUser {
            login,
            email,
            display_name,
            role: request.role,
            policy_id: request.policy_id,
            password_hash: Some(hash),
            oidc: None,
            oidc_groups: Vec::new(),
        },
        state.clock.now_unix(),
    )
    .await?;
    let event = audit_event(&admin, &ctx, "user.create", AuditOutcome::Success)
        .target("user", user.id.as_str())
        .details(json!({ "login": user.login, "role": user.role }));
    record_audit(&state, event).await;
    let body = UserResponse {
        user: summary(&state, &user.id).await?,
    };
    Ok((StatusCode::CREATED, Json(body)).into_response())
}

async fn update(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    Path(id): Path<UserId>,
    ApiJson(request): ApiJson<UpdateUserRequest>,
) -> Result<Json<UserResponse>, ApiError> {
    let current = users::get(&state.db, &id)
        .await?
        .ok_or_else(|| AppError::not_found("user"))?;
    let mut changed = Vec::new();
    let mut patch = UserPatch::default();
    if let Some(name) = &request.display_name {
        patch.display_name = Some(validate_display_name(name, &current.login)?);
        changed.push("display_name");
    }
    if let Some(email) = &request.email {
        patch.email = Some(validate_email(email.as_deref())?);
        changed.push("email");
    }
    if let Some(role) = request.role {
        patch.role = Some(role);
        changed.push("role");
    }
    if let Some(status) = request.status {
        patch.status = Some(status);
        changed.push("status");
    }
    if let Some(policy) = &request.policy_id {
        ensure_policy(&state, policy.as_ref()).await?;
        patch.policy_id = Some(policy.clone());
        changed.push("policy_id");
    }
    if let Some(password) = &request.password {
        validate_password(&state.config.auth, password)?;
        patch.password_hash = Some(
            state
                .passwords
                .hash(password)
                .await
                .map_err(AppError::from)?,
        );
        changed.push("password");
    }
    let updated = users::update(&state.db, &id, &patch, state.clock.now_unix()).await?;
    apikey::invalidate_user(&state.db, &id).await?;
    let event = audit_event(&admin, &ctx, "user.update", AuditOutcome::Success)
        .target("user", id.as_str())
        .details(json!({
            "changed": changed,
            "sessions_revoked": updated.sessions_revoked,
        }));
    record_audit(&state, event).await;
    Ok(Json(UserResponse {
        user: summary(&state, &id).await?,
    }))
}

async fn remove(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    Path(id): Path<UserId>,
) -> Result<StatusCode, ApiError> {
    let deleted = users::delete(&state.db, &id).await?;
    apikey::invalidate_digests(&deleted.key_digests).await;
    let event = audit_event(&admin, &ctx, "user.delete", AuditOutcome::Success)
        .target("user", id.as_str())
        .details(json!({ "login": deleted.user.login }));
    record_audit(&state, event).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_sessions(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    Path(id): Path<UserId>,
) -> Result<Json<RevokedResponse>, ApiError> {
    if users::get(&state.db, &id).await?.is_none() {
        return Err(AppError::not_found("user").into());
    }
    let revoked = sessions::revoke_all_for_user(&state.db, &id, state.clock.now_unix()).await?;
    let event = audit_event(&admin, &ctx, "user.revoke_sessions", AuditOutcome::Success)
        .target("user", id.as_str())
        .details(json!({ "revoked": revoked }));
    record_audit(&state, event).await;
    Ok(Json(RevokedResponse { revoked }))
}

#[cfg(test)]
mod tests {
    use axum::http::Method;
    use serde_json::json;

    use crate::api::authn::http_testing::{call, sign_in};
    use crate::auth::principal::UserRole;
    use crate::auth::session::testing::{self, PASSWORD};

    #[tokio::test]
    async fn regular_users_get_403_on_every_admin_route() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let user = testing::user(state, "xena", UserRole::User).await;
        let browser = sign_in(state, &user).await;
        let routes = [
            (Method::GET, "/api/admin/users"),
            (Method::POST, "/api/admin/users"),
            (Method::GET, "/api/admin/oidc"),
            (Method::PUT, "/api/admin/oidc"),
            (Method::POST, "/api/admin/oidc/test"),
            (Method::GET, "/api/admin/security/pq"),
            (Method::POST, "/api/admin/security/pq/rotate-dek"),
            (Method::POST, "/api/admin/security/audit/verify"),
            (Method::GET, "/api/admin/audit"),
        ];
        for (method, path) in routes {
            let reply = call(state, method.clone(), path, Some(&browser), Some(json!({}))).await;
            assert_eq!(reply.status, 403, "{method} {path}");
            let anonymous = call(state, method.clone(), path, None, None).await;
            assert_eq!(anonymous.status, 401, "{method} {path}");
        }
    }

    #[tokio::test]
    async fn admins_manage_users_with_session_revocation() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let admin = testing::user(state, "root", UserRole::Admin).await;
        let browser = sign_in(state, &admin).await;
        let body = json!({
            "login": "yuri",
            "display_name": "Yuri",
            "email": "yuri@example.org",
            "password": PASSWORD,
            "role": "user",
        });
        let created = call(
            state,
            Method::POST,
            "/api/admin/users",
            Some(&browser),
            Some(body.clone()),
        )
        .await;
        assert_eq!(created.status, 201, "{:?}", created.json);
        let user = &created.json["user"];
        assert_eq!(user["login"], "yuri");
        assert_eq!(user["api_key_count"], 0);
        assert_eq!(user["failed_logins"], 0);
        assert_eq!(user["oidc_groups"], json!([]));
        let id = user["id"].as_str().expect("id").to_owned();
        let duplicate = call(
            state,
            Method::POST,
            "/api/admin/users",
            Some(&browser),
            Some(body),
        )
        .await;
        assert_eq!(duplicate.status, 409);
        let sneaky = json!({ "login": "z", "display_name": "", "password": PASSWORD, "role": "user", "status": "active" });
        let rejected = call(
            state,
            Method::POST,
            "/api/admin/users",
            Some(&browser),
            Some(sneaky),
        )
        .await;
        assert_eq!(rejected.status, 400, "unknown fields are refused");

        let login = json!({ "login": "yuri", "password": PASSWORD });
        let yuri = call(state, Method::POST, "/auth/login", None, Some(login))
            .await
            .browser();
        let path = format!("/api/admin/users/{id}");
        let promoted = call(
            state,
            Method::PATCH,
            &path,
            Some(&browser),
            Some(json!({ "role": "admin", "email": null })),
        )
        .await;
        assert_eq!(promoted.status, 200);
        assert_eq!(promoted.json["user"]["role"], "admin");
        assert_eq!(promoted.json["user"]["email"], serde_json::Value::Null);
        let revoked = call(state, Method::GET, "/api/portal/me", Some(&yuri), None).await;
        assert_eq!(revoked.status, 401, "a role change ends sessions");

        let unknown_policy = call(
            state,
            Method::PATCH,
            &path,
            Some(&browser),
            Some(json!({ "policy_id": "nope" })),
        )
        .await;
        assert_eq!(unknown_policy.status, 400);
        let listed = call(state, Method::GET, "/api/admin/users", Some(&browser), None).await;
        assert_eq!(listed.json["users"].as_array().map(Vec::len), Some(2));

        let sessions = format!("/api/admin/users/{id}/revoke-sessions");
        let login = json!({ "login": "yuri", "password": PASSWORD });
        call(state, Method::POST, "/auth/login", None, Some(login)).await;
        let reply = call(state, Method::POST, &sessions, Some(&browser), None).await;
        assert_eq!(reply.json["revoked"], 1);
        let deleted = call(state, Method::DELETE, &path, Some(&browser), None).await;
        assert_eq!(deleted.status, 204);
        let missing = call(state, Method::DELETE, &path, Some(&browser), None).await;
        assert_eq!(missing.status, 404);
    }

    #[tokio::test]
    async fn the_last_active_admin_stays() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let admin = testing::user(state, "root", UserRole::Admin).await;
        let browser = sign_in(state, &admin).await;
        let path = format!("/api/admin/users/{}", admin.id);
        for patch in [json!({ "role": "user" }), json!({ "status": "disabled" })] {
            let reply = call(state, Method::PATCH, &path, Some(&browser), Some(patch)).await;
            assert_eq!(reply.status, 409);
        }
        let delete = call(state, Method::DELETE, &path, Some(&browser), None).await;
        assert_eq!(delete.status, 409);
        let me = call(state, Method::GET, "/api/portal/me", Some(&browser), None).await;
        assert_eq!(me.status, 200, "refused changes keep the session");
    }
}
