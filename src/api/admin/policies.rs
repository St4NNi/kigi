//! `/api/admin/policies`.
//! Owned by the quota, pricing and usage workstream.

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, patch};
use axum::{Json, Router};
use serde_json::{Value, json};

use crate::api::dto::quota::{
    CreatePolicyRequest, PoliciesResponse, PolicyResponse, UpdatePolicyRequest,
};
use crate::api::{ApiError, RequestContext, RequireAdmin};
use crate::auth::apikey;
use crate::auth::principal::Principal;
use crate::db::policies;
use crate::error::AppError;
use crate::ids::PolicyId;
use crate::state::{AppState, AuditActor, AuditEvent, AuditOutcome};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/admin/policies", get(list).post(create))
        .route("/api/admin/policies/{id}", patch(update).delete(remove))
}

/// Records a successful policy change. The change is already committed, so
/// an audit failure is logged rather than reported to the client.
async fn audit(
    state: &AppState,
    admin: &Principal,
    ctx: RequestContext,
    action: &str,
    id: &PolicyId,
    details: Value,
) {
    let mut event = AuditEvent::new(
        AuditActor::user(admin.user_id.clone()),
        action,
        AuditOutcome::Success,
    )
    .target("policy", id.as_str())
    .details(details)
    .request_id(ctx.request_id);
    if let Some(ip) = ctx.client_ip {
        event = event.ip(ip.to_string());
    }
    if let Err(err) = state.audit.record(event).await {
        tracing::error!(error = ?err, action, "recording a policy audit event failed");
    }
}

async fn list(
    State(state): State<AppState>,
    RequireAdmin(_admin): RequireAdmin,
) -> Result<Json<PoliciesResponse>, ApiError> {
    let policies = policies::list(&state.db.read).await?;
    Ok(Json(PoliciesResponse { policies }))
}

async fn create(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    body: Result<Json<CreatePolicyRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<PolicyResponse>), ApiError> {
    let Json(body) = body.map_err(|e| AppError::bad_request(e.body_text()))?;
    let now = state.clock.now_unix();
    let policy = policies::create(&state.db, now, body.into_fields()).await?;
    let details = json!({ "policy": &policy.fields });
    audit(&state, &admin, ctx, "policy.create", &policy.id, details).await;
    Ok((StatusCode::CREATED, Json(PolicyResponse { policy })))
}

async fn update(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    Path(id): Path<PolicyId>,
    body: Result<Json<UpdatePolicyRequest>, JsonRejection>,
) -> Result<Json<PolicyResponse>, ApiError> {
    let Json(body) = body.map_err(|e| AppError::bad_request(e.body_text()))?;
    let details = json!({ "changes": &body });
    let now = state.clock.now_unix();
    let policy = policies::update(&state.db, now, &id, |fields| body.apply(fields)).await?;
    apikey::invalidate_all();
    audit(&state, &admin, ctx, "policy.update", &policy.id, details).await;
    Ok(Json(PolicyResponse { policy }))
}

async fn remove(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    Path(id): Path<PolicyId>,
) -> Result<StatusCode, ApiError> {
    policies::delete(&state.db, &id).await?;
    apikey::invalidate_all();
    audit(&state, &admin, ctx, "policy.delete", &id, json!({})).await;
    Ok(StatusCode::NO_CONTENT)
}
