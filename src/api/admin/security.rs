//! `/api/admin/security/*` and `GET /api/admin/audit`, backed by
//! `AppState::pq` and `AppState::audit`.

use axum::extract::{Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;

use crate::api::authn::{audit_event, record_audit};
use crate::api::dto::security::AuditListQuery;
use crate::api::errors::ApiError;
use crate::api::extract::{RequestContext, RequireAdmin};
use crate::state::{
    AppState, AuditOutcome, AuditPage, AuditQuery, AuditVerificationReport, DekRotationReport,
    PqStatus,
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/admin/security/pq", get(pq_status))
        .route("/api/admin/security/pq/rotate-dek", post(rotate_dek))
        .route("/api/admin/security/audit/verify", post(verify_audit))
        .route("/api/admin/audit", get(list_audit))
}

async fn pq_status(
    State(state): State<AppState>,
    RequireAdmin(_): RequireAdmin,
) -> Result<Json<PqStatus>, ApiError> {
    Ok(Json(state.pq.status().await?))
}

async fn rotate_dek(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
) -> Result<Json<DekRotationReport>, ApiError> {
    match state.pq.rotate_dek().await {
        Ok(report) => {
            let event = audit_event(&admin, &ctx, "security.dek_rotate", AuditOutcome::Success)
                .details(json!({
                    "previous_version": report.previous_version,
                    "new_version": report.new_version,
                    "kem_level": report.kem_level,
                    "kek_fingerprint": report.kek_fingerprint,
                    "rewrapped": report.secrets_rewrapped,
                }));
            record_audit(&state, event).await;
            Ok(Json(report))
        }
        Err(err) => {
            let event = audit_event(&admin, &ctx, "security.dek_rotate", AuditOutcome::Failure)
                .details(json!({ "error": err.code() }));
            record_audit(&state, event).await;
            Err(err.into())
        }
    }
}

/// Verifies the chain first, then records that it was checked.
async fn verify_audit(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
) -> Result<Json<AuditVerificationReport>, ApiError> {
    let report = state.pq.verify_audit().await?;
    let outcome = if report.valid {
        AuditOutcome::Success
    } else {
        AuditOutcome::Failure
    };
    let event = audit_event(&admin, &ctx, "security.audit_verify", outcome).details(json!({
        "valid": report.valid,
        "entries_checked": report.entries_checked,
        "first_invalid_id": report.first_invalid_id,
    }));
    record_audit(&state, event).await;
    Ok(Json(report))
}

async fn list_audit(
    State(state): State<AppState>,
    RequireAdmin(_): RequireAdmin,
    Query(query): Query<AuditListQuery>,
) -> Result<Json<AuditPage>, ApiError> {
    let page = state
        .audit
        .list(AuditQuery {
            before_id: query.before_id,
            limit: query.page_size(),
            action_prefix: query.action_prefix.filter(|prefix| !prefix.is_empty()),
            actor_user_id: query.actor_user_id,
            target_type: None,
            target_id: None,
        })
        .await?;
    Ok(Json(page))
}

#[cfg(test)]
mod tests {
    use axum::http::Method;

    use crate::api::authn::http_testing::{call, sign_in};
    use crate::auth::principal::UserRole;
    use crate::auth::session::testing;

    #[tokio::test]
    async fn pq_posture_rotation_and_audit_verification() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let admin = testing::user(state, "root", UserRole::Admin).await;
        let browser = sign_in(state, &admin).await;
        let status = call(
            state,
            Method::GET,
            "/api/admin/security/pq",
            Some(&browser),
            None,
        )
        .await;
        assert_eq!(status.status, 200);
        assert_eq!(status.json["tls"]["preferred_group"], "X25519MLKEM768");
        assert_eq!(status.json["envelope"]["enabled"], true);
        assert_eq!(status.json["audit"]["algorithm"], "ML-DSA-65");
        let version = status.json["envelope"]["dek_version"]
            .as_u64()
            .expect("version");

        let rotated = call(
            state,
            Method::POST,
            "/api/admin/security/pq/rotate-dek",
            Some(&browser),
            None,
        )
        .await;
        assert_eq!(rotated.status, 200);
        assert_eq!(rotated.json["previous_version"], version);
        assert_eq!(rotated.json["new_version"], version + 1);
        let forged = call(
            state,
            Method::POST,
            "/api/admin/security/pq/rotate-dek",
            Some(&browser.without_csrf()),
            None,
        )
        .await;
        assert_eq!(forged.status, 403);

        let verified = call(
            state,
            Method::POST,
            "/api/admin/security/audit/verify",
            Some(&browser),
            None,
        )
        .await;
        assert_eq!(verified.status, 200);
        assert_eq!(verified.json["valid"], true);

        let page = call(
            state,
            Method::GET,
            "/api/admin/audit?action_prefix=security.",
            Some(&browser),
            None,
        )
        .await;
        assert_eq!(page.status, 200);
        let actions: Vec<&str> = page.json["items"]
            .as_array()
            .expect("items")
            .iter()
            .filter_map(|item| item["action"].as_str())
            .collect();
        assert_eq!(
            actions,
            vec!["security.audit_verify", "security.dek_rotate"]
        );
        let first = call(
            state,
            Method::GET,
            "/api/admin/audit?limit=1",
            Some(&browser),
            None,
        )
        .await;
        assert_eq!(first.json["items"].as_array().map(Vec::len), Some(1));
        let next = first.json["next_before_id"].as_i64().expect("cursor");
        let second = call(
            state,
            Method::GET,
            &format!(
                "/api/admin/audit?limit=1&before_id={next}&actor_user_id={}",
                admin.id
            ),
            Some(&browser),
            None,
        )
        .await;
        assert_eq!(second.json["items"][0]["action"], "security.dek_rotate");
    }
}
