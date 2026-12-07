//! `GET/PUT /api/admin/oidc` and `POST /api/admin/oidc/test`. The client
//! secret is write-only: responses carry `has_client_secret` only.

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use secrecy::ExposeSecret;
use serde_json::json;
use url::Url;

use crate::api::authn::{ApiJson, audit_event, record_audit};
use crate::api::dto::identity::{OidcSettingsDto, UpdateOidcRequest};
use crate::api::errors::ApiError;
use crate::api::extract::{RequestContext, RequireAdmin};
use crate::auth::oidc::{self, ConnectionReport, OidcSettings};
use crate::db::users;
use crate::error::AppError;
use crate::net::NetworkScope;
use crate::state::{AppState, AuditOutcome, SecretPurpose};

const MAX_FIELD_CHARS: usize = 512;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/admin/oidc", get(read).put(write))
        .route("/api/admin/oidc/test", post(test))
}

fn clean(value: &str, what: &str, required: bool) -> Result<String, AppError> {
    let value = value.trim();
    if (required && value.is_empty())
        || value.chars().count() > MAX_FIELD_CHARS
        || value.chars().any(char::is_control)
    {
        return Err(AppError::bad_request(format!("invalid {what}")));
    }
    Ok(value.to_owned())
}

fn clean_list(values: &[String], what: &str) -> Result<Vec<String>, AppError> {
    let mut out: Vec<String> = Vec::new();
    for value in values {
        let value = clean(value, what, true)?;
        if !out.contains(&value) {
            out.push(value);
        }
    }
    Ok(out)
}

/// Checks the issuer URL syntax and its target against the network scope.
async fn check_issuer(state: &AppState, issuer: &str, scope: NetworkScope) -> Result<(), AppError> {
    let url = Url::parse(issuer).map_err(|_| AppError::bad_request("invalid issuer_url"))?;
    if scope == NetworkScope::Public && url.scheme() != "https" {
        return Err(AppError::bad_request("a public issuer_url must use https"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(AppError::bad_request(
            "issuer_url must not have a query or fragment",
        ));
    }
    state
        .http
        .guard()
        .check_url(&url, scope)
        .await
        .map_err(|err| AppError::bad_request(format!("issuer_url not allowed: {err}")))?;
    Ok(())
}

/// Origin and path of an issuer URL; a trailing slash does not count.
fn issuer_identity(issuer: &str) -> Option<(String, String)> {
    let url = Url::parse(issuer).ok()?;
    let path = url.path().trim_end_matches('/').to_owned();
    Some((url.origin().ascii_serialization(), path))
}

async fn read(
    State(state): State<AppState>,
    RequireAdmin(_): RequireAdmin,
) -> Result<Json<OidcSettingsDto>, ApiError> {
    let settings = oidc::load_settings(&state).await?;
    Ok(Json(OidcSettingsDto::from(&settings)))
}

async fn write(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    ApiJson(request): ApiJson<UpdateOidcRequest>,
) -> Result<Json<OidcSettingsDto>, ApiError> {
    let current = oidc::load_settings(&state).await?;
    let issuer_url = clean(&request.issuer_url, "issuer_url", request.enabled)?;
    let client_id = clean(&request.client_id, "client_id", request.enabled)?;
    if !issuer_url.is_empty() {
        check_issuer(&state, &issuer_url, request.network_scope).await?;
    }
    let had_secret = current.client_secret_id.is_some() || current.client_secret_env.is_some();
    if had_secret
        && request.client_secret.is_none()
        && issuer_identity(&current.issuer_url) != issuer_identity(&issuer_url)
    {
        return Err(AppError::bad_request(
            "changing OIDC issuer requires explicitly providing or clearing client_secret",
        )
        .into());
    }
    let mut scopes = clean_list(&request.scopes, "scope")?;
    if scopes
        .iter()
        .any(|scope| scope.contains(char::is_whitespace))
    {
        return Err(AppError::bad_request("scopes must not contain spaces").into());
    }
    if !scopes.iter().any(|scope| scope == "openid") {
        scopes.insert(0, "openid".to_owned());
    }
    for policy in request.group_policies.values() {
        if !users::policy_exists(&state.db, policy).await? {
            return Err(AppError::bad_request(format!("unknown policy {policy}")).into());
        }
    }
    let display_name = clean(&request.display_name, "display_name", true)?;
    let groups_claim = clean(&request.groups_claim, "groups_claim", true)?;
    let admin_groups = clean_list(&request.admin_groups, "admin group")?;
    // Only valid updates get here. A new secret gets a new ID, so the stored
    // settings never point the previous issuer at it.
    let (secret_id, secret_change) = match &request.client_secret {
        None => (current.client_secret_id.clone(), "kept"),
        Some(secret) if secret.expose_secret().is_empty() => (None, "cleared"),
        Some(secret) => {
            let purpose = SecretPurpose::OidcClientSecret;
            let id = state.secrets.put(purpose, secret.clone()).await?;
            (Some(id), "set")
        }
    };
    let settings = OidcSettings {
        enabled: request.enabled,
        display_name,
        issuer_url,
        client_id,
        client_secret_id: secret_id.clone(),
        client_secret_env: if secret_change == "cleared" {
            None
        } else {
            current.client_secret_env.clone()
        },
        network_scope: request.network_scope,
        scopes,
        groups_claim,
        admin_groups,
        group_policies: request.group_policies,
        allowed_groups: current.allowed_groups.clone(),
        auto_provision: request.auto_provision,
    };
    if let Err(err) = oidc::save_settings(&state, &settings).await {
        if secret_change == "set"
            && let Some(created) = &secret_id
            && let Err(cleanup) = state.secrets.delete(created).await
        {
            tracing::warn!(error = %cleanup, "could not remove an unused OIDC client secret");
        }
        return Err(err.into());
    }
    // The previous secret goes once the saved settings no longer use it.
    if secret_change != "kept"
        && let Some(previous) = &current.client_secret_id
        && let Err(err) = state.secrets.delete(previous).await
    {
        tracing::warn!(error = %err, "could not remove the previous OIDC client secret");
    }
    let event = audit_event(&admin, &ctx, "oidc.update", AuditOutcome::Success)
        .target("settings", oidc::SETTINGS_KEY)
        .details(json!({
            "enabled": settings.enabled,
            "issuer_url": settings.issuer_url,
            "client_id": settings.client_id,
            "client_auth": secret_change,
        }));
    record_audit(&state, event).await;
    Ok(Json(OidcSettingsDto::from(&settings)))
}

async fn test(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
) -> Result<Json<ConnectionReport>, ApiError> {
    let settings = oidc::load_settings(&state).await?;
    let report = oidc::test_connection(&state, &settings).await;
    let outcome = if report.ok {
        AuditOutcome::Success
    } else {
        AuditOutcome::Failure
    };
    let event = audit_event(&admin, &ctx, "oidc.test", outcome)
        .target("settings", oidc::SETTINGS_KEY)
        .details(json!({ "error": report.error }));
    record_audit(&state, event).await;
    Ok(Json(report))
}

#[cfg(test)]
mod tests {
    use axum::http::Method;
    use serde_json::{Value, json};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::api::authn::http_testing::{call, sign_in};
    use crate::auth::principal::UserRole;
    use crate::auth::session::testing;

    fn body(issuer: &str, scope: &str) -> Value {
        json!({
            "enabled": true,
            "display_name": "Company SSO",
            "issuer_url": issuer,
            "client_id": "kigi",
            "network_scope": scope,
            "scopes": ["profile", "email"],
            "groups_claim": "groups",
            "admin_groups": ["admins"],
            "group_policies": { "staff": "policy_default" },
            "auto_provision": true,
            "has_client_secret": false,
        })
    }

    #[tokio::test]
    async fn the_client_secret_is_write_only() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let admin = testing::user(state, "root", UserRole::Admin).await;
        let browser = sign_in(state, &admin).await;
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.well-known/openid-configuration"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "issuer": server.uri(),
                "authorization_endpoint": format!("{}/authorize", server.uri()),
                "jwks_uri": format!("{}/jwks", server.uri()),
                "response_types_supported": ["code"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256"],
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [] })))
            .mount(&server)
            .await;

        let initial = call(state, Method::GET, "/api/admin/oidc", Some(&browser), None).await;
        assert_eq!(initial.status, 200);
        assert_eq!(initial.json["enabled"], false);
        assert_eq!(initial.json["has_client_secret"], false);

        let mut update = body(&server.uri(), "loopback");
        update["client_secret"] = json!("very-secret-value");
        let saved = call(
            state,
            Method::PUT,
            "/api/admin/oidc",
            Some(&browser),
            Some(update),
        )
        .await;
        assert_eq!(saved.status, 200, "{:?}", saved.json);
        assert_eq!(saved.json["has_client_secret"], true);
        assert_eq!(saved.json["scopes"], json!(["openid", "profile", "email"]));
        assert!(!saved.json.to_string().contains("very-secret-value"));
        let read = call(state, Method::GET, "/api/admin/oidc", Some(&browser), None).await;
        assert!(read.json.get("client_secret").is_none());
        assert_eq!(read.json["group_policies"]["staff"], "policy_default");
        let settings = oidc::load_settings(state).await.expect("load");
        let stored = oidc::client_secret(state, &settings).await.expect("secret");
        assert_eq!(
            stored.map(|s| s.expose_secret().to_owned()).as_deref(),
            Some("very-secret-value")
        );

        let kept = call(
            state,
            Method::PUT,
            "/api/admin/oidc",
            Some(&browser),
            Some(body(&server.uri(), "loopback")),
        )
        .await;
        assert_eq!(
            kept.json["has_client_secret"], true,
            "omitted secret is kept"
        );
        let status = call(state, Method::GET, "/auth/status", None, None).await;
        assert_eq!(status.json["oidc_enabled"], true);
        assert_eq!(status.json["oidc_display_name"], "Company SSO");

        let tested = call(
            state,
            Method::POST,
            "/api/admin/oidc/test",
            Some(&browser),
            None,
        )
        .await;
        assert_eq!(tested.status, 200);
        assert_eq!(tested.json["ok"], true, "{:?}", tested.json);
        assert_eq!(tested.json["issuer"], server.uri());

        let mut clear = body(&server.uri(), "loopback");
        clear["client_secret"] = json!("");
        let cleared = call(
            state,
            Method::PUT,
            "/api/admin/oidc",
            Some(&browser),
            Some(clear),
        )
        .await;
        assert_eq!(cleared.json["has_client_secret"], false);
    }

    #[tokio::test]
    async fn changing_the_issuer_needs_a_client_secret_decision() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let admin = testing::user(state, "root", UserRole::Admin).await;
        let browser = &sign_in(state, &admin).await;
        let put = move |body: Value| {
            call(
                state,
                Method::PUT,
                "/api/admin/oidc",
                Some(browser),
                Some(body),
            )
        };
        let mut first = body("http://127.0.0.1:9", "loopback");
        first["client_secret"] = json!("old-secret");
        assert_eq!(put(first).await.status, 200);
        let same = put(body("http://127.0.0.1:9/", "loopback")).await;
        assert_eq!(same.status, 200, "a trailing slash is the same issuer");
        let moved = put(body("http://127.0.0.1:10", "loopback")).await;
        assert_eq!(moved.status, 400, "{:?}", moved.json);
        let settings = oidc::load_settings(state).await.expect("load");
        assert_eq!(settings.issuer_url, "http://127.0.0.1:9/");
        let mut cleared = body("http://127.0.0.1:10", "loopback");
        cleared["client_secret"] = json!("");
        let cleared = put(cleared).await;
        assert_eq!(cleared.status, 200, "{:?}", cleared.json);
        assert_eq!(cleared.json["has_client_secret"], false);
    }

    #[tokio::test]
    async fn a_rejected_update_keeps_the_stored_secret() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let admin = testing::user(state, "root", UserRole::Admin).await;
        let browser = &sign_in(state, &admin).await;
        let put = move |body: Value| {
            call(
                state,
                Method::PUT,
                "/api/admin/oidc",
                Some(browser),
                Some(body),
            )
        };
        let stored = || async {
            let settings = oidc::load_settings(state).await.expect("load");
            let secret = oidc::client_secret(state, &settings).await.expect("secret");
            let secret = secret.map(|s| s.expose_secret().to_owned());
            (settings.issuer_url, settings.client_secret_id, secret)
        };
        let mut first = body("http://127.0.0.1:9", "loopback");
        first["client_secret"] = json!("old-secret");
        assert_eq!(put(first).await.status, 200);
        let (_, old_id, _) = stored().await;
        let old_id = old_id.expect("secret id");

        let mut invalid = body("http://127.0.0.1:10", "loopback");
        invalid["client_secret"] = json!("new-secret");
        invalid["groups_claim"] = json!("");
        let reply = put(invalid).await;
        assert_eq!(reply.status, 400, "{:?}", reply.json);
        let (issuer, id, secret) = stored().await;
        assert_eq!(issuer, "http://127.0.0.1:9");
        assert_eq!(id.as_ref(), Some(&old_id));
        assert_eq!(secret.as_deref(), Some("old-secret"));

        let mut moved = body("http://127.0.0.1:10", "loopback");
        moved["client_secret"] = json!("new-secret");
        assert_eq!(put(moved).await.status, 200);
        let (issuer, id, secret) = stored().await;
        assert_eq!(issuer, "http://127.0.0.1:10");
        assert!(
            id.is_some_and(|id| id != old_id),
            "a new secret gets a new ID"
        );
        assert_eq!(secret.as_deref(), Some("new-secret"));
        let removed = state.secrets.get(&old_id).await;
        assert!(matches!(removed, Err(AppError::NotFound(_))), "{removed:?}");
    }

    #[tokio::test]
    async fn issuer_and_policies_are_validated() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let admin = testing::user(state, "root", UserRole::Admin).await;
        let browser = sign_in(state, &admin).await;
        let cases = [
            body("http://idp.example.org", "public"),
            body("https://127.0.0.1:9", "public"),
            body("http://169.254.169.254", "private"),
            body("not a url", "loopback"),
        ];
        for case in cases {
            let reply = call(
                state,
                Method::PUT,
                "/api/admin/oidc",
                Some(&browser),
                Some(case.clone()),
            )
            .await;
            assert!(reply.status.is_client_error(), "{case} -> {:?}", reply.json);
        }
        let mut unknown = body("http://127.0.0.1:9", "loopback");
        unknown["group_policies"] = json!({ "staff": "p-missing" });
        let reply = call(
            state,
            Method::PUT,
            "/api/admin/oidc",
            Some(&browser),
            Some(unknown),
        )
        .await;
        assert_eq!(reply.status, 400);
        let read = call(state, Method::GET, "/api/admin/oidc", Some(&browser), None).await;
        assert_eq!(
            read.json["enabled"], false,
            "rejected updates change nothing"
        );
    }
}
