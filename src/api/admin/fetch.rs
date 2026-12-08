//! `/api/admin/fetch` (built-in public web fetch).

use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;

use super::mcp::{json_body, record};
use crate::api::dto::mcp::{FetchConfigDto, FetchTestRequest, FetchTestResponse};
use crate::api::{ApiError, RequestContext, RequireAdmin};
use crate::mcp::fetch::{self, FetchConfig};
use crate::mcp::hub::{HubDeps, ensure_fetch_server};
use crate::state::{AppState, AuditOutcome};

/// Characters of page text the test endpoint returns.
const EXCERPT_CHARS: usize = 500;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/admin/fetch", get(get_fetch).put(put_fetch))
        .route("/api/admin/fetch/test", post(test_fetch))
}

async fn get_fetch(
    State(state): State<AppState>,
    RequireAdmin(_): RequireAdmin,
) -> Result<Json<FetchConfigDto>, ApiError> {
    let config = FetchConfig::load(&HubDeps::from_state(&state).settings()).await?;
    Ok(Json(FetchConfigDto::from(&config)))
}

/// Validates the settings, updates the built-in server first (a slug taken
/// by another server fails before anything is saved), then saves them.
async fn put_fetch(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    payload: Result<Json<FetchConfigDto>, JsonRejection>,
) -> Result<Json<FetchConfigDto>, ApiError> {
    let config = FetchConfig::from(json_body(payload)?).validated()?;
    let deps = HubDeps::from_state(&state);
    ensure_fetch_server(&deps, &config).await?;
    config.save(&deps.settings()).await?;
    let details = json!({
        "enabled": config.enabled,
        "auto_run": config.auto_run,
        "allow_http": config.allow_http,
        "blocked_cidrs": config.blocked_cidrs.len(),
        "allowed_domains": config.allowed_domains.len(),
        "blocked_domains": config.blocked_domains.len(),
        "max_redirects": config.max_redirects,
    });
    record(
        &state,
        &admin,
        &ctx,
        "fetch.config.update",
        AuditOutcome::Success,
        None,
        details,
    )
    .await;
    Ok(Json(FetchConfigDto::from(&config)))
}

/// Fetches one URL with the saved settings, also while the tool is disabled.
async fn test_fetch(
    State(state): State<AppState>,
    RequireAdmin(_): RequireAdmin,
    payload: Result<Json<FetchTestRequest>, JsonRejection>,
) -> Result<Json<FetchTestResponse>, ApiError> {
    let body = json_body(payload)?;
    let config = FetchConfig::load(&HubDeps::from_state(&state).settings()).await?;
    let response = match fetch::fetch(&state.http, &config, &body.url, Some(EXCERPT_CHARS)).await {
        Ok(page) => {
            let ok = (200..300).contains(&page.status);
            FetchTestResponse {
                ok,
                status: Some(page.status),
                error: (!ok).then(|| format!("the server answered HTTP {}", page.status)),
                title: page.title,
                bytes_read: page.bytes_read,
                excerpt: Some(page.content),
            }
        }
        Err(err) => FetchTestResponse {
            ok: false,
            status: None,
            title: None,
            bytes_read: 0,
            excerpt: None,
            error: Some(err.public_message()),
        },
    };
    Ok(Json(response))
}

#[cfg(test)]
mod tests {
    use axum::http::{Method, StatusCode};
    use serde_json::{Value, json};

    use super::routes;
    use crate::api::admin::mcp::tests::{admin_app, send};
    use crate::auth::principal::UserRole;
    use crate::ids::PolicyId;
    use crate::mcp::fetch::{CONFIG_KEY, FetchConfig};
    use crate::mcp::hub::testing::{harness, session};
    use crate::state::{AuditQuery, ToolHub};

    fn settings() -> Value {
        json!({
            "enabled": true, "auto_run": true, "allow_http": false,
            "blocked_cidrs": ["8.8.8.0/24", "1.1.1.1", "2606:4700::/32"],
            "allowed_domains": [], "blocked_domains": [".Example.COM."],
            "max_response_bytes": 65536, "max_output_chars": 4000,
            "timeout_ms": 5000, "max_redirects": 2
        })
    }

    #[tokio::test]
    async fn settings_roundtrip_and_register_the_tool() {
        let h = harness().await;
        assert!(
            h.repo()
                .find_by_config_key(CONFIG_KEY)
                .await
                .expect("query")
                .is_none(),
            "registered only once configured"
        );
        // Also inserts the `user-1` account the session principals use.
        let app = admin_app(&h, routes()).await;
        let (status, initial) = send(&app, Method::GET, "/api/admin/fetch", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(initial["enabled"], false);
        assert_eq!(initial["max_response_bytes"], 262_144);
        assert_eq!(initial["max_redirects"], 0);

        let (status, saved) = send(&app, Method::PUT, "/api/admin/fetch", Some(settings())).await;
        assert_eq!(status, StatusCode::OK, "{saved}");
        assert_eq!(
            saved["blocked_cidrs"],
            json!(["8.8.8.0/24", "1.1.1.1/32", "2606:4700::/32"])
        );
        assert_eq!(saved["blocked_domains"], json!([".example.com"]));
        let (_, read) = send(&app, Method::GET, "/api/admin/fetch", None).await;
        assert_eq!(read, saved);

        let server = h
            .repo()
            .find_by_config_key(CONFIG_KEY)
            .await
            .expect("query")
            .expect("builtin");
        assert_eq!(server.slug, "web");
        assert!(server.enabled);
        let user = session(UserRole::User);
        assert!(
            h.hub.list_tools(&user).await.expect("list").is_empty(),
            "no access grant yet"
        );
        let policy = PolicyId::from(crate::ids::DEFAULT_POLICY_ID);
        h.repo()
            .replace_grants(&server.id, &[(policy, vec!["*".into()])])
            .await
            .expect("grant");
        let tools = h.hub.list_tools(&user).await.expect("list");
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].qualified_name, "web__fetch_url");
        assert!(tools[0].auto_run);

        let mut off = settings();
        off["auto_run"] = json!(false);
        let (status, _) = send(&app, Method::PUT, "/api/admin/fetch", Some(off)).await;
        assert_eq!(status, StatusCode::OK);
        let tools = h.hub.list_tools(&user).await.expect("list");
        assert!(!tools[0].auto_run, "auto_run follows the settings");

        let audit = h
            .state
            .audit
            .list(AuditQuery {
                limit: 10,
                action_prefix: Some("fetch.config.update".into()),
                ..AuditQuery::default()
            })
            .await
            .expect("audit");
        assert_eq!(audit.items.len(), 2);
    }

    #[tokio::test]
    async fn invalid_settings_are_rejected() {
        let h = harness().await;
        let app = admin_app(&h, routes()).await;
        let cases = [
            ("blocked_cidrs", json!(["10.0.0.0/33"])),
            ("blocked_cidrs", json!(["not-an-ip"])),
            ("allowed_domains", json!(["exa mple.com"])),
            ("blocked_domains", json!(["1.2.3.4"])),
            ("max_response_bytes", json!(100)),
            ("max_output_chars", json!(200_000)),
            ("timeout_ms", json!(10)),
            ("max_redirects", json!(6)),
        ];
        for (field, value) in cases {
            let mut body = settings();
            body[field] = value.clone();
            let (status, reply) = send(&app, Method::PUT, "/api/admin/fetch", Some(body)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{field}={value}: {reply}");
        }
        let (status, _) = send(
            &app,
            Method::PUT,
            "/api/admin/fetch",
            Some(json!({ "unknown": true })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let stored = FetchConfig::stored(&h.deps().settings())
            .await
            .expect("load");
        assert_eq!(stored, None, "nothing was saved");
    }

    #[tokio::test]
    async fn test_endpoint_refuses_blocked_targets() {
        let h = harness().await;
        let app = admin_app(&h, routes()).await;
        let (status, _) = send(&app, Method::PUT, "/api/admin/fetch", Some(settings())).await;
        assert_eq!(status, StatusCode::OK);
        for url in [
            "https://8.8.8.8/",
            "https://[::ffff:8.8.8.8]/",
            "https://127.0.0.1/",
            "https://169.254.169.254/latest",
            "http://example.org/",
            "https://www.example.com/",
            "https://user:pw@example.org/",
        ] {
            let (status, reply) = send(
                &app,
                Method::POST,
                "/api/admin/fetch/test",
                Some(json!({ "url": url })),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{url}");
            assert_eq!(reply["ok"], false, "{url}: {reply}");
            assert_eq!(reply["status"], Value::Null);
            assert!(reply["error"].is_string(), "{url}: {reply}");
        }
    }
}
