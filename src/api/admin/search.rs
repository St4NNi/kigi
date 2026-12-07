//! `/api/admin/search` (SearXNG, Brave, Tavily).
//! Owned by the MCP hub, gateway and web search workstream.

use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::routing::{get, post};
use axum::{Json, Router};
use secrecy::SecretString;
use serde_json::json;

use super::mcp::{checked_url, json_body, record};
use crate::api::dto::mcp::{
    SearchSettingsDto, SearchTestRequest, SearchTestResponse, UpdateSearchRequest,
};
use crate::api::{ApiError, RequestContext, RequireAdmin};
use crate::error::AppError;
use crate::mcp::hub::{HubDeps, ensure_search_server};
use crate::mcp::search::{self, SearchConfig};
use crate::state::{AppState, AuditOutcome, SecretPurpose};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/admin/search", get(get_search).put(put_search))
        .route("/api/admin/search/test", post(test_search))
}

async fn get_search(
    State(state): State<AppState>,
    RequireAdmin(_): RequireAdmin,
) -> Result<Json<SearchSettingsDto>, ApiError> {
    let config = SearchConfig::load(&HubDeps::from_state(&state).settings()).await?;
    Ok(Json(SearchSettingsDto::from(&config)))
}

async fn put_search(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    payload: Result<Json<UpdateSearchRequest>, JsonRejection>,
) -> Result<Json<SearchSettingsDto>, ApiError> {
    let body = json_body(payload)?;
    let max = u32::try_from(search::MAX_RESULTS).unwrap_or(u32::MAX);
    if !(1..=max).contains(&body.max_results) {
        return Err(AppError::bad_request(format!("max_results must be 1 to {max}")).into());
    }
    if body.timeout_ms == 0 {
        return Err(AppError::bad_request("timeout_ms must be positive").into());
    }
    let deps = HubDeps::from_state(&state);
    let settings = deps.settings();
    let current = SearchConfig::load(&settings).await?;
    let mut config = SearchConfig {
        enabled: body.enabled,
        provider: body.provider,
        base_url: body.base_url.trim().to_owned(),
        network_scope: body.network_scope,
        api_key_secret_id: current.api_key_secret_id.clone(),
        max_results: body.max_results,
        timeout_ms: body.timeout_ms,
        auto_run: body.auto_run,
    };
    let base = config.base_url()?;
    checked_url(&state, base.as_str(), config.network_scope).await?;
    let moved = current.provider != config.provider
        || current.base_url().ok().map(|url| url.origin()) != Some(base.origin());
    if moved && current.api_key_secret_id.is_some() && body.api_key.is_none() {
        return Err(AppError::bad_request(
            "the provider or base URL changed; send api_key again, or an empty string to remove it",
        )
        .into());
    }
    let has_key = match body.api_key.as_deref() {
        None => current.api_key_secret_id.is_some(),
        Some(value) => !value.is_empty(),
    };
    if config.enabled && config.provider.needs_api_key() && !has_key {
        return Err(AppError::bad_request("this search provider needs an API key").into());
    }
    // A new key gets a new ID; the stored one stays intact until the saved
    // settings name the new one.
    let mut created = None;
    let old_secret = match body.api_key.as_deref() {
        None => None,
        Some("") => config.api_key_secret_id.take(),
        Some(value) => {
            let id = state
                .secrets
                .put(
                    SecretPurpose::SearchApiKey,
                    SecretString::from(value.to_owned()),
                )
                .await?;
            created = Some(id.clone());
            config.api_key_secret_id.replace(id)
        }
    };
    if let Err(err) = config.save(&settings).await {
        if let Some(id) = &created
            && let Err(cleanup) = state.secrets.delete(id).await
        {
            tracing::warn!(error = %cleanup, "could not delete an unused search API key");
        }
        return Err(err.into());
    }
    if let Some(old) = &old_secret
        && let Err(err) = state.secrets.delete(old).await
    {
        tracing::warn!(error = %err, "could not delete the old search API key");
    }
    ensure_search_server(&deps).await?;
    let details = json!({
        "enabled": config.enabled,
        "provider": config.provider,
        "base_url": config.base_url,
        "network_scope": config.network_scope,
        "api_key_changed": body.api_key.is_some(),
    });
    record(
        &state,
        &admin,
        &ctx,
        "search.update",
        AuditOutcome::Success,
        None,
        details,
    )
    .await;
    Ok(Json(SearchSettingsDto::from(&config)))
}

async fn test_search(
    State(state): State<AppState>,
    RequireAdmin(_): RequireAdmin,
    payload: Result<Json<SearchTestRequest>, JsonRejection>,
) -> Result<Json<SearchTestResponse>, ApiError> {
    let body = json_body(payload)?;
    let query = body
        .query
        .filter(|q| !q.trim().is_empty())
        .unwrap_or_else(|| "Kigi".to_owned());
    let config = SearchConfig::load(&HubDeps::from_state(&state).settings()).await?;
    let max_results = usize::try_from(config.max_results).unwrap_or(search::MAX_RESULTS);
    let response = match search::run(
        &state.http,
        state.secrets.as_ref(),
        &config,
        &query,
        max_results,
    )
    .await
    {
        Ok(results) => SearchTestResponse {
            ok: true,
            results_count: results.len(),
            sample_titles: results.into_iter().take(3).map(|hit| hit.title).collect(),
            error: None,
        },
        Err(err) => SearchTestResponse {
            ok: false,
            results_count: 0,
            sample_titles: Vec::new(),
            error: Some(err.public_message()),
        },
    };
    Ok(Json(response))
}

#[cfg(test)]
mod tests {
    use axum::http::{Method, StatusCode};
    use serde_json::{Value, json};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::routes;
    use crate::api::admin::mcp::tests::{admin_app, send};
    use crate::mcp::hub::testing::harness;
    use crate::mcp::search::{self, SearchConfig};

    fn settings(base_url: &str, provider: &str, scope: &str) -> Value {
        json!({
            "enabled": true, "provider": provider, "base_url": base_url,
            "network_scope": scope, "max_results": 3, "timeout_ms": 5000, "auto_run": true
        })
    }

    #[tokio::test]
    async fn settings_roundtrip_without_leaking_the_key() {
        let h = harness().await;
        let app = admin_app(&h, routes()).await;
        let (status, initial) = send(&app, Method::GET, "/api/admin/search", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(initial["enabled"], false);
        assert_eq!(initial["has_api_key"], false);

        let mut body = settings("http://127.0.0.1:9", "brave", "loopback");
        let (status, _) = send(&app, Method::PUT, "/api/admin/search", Some(body.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "brave needs a key");
        body["api_key"] = json!("brave-secret");
        let (status, saved) =
            send(&app, Method::PUT, "/api/admin/search", Some(body.clone())).await;
        assert_eq!(status, StatusCode::OK, "{saved}");
        assert_eq!(saved["has_api_key"], true);
        assert!(!saved.to_string().contains("brave-secret"));
        let (_, read) = send(&app, Method::GET, "/api/admin/search", None).await;
        assert_eq!(read, saved);

        let server = h
            .repo()
            .find_by_config_key(search::SERVER_SLUG)
            .await
            .expect("query")
            .expect("builtin");
        assert!(server.enabled, "the built-in server follows the settings");

        body["api_key"] = json!("");
        body["enabled"] = json!(false);
        let (status, cleared) = send(&app, Method::PUT, "/api/admin/search", Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{cleared}");
        assert_eq!(cleared["has_api_key"], false);
    }

    #[tokio::test]
    async fn a_stored_key_does_not_follow_a_new_destination() {
        let h = harness().await;
        let app = admin_app(&h, routes()).await;
        let mut body = settings("http://127.0.0.1:9", "brave", "loopback");
        body["api_key"] = json!("brave-secret");
        let (status, _) = send(&app, Method::PUT, "/api/admin/search", Some(body.clone())).await;
        assert_eq!(status, StatusCode::OK);
        body["api_key"] = Value::Null;

        let mut moved = body.clone();
        moved["base_url"] = json!("http://127.0.0.1:10/api");
        let (status, reply) =
            send(&app, Method::PUT, "/api/admin/search", Some(moved.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{reply}");
        assert!(reply.to_string().contains("api_key"), "{reply}");
        let mut other = body.clone();
        other["provider"] = json!("tavily");
        let (status, reply) = send(&app, Method::PUT, "/api/admin/search", Some(other)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{reply}");

        let mut same = body.clone();
        same["base_url"] = json!("http://127.0.0.1:9/prefix");
        same["max_results"] = json!(4);
        let (status, reply) = send(&app, Method::PUT, "/api/admin/search", Some(same)).await;
        assert_eq!(status, StatusCode::OK, "same origin keeps the key: {reply}");
        assert_eq!(reply["has_api_key"], true);
        moved["api_key"] = json!("new-secret");
        let (status, reply) = send(&app, Method::PUT, "/api/admin/search", Some(moved)).await;
        assert_eq!(status, StatusCode::OK, "a new key may move: {reply}");
    }

    #[tokio::test]
    async fn failed_updates_keep_the_stored_key() {
        let h = harness().await;
        let app = admin_app(&h, routes()).await;
        let mut body = settings("http://127.0.0.1:9", "brave", "loopback");
        body["api_key"] = json!("first-key");
        let (status, _) = send(&app, Method::PUT, "/api/admin/search", Some(body.clone())).await;
        assert_eq!(status, StatusCode::OK);
        let settings_repo = h.deps().settings();
        let stored = SearchConfig::load(&settings_repo).await.expect("load");
        let old = stored.api_key_secret_id.clone().expect("key");
        let count = || async {
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM secrets")
                .fetch_one(&h.state.db.read)
                .await
                .expect("count")
        };
        let before = count().await;
        sqlx::query(
            "CREATE TRIGGER refuse_search BEFORE UPDATE ON settings \
             WHEN OLD.key = 'search.config' BEGIN SELECT RAISE(ABORT, 'refused'); END",
        )
        .execute(&h.state.db.write)
        .await
        .expect("trigger");
        for base_url in ["http://127.0.0.1:9", "http://127.0.0.1:10"] {
            body["api_key"] = json!("second-key");
            body["base_url"] = json!(base_url);
            let (status, reply) =
                send(&app, Method::PUT, "/api/admin/search", Some(body.clone())).await;
            assert!(status.is_server_error(), "{status}: {reply}");
            let current = SearchConfig::load(&settings_repo).await.expect("load");
            assert_eq!(current, stored);
            let value = h.state.secrets.get(&old).await.expect("old key");
            assert_eq!(secrecy::ExposeSecret::expose_secret(&value), "first-key");
            assert_eq!(count().await, before, "the new key was removed");
        }
    }

    #[tokio::test]
    async fn base_urls_are_checked_against_the_scope() {
        let h = harness().await;
        let app = admin_app(&h, routes()).await;
        for (url, scope) in [
            ("http://169.254.169.254", "public"),
            ("http://192.168.1.10:8888", "loopback"),
            ("http://127.0.0.1:8080", "loopback"),
        ] {
            let body = settings(url, "searxng", scope);
            let (status, response) = send(&app, Method::PUT, "/api/admin/search", Some(body)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{url}: {response}");
        }
    }

    #[tokio::test]
    async fn test_endpoint_runs_a_search() {
        let h = harness().await;
        let searx = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/search"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [
                    { "title": "One", "url": "https://one.example/" },
                    { "title": "Two", "url": "https://two.example/" }
                ]
            })))
            .mount(&searx)
            .await;
        let app = admin_app(&h, routes()).await;
        let body = settings(&searx.uri(), "searxng", "loopback");
        let (status, _) = send(&app, Method::PUT, "/api/admin/search", Some(body)).await;
        assert_eq!(status, StatusCode::OK);
        let (status, result) = send(
            &app,
            Method::POST,
            "/api/admin/search/test",
            Some(json!({ "query": "kigi" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(result["ok"], true, "{result}");
        assert_eq!(result["results_count"], 2);
        assert_eq!(result["sample_titles"], json!(["One", "Two"]));
        searx.reset().await;
        let (_, failed) = send(
            &app,
            Method::POST,
            "/api/admin/search/test",
            Some(json!({})),
        )
        .await;
        assert_eq!(failed["ok"], false);
        assert!(failed["error"].is_string());
    }
}
