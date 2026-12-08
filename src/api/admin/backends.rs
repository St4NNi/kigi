//! `/api/admin/backends` including test, discover and probe-local.
//!
//! Live router state (loaded models, discovery cache) comes from an
//! `Extension<Arc<RouterCatalog>>` layer; without it the handlers fall back
//! to the database and the plain provider factory.

use std::sync::Arc;
use std::time::Instant;

use axum::extract::{Path, State};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::routing::{get, patch, post};
use axum::{Extension, Json, Router};
use secrecy::SecretString;
use serde_json::{Value, json};
use url::Url;

use crate::api::dto::routing::{
    BackendDto, BackendListResponse, BackendRequest, BackendResponse, BackendTestResponse,
    DiscoverResponse, ProbeLocalResponse,
};
use crate::api::{ApiError, RequestContext, RequireAdmin};
use crate::auth::principal::Principal;
use crate::db::backends::{self, BackendRecord, default_priority};
use crate::error::AppError;
use crate::ids::BackendId;
use crate::llm::{LoadedModelInfo, ProviderError};
use crate::net::HttpClientOptions;
use crate::providers::{LlmProvider, presets};
use crate::router::catalog::{BackendThroughput, RouterCatalog, reveal_snapshot};
use crate::router::discovery::{discover_backend, probe_local_candidates};
use crate::state::{AppState, AuditActor, AuditEvent, AuditOutcome};

type LiveRouter = Option<Extension<Arc<RouterCatalog>>>;

/// Headers that carry credentials belong in the encrypted `api_key`.
const CREDENTIAL_HEADERS: [&str; 6] = [
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
    "cookie",
];

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/admin/backends", get(list).post(create))
        .route("/api/admin/backends/probe-local", post(probe_local))
        .route("/api/admin/backends/{id}", patch(update).delete(remove))
        .route("/api/admin/backends/{id}/test", post(test_backend))
        .route("/api/admin/backends/{id}/discover", post(discover))
}

/// Appends a successful admin action to the audit log.
pub(super) async fn record_audit(
    state: &AppState,
    admin: &Principal,
    ctx: &RequestContext,
    action: &str,
    target: (&str, &str),
    details: Value,
) -> Result<(), AppError> {
    let mut event = AuditEvent::new(
        AuditActor::user(admin.user_id.clone()),
        action,
        AuditOutcome::Success,
    )
    .target(target.0, target.1)
    .details(details)
    .request_id(ctx.request_id.clone());
    if let Some(ip) = ctx.client_ip {
        event = event.ip(ip.to_string());
    }
    state.audit.record(event).await?;
    Ok(())
}

fn bad(message: impl Into<String>) -> AppError {
    AppError::bad_request(message)
}

fn loaded(router: &LiveRouter, id: &BackendId) -> Vec<LoadedModelInfo> {
    router
        .as_ref()
        .map(|Extension(router)| router.loaded_models_for_backend(id))
        .unwrap_or_default()
}

fn throughput(router: &LiveRouter, id: &BackendId) -> BackendThroughput {
    router
        .as_ref()
        .map(|Extension(router)| router.throughput(id))
        .unwrap_or_default()
}

async fn provider_for(
    state: &AppState,
    router: &LiveRouter,
    record: &BackendRecord,
) -> Result<Arc<dyn LlmProvider>, AppError> {
    match router {
        Some(Extension(router)) => router.build_provider(record).await,
        None => {
            let snapshot = reveal_snapshot(record, state.secrets.as_ref()).await?;
            state.providers.build(snapshot).map_err(AppError::Upstream)
        }
    }
}

fn positive(value: i64, field: &str) -> Result<u64, AppError> {
    u64::try_from(value)
        .ok()
        .filter(|&v| v > 0)
        .ok_or_else(|| bad(format!("{field} must be positive")))
}

/// Copies the fields present in `req` onto `record`.
fn apply(record: &mut BackendRecord, req: &BackendRequest) -> Result<(), AppError> {
    if let Some(name) = &req.name {
        record.name = name.trim().to_owned();
    }
    if let Some(kind) = req.kind {
        record.kind = kind;
    }
    if let Some(preset) = &req.preset {
        record.preset.clone_from(preset);
    }
    if let Some(base_url) = &req.base_url {
        record.base_url = base_url.trim().to_owned();
    }
    if let Some(scope) = req.network_scope {
        record.network_scope = scope;
    }
    if let Some(headers) = &req.headers {
        record.headers.clone_from(headers);
    }
    if let Some(params) = &req.extra_params {
        record.extra_params.clone_from(params);
    }
    if let Some(version) = &req.api_version {
        record.api_version.clone_from(version);
    }
    if let Some(weight) = req.weight {
        record.weight =
            u32::try_from(weight).map_err(|_| bad("weight must be between 0 and 4294967295"))?;
    }
    if let Some(max) = req.max_concurrency {
        record.max_concurrency = max
            .map(|n| {
                u32::try_from(n)
                    .ok()
                    .filter(|&n| n > 0)
                    .ok_or_else(|| bad("max_concurrency must be positive"))
            })
            .transpose()?;
    }
    for (value, field, slot) in [
        (
            req.connect_timeout_ms,
            "connect_timeout_ms",
            &mut record.connect_timeout_ms,
        ),
        (
            req.first_byte_timeout_ms,
            "first_byte_timeout_ms",
            &mut record.first_byte_timeout_ms,
        ),
        (
            req.idle_timeout_ms,
            "idle_timeout_ms",
            &mut record.idle_timeout_ms,
        ),
        (
            req.total_timeout_ms,
            "total_timeout_ms",
            &mut record.total_timeout_ms,
        ),
    ] {
        if let Some(value) = value {
            *slot = positive(value, field)?;
        }
    }
    record.enabled = req.enabled.unwrap_or(record.enabled);
    record.is_local = req.is_local.unwrap_or(record.is_local);
    record.priority = req.priority.unwrap_or(record.priority);
    record.discovery_enabled = req.discovery_enabled.unwrap_or(record.discovery_enabled);
    Ok(())
}

/// Static checks; returns the parsed base URL.
fn validate(record: &BackendRecord) -> Result<Url, AppError> {
    let name = &record.name;
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
        return Err(bad("name must be 1 to 64 printable characters"));
    }
    if let Some(id) = &record.preset {
        let preset = presets::find(id).ok_or_else(|| bad(format!("unknown preset {id:?}")))?;
        if preset.kind != record.kind {
            return Err(bad("preset does not match kind"));
        }
    }
    let url = Url::parse(&record.base_url).map_err(|e| bad(format!("base_url: {e}")))?;
    if !matches!(url.scheme(), "http" | "https") || url.query().is_some() {
        return Err(bad("base_url must be an http(s) URL without a query"));
    }
    for (name, value) in &record.headers {
        if CREDENTIAL_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
            return Err(bad(format!(
                "header {name} carries credentials; use api_key"
            )));
        }
        HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| bad(format!("invalid header name {name:?}")))?;
        HeaderValue::from_str(value)
            .map_err(|_| bad(format!("invalid value for header {name}")))?;
    }
    let param_ok = |p: &String| {
        (1..=64).contains(&p.len())
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
    };
    if !record.extra_params.iter().all(param_ok) {
        return Err(bad("extra_params must be plain field names"));
    }
    if record
        .api_version
        .as_ref()
        .is_some_and(|v| v.is_empty() || v.len() > 64)
    {
        return Err(bad("api_version must be 1 to 64 characters"));
    }
    Ok(url)
}

/// Resolves the URL and rejects it unless every address fits the scope.
async fn check_url(state: &AppState, record: &BackendRecord, url: &Url) -> Result<(), AppError> {
    let client = state
        .http
        .build(&HttpClientOptions::new(record.network_scope))?;
    client
        .check(url)
        .await
        .map_err(|err| bad(format!("base_url: {err}")))
}

async fn list(
    State(state): State<AppState>,
    RequireAdmin(_): RequireAdmin,
    router: LiveRouter,
) -> Result<Json<BackendListResponse>, ApiError> {
    let backends = backends::list(&state.db)
        .await?
        .into_iter()
        .map(|record| {
            let loaded = loaded(&router, &record.id);
            let throughput = throughput(&router, &record.id);
            BackendDto::new(record, loaded, throughput)
        })
        .collect();
    Ok(Json(BackendListResponse { backends }))
}

async fn create(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    Json(req): Json<BackendRequest>,
) -> Result<(StatusCode, Json<BackendResponse>), ApiError> {
    let preset = match req.preset.clone().flatten() {
        Some(id) => Some(presets::find(&id).ok_or_else(|| bad(format!("unknown preset {id:?}")))?),
        None => None,
    };
    let kind = req
        .kind
        .or(preset.map(|p| p.kind))
        .ok_or_else(|| bad("kind is required"))?;
    let base_url = req
        .base_url
        .clone()
        .or_else(|| preset.map(|p| p.default_base_url.to_owned()))
        .ok_or_else(|| bad("base_url is required"))?;
    let scope = req
        .network_scope
        .or(preset.map(|p| p.network_scope))
        .unwrap_or_default();
    let name = req.name.clone().ok_or_else(|| bad("name is required"))?;
    let mut record = BackendRecord::new(name, kind, base_url, scope, state.clock.now_unix());
    apply(&mut record, &req)?;
    if req.priority.is_none() {
        record.priority = default_priority(record.is_local);
    }
    if req.discovery_enabled.is_none() {
        record.discovery_enabled = record.is_local;
    }
    let url = validate(&record)?;
    check_url(&state, &record, &url).await?;
    let api_key = req
        .api_key
        .filter(|key| !key.is_empty())
        .map(SecretString::from);
    backends::insert_with_key(&state.db, state.secrets.as_ref(), &mut record, api_key).await?;
    let details = json!({
        "name": record.name,
        "kind": record.kind,
        "base_url": record.base_url,
        "network_scope": record.network_scope,
    });
    let target = ("backend", record.id.as_str());
    record_audit(&state, &admin, &ctx, "backend.create", target, details).await?;
    state.catalog.reload().await?;
    let backend = BackendDto::new(record, Vec::new(), BackendThroughput::default());
    Ok((StatusCode::CREATED, Json(BackendResponse { backend })))
}

async fn update(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    router: LiveRouter,
    Path(id): Path<BackendId>,
    Json(req): Json<BackendRequest>,
) -> Result<Json<BackendResponse>, ApiError> {
    let mut record = backends::get(&state.db, &id)
        .await?
        .ok_or_else(|| AppError::not_found("backend"))?;
    let before = (record.base_url.clone(), record.network_scope);
    let old_kind = record.kind;
    apply(&mut record, &req)?;
    let url = validate(&record)?;
    // A stored key must not follow the backend to another recipient.
    let moved = record.kind != old_kind
        || !Url::parse(&before.0).is_ok_and(|old| old.origin() == url.origin());
    if moved && record.api_key_secret_id.is_some() && req.api_key.is_none() {
        return Err(bad(
            "changing backend destination or kind requires explicitly providing or clearing api_key",
        )
        .into());
    }
    if before != (record.base_url.clone(), record.network_scope) {
        check_url(&state, &record, &url).await?;
    }
    let api_key = req
        .api_key
        .as_deref()
        .map(|key| (!key.is_empty()).then(|| SecretString::from(key.to_owned())));
    let now = state.clock.now_unix();
    let secrets = state.secrets.as_ref();
    backends::update_with_key(&state.db, secrets, &mut record, api_key, now).await?;
    record.updated_at = now;
    let details = json!({ "name": record.name, "api_key_changed": req.api_key.is_some() });
    record_audit(
        &state,
        &admin,
        &ctx,
        "backend.update",
        ("backend", id.as_str()),
        details,
    )
    .await?;
    state.catalog.reload().await?;
    let backend = BackendDto::new(record, loaded(&router, &id), throughput(&router, &id));
    Ok(Json(BackendResponse { backend }))
}

async fn remove(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    Path(id): Path<BackendId>,
) -> Result<StatusCode, ApiError> {
    backends::delete_with_secret(&state.db, state.secrets.as_ref(), &id).await?;
    record_audit(
        &state,
        &admin,
        &ctx,
        "backend.delete",
        ("backend", id.as_str()),
        json!({}),
    )
    .await?;
    state.catalog.reload().await?;
    Ok(StatusCode::NO_CONTENT)
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn failed(err: &ProviderError, latency_ms: u64) -> Json<BackendTestResponse> {
    Json(BackendTestResponse {
        ok: false,
        latency_ms,
        models_found: 0,
        loaded_models: Vec::new(),
        error: Some(err.public_message()),
    })
}

async fn test_backend(
    State(state): State<AppState>,
    RequireAdmin(_): RequireAdmin,
    router: LiveRouter,
    Path(id): Path<BackendId>,
) -> Result<Json<BackendTestResponse>, ApiError> {
    let record = backends::get(&state.db, &id)
        .await?
        .ok_or_else(|| AppError::not_found("backend"))?;
    let started = Instant::now();
    let provider = match provider_for(&state, &router, &record).await {
        Ok(provider) => provider,
        Err(AppError::Upstream(err)) => return Ok(failed(&err, elapsed_ms(started))),
        Err(other) => return Err(other.into()),
    };
    if let Err(err) = provider.health().await {
        return Ok(failed(&err, elapsed_ms(started)));
    }
    let latency_ms = elapsed_ms(started);
    let models = match provider.list_models().await {
        Ok(models) => models,
        Err(err) => return Ok(failed(&err, latency_ms)),
    };
    Ok(Json(BackendTestResponse {
        ok: true,
        latency_ms,
        models_found: models.len(),
        loaded_models: provider.loaded_models().await.unwrap_or_default(),
        error: None,
    }))
}

async fn discover(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    router: LiveRouter,
    Path(id): Path<BackendId>,
) -> Result<Json<DiscoverResponse>, ApiError> {
    let report = match &router {
        Some(Extension(router)) => router.discover(&id).await?,
        None => {
            let record = backends::get(&state.db, &id)
                .await?
                .ok_or_else(|| AppError::not_found("backend"))?;
            let provider = provider_for(&state, &router, &record).await?;
            discover_backend(&record, provider.as_ref(), &state.db, state.clock.as_ref()).await?
        }
    };
    let response = DiscoverResponse {
        discovered: report.discovered,
        created_models: report.created_models,
        updated_routes: report.updated_routes,
    };
    let details = json!({ "status": report.status, "result": response });
    record_audit(
        &state,
        &admin,
        &ctx,
        "backend.discover",
        ("backend", id.as_str()),
        details,
    )
    .await?;
    state.catalog.reload().await?;
    Ok(Json(response))
}

async fn probe_local(
    State(state): State<AppState>,
    RequireAdmin(_): RequireAdmin,
) -> Result<Json<ProbeLocalResponse>, ApiError> {
    let candidates = probe_local_candidates(&state.http, &state.db).await?;
    Ok(Json(ProbeLocalResponse { candidates }))
}

/// Sends one request to `app` as `principal` and returns status and JSON.
#[cfg(test)]
pub(crate) async fn send(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
    principal: Arc<Principal>,
) -> (StatusCode, Value) {
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    let mut request = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            body.map(|b| b.to_string()).unwrap_or_default(),
        ))
        .expect("request");
    request.extensions_mut().insert(principal);
    let response = app.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::auth::principal::UserRole;
    use crate::net::NetworkScope;
    use crate::router::catalog::testing::{Harness, principal};

    async fn app(h: &Harness) -> Router {
        routes()
            .with_state(h.app_state().await)
            .layer(Extension(h.router.clone()))
    }

    fn admin() -> Arc<Principal> {
        principal(UserRole::Admin, &["*"])
    }

    async fn count(h: &Harness, sql: &'static str) -> i64 {
        let row: (i64,) = sqlx::query_as(sql)
            .fetch_one(&h.db.read)
            .await
            .expect("count");
        row.0
    }

    #[tokio::test]
    async fn create_rejects_ssrf_targets_and_bad_values() {
        let h = Harness::new().await;
        let app = app(&h).await;
        let cases = [
            json!({"name": "a", "kind": "openai_compat", "base_url": "http://127.0.0.1:8000/v1", "network_scope": "public"}),
            json!({"name": "a", "kind": "openai_compat", "base_url": "http://169.254.169.254/latest", "network_scope": "public"}),
            json!({"name": "a", "kind": "openai_compat", "base_url": "http://169.254.169.254/", "network_scope": "loopback"}),
            json!({"name": "a", "kind": "openai_compat", "base_url": "http://[::ffff:169.254.169.254]/", "network_scope": "private"}),
            json!({"name": "a", "kind": "openai_compat", "base_url": "http://user:pw@127.0.0.1:9/"}),
            json!({"name": "a", "kind": "openai_compat", "base_url": "file:///etc/passwd"}),
            json!({"name": "a", "preset": "ollama", "headers": {"Authorization": "Bearer sk-x"}}),
            json!({"name": "a", "preset": "ollama", "weight": -1}),
            json!({"name": "a", "preset": "ollama", "connect_timeout_ms": 0}),
            json!({"name": "a", "preset": "ollama", "max_concurrency": -2}),
            json!({"name": "", "preset": "ollama"}),
            json!({"name": "a", "preset": "nope"}),
            json!({"name": "a", "preset": "ollama", "kind": "anthropic"}),
        ];
        for body in cases {
            let (status, reply) = send(
                &app,
                "POST",
                "/api/admin/backends",
                Some(body.clone()),
                admin(),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body} -> {reply}");
        }
        assert_eq!(count(&h, "SELECT count(*) FROM backends").await, 0);
        assert_eq!(
            count(
                &h,
                "SELECT count(*) FROM secrets WHERE purpose = 'backend_api_key'"
            )
            .await,
            0
        );
    }

    #[tokio::test]
    async fn crud_never_exposes_api_keys_and_cleans_up_secrets() {
        let h = Harness::new().await;
        let app = app(&h).await;
        let body = json!({"name": "local", "preset": "ollama", "api_key": "sk-secret-1"});
        let (status, reply) = send(&app, "POST", "/api/admin/backends", Some(body), admin()).await;
        assert_eq!(status, StatusCode::CREATED, "{reply}");
        let backend = &reply["backend"];
        assert_eq!(backend["kind"], "ollama");
        assert_eq!(backend["base_url"], "http://127.0.0.1:11434");
        assert_eq!(backend["priority"], 0);
        assert_eq!(backend["has_api_key"], true);
        assert!(!reply.to_string().contains("sk-secret"));
        let id = backend["id"].as_str().expect("id").to_owned();
        assert!(
            h.router
                .snapshot()
                .backends
                .contains_key(&BackendId::from(id.as_str()))
        );

        let (_, listed) = send(&app, "GET", "/api/admin/backends", None, admin()).await;
        assert_eq!(listed["backends"].as_array().map(Vec::len), Some(1));
        assert!(!listed.to_string().contains("sk-secret"));

        let uri = format!("/api/admin/backends/{id}");
        let patch = json!({"weight": 3, "api_key": "", "max_concurrency": 2});
        let (status, reply) = send(&app, "PATCH", &uri, Some(patch), admin()).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        assert_eq!(reply["backend"]["has_api_key"], false);
        assert_eq!(reply["backend"]["weight"], 3);
        assert_eq!(
            count(
                &h,
                "SELECT count(*) FROM secrets WHERE purpose = 'backend_api_key'"
            )
            .await,
            0
        );

        let patch = json!({"api_key": "sk-secret-2", "max_concurrency": null});
        let (_, reply) = send(&app, "PATCH", &uri, Some(patch), admin()).await;
        assert_eq!(reply["backend"]["has_api_key"], true);
        assert_eq!(reply["backend"]["max_concurrency"], Value::Null);
        let patch = json!({"network_scope": "public"});
        let (status, _) = send(&app, "PATCH", &uri, Some(patch), admin()).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "loopback URL in public scope"
        );

        let (status, _) = send(&app, "DELETE", &uri, None, admin()).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(
            count(
                &h,
                "SELECT count(*) FROM secrets WHERE purpose = 'backend_api_key'"
            )
            .await,
            0
        );
        assert!(h.router.snapshot().backends.is_empty());
        let (status, _) = send(&app, "DELETE", &uri, None, admin()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(
            count(
                &h,
                "SELECT count(*) FROM audit_log WHERE action LIKE 'backend.%'"
            )
            .await,
            4
        );
    }

    #[tokio::test]
    async fn moving_a_backend_needs_an_explicit_api_key() {
        let h = Harness::new().await;
        let app = app(&h).await;
        let body = json!({"name": "gpu", "preset": "ollama", "api_key": "sk-secret-1"});
        let (status, reply) = send(&app, "POST", "/api/admin/backends", Some(body), admin()).await;
        assert_eq!(status, StatusCode::CREATED, "{reply}");
        let uri = format!(
            "/api/admin/backends/{}",
            reply["backend"]["id"].as_str().expect("id")
        );
        let patch = |body: Value| send(&app, "PATCH", &uri, Some(body), admin());

        for body in [
            json!({"base_url": "http://127.0.0.1:8000"}),
            json!({"base_url": "https://127.0.0.1:11434", "api_key": null}),
            json!({"kind": "openai_compat", "preset": null}),
        ] {
            let (status, reply) = patch(body.clone()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body} -> {reply}");
            assert!(reply.to_string().contains("api_key"), "{reply}");
        }
        let (_, listed) = send(&app, "GET", "/api/admin/backends", None, admin()).await;
        assert_eq!(listed["backends"][0]["base_url"], "http://127.0.0.1:11434");

        let (status, reply) = patch(json!({"base_url": "http://127.0.0.1:11434/api"})).await;
        assert_eq!(status, StatusCode::OK, "same origin keeps the key: {reply}");
        assert_eq!(reply["backend"]["has_api_key"], true);
        let body = json!({"base_url": "http://127.0.0.1:8000", "api_key": "sk-secret-2"});
        let (status, reply) = patch(body).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        assert_eq!(reply["backend"]["has_api_key"], true);
        let body = json!({"kind": "openai_compat", "preset": null, "api_key": ""});
        let (status, reply) = patch(body).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        assert_eq!(reply["backend"]["has_api_key"], false);
        let (status, reply) = patch(json!({"base_url": "http://127.0.0.1:9000"})).await;
        assert_eq!(status, StatusCode::OK, "nothing to forward: {reply}");
    }

    #[tokio::test]
    async fn failed_key_change_keeps_the_stored_key() {
        use secrecy::ExposeSecret;

        use crate::state::SecretStore;

        let h = Harness::new().await;
        let app = app(&h).await;
        let mut ids = Vec::new();
        for name in ["gpu", "other"] {
            let body = json!({"name": name, "preset": "ollama", "api_key": "sk-secret-1"});
            let (status, reply) =
                send(&app, "POST", "/api/admin/backends", Some(body), admin()).await;
            assert_eq!(status, StatusCode::CREATED, "{reply}");
            ids.push(BackendId::from(
                reply["backend"]["id"].as_str().expect("id"),
            ));
        }
        let secret = async || {
            let record = backends::get(&h.db, &ids[0])
                .await
                .expect("get")
                .expect("row");
            let id = record.api_key_secret_id.expect("secret id");
            let value = h.secrets.get(&id).await.expect("secret");
            (id, value.expose_secret().to_owned())
        };
        let keys = "SELECT count(*) FROM secrets WHERE purpose = 'backend_api_key'";
        let (before, _) = secret().await;
        let uri = format!("/api/admin/backends/{}", ids[0]);

        // The name is taken, so the row update fails after the key was stored.
        let patch = json!({"name": "other", "api_key": "sk-secret-2"});
        let (status, reply) = send(&app, "PATCH", &uri, Some(patch), admin()).await;
        assert_eq!(status, StatusCode::CONFLICT, "{reply}");
        assert_eq!(secret().await, (before.clone(), "sk-secret-1".to_owned()));
        assert_eq!(count(&h, keys).await, 2, "the unused new secret is gone");

        let patch = json!({"api_key": "sk-secret-3"});
        let (status, reply) = send(&app, "PATCH", &uri, Some(patch), admin()).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        let (after, value) = secret().await;
        assert_ne!(after, before, "a new key gets a new secret ID");
        assert_eq!(value, "sk-secret-3");
        assert_eq!(
            h.secrets
                .get(&before)
                .await
                .expect_err("gone")
                .status_code(),
            404
        );
        assert_eq!(count(&h, keys).await, 2);
    }

    #[tokio::test]
    async fn test_and_discover_report_live_backend_state() {
        let h = Harness::new().await;
        let app = app(&h).await;
        let backend = h.backend("gpu", NetworkScope::Loopback).await;
        h.builder
            .behavior("gpu")
            .serve(&["qwen3:8b"], &["qwen3:8b"]);
        h.reload().await;
        let base = format!("/api/admin/backends/{}", backend.id);

        let (status, reply) = send(&app, "POST", &format!("{base}/test"), None, admin()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(reply["ok"], true);
        assert_eq!(reply["models_found"], 1);
        assert_eq!(reply["loaded_models"][0]["id"], "qwen3:8b");

        let (status, reply) = send(&app, "POST", &format!("{base}/discover"), None, admin()).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        assert_eq!(
            reply,
            json!({"discovered": 1, "created_models": 1, "updated_routes": 1})
        );
        assert!(h.router.snapshot().model_by_name("qwen3:8b").is_some());
        let (_, listed) = send(&app, "GET", "/api/admin/backends", None, admin()).await;
        assert_eq!(listed["backends"][0]["loaded_models"][0]["id"], "qwen3:8b");
        assert_eq!(listed["backends"][0]["health_status"], "healthy");

        h.builder.behavior("gpu").down.store(true, Ordering::SeqCst);
        let (_, reply) = send(&app, "POST", &format!("{base}/test"), None, admin()).await;
        assert_eq!(reply["ok"], false);
        assert!(
            reply["error"]
                .as_str()
                .is_some_and(|e| e.contains("refused"))
        );
        let (status, _) = send(
            &app,
            "POST",
            "/api/admin/backends/missing/test",
            None,
            admin(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn list_reports_live_throughput() {
        use crate::state::ModelCatalog;

        let h = Harness::new().await;
        let gpu = h.backend("gpu", NetworkScope::Loopback).await;
        h.backend("idle", NetworkScope::Loopback).await;
        h.reload().await;
        let slot = h.router.runtime(&gpu.id).try_acquire().expect("slot");
        h.router.record_output_tokens(&gpu.id, 30);
        h.router.record_generation_sample(&gpu.id, 20, 500);
        let fields = |listed: &Value, name: &str| {
            let backends = listed["backends"].as_array().expect("backends");
            let backend = backends.iter().find(|b| b["name"] == name).expect(name);
            let keys = ["in_flight", "live_tokens_per_sec", "avg_tokens_per_sec"];
            keys.map(|key| backend[key].clone())
        };

        let (status, listed) =
            send(&app(&h).await, "GET", "/api/admin/backends", None, admin()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(fields(&listed, "gpu"), [json!(1), json!(30.0), json!(40.0)]);
        assert_eq!(fields(&listed, "idle"), [json!(0), json!(0.0), Value::Null]);
        drop(slot);

        let plain = routes().with_state(h.app_state().await);
        let (_, listed) = send(&plain, "GET", "/api/admin/backends", None, admin()).await;
        assert_eq!(fields(&listed, "gpu"), [json!(0), json!(0.0), Value::Null]);
    }

    #[tokio::test]
    async fn non_admins_are_rejected() {
        let h = Harness::new().await;
        let app = app(&h).await;
        let user = principal(UserRole::User, &["*"]);
        let (status, _) = send(&app, "GET", "/api/admin/backends", None, user).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
}
