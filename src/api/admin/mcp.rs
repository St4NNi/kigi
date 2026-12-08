//! `/api/admin/mcp/servers` including sync, approve and access.
//! Owned by the MCP hub, gateway and web search workstream.

use std::collections::HashMap;

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, patch, post, put};
use axum::{Json, Router};
use secrecy::SecretString;
use serde_json::{Value, json};
use url::Url;

use crate::api::dto::mcp::{
    AccessGrantDto, AccessResponse, AccessUpdateRequest, AdminMcpServerDto, AdminMcpToolDto,
    ApproveToolRequest, CreateMcpServerRequest, ServerResponse, ServersResponse, SyncResponse,
    ToolResponse, UpdateMcpServerRequest,
};
use crate::api::{ApiError, RequestContext, RequireAdmin};
use crate::auth::principal::Principal;
use crate::db::mcp::{McpRepo, McpSource, McpTransport, NewServer};
use crate::error::AppError;
use crate::ids::{McpServerId, SecretId};
use crate::mcp::hub::{self, HubDeps};
use crate::mcp::names::validate_slug;
use crate::mcp::upstream::header_map;
use crate::mcp::{fetch, search};
use crate::net::{HttpClientOptions, NetworkScope};
use crate::state::{AppState, AuditActor, AuditEvent, AuditOutcome, SecretPurpose};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/api/admin/mcp/servers",
            get(list_servers).post(create_server),
        )
        .route(
            "/api/admin/mcp/servers/{id}",
            patch(update_server).delete(delete_server),
        )
        .route("/api/admin/mcp/servers/{id}/sync", post(sync_server))
        .route(
            "/api/admin/mcp/servers/{id}/tools/{tool}/approve",
            post(approve_tool),
        )
        .route("/api/admin/mcp/servers/{id}/access", put(put_access))
}

/// A JSON body, with rejections in the portal error format.
pub(super) fn json_body<T>(payload: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    payload
        .map(|Json(value)| value)
        .map_err(|err| ApiError::portal(AppError::bad_request(err.body_text())))
}

/// Appends an admin audit event; failures are logged, not returned.
pub(super) async fn record(
    state: &AppState,
    admin: &Principal,
    ctx: &RequestContext,
    action: &str,
    outcome: AuditOutcome,
    target: Option<&str>,
    details: Value,
) {
    let mut event = AuditEvent::new(AuditActor::user(admin.user_id.clone()), action, outcome)
        .request_id(ctx.request_id.clone())
        .details(details);
    if let Some(id) = target {
        event = event.target("mcp_server", id);
    }
    if let Some(ip) = ctx.client_ip {
        event = event.ip(ip.to_string());
    }
    if let Err(err) = state.audit.record(event).await {
        tracing::error!(error = ?err, action, "recording admin audit event failed");
    }
}

/// Parses `text` and checks it against `scope`, resolving the host. Blocked
/// destinations are a client error here.
pub(super) async fn checked_url(
    state: &AppState,
    text: &str,
    scope: NetworkScope,
) -> Result<Url, AppError> {
    let url =
        Url::parse(text.trim()).map_err(|e| AppError::bad_request(format!("invalid URL: {e}")))?;
    let client = state.http.build(&HttpClientOptions::new(scope))?;
    client
        .check(&url)
        .await
        .map_err(|e| AppError::bad_request(format!("URL not allowed: {e}")))?;
    Ok(url)
}

fn display_name(name: Option<String>, slug: &str) -> Result<String, AppError> {
    let name = name.map(|n| n.trim().to_owned()).unwrap_or_default();
    let name = if name.is_empty() {
        slug.to_owned()
    } else {
        name
    };
    if name.chars().count() > 200 {
        return Err(AppError::bad_request("name is too long"));
    }
    Ok(name)
}

fn positive_timeout(value: i64) -> Result<i64, AppError> {
    if value <= 0 {
        return Err(AppError::bad_request("tool_timeout_ms must be positive"));
    }
    Ok(value)
}

async fn new_secret(state: &AppState, value: &str) -> Result<SecretId, AppError> {
    state
        .secrets
        .put(
            SecretPurpose::McpCredential,
            SecretString::from(value.to_owned()),
        )
        .await
}

async fn drop_secret(state: &AppState, id: &SecretId) {
    if let Err(err) = state.secrets.delete(id).await {
        tracing::warn!(error = %err, "could not delete an unused MCP secret");
    }
}

async fn server_dto(repo: &McpRepo, id: &McpServerId) -> Result<AdminMcpServerDto, AppError> {
    let server = repo.server(id).await?;
    let tools = repo.list_tools(id).await?;
    let grants = repo.list_grants(id).await?;
    Ok(AdminMcpServerDto::new(server, tools, grants))
}

async fn list_servers(
    State(state): State<AppState>,
    RequireAdmin(_): RequireAdmin,
) -> Result<Json<ServersResponse>, ApiError> {
    let repo = HubDeps::from_state(&state).repo();
    let mut tools: HashMap<McpServerId, Vec<_>> = HashMap::new();
    for tool in repo.list_all_tools().await? {
        tools.entry(tool.server_id.clone()).or_default().push(tool);
    }
    let mut grants: HashMap<McpServerId, Vec<_>> = HashMap::new();
    for grant in repo.list_all_grants().await? {
        grants
            .entry(grant.server_id.clone())
            .or_default()
            .push(grant);
    }
    let servers = repo
        .list_servers()
        .await?
        .into_iter()
        .map(|server| {
            let tools = tools.remove(&server.id).unwrap_or_default();
            let grants = grants.remove(&server.id).unwrap_or_default();
            AdminMcpServerDto::new(server, tools, grants)
        })
        .collect();
    Ok(Json(ServersResponse { servers }))
}

async fn create_server(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    payload: Result<Json<CreateMcpServerRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<ServerResponse>), ApiError> {
    let body = json_body(payload)?;
    if body.transport != McpTransport::Http.as_str() {
        return Err(AppError::bad_request(
            "only http MCP servers can be added here; stdio servers are defined in kigi.toml",
        )
        .into());
    }
    validate_slug(&body.slug)?;
    if body.slug == search::SERVER_SLUG || body.slug == fetch::SERVER_SLUG {
        let message = format!("the slug \"{}\" is reserved", body.slug);
        return Err(AppError::conflict(message).into());
    }
    let deps = HubDeps::from_state(&state);
    let name = display_name(body.name, &body.slug)?;
    let scope = body.network_scope.unwrap_or_default();
    let url_text = body
        .url
        .as_deref()
        .ok_or_else(|| AppError::bad_request("url is required"))?;
    let url = checked_url(&state, url_text, scope).await?;
    let headers = body.headers.unwrap_or_default();
    header_map(&headers)?;
    let timeout = positive_timeout(body.tool_timeout_ms.unwrap_or(deps.default_timeout_ms()))?;
    let secret_id = match body.auth_secret.as_deref().filter(|v| !v.is_empty()) {
        Some(value) => Some(new_secret(&state, value).await?),
        None => None,
    };
    let repo = deps.repo();
    let inserted = repo
        .insert_server(NewServer {
            slug: body.slug,
            name,
            transport: McpTransport::Http,
            url: Some(url.to_string()),
            network_scope: scope,
            auth_secret_id: secret_id.clone(),
            headers,
            config_key: None,
            enabled: body.enabled.unwrap_or(false),
            source: McpSource::Admin,
            tool_timeout_ms: timeout,
        })
        .await;
    let server = match inserted {
        Ok(server) => server,
        Err(err) => {
            if let Some(id) = &secret_id {
                drop_secret(&state, id).await;
            }
            return Err(err.into());
        }
    };
    // First sync: a failure is stored on the server and shown in its status.
    if let Err(err) =
        hub::sync_server(&deps, &server, body.auto_approve, Some(&admin.user_id)).await
    {
        tracing::info!(server = %server.slug, error = %err, "first MCP sync failed");
    }
    let details =
        json!({ "slug": server.slug, "url": server.url, "auto_approve": body.auto_approve });
    record(
        &state,
        &admin,
        &ctx,
        "mcp.server.create",
        AuditOutcome::Success,
        Some(server.id.as_str()),
        details,
    )
    .await;
    let server = server_dto(&repo, &server.id).await?;
    Ok((StatusCode::CREATED, Json(ServerResponse { server })))
}

async fn update_server(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    Path(id): Path<McpServerId>,
    payload: Result<Json<UpdateMcpServerRequest>, JsonRejection>,
) -> Result<Json<ServerResponse>, ApiError> {
    let body = json_body(payload)?;
    let repo = HubDeps::from_state(&state).repo();
    let mut server = repo.server(&id).await?;
    let previous_url = server.url.clone();
    let connection_fields = body.name.is_some()
        || body.url.is_some()
        || body.network_scope.is_some()
        || body.auth_secret.is_some()
        || body.headers.is_some();
    match server.source {
        McpSource::Builtin if connection_fields || body.enabled.is_some() => {
            let message = if server.slug == fetch::SERVER_SLUG {
                "the built-in web fetch server is configured under /api/admin/fetch"
            } else {
                "the built-in search server is configured under /api/admin/search"
            };
            return Err(AppError::bad_request(message).into());
        }
        McpSource::Config if connection_fields => {
            return Err(AppError::bad_request(
                "stdio servers are defined in kigi.toml; only enabled and tool_timeout_ms can change",
            )
            .into());
        }
        _ => {}
    }
    let mut fields = Vec::new();
    if let Some(name) = body.name {
        server.name = display_name(Some(name), &server.slug)?;
        fields.push("name");
    }
    if let Some(scope) = body.network_scope {
        server.network_scope = scope;
        fields.push("network_scope");
    }
    if let Some(url) = body.url {
        server.url = Some(url);
        fields.push("url");
    }
    if body.network_scope.is_some() || fields.contains(&"url") {
        let current = server.url.clone().unwrap_or_default();
        server.url = Some(
            checked_url(&state, &current, server.network_scope)
                .await?
                .to_string(),
        );
    }
    if let Some(headers) = body.headers {
        header_map(&headers)?;
        server.headers = headers;
        fields.push("headers");
    }
    if let Some(enabled) = body.enabled {
        server.enabled = enabled;
        fields.push("enabled");
    }
    if let Some(timeout) = body.tool_timeout_ms {
        server.tool_timeout_ms = positive_timeout(timeout)?;
        fields.push("tool_timeout_ms");
    }
    let origin = |url: &Option<String>| {
        url.as_deref()
            .and_then(|text| Url::parse(text).ok())
            .map(|url| url.origin())
    };
    if server.auth_secret_id.is_some()
        && body.auth_secret.is_none()
        && origin(&previous_url) != origin(&server.url)
    {
        return Err(AppError::bad_request(
            "the URL points to a different origin; send auth_secret again, or an empty string to remove it",
        )
        .into());
    }
    // A new secret gets a new ID, so cached sessions with the old one reconnect,
    // and the stored one stays intact until the server row names the new one.
    let mut created = None;
    let old_secret = match body.auth_secret.as_deref() {
        None => None,
        Some("") => server.auth_secret_id.take(),
        Some(value) => {
            let new_id = new_secret(&state, value).await?;
            created = Some(new_id.clone());
            server.auth_secret_id.replace(new_id)
        }
    };
    if body.auth_secret.is_some() {
        fields.push("auth_secret");
    }
    if let Err(err) = repo.update_server(&server).await {
        if let Some(id) = &created {
            drop_secret(&state, id).await;
        }
        return Err(err.into());
    }
    // Any update replaces the session on next use; close it now so a disabled
    // or moved server stops at once.
    state.tools.evict_server(&id).await;
    if let Some(old) = &old_secret {
        drop_secret(&state, old).await;
    }
    record(
        &state,
        &admin,
        &ctx,
        "mcp.server.update",
        AuditOutcome::Success,
        Some(id.as_str()),
        json!({ "fields": fields }),
    )
    .await;
    let server = server_dto(&repo, &id).await?;
    Ok(Json(ServerResponse { server }))
}

async fn delete_server(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    Path(id): Path<McpServerId>,
) -> Result<StatusCode, ApiError> {
    let repo = HubDeps::from_state(&state).repo();
    let server = repo.server(&id).await?;
    if server.source != McpSource::Admin {
        return Err(AppError::forbidden(
            "built-in and config servers cannot be deleted; disable them instead",
        )
        .into());
    }
    repo.delete_server(&id).await?;
    state.tools.evict_server(&id).await;
    if let Some(secret) = &server.auth_secret_id {
        drop_secret(&state, secret).await;
    }
    let details = json!({ "slug": server.slug });
    record(
        &state,
        &admin,
        &ctx,
        "mcp.server.delete",
        AuditOutcome::Success,
        Some(id.as_str()),
        details,
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

async fn sync_server(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    Path(id): Path<McpServerId>,
) -> Result<Json<SyncResponse>, ApiError> {
    let deps = HubDeps::from_state(&state);
    let repo = deps.repo();
    let server = repo.server(&id).await?;
    let result = hub::sync_server(&deps, &server, false, Some(&admin.user_id)).await;
    let (outcome, details) = match &result {
        Ok(report) => (
            AuditOutcome::Success,
            json!({ "discovered": report.discovered, "changed": report.changed, "removed": report.removed }),
        ),
        Err(err) => (AuditOutcome::Failure, json!({ "error": err.code() })),
    };
    record(
        &state,
        &admin,
        &ctx,
        "mcp.server.sync",
        outcome,
        Some(id.as_str()),
        details,
    )
    .await;
    let report = result?;
    Ok(Json(SyncResponse {
        server: server_dto(&repo, &id).await?,
        tools_discovered: report.discovered,
        tools_changed: report.changed,
    }))
}

async fn approve_tool(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    Path((id, tool)): Path<(McpServerId, String)>,
    payload: Result<Json<ApproveToolRequest>, JsonRejection>,
) -> Result<Json<ToolResponse>, ApiError> {
    let body = json_body(payload)?;
    let repo = HubDeps::from_state(&state).repo();
    let server = repo.server(&id).await?;
    let approved = repo
        .approve_tool(
            &id,
            &tool,
            &body.definition_hash,
            Some(&admin.user_id),
            body.enabled,
            body.auto_run,
        )
        .await?;
    let details = json!({
        "tool": approved.name,
        "definition_hash": approved.definition_hash,
        "enabled": approved.enabled,
        "auto_run": approved.auto_run,
    });
    record(
        &state,
        &admin,
        &ctx,
        "mcp.tool.approve",
        AuditOutcome::Success,
        Some(id.as_str()),
        details,
    )
    .await;
    Ok(Json(ToolResponse {
        tool: AdminMcpToolDto::new(&server.slug, approved),
    }))
}

/// Exact names or a single trailing `*`.
fn valid_pattern(pattern: &str) -> bool {
    let body = pattern.strip_suffix('*').unwrap_or(pattern);
    !pattern.is_empty() && !body.contains('*') && !pattern.chars().any(char::is_control)
}

async fn put_access(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    Path(id): Path<McpServerId>,
    payload: Result<Json<AccessUpdateRequest>, JsonRejection>,
) -> Result<Json<AccessResponse>, ApiError> {
    let body = json_body(payload)?;
    let repo = HubDeps::from_state(&state).repo();
    repo.server(&id).await?;
    if let Some(bad) = body
        .grants
        .iter()
        .flat_map(|grant| &grant.allowed_tools)
        .find(|pattern| !valid_pattern(pattern))
    {
        return Err(AppError::bad_request(format!(
            "invalid tool pattern {bad:?}: use exact names or a trailing '*'"
        ))
        .into());
    }
    let grants: Vec<_> = body
        .grants
        .into_iter()
        .map(|grant| (grant.policy_id, grant.allowed_tools))
        .collect();
    let stored = repo.replace_grants(&id, &grants).await?;
    let access: Vec<AccessGrantDto> = stored.into_iter().map(AccessGrantDto::from).collect();
    record(
        &state,
        &admin,
        &ctx,
        "mcp.access.update",
        AuditOutcome::Success,
        Some(id.as_str()),
        json!({ "grants": access }),
    )
    .await;
    Ok(Json(AccessResponse { access }))
}

#[cfg(test)]
pub(crate) mod tests {
    use axum::body::Body;
    use axum::http::{Method, Request};
    use axum::{Extension, Router};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::*;
    use crate::auth::principal::UserRole;
    use crate::db::mcp::NewServer;
    use crate::ids::{PolicyId, RequestId};
    use crate::mcp::hub::testing::{Harness, harness, has_session, session, upstream};
    use crate::state::{ToolHub, ToolInvocation};

    /// The admin routes with an admin session principal already attached.
    pub(crate) async fn admin_app(h: &Harness, router: Router<AppState>) -> Router {
        let admin = session(UserRole::Admin);
        sqlx::query("INSERT INTO users (id, login, role, created_at, updated_at) VALUES (?, ?, 'admin', 0, 0)")
            .bind(&admin.user_id)
            .bind(&admin.login)
            .execute(&h.state.db.write)
            .await
            .expect("admin user");
        router.layer(Extension(admin)).with_state(h.state.clone())
    }

    pub(crate) async fn send(
        app: &Router,
        method: Method,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder().method(method).uri(uri);
        if body.is_some() {
            request = request.header("content-type", "application/json");
        }
        let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
        let response = app
            .clone()
            .oneshot(request.body(body).expect("request"))
            .await
            .expect("response");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    #[tokio::test]
    async fn only_http_servers_with_allowed_urls_can_be_created() {
        let h = harness().await;
        let app = admin_app(&h, routes()).await;
        for transport in ["stdio", "builtin"] {
            let (status, body) = send(
                &app,
                Method::POST,
                "/api/admin/mcp/servers",
                Some(json!({ "slug": "x", "transport": transport, "url": "http://127.0.0.1:9/" })),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{transport}: {body}");
        }
        let (status, _) = send(
            &app,
            Method::POST,
            "/api/admin/mcp/servers",
            Some(json!({ "slug": "x", "transport": "stdio", "command": "/bin/sh" })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "unknown fields are rejected"
        );
        for (url, scope) in [
            ("http://169.254.169.254/mcp", "public"),
            ("http://10.0.0.5/mcp", "loopback"),
            ("http://127.0.0.1:8080/mcp", "loopback"),
            ("file:///etc/passwd", "loopback"),
        ] {
            let (status, body) = send(
                &app,
                Method::POST,
                "/api/admin/mcp/servers",
                Some(
                    json!({ "slug": "x", "transport": "http", "url": url, "network_scope": scope }),
                ),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{url}: {body}");
        }
        let (status, _) = send(
            &app,
            Method::POST,
            "/api/admin/mcp/servers",
            Some(
                json!({ "slug": "x", "transport": "http", "url": "http://127.0.0.1:9/",
                "headers": { "Authorization": "Bearer leak" } }),
            ),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "credentials belong in auth_secret"
        );
        assert_eq!(
            h.repo().list_servers().await.expect("list").len(),
            1,
            "only search"
        );
    }

    #[tokio::test]
    async fn create_sync_approve_grant_and_delete() {
        let h = harness().await;
        let up = upstream().await;
        let app = admin_app(&h, routes()).await;
        let (status, created) = send(
            &app,
            Method::POST,
            "/api/admin/mcp/servers",
            Some(
                json!({ "slug": "up", "transport": "http", "url": up.url, "enabled": true,
                "auth_secret": "s3cret-token", "auto_approve": true }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let server = &created["server"];
        assert!(!created.to_string().contains("s3cret-token"));
        assert_eq!(server["has_auth_secret"], true);
        assert_eq!(server["tools"][0]["qualified_name"], "up__echo");
        assert_eq!(server["tools"][0]["pinned"], true);
        let id = server["id"].as_str().expect("id").to_owned();
        let reviewed = server["tools"][0]["definition_hash"].clone();

        *up.description.lock().expect("lock") = "changed".into();
        let (status, synced) = send(
            &app,
            Method::POST,
            &format!("/api/admin/mcp/servers/{id}/sync"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{synced}");
        assert_eq!(synced["tools_changed"], 1);
        assert_eq!(synced["server"]["tools"][0]["pinned"], false);

        let approve = format!("/api/admin/mcp/servers/{id}/tools/echo/approve");
        let (status, _) = send(
            &app,
            Method::POST,
            &approve,
            Some(json!({ "auto_run": true })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "the reviewed hash is required"
        );
        let stale = json!({ "definition_hash": reviewed, "auto_run": true });
        let (status, conflict) = send(&app, Method::POST, &approve, Some(stale)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
        let current = synced["server"]["tools"][0]["definition_hash"].clone();
        let body = json!({ "definition_hash": current, "auto_run": true });
        let (status, approved) = send(&app, Method::POST, &approve, Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{approved}");
        assert_eq!(approved["tool"]["pinned"], true);
        assert_eq!(approved["tool"]["auto_run"], true);

        let uri = format!("/api/admin/mcp/servers/{id}/access");
        let (status, _) = send(
            &app,
            Method::PUT,
            &uri,
            Some(json!({ "grants": [
            { "policy_id": "policy_default", "allowed_tools": ["a*b"] }] })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, access) = send(
            &app,
            Method::PUT,
            &uri,
            Some(json!({ "grants": [
            { "policy_id": "policy_default", "allowed_tools": ["ec*"] }] })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{access}");
        assert_eq!(access["access"][0]["allowed_tools"][0], "ec*");

        let (status, patched) = send(
            &app,
            Method::PATCH,
            &format!("/api/admin/mcp/servers/{id}"),
            Some(json!({ "auth_secret": "", "network_scope": "public" })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "loopback URL in public scope: {patched}"
        );
        let (status, patched) = send(
            &app,
            Method::PATCH,
            &format!("/api/admin/mcp/servers/{id}"),
            Some(json!({ "auth_secret": "", "name": "Renamed" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{patched}");
        assert_eq!(patched["server"]["has_auth_secret"], false);
        assert_eq!(patched["server"]["name"], "Renamed");

        let (status, list) = send(&app, Method::GET, "/api/admin/mcp/servers", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list["servers"].as_array().expect("servers").len(), 2);
        let (status, _) = send(
            &app,
            Method::DELETE,
            &format!("/api/admin/mcp/servers/{id}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let audit = h
            .state
            .audit
            .list(crate::state::AuditQuery {
                limit: 50,
                action_prefix: Some("mcp.".into()),
                ..Default::default()
            })
            .await
            .expect("audit");
        assert!(audit.items.len() >= 6);
    }

    #[tokio::test]
    async fn moved_servers_need_their_secret_again_and_lose_sessions() {
        let h = harness().await;
        let up = upstream().await;
        let app = admin_app(&h, routes()).await;
        let (status, created) = send(
            &app,
            Method::POST,
            "/api/admin/mcp/servers",
            Some(
                json!({ "slug": "up", "transport": "http", "url": up.url, "enabled": true,
                "auth_secret": "s3cret-token", "auto_approve": true }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let id = McpServerId::from(created["server"]["id"].as_str().expect("id"));
        let uri = format!("/api/admin/mcp/servers/{id}");
        let original = Url::parse(&up.url).expect("url");
        let mut moved = original.clone();
        moved.set_port(Some(9)).expect("port");
        let (status, body) = send(&app, Method::PATCH, &uri, Some(json!({ "url": moved }))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.to_string().contains("auth_secret"), "{body}");
        let (status, body) = send(
            &app,
            Method::PATCH,
            &uri,
            Some(json!({ "url": moved, "auth_secret": null })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "null keeps the secret: {body}"
        );
        let mut same_origin = original.clone();
        same_origin.set_path("/other");
        let (status, body) = send(
            &app,
            Method::PATCH,
            &uri,
            Some(json!({ "url": same_origin })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["server"]["has_auth_secret"], true);
        let (status, body) =
            send(&app, Method::PATCH, &uri, Some(json!({ "url": original }))).await;
        assert_eq!(status, StatusCode::OK);
        let tool = &body["server"]["tools"][0];
        assert_eq!(tool["pinned"], false, "a moved server needs a new review");
        let approve = format!("{uri}/tools/echo/approve");
        let review = json!({ "definition_hash": tool["definition_hash"] });
        let (status, _) = send(&app, Method::POST, &approve, Some(review)).await;
        assert_eq!(status, StatusCode::OK);

        let policy = PolicyId::from(crate::ids::DEFAULT_POLICY_ID);
        h.repo()
            .replace_grants(&id, &[(policy, vec!["*".into()])])
            .await
            .expect("grant");
        let call = || ToolInvocation {
            qualified_name: "up__echo".into(),
            arguments: json!({}),
            request_id: RequestId::new_v7(),
            call_id: None,
            expected_definition_hash: None,
            require_auto_run: false,
        };
        let user = session(UserRole::User);
        h.hub.call_tool(&user, call()).await.expect("call");
        assert!(has_session(&h.hub, &id).await);
        let (status, _) = send(&app, Method::PATCH, &uri, Some(json!({ "enabled": false }))).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            !has_session(&h.hub, &id).await,
            "disabling closes the session"
        );

        let (status, _) = send(&app, Method::PATCH, &uri, Some(json!({ "enabled": true }))).await;
        assert_eq!(status, StatusCode::OK);
        h.hub.call_tool(&user, call()).await.expect("call");
        assert!(has_session(&h.hub, &id).await);
        let (status, _) = send(&app, Method::DELETE, &uri, None).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(
            !has_session(&h.hub, &id).await,
            "deleting closes the session"
        );

        let (status, body) = send(
            &app,
            Method::POST,
            "/api/admin/mcp/servers",
            Some(json!({ "slug": "up2", "transport": "http", "url": up.url,
                "auth_secret": "first" })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let uri = format!(
            "/api/admin/mcp/servers/{}",
            body["server"]["id"].as_str().expect("id")
        );
        let replaced = json!({ "url": moved, "auth_secret": "second" });
        let (status, body) = send(&app, Method::PATCH, &uri, Some(replaced)).await;
        assert_eq!(status, StatusCode::OK, "a new secret may move: {body}");
        h.hub.shutdown().await;
    }

    #[tokio::test]
    async fn failed_updates_keep_the_stored_secret() {
        let h = harness().await;
        let up = upstream().await;
        let app = admin_app(&h, routes()).await;
        let (status, created) = send(
            &app,
            Method::POST,
            "/api/admin/mcp/servers",
            Some(json!({ "slug": "up", "transport": "http", "url": up.url,
                "auth_secret": "first-secret" })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let id = McpServerId::from(created["server"]["id"].as_str().expect("id"));
        let stored = h.repo().server(&id).await.expect("server");
        let old = stored.auth_secret_id.clone().expect("secret");
        let count = || async {
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM secrets")
                .fetch_one(&h.state.db.read)
                .await
                .expect("count")
        };
        let before = count().await;
        sqlx::query(
            "CREATE TRIGGER refuse_update BEFORE UPDATE ON mcp_servers \
             BEGIN SELECT RAISE(ABORT, 'refused'); END",
        )
        .execute(&h.state.db.write)
        .await
        .expect("trigger");
        let mut moved = Url::parse(&up.url).expect("url");
        moved.set_port(Some(9)).expect("port");
        let uri = format!("/api/admin/mcp/servers/{id}");
        for body in [
            json!({ "auth_secret": "second-secret" }),
            json!({ "url": moved, "auth_secret": "second-secret" }),
        ] {
            let (status, reply) = send(&app, Method::PATCH, &uri, Some(body)).await;
            assert!(status.is_server_error(), "{status}: {reply}");
            let server = h.repo().server(&id).await.expect("server");
            assert_eq!(server.url, stored.url);
            assert_eq!(server.auth_secret_id.as_ref(), Some(&old));
            let value = h.state.secrets.get(&old).await.expect("old secret");
            assert_eq!(secrecy::ExposeSecret::expose_secret(&value), "first-secret");
            assert_eq!(count().await, before, "the new secret was removed");
        }
    }

    #[tokio::test]
    async fn builtin_and_config_servers_are_protected() {
        let h = harness().await;
        let app = admin_app(&h, routes()).await;
        let builtin = h
            .repo()
            .find_by_config_key(search::SERVER_SLUG)
            .await
            .expect("query")
            .expect("builtin");
        let uri = format!("/api/admin/mcp/servers/{}", builtin.id);
        let (status, _) = send(&app, Method::DELETE, &uri, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = send(&app, Method::PATCH, &uri, Some(json!({ "enabled": true }))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let config_server = h
            .repo()
            .insert_server(NewServer {
                slug: "tools".into(),
                name: "tools".into(),
                transport: McpTransport::Stdio,
                url: None,
                network_scope: NetworkScope::Loopback,
                auth_secret_id: None,
                headers: Default::default(),
                config_key: Some("tools".into()),
                enabled: false,
                source: McpSource::Config,
                tool_timeout_ms: 1_000,
            })
            .await
            .expect("config server");
        let uri = format!("/api/admin/mcp/servers/{}", config_server.id);
        let (status, _) = send(
            &app,
            Method::PATCH,
            &uri,
            Some(json!({ "url": "http://127.0.0.1:9/" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, body) =
            send(&app, Method::PATCH, &uri, Some(json!({ "enabled": true }))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["server"]["enabled"], true);
        let (status, _) = send(&app, Method::DELETE, &uri, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
}
