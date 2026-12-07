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
use crate::mcp::search;
use crate::mcp::upstream::header_map;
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
    if body.slug == search::SERVER_SLUG {
        return Err(AppError::conflict("the slug \"search\" is reserved").into());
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
    let connection_fields = body.name.is_some()
        || body.url.is_some()
        || body.network_scope.is_some()
        || body.auth_secret.is_some()
        || body.headers.is_some();
    match server.source {
        McpSource::Builtin if connection_fields || body.enabled.is_some() => {
            return Err(AppError::bad_request(
                "the built-in search server is configured under /api/admin/search",
            )
            .into());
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
    // A new secret gets a new ID, so cached sessions with the old one reconnect.
    let old_secret = match body.auth_secret.as_deref() {
        None => None,
        Some("") => server.auth_secret_id.take(),
        Some(value) => {
            let new_id = new_secret(&state, value).await?;
            server.auth_secret_id.replace(new_id)
        }
    };
    if body.auth_secret.is_some() {
        fields.push("auth_secret");
    }
    repo.update_server(&server).await?;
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
