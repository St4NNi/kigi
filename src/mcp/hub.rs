//! `state::ToolHub` implementation and supervised connections.
//! Owned by the MCP hub, gateway and web search workstream.
//!
//! Every list and call reads servers, tools and grants from the database, so
//! admin changes (approvals, grants, enabling) apply to the next request.
//! Upstream sessions are opened lazily, cached per server and replaced when
//! the server's settings change or the session breaks.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use rmcp::{Peer, RoleClient};
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use super::access::{self, Denial};
use super::names::{NameTable, definition_hash};
use super::search::{self, SearchConfig};
use super::stdio::{self, WorkDir};
use super::upstream::{self, McpClient, describe};
use crate::auth::principal::Principal;
use crate::clock::Clock;
use crate::config::Config;
use crate::db::mcp::{
    McpGrant, McpRepo, McpServer, McpSource, McpTool, McpTransport, NewServer, SyncReport,
    ToolDefinition,
};
use crate::db::{Db, SettingsRepo};
use crate::error::AppError;
use crate::ids::{McpServerId, UserId};
use crate::llm::ProviderError;
use crate::net::{HttpClientFactory, NetworkScope};
use crate::state::{
    AppState, AuditActor, AuditEvent, AuditOutcome, AuditSink, SecretStore, ToolContent,
    ToolDescriptor, ToolHub, ToolInvocation, ToolOutput,
};

/// Longest wait between reconnect attempts to a failing server.
const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// The services the hub, tool sync and admin handlers share.
#[derive(Clone)]
pub struct HubDeps {
    pub config: Arc<Config>,
    pub db: Db,
    pub clock: Arc<dyn Clock>,
    pub http: HttpClientFactory,
    pub secrets: Arc<dyn SecretStore>,
    pub audit: Arc<dyn AuditSink>,
}

impl HubDeps {
    pub fn from_state(state: &AppState) -> Self {
        Self {
            config: state.config.clone(),
            db: state.db.clone(),
            clock: state.clock.clone(),
            http: state.http.clone(),
            secrets: state.secrets.clone(),
            audit: state.audit.clone(),
        }
    }

    pub fn repo(&self) -> McpRepo {
        McpRepo::new(self.db.clone(), self.clock.clone())
    }

    pub fn settings(&self) -> SettingsRepo {
        SettingsRepo::new(self.db.clone(), self.clock.clone())
    }

    /// `mcp.tool_timeout_secs` in milliseconds (the default for new servers).
    pub fn default_timeout_ms(&self) -> i64 {
        i64::try_from(self.config.mcp.tool_timeout_secs.saturating_mul(1000))
            .unwrap_or(i64::MAX)
            .max(1)
    }
}

fn tool_timeout(server: &McpServer) -> Duration {
    Duration::from_millis(u64::try_from(server.tool_timeout_ms).unwrap_or(1).max(1))
}

/// Everything that requires a new session when it changes.
fn fingerprint(server: &McpServer) -> String {
    format!(
        "{}|{:?}|{}|{:?}|{:?}|{:?}|{}",
        server.transport.as_str(),
        server.url,
        server.network_scope.as_str(),
        server.auth_secret_id,
        server.headers,
        server.config_key,
        server.updated_at
    )
}

/// A live upstream session. `client` drops first, so a stdio child is
/// stopped before its working directory is removed.
struct Connection {
    client: McpClient,
    _workdir: Option<WorkDir>,
}

async fn connect(deps: &HubDeps, server: &McpServer) -> Result<Connection, AppError> {
    let timeout = tool_timeout(server);
    match server.transport {
        McpTransport::Http => {
            let client = upstream::connect_http(
                &deps.http,
                deps.secrets.as_ref(),
                server,
                deps.config.mcp.max_tool_output_bytes,
                timeout,
            )
            .await?;
            Ok(Connection {
                client,
                _workdir: None,
            })
        }
        McpTransport::Stdio => {
            let key = server
                .config_key
                .as_deref()
                .ok_or_else(|| AppError::internal("stdio server without config key"))?;
            let (client, workdir) = stdio::connect_stdio(&deps.config.mcp, key, timeout).await?;
            Ok(Connection {
                client,
                _workdir: Some(workdir),
            })
        }
        McpTransport::Builtin => Err(AppError::bad_request(
            "built-in servers have no upstream connection",
        )),
    }
}

/// The built-in `web_search` tool definition.
pub fn search_definition() -> ToolDefinition {
    let title = "Web search";
    let input_schema = search::tool_schema();
    let annotations = json!({ "readOnlyHint": true, "openWorldHint": true });
    ToolDefinition {
        definition_hash: definition_hash(
            search::TOOL_NAME,
            Some(title),
            search::TOOL_DESCRIPTION,
            &input_schema,
            &annotations,
        ),
        name: search::TOOL_NAME.to_owned(),
        title: Some(title.to_owned()),
        description: search::TOOL_DESCRIPTION.to_owned(),
        input_schema,
        annotations,
    }
}

/// Creates or updates the built-in search server from the search settings.
/// Its tool is Kigi's own code, so the current definition is always approved;
/// policies still need an access grant.
pub async fn ensure_search_server(deps: &HubDeps) -> Result<McpServer, AppError> {
    let repo = deps.repo();
    let config = SearchConfig::load(&deps.settings()).await?;
    let server = match repo.find_by_config_key(search::SERVER_SLUG).await? {
        Some(server) => server,
        None => {
            repo.insert_server(NewServer {
                slug: search::SERVER_SLUG.to_owned(),
                name: "Web search".to_owned(),
                transport: McpTransport::Builtin,
                url: None,
                network_scope: NetworkScope::Loopback,
                auth_secret_id: None,
                headers: Default::default(),
                config_key: Some(search::SERVER_SLUG.to_owned()),
                enabled: config.enabled,
                source: McpSource::Builtin,
                tool_timeout_ms: deps.default_timeout_ms(),
            })
            .await?
        }
    };
    if server.enabled != config.enabled {
        repo.set_enabled(&server.id, config.enabled).await?;
    }
    repo.sync_tools(&server.id, &[search_definition()], true, None)
        .await?;
    repo.approve_tool(
        &server.id,
        search::TOOL_NAME,
        None,
        None,
        Some(config.auto_run),
    )
    .await?;
    repo.server(&server.id).await
}

/// Lists a server's tools over a fresh session and stores them. With
/// `auto_approve`, tools seen for the first time are approved as listed.
pub async fn sync_server(
    deps: &HubDeps,
    server: &McpServer,
    auto_approve: bool,
    approver: Option<&UserId>,
) -> Result<SyncReport, AppError> {
    let repo = deps.repo();
    if server.transport == McpTransport::Builtin {
        let before = repo.list_tools(&server.id).await?.len();
        ensure_search_server(deps).await?;
        return Ok(SyncReport {
            discovered: 1,
            changed: 0,
            removed: u64::try_from(before.saturating_sub(1)).unwrap_or(0),
        });
    }
    let listed = async {
        let Connection {
            mut client,
            _workdir,
        } = connect(deps, server).await?;
        let result = tokio::time::timeout(
            tool_timeout(server),
            upstream::list_definitions(client.peer()),
        )
        .await
        .unwrap_or_else(|_| {
            Err(AppError::Upstream(ProviderError::Timeout(
                "MCP tools/list".into(),
            )))
        });
        if let Err(err) = client.close_with_timeout(Duration::from_secs(5)).await {
            tracing::debug!(error = %err, "MCP session did not close cleanly");
        }
        result
    }
    .await;
    match listed {
        Ok(definitions) => {
            repo.sync_tools(&server.id, &definitions, auto_approve, approver)
                .await
        }
        Err(err) => {
            repo.set_status(&server.id, "error", Some(&describe(&err)), false)
                .await?;
            Err(err)
        }
    }
}

/// Servers, tools and the principal's grants, read for one request.
struct Snapshot {
    servers: HashMap<McpServerId, McpServer>,
    tools: Vec<(String, McpTool)>,
    names: NameTable,
    grants: HashMap<McpServerId, McpGrant>,
}

impl Snapshot {
    async fn load(repo: &McpRepo, principal: &Principal) -> Result<Self, AppError> {
        let servers: HashMap<McpServerId, McpServer> = repo
            .list_servers()
            .await?
            .into_iter()
            .map(|server| (server.id.clone(), server))
            .collect();
        let grants = repo
            .grants_for_policy(&principal.policy.id)
            .await?
            .into_iter()
            .map(|grant| (grant.server_id.clone(), grant))
            .collect();
        let mut names = NameTable::new();
        let tools = repo
            .list_all_tools()
            .await?
            .into_iter()
            .filter_map(|tool| {
                let server = servers.get(&tool.server_id)?;
                let qualified = names.insert(&server.slug, &server.id, &tool.name);
                Some((qualified, tool))
            })
            .collect();
        Ok(Self {
            servers,
            tools,
            names,
            grants,
        })
    }

    /// The server and tool behind an exposed name, if it is unambiguous.
    fn resolve(&self, qualified: &str) -> Option<(&McpServer, &McpTool)> {
        let target = self.names.resolve(qualified)?;
        let server = self.servers.get(&target.server_id)?;
        let (_, tool) = self.tools.iter().find(|(name, tool)| {
            name == qualified && tool.server_id == target.server_id && tool.name == target.tool_name
        })?;
        Some((server, tool))
    }

    fn check(
        &self,
        principal: &Principal,
        server: &McpServer,
        tool: &McpTool,
    ) -> Result<(), Denial> {
        access::check_tool(principal, server, self.grants.get(&server.id), tool)
    }
}

fn descriptor(server: &McpServer, tool: &McpTool, qualified: &str) -> ToolDescriptor {
    ToolDescriptor {
        qualified_name: qualified.to_owned(),
        server_id: server.id.clone(),
        server_slug: server.slug.clone(),
        tool_name: tool.name.clone(),
        title: tool.title.clone(),
        description: tool.description.clone(),
        input_schema: tool.input_schema.clone(),
        auto_run: tool.auto_run,
        definition_hash: tool.definition_hash.clone(),
    }
}

fn content_size(item: &ToolContent) -> usize {
    match item {
        ToolContent::Text { text } => text.len(),
        ToolContent::Image { media_type, data } => media_type.len() + data.len(),
        ToolContent::Resource {
            uri,
            mime_type,
            text,
        } => {
            uri.len()
                + mime_type.as_ref().map_or(0, String::len)
                + text.as_ref().map_or(0, String::len)
        }
    }
}

fn floor_boundary(text: &str, max: usize) -> usize {
    let mut end = max.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    end
}

/// Caps the output at `limit` bytes: text is cut, items that do not fit are
/// dropped and a note says so.
pub fn cap_output(output: ToolOutput, limit: usize) -> ToolOutput {
    let mut used = 0usize;
    let mut truncated = false;
    let mut content = Vec::with_capacity(output.content.len() + 1);
    for item in output.content {
        let size = content_size(&item);
        if !truncated && used + size <= limit {
            used += size;
            content.push(item);
            continue;
        }
        if !truncated && let ToolContent::Text { text } = &item {
            let end = floor_boundary(text, limit - used);
            used += end;
            content.push(ToolContent::Text {
                text: text[..end].to_owned(),
            });
        }
        truncated = true;
    }
    let structured = output.structured.filter(|value| {
        let fits = used + value.to_string().len() <= limit;
        truncated |= !fits;
        fits
    });
    if truncated {
        content.push(ToolContent::Text {
            text: format!("[tool output truncated to {limit} bytes]"),
        });
    }
    ToolOutput {
        content,
        is_error: output.is_error,
        structured,
    }
}

/// Runs the built-in `web_search` tool.
async fn builtin_search(deps: &HubDeps, args: &Map<String, Value>) -> Result<ToolOutput, AppError> {
    let query = args
        .get("query")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::bad_request("query is required"))?;
    let config = SearchConfig::load(&deps.settings()).await?;
    if !config.enabled {
        return Err(AppError::Unavailable("web search is disabled".into()));
    }
    let max_results = args
        .get("max_results")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or_else(|| usize::try_from(config.max_results).unwrap_or(search::MAX_RESULTS));
    let results = search::run(
        &deps.http,
        deps.secrets.as_ref(),
        &config,
        query,
        max_results,
    )
    .await?;
    Ok(ToolOutput {
        content: vec![ToolContent::Text {
            text: search::format_results(&results),
        }],
        is_error: false,
        structured: Some(json!({ "results": results })),
    })
}

/// Per-server session state.
#[derive(Default)]
struct Slot {
    connection: Option<(String, Connection)>,
    failures: u32,
    retry_at: Option<Instant>,
}

/// The MCP tool hub: access checks, hash pinning, upstream sessions and the
/// built-in web search.
pub struct McpHub {
    deps: HubDeps,
    slots: Mutex<HashMap<McpServerId, Arc<tokio::sync::Mutex<Slot>>>>,
}

impl McpHub {
    pub fn new(deps: HubDeps) -> Self {
        Self {
            deps,
            slots: Mutex::new(HashMap::new()),
        }
    }

    pub fn deps(&self) -> &HubDeps {
        &self.deps
    }

    /// Registers the built-in search server and the `[mcp.stdio.*]` entries.
    /// Run once at startup.
    pub async fn sync_static_servers(&self) -> Result<(), AppError> {
        ensure_search_server(&self.deps).await?;
        stdio::sync_config_servers(
            &self.deps.repo(),
            &self.deps.config.mcp,
            self.deps.default_timeout_ms(),
        )
        .await
    }

    /// Closes every upstream session (stdio children exit or are killed).
    pub async fn shutdown(&self) {
        let slots: Vec<_> = self
            .slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain()
            .map(|(_, slot)| slot)
            .collect();
        for slot in slots {
            let taken = slot.lock().await.connection.take();
            if let Some((_, mut connection)) = taken
                && let Err(err) = connection
                    .client
                    .close_with_timeout(Duration::from_secs(5))
                    .await
            {
                tracing::debug!(error = %err, "MCP session did not close cleanly");
            }
        }
    }

    fn slot(&self, id: &McpServerId) -> Arc<tokio::sync::Mutex<Slot>> {
        self.slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(id.clone())
            .or_default()
            .clone()
    }

    /// A live session for `server`, connecting with backoff when needed.
    async fn peer(&self, server: &McpServer) -> Result<Peer<RoleClient>, AppError> {
        let slot = self.slot(&server.id);
        let mut slot = slot.lock().await;
        let wanted = fingerprint(server);
        if let Some((current, connection)) = &slot.connection
            && *current == wanted
            && !connection.client.is_closed()
            && !connection.client.peer().is_transport_closed()
        {
            return Ok(connection.client.peer().clone());
        }
        slot.connection = None;
        if slot.retry_at.is_some_and(|at| Instant::now() < at) {
            return Err(AppError::Unavailable(
                "the MCP server is unreachable; retrying shortly".into(),
            ));
        }
        let repo = self.deps.repo();
        match connect(&self.deps, server).await {
            Ok(connection) => {
                slot.failures = 0;
                slot.retry_at = None;
                let peer = connection.client.peer().clone();
                slot.connection = Some((wanted, connection));
                repo.set_status(&server.id, "connected", None, false)
                    .await?;
                Ok(peer)
            }
            Err(err) => {
                slot.failures = slot.failures.saturating_add(1);
                let backoff = Duration::from_secs(1u64 << slot.failures.min(6)).min(MAX_BACKOFF);
                slot.retry_at = Some(Instant::now() + backoff);
                repo.set_status(&server.id, "error", Some(&describe(&err)), false)
                    .await?;
                Err(err)
            }
        }
    }

    async fn invalidate(&self, id: &McpServerId) {
        let slot = self.slot(id);
        slot.lock().await.connection = None;
    }

    async fn execute(
        &self,
        server: &McpServer,
        tool: &McpTool,
        args: Map<String, Value>,
    ) -> Result<ToolOutput, AppError> {
        let timeout = tool_timeout(server);
        let timed_out = || AppError::Upstream(ProviderError::Timeout("MCP tool call".into()));
        match server.transport {
            McpTransport::Builtin => {
                if tool.name != search::TOOL_NAME {
                    return Err(AppError::not_found("MCP tool"));
                }
                tokio::time::timeout(timeout, builtin_search(&self.deps, &args))
                    .await
                    .map_err(|_| timed_out())?
            }
            McpTransport::Http | McpTransport::Stdio => {
                let peer = self.peer(server).await?;
                match tokio::time::timeout(timeout, upstream::call(&peer, &tool.name, args)).await {
                    Err(_) => Err(timed_out()),
                    Ok(Ok(output)) => Ok(output),
                    Ok(Err(err)) => {
                        if upstream::is_broken(&err) {
                            self.invalidate(&server.id).await;
                        }
                        Err(upstream::service_error(err))
                    }
                }
            }
        }
    }

    async fn audit(
        &self,
        principal: &Principal,
        invocation: &ToolInvocation,
        outcome: AuditOutcome,
        details: Value,
    ) {
        let actor = match principal.api_key_id() {
            Some(key) => AuditActor::api_key(principal.user_id.clone(), key.clone()),
            None => AuditActor::user(principal.user_id.clone()),
        };
        let event = AuditEvent::new(actor, "mcp.tool.call", outcome)
            .target("mcp_tool", invocation.qualified_name.clone())
            .request_id(invocation.request_id.clone())
            .details(details);
        if let Err(err) = self.deps.audit.record(event).await {
            tracing::error!(error = ?err, "recording MCP tool call audit event failed");
        }
    }
}

#[async_trait]
impl ToolHub for McpHub {
    /// A principal that may not use MCP at all (disabled user, policy without
    /// MCP, API key without the `mcp` scope) gets an empty list.
    async fn list_tools(&self, principal: &Principal) -> Result<Vec<ToolDescriptor>, AppError> {
        if access::check_principal(principal).is_err() {
            return Ok(Vec::new());
        }
        let snapshot = Snapshot::load(&self.deps.repo(), principal).await?;
        Ok(snapshot
            .tools
            .iter()
            .filter_map(|(qualified, _)| {
                let (server, tool) = snapshot.resolve(qualified)?;
                snapshot.check(principal, server, tool).ok()?;
                Some(descriptor(server, tool, qualified))
            })
            .collect())
    }

    /// Access denials, unknown tools and malformed arguments are errors;
    /// failures of the tool itself come back as an output with `is_error`.
    async fn call_tool(
        &self,
        principal: &Principal,
        invocation: ToolInvocation,
    ) -> Result<ToolOutput, AppError> {
        if let Err(denial) = access::check_principal(principal) {
            let details = json!({ "denied": denial.message() });
            self.audit(principal, &invocation, AuditOutcome::Denied, details)
                .await;
            return Err(denial.into_error());
        }
        let snapshot = Snapshot::load(&self.deps.repo(), principal).await?;
        let Some((server, tool)) = snapshot.resolve(&invocation.qualified_name) else {
            let details = json!({ "denied": "unknown tool" });
            self.audit(principal, &invocation, AuditOutcome::Denied, details)
                .await;
            return Err(AppError::not_found("MCP tool"));
        };
        let base = json!({
            "server_id": server.id,
            "server_slug": server.slug,
            "tool": tool.name,
            "definition_hash": tool.definition_hash,
            "call_id": invocation.call_id,
        });
        if let Err(denial) = snapshot.check(principal, server, tool) {
            let mut details = base;
            details["denied"] = json!(denial.message());
            self.audit(principal, &invocation, AuditOutcome::Denied, details)
                .await;
            return Err(denial.into_error());
        }
        let args = match &invocation.arguments {
            Value::Object(map) => map.clone(),
            Value::Null => Map::new(),
            _ => {
                return Err(AppError::bad_request(
                    "tool arguments must be a JSON object",
                ));
            }
        };
        let started = Instant::now();
        let output = match self.execute(server, tool, args).await {
            Ok(output) => cap_output(output, self.deps.config.mcp.max_tool_output_bytes),
            Err(err) => {
                tracing::warn!(tool = %invocation.qualified_name, error = %err, "MCP tool call failed");
                ToolOutput::text(format!("tool call failed: {}", err.public_message()), true)
            }
        };
        let mut details = base;
        details["duration_ms"] = json!(started.elapsed().as_millis());
        details["is_error"] = json!(output.is_error);
        let outcome = if output.is_error {
            AuditOutcome::Failure
        } else {
            AuditOutcome::Success
        };
        self.audit(principal, &invocation, outcome, details).await;
        Ok(output)
    }
}
