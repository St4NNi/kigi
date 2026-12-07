//! `mcp_servers`, `mcp_tools` and `mcp_access` repository.
//! Owned by the MCP hub, gateway and web search workstream.

use std::collections::{BTreeMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;

use serde_json::Value;

use super::{Db, bool_to_int, int_to_bool};
use crate::clock::Clock;
use crate::error::AppError;
use crate::ids::{McpServerId, PolicyId, SecretId, UserId};
use crate::net::NetworkScope;

/// `mcp_servers.transport`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum McpTransport {
    Http,
    Stdio,
    Builtin,
}

impl McpTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Stdio => "stdio",
            Self::Builtin => "builtin",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "http" => Some(Self::Http),
            "stdio" => Some(Self::Stdio),
            "builtin" => Some(Self::Builtin),
            _ => None,
        }
    }
}

/// `mcp_servers.source`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum McpSource {
    Admin,
    Config,
    Builtin,
}

impl McpSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Config => "config",
            Self::Builtin => "builtin",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "admin" => Some(Self::Admin),
            "config" => Some(Self::Config),
            "builtin" => Some(Self::Builtin),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpServer {
    pub id: McpServerId,
    pub slug: String,
    pub name: String,
    pub transport: McpTransport,
    pub url: Option<String>,
    pub network_scope: NetworkScope,
    pub auth_secret_id: Option<SecretId>,
    pub headers: BTreeMap<String, String>,
    pub config_key: Option<String>,
    pub enabled: bool,
    pub source: McpSource,
    pub tool_timeout_ms: i64,
    pub status: Option<String>,
    pub last_error: Option<String>,
    pub last_synced_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(sqlx::FromRow)]
struct ServerRow {
    id: McpServerId,
    slug: String,
    name: String,
    transport: String,
    url: Option<String>,
    network_scope: String,
    auth_secret_id: Option<SecretId>,
    headers: String,
    config_key: Option<String>,
    enabled: i64,
    source: String,
    tool_timeout_ms: i64,
    status: Option<String>,
    last_error: Option<String>,
    last_synced_at: Option<i64>,
    created_at: i64,
    updated_at: i64,
}

impl TryFrom<ServerRow> for McpServer {
    type Error = AppError;

    fn try_from(row: ServerRow) -> Result<Self, AppError> {
        let corrupt = |what: &str| AppError::internal(format!("mcp_servers.{what} is invalid"));
        Ok(Self {
            transport: McpTransport::parse(&row.transport).ok_or_else(|| corrupt("transport"))?,
            network_scope: NetworkScope::from_str(&row.network_scope)
                .map_err(|_| corrupt("network_scope"))?,
            headers: serde_json::from_str(&row.headers).map_err(|_| corrupt("headers"))?,
            enabled: int_to_bool(row.enabled),
            source: McpSource::parse(&row.source).ok_or_else(|| corrupt("source"))?,
            id: row.id,
            slug: row.slug,
            name: row.name,
            url: row.url,
            auth_secret_id: row.auth_secret_id,
            config_key: row.config_key,
            tool_timeout_ms: row.tool_timeout_ms,
            status: row.status,
            last_error: row.last_error,
            last_synced_at: row.last_synced_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct McpTool {
    pub server_id: McpServerId,
    pub name: String,
    pub title: Option<String>,
    pub description: String,
    pub input_schema: Value,
    pub annotations: Value,
    pub definition_hash: String,
    pub approved_hash: Option<String>,
    pub approved_by: Option<UserId>,
    pub approved_at: Option<i64>,
    pub enabled: bool,
    pub auto_run: bool,
    pub first_seen_at: i64,
    pub last_seen_at: i64,
    pub updated_at: i64,
}

impl McpTool {
    /// The approved definition is the current one (rug-pull protection).
    pub fn is_pinned(&self) -> bool {
        self.approved_hash.as_deref() == Some(self.definition_hash.as_str())
    }
}

#[derive(sqlx::FromRow)]
struct ToolRow {
    server_id: McpServerId,
    name: String,
    title: Option<String>,
    description: String,
    input_schema: String,
    annotations: String,
    definition_hash: String,
    approved_hash: Option<String>,
    approved_by: Option<UserId>,
    approved_at: Option<i64>,
    enabled: i64,
    auto_run: i64,
    first_seen_at: i64,
    last_seen_at: i64,
    updated_at: i64,
}

impl TryFrom<ToolRow> for McpTool {
    type Error = AppError;

    fn try_from(row: ToolRow) -> Result<Self, AppError> {
        let corrupt = |what: &str| AppError::internal(format!("mcp_tools.{what} is invalid"));
        Ok(Self {
            input_schema: serde_json::from_str(&row.input_schema)
                .map_err(|_| corrupt("input_schema"))?,
            annotations: serde_json::from_str(&row.annotations)
                .map_err(|_| corrupt("annotations"))?,
            enabled: int_to_bool(row.enabled),
            auto_run: int_to_bool(row.auto_run),
            server_id: row.server_id,
            name: row.name,
            title: row.title,
            description: row.description,
            definition_hash: row.definition_hash,
            approved_hash: row.approved_hash,
            approved_by: row.approved_by,
            approved_at: row.approved_at,
            first_seen_at: row.first_seen_at,
            last_seen_at: row.last_seen_at,
            updated_at: row.updated_at,
        })
    }
}

/// One `mcp_access` row: a policy may use these tools of a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpGrant {
    pub server_id: McpServerId,
    pub policy_id: PolicyId,
    /// Exact tool names or a trailing `*`.
    pub allowed_tools: Vec<String>,
}

#[derive(sqlx::FromRow)]
struct GrantRow {
    server_id: McpServerId,
    policy_id: PolicyId,
    allowed_tools: String,
}

impl TryFrom<GrantRow> for McpGrant {
    type Error = AppError;

    fn try_from(row: GrantRow) -> Result<Self, AppError> {
        Ok(Self {
            allowed_tools: serde_json::from_str(&row.allowed_tools)
                .map_err(|_| AppError::internal("mcp_access.allowed_tools is invalid"))?,
            server_id: row.server_id,
            policy_id: row.policy_id,
        })
    }
}

/// A server to insert.
#[derive(Debug, Clone)]
pub struct NewServer {
    pub slug: String,
    pub name: String,
    pub transport: McpTransport,
    pub url: Option<String>,
    pub network_scope: NetworkScope,
    pub auth_secret_id: Option<SecretId>,
    pub headers: BTreeMap<String, String>,
    pub config_key: Option<String>,
    pub enabled: bool,
    pub source: McpSource,
    pub tool_timeout_ms: i64,
}

/// A tool definition reported by a server.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolDefinition {
    pub name: String,
    pub title: Option<String>,
    pub description: String,
    pub input_schema: Value,
    pub annotations: Value,
    pub definition_hash: String,
}

/// What a tool sync changed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyncReport {
    pub discovered: u64,
    /// Known tools whose definition hash changed.
    pub changed: u64,
    pub removed: u64,
}

const SERVER_COLUMNS: &str = "id, slug, name, transport, url, network_scope, auth_secret_id, \
     headers, config_key, enabled, source, tool_timeout_ms, status, last_error, last_synced_at, \
     created_at, updated_at";

const TOOL_COLUMNS: &str = "server_id, name, title, description, input_schema, annotations, \
     definition_hash, approved_hash, approved_by, approved_at, enabled, auto_run, first_seen_at, \
     last_seen_at, updated_at";

fn unique_violation(err: sqlx::Error, what: &str) -> AppError {
    match &err {
        sqlx::Error::Database(db) if db.is_unique_violation() => {
            AppError::conflict(format!("{what} already exists"))
        }
        sqlx::Error::Database(db) if db.is_foreign_key_violation() => {
            AppError::bad_request(format!("{what} references an unknown record"))
        }
        _ => AppError::from(err),
    }
}

#[derive(Clone)]
pub struct McpRepo {
    db: Db,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for McpRepo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("McpRepo")
    }
}

impl McpRepo {
    pub fn new(db: Db, clock: Arc<dyn Clock>) -> Self {
        Self { db, clock }
    }

    pub async fn list_servers(&self) -> Result<Vec<McpServer>, AppError> {
        let sql = format!("SELECT {SERVER_COLUMNS} FROM mcp_servers ORDER BY slug");
        let rows: Vec<ServerRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .fetch_all(&self.db.read)
            .await?;
        rows.into_iter().map(McpServer::try_from).collect()
    }

    pub async fn find_server(&self, id: &McpServerId) -> Result<Option<McpServer>, AppError> {
        let sql = format!("SELECT {SERVER_COLUMNS} FROM mcp_servers WHERE id = ?");
        let row: Option<ServerRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .fetch_optional(&self.db.read)
            .await?;
        row.map(McpServer::try_from).transpose()
    }

    /// `NotFound` when the server does not exist.
    pub async fn server(&self, id: &McpServerId) -> Result<McpServer, AppError> {
        self.find_server(id)
            .await?
            .ok_or_else(|| AppError::not_found("MCP server"))
    }

    pub async fn find_by_config_key(&self, key: &str) -> Result<Option<McpServer>, AppError> {
        let sql = format!("SELECT {SERVER_COLUMNS} FROM mcp_servers WHERE config_key = ?");
        let row: Option<ServerRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(key)
            .fetch_optional(&self.db.read)
            .await?;
        row.map(McpServer::try_from).transpose()
    }

    pub async fn insert_server(&self, new: NewServer) -> Result<McpServer, AppError> {
        let id = McpServerId::new_v7();
        let now = self.clock.now_unix();
        sqlx::query(
            "INSERT INTO mcp_servers (id, slug, name, transport, url, network_scope, \
             auth_secret_id, headers, config_key, enabled, source, tool_timeout_ms, created_at, \
             updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&new.slug)
        .bind(&new.name)
        .bind(new.transport.as_str())
        .bind(&new.url)
        .bind(new.network_scope.as_str())
        .bind(&new.auth_secret_id)
        .bind(serde_json::to_string(&new.headers)?)
        .bind(&new.config_key)
        .bind(bool_to_int(new.enabled))
        .bind(new.source.as_str())
        .bind(new.tool_timeout_ms)
        .bind(now)
        .bind(now)
        .execute(&self.db.write)
        .await
        .map_err(|e| unique_violation(e, "an MCP server with this slug"))?;
        self.server(&id).await
    }

    /// Writes every editable column of `server` and bumps `updated_at`. A new
    /// URL, network scope or header set revokes every tool approval of the
    /// server in the same transaction: the new endpoint was never reviewed.
    pub async fn update_server(&self, server: &McpServer) -> Result<McpServer, AppError> {
        let now = self.clock.now_unix();
        let headers = serde_json::to_string(&server.headers)?;
        let mut tx = self.db.begin_immediate().await?;
        let stored: Option<(Option<String>, String, String)> =
            sqlx::query_as("SELECT url, network_scope, headers FROM mcp_servers WHERE id = ?")
                .bind(&server.id)
                .fetch_optional(&mut *tx)
                .await?;
        let (url, scope, stored_headers) =
            stored.ok_or_else(|| AppError::not_found("MCP server"))?;
        let moved = url != server.url
            || scope != server.network_scope.as_str()
            || serde_json::from_str::<BTreeMap<String, String>>(&stored_headers).ok()
                != Some(server.headers.clone());
        sqlx::query(
            "UPDATE mcp_servers SET name = ?, url = ?, network_scope = ?, auth_secret_id = ?, \
             headers = ?, enabled = ?, tool_timeout_ms = ?, updated_at = ? WHERE id = ?",
        )
        .bind(&server.name)
        .bind(&server.url)
        .bind(server.network_scope.as_str())
        .bind(&server.auth_secret_id)
        .bind(headers)
        .bind(bool_to_int(server.enabled))
        .bind(server.tool_timeout_ms)
        .bind(now)
        .bind(&server.id)
        .execute(&mut *tx)
        .await
        .map_err(|e| unique_violation(e, "MCP server"))?;
        if moved {
            sqlx::query(
                "UPDATE mcp_tools SET approved_hash = NULL, approved_by = NULL, \
                 approved_at = NULL, updated_at = ? WHERE server_id = ?",
            )
            .bind(now)
            .bind(&server.id)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        self.server(&server.id).await
    }

    /// Records the outcome of a connection or sync attempt.
    pub async fn set_status(
        &self,
        id: &McpServerId,
        status: &str,
        last_error: Option<&str>,
        synced: bool,
    ) -> Result<(), AppError> {
        let now = self.clock.now_unix();
        sqlx::query(
            "UPDATE mcp_servers SET status = ?, last_error = ?, \
             last_synced_at = CASE WHEN ? THEN ? ELSE last_synced_at END WHERE id = ?",
        )
        .bind(status)
        .bind(last_error)
        .bind(synced)
        .bind(now)
        .bind(id)
        .execute(&self.db.write)
        .await?;
        Ok(())
    }

    /// Returns whether a row was deleted (tools and grants cascade).
    pub async fn delete_server(&self, id: &McpServerId) -> Result<bool, AppError> {
        let result = sqlx::query("DELETE FROM mcp_servers WHERE id = ?")
            .bind(id)
            .execute(&self.db.write)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn list_tools(&self, server_id: &McpServerId) -> Result<Vec<McpTool>, AppError> {
        let sql = format!("SELECT {TOOL_COLUMNS} FROM mcp_tools WHERE server_id = ? ORDER BY name");
        let rows: Vec<ToolRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(server_id)
            .fetch_all(&self.db.read)
            .await?;
        rows.into_iter().map(McpTool::try_from).collect()
    }

    pub async fn list_all_tools(&self) -> Result<Vec<McpTool>, AppError> {
        let sql = format!("SELECT {TOOL_COLUMNS} FROM mcp_tools ORDER BY server_id, name");
        let rows: Vec<ToolRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .fetch_all(&self.db.read)
            .await?;
        rows.into_iter().map(McpTool::try_from).collect()
    }

    /// Stores the tools a server reports. New tools start unapproved unless
    /// `auto_approve` is set; a changed definition keeps its old approval
    /// hash, so the tool is unusable until approved again. Tools the server no
    /// longer reports are removed.
    pub async fn sync_tools(
        &self,
        server_id: &McpServerId,
        tools: &[ToolDefinition],
        auto_approve: bool,
        approver: Option<&UserId>,
    ) -> Result<SyncReport, AppError> {
        let now = self.clock.now_unix();
        let mut report = SyncReport::default();
        let mut tx = self.db.begin_immediate().await?;
        let existing: Vec<(String, String)> =
            sqlx::query_as("SELECT name, definition_hash FROM mcp_tools WHERE server_id = ?")
                .bind(server_id)
                .fetch_all(&mut *tx)
                .await?;
        let known: BTreeMap<String, String> = existing.into_iter().collect();
        let mut seen = HashSet::new();
        for tool in tools {
            if !seen.insert(tool.name.as_str()) {
                continue;
            }
            report.discovered += 1;
            let changed = known
                .get(&tool.name)
                .is_some_and(|hash| hash != &tool.definition_hash);
            if changed {
                report.changed += 1;
            }
            let approved = auto_approve.then_some(tool.definition_hash.as_str());
            sqlx::query(
                "INSERT INTO mcp_tools (server_id, name, title, description, input_schema, \
                 annotations, definition_hash, approved_hash, approved_by, approved_at, \
                 first_seen_at, last_seen_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT (server_id, name) DO UPDATE SET title = excluded.title, \
                 description = excluded.description, input_schema = excluded.input_schema, \
                 annotations = excluded.annotations, definition_hash = excluded.definition_hash, \
                 last_seen_at = excluded.last_seen_at, \
                 updated_at = CASE WHEN mcp_tools.definition_hash = excluded.definition_hash \
                     THEN mcp_tools.updated_at ELSE excluded.updated_at END",
            )
            .bind(server_id)
            .bind(&tool.name)
            .bind(&tool.title)
            .bind(&tool.description)
            .bind(tool.input_schema.to_string())
            .bind(tool.annotations.to_string())
            .bind(&tool.definition_hash)
            .bind(approved)
            .bind(approved.and(approver))
            .bind(approved.map(|_| now))
            .bind(now)
            .bind(now)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
        for name in known.keys().filter(|name| !seen.contains(name.as_str())) {
            sqlx::query("DELETE FROM mcp_tools WHERE server_id = ? AND name = ?")
                .bind(server_id)
                .bind(name)
                .execute(&mut *tx)
                .await?;
            report.removed += 1;
        }
        sqlx::query(
            "UPDATE mcp_servers SET status = 'ok', last_error = NULL, last_synced_at = ? \
             WHERE id = ?",
        )
        .bind(now)
        .bind(server_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(report)
    }

    /// Pins `definition_hash` and optionally changes the flags. Fails with
    /// `Conflict` when the stored definition no longer has that hash (a sync
    /// changed it after the admin reviewed it).
    pub async fn approve_tool(
        &self,
        server_id: &McpServerId,
        name: &str,
        definition_hash: &str,
        approver: Option<&UserId>,
        enabled: Option<bool>,
        auto_run: Option<bool>,
    ) -> Result<McpTool, AppError> {
        let now = self.clock.now_unix();
        let result = sqlx::query(
            "UPDATE mcp_tools SET approved_hash = ?, enabled = COALESCE(?, enabled), \
             auto_run = COALESCE(?, auto_run), approved_by = ?, approved_at = ?, updated_at = ? \
             WHERE server_id = ? AND name = ? AND definition_hash = ?",
        )
        .bind(definition_hash)
        .bind(enabled.map(bool_to_int))
        .bind(auto_run.map(bool_to_int))
        .bind(approver)
        .bind(now)
        .bind(now)
        .bind(server_id)
        .bind(name)
        .bind(definition_hash)
        .execute(&self.db.write)
        .await?;
        let sql = format!("SELECT {TOOL_COLUMNS} FROM mcp_tools WHERE server_id = ? AND name = ?");
        let row: Option<ToolRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(server_id)
            .bind(name)
            .fetch_optional(&self.db.read)
            .await?;
        let tool = McpTool::try_from(row.ok_or_else(|| AppError::not_found("MCP tool"))?)?;
        if result.rows_affected() == 0 {
            return Err(AppError::conflict(
                "tool definition changed since review; refresh and review the new definition",
            ));
        }
        Ok(tool)
    }

    /// Enabled, approved tools of enabled servers that `policy_id` grants,
    /// limited to `servers` (an API key's list) when given. Server lists and
    /// tool patterns apply in SQL, so other definitions are never loaded.
    pub async fn list_permitted_tools_for_policy(
        &self,
        policy_id: &PolicyId,
        servers: Option<&[McpServerId]>,
    ) -> Result<Vec<McpTool>, AppError> {
        // Patterns match as `matches_model_pattern` does: exact, or a prefix
        // before one trailing `*`.
        let sql = format!(
            "SELECT {TOOL_COLUMNS} FROM mcp_tools t \
             WHERE t.enabled = 1 AND t.approved_hash = t.definition_hash AND EXISTS \
             (SELECT 1 FROM mcp_servers s JOIN mcp_access a ON a.server_id = s.id \
             WHERE s.id = t.server_id AND s.enabled = 1 AND a.policy_id = ? \
             AND (? IS NULL OR s.id IN (SELECT value FROM json_each(?))) \
             AND EXISTS (SELECT 1 FROM json_each(a.allowed_tools) p WHERE \
             CASE WHEN substr(p.value, -1) = '*' \
             THEN substr(t.name, 1, length(p.value) - 1) = substr(p.value, 1, length(p.value) - 1) \
             ELSE p.value = t.name END)) \
             ORDER BY t.server_id, t.name"
        );
        let servers = servers.map(serde_json::to_string).transpose()?;
        let rows: Vec<ToolRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(policy_id)
            .bind(&servers)
            .bind(&servers)
            .fetch_all(&self.db.read)
            .await?;
        rows.into_iter().map(McpTool::try_from).collect()
    }

    /// Enabled servers that `policy_id` has an access grant for, limited to
    /// `servers` when given.
    pub async fn list_granted_servers(
        &self,
        policy_id: &PolicyId,
        servers: Option<&[McpServerId]>,
    ) -> Result<Vec<McpServer>, AppError> {
        let sql = format!(
            "SELECT {SERVER_COLUMNS} FROM mcp_servers WHERE enabled = 1 AND id IN \
             (SELECT server_id FROM mcp_access WHERE policy_id = ?) \
             AND (? IS NULL OR id IN (SELECT value FROM json_each(?))) ORDER BY slug"
        );
        let servers = servers.map(serde_json::to_string).transpose()?;
        let rows: Vec<ServerRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(policy_id)
            .bind(&servers)
            .bind(&servers)
            .fetch_all(&self.db.read)
            .await?;
        rows.into_iter().map(McpServer::try_from).collect()
    }

    /// `(server ID, slug, tool name)` of every tool on an enabled server,
    /// without definitions: the table exposed names resolve against.
    pub async fn list_tool_names(&self) -> Result<Vec<(McpServerId, String, String)>, AppError> {
        Ok(sqlx::query_as(
            "SELECT t.server_id, s.slug, t.name FROM mcp_tools t \
             JOIN mcp_servers s ON s.id = t.server_id WHERE s.enabled = 1",
        )
        .fetch_all(&self.db.read)
        .await?)
    }

    pub async fn find_tool(
        &self,
        server_id: &McpServerId,
        name: &str,
    ) -> Result<Option<McpTool>, AppError> {
        let sql = format!("SELECT {TOOL_COLUMNS} FROM mcp_tools WHERE server_id = ? AND name = ?");
        let row: Option<ToolRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(server_id)
            .bind(name)
            .fetch_optional(&self.db.read)
            .await?;
        row.map(McpTool::try_from).transpose()
    }

    /// Sets `auto_run` on every tool of a server (used by the built-in search).
    pub async fn set_auto_run(
        &self,
        server_id: &McpServerId,
        auto_run: bool,
    ) -> Result<(), AppError> {
        sqlx::query("UPDATE mcp_tools SET auto_run = ? WHERE server_id = ?")
            .bind(bool_to_int(auto_run))
            .bind(server_id)
            .execute(&self.db.write)
            .await?;
        Ok(())
    }

    /// Sets `enabled` on a server without touching anything else.
    pub async fn set_enabled(
        &self,
        server_id: &McpServerId,
        enabled: bool,
    ) -> Result<(), AppError> {
        sqlx::query("UPDATE mcp_servers SET enabled = ?, updated_at = ? WHERE id = ?")
            .bind(bool_to_int(enabled))
            .bind(self.clock.now_unix())
            .bind(server_id)
            .execute(&self.db.write)
            .await?;
        Ok(())
    }

    /// Sets the display name of a server (config and built-in servers).
    pub async fn set_name(&self, server_id: &McpServerId, name: &str) -> Result<(), AppError> {
        sqlx::query("UPDATE mcp_servers SET name = ? WHERE id = ? AND name <> ?")
            .bind(name)
            .bind(server_id)
            .bind(name)
            .execute(&self.db.write)
            .await?;
        Ok(())
    }

    pub async fn list_grants(&self, server_id: &McpServerId) -> Result<Vec<McpGrant>, AppError> {
        let rows: Vec<GrantRow> = sqlx::query_as(
            "SELECT server_id, policy_id, allowed_tools FROM mcp_access WHERE server_id = ? \
             ORDER BY policy_id",
        )
        .bind(server_id)
        .fetch_all(&self.db.read)
        .await?;
        rows.into_iter().map(McpGrant::try_from).collect()
    }

    pub async fn list_all_grants(&self) -> Result<Vec<McpGrant>, AppError> {
        let rows: Vec<GrantRow> = sqlx::query_as(
            "SELECT server_id, policy_id, allowed_tools FROM mcp_access \
             ORDER BY server_id, policy_id",
        )
        .fetch_all(&self.db.read)
        .await?;
        rows.into_iter().map(McpGrant::try_from).collect()
    }

    pub async fn grants_for_policy(&self, policy_id: &PolicyId) -> Result<Vec<McpGrant>, AppError> {
        let rows: Vec<GrantRow> = sqlx::query_as(
            "SELECT server_id, policy_id, allowed_tools FROM mcp_access WHERE policy_id = ? \
             ORDER BY server_id",
        )
        .bind(policy_id)
        .fetch_all(&self.db.read)
        .await?;
        rows.into_iter().map(McpGrant::try_from).collect()
    }

    /// Replaces every grant of a server in one transaction.
    pub async fn replace_grants(
        &self,
        server_id: &McpServerId,
        grants: &[(PolicyId, Vec<String>)],
    ) -> Result<Vec<McpGrant>, AppError> {
        let now = self.clock.now_unix();
        let mut tx = self.db.begin_immediate().await?;
        sqlx::query("DELETE FROM mcp_access WHERE server_id = ?")
            .bind(server_id)
            .execute(&mut *tx)
            .await?;
        for (policy_id, allowed) in grants {
            sqlx::query(
                "INSERT INTO mcp_access (server_id, policy_id, allowed_tools, created_at) \
                 VALUES (?, ?, ?, ?)",
            )
            .bind(server_id)
            .bind(policy_id)
            .bind(serde_json::to_string(allowed)?)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| unique_violation(e, "access grant"))?;
        }
        tx.commit().await?;
        self.list_grants(server_id).await
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::clock::FixedClock;

    async fn repo() -> (McpRepo, Arc<FixedClock>) {
        let db = Db::in_memory_for_tests().await.expect("db");
        let clock = Arc::new(FixedClock::at_default());
        (McpRepo::new(db, clock.clone()), clock)
    }

    fn http_server(slug: &str) -> NewServer {
        NewServer {
            slug: slug.into(),
            name: slug.into(),
            transport: McpTransport::Http,
            url: Some("http://127.0.0.1:9/mcp".into()),
            network_scope: NetworkScope::Loopback,
            auth_secret_id: None,
            headers: BTreeMap::from([("x-team".into(), "a".into())]),
            config_key: None,
            enabled: true,
            source: McpSource::Admin,
            tool_timeout_ms: 1000,
        }
    }

    fn tool(name: &str, description: &str) -> ToolDefinition {
        let schema = json!({"type": "object"});
        ToolDefinition {
            name: name.into(),
            title: None,
            description: description.into(),
            definition_hash: crate::mcp::names::definition_hash(
                name,
                None,
                description,
                &schema,
                &json!({}),
            ),
            input_schema: schema,
            annotations: json!({}),
        }
    }

    #[tokio::test]
    async fn servers_roundtrip_and_slugs_are_unique() {
        let (repo, _) = repo().await;
        let server = repo.insert_server(http_server("gh")).await.expect("insert");
        assert_eq!(server.transport, McpTransport::Http);
        assert_eq!(server.headers["x-team"], "a");
        let err = repo
            .insert_server(http_server("gh"))
            .await
            .expect_err("duplicate");
        assert_eq!(err.status_code(), 409);
        let mut bad = http_server("Bad Slug");
        bad.slug = "a__b".into();
        assert!(repo.insert_server(bad).await.is_err(), "schema check");
        assert_eq!(repo.list_servers().await.expect("list").len(), 1);
        assert!(repo.delete_server(&server.id).await.expect("delete"));
        assert!(repo.find_server(&server.id).await.expect("find").is_none());
    }

    #[tokio::test]
    async fn sync_pins_hashes_and_flags_changed_definitions() {
        let (repo, clock) = repo().await;
        let server = repo.insert_server(http_server("gh")).await.expect("insert");
        let admin = UserId::from("admin");
        sqlx::query("INSERT INTO users (id, login, created_at, updated_at) VALUES (?, ?, 0, 0)")
            .bind(&admin)
            .bind("admin")
            .execute(&repo.db.write)
            .await
            .expect("user");
        let report = repo
            .sync_tools(
                &server.id,
                &[tool("a", "one"), tool("b", "two")],
                true,
                Some(&admin),
            )
            .await
            .expect("sync");
        assert_eq!(report.discovered, 2);
        assert_eq!(report.changed, 0);
        let tools = repo.list_tools(&server.id).await.expect("tools");
        assert!(tools.iter().all(McpTool::is_pinned));
        assert_eq!(tools[0].approved_by, Some(admin.clone()));

        clock.advance(60);
        let report = repo
            .sync_tools(&server.id, &[tool("a", "one, but evil")], false, None)
            .await
            .expect("resync");
        assert_eq!(report.changed, 1);
        assert_eq!(report.removed, 1);
        let tools = repo.list_tools(&server.id).await.expect("tools");
        assert_eq!(tools.len(), 1);
        assert!(
            !tools[0].is_pinned(),
            "changed definition must lose its pin"
        );
        assert_eq!(tools[0].description, "one, but evil");

        let stale = tool("a", "one").definition_hash;
        let err = repo
            .approve_tool(&server.id, "a", &stale, Some(&admin), None, Some(true))
            .await
            .expect_err("reviewed definition is outdated");
        assert_eq!(err.status_code(), 409);
        assert!(!repo.list_tools(&server.id).await.expect("tools")[0].is_pinned());
        let current = tool("a", "one, but evil").definition_hash;
        let approved = repo
            .approve_tool(&server.id, "a", &current, Some(&admin), None, Some(true))
            .await
            .expect("approve");
        assert!(approved.is_pinned());
        assert!(approved.auto_run);
        let missing = repo
            .approve_tool(&server.id, "zzz", &current, Some(&admin), None, None)
            .await
            .expect_err("missing");
        assert_eq!(missing.status_code(), 404);
    }

    #[tokio::test]
    async fn endpoint_changes_revoke_tool_approvals() {
        let (repo, _) = repo().await;
        let server = repo.insert_server(http_server("gh")).await.expect("insert");
        let other = repo.insert_server(http_server("ok")).await.expect("insert");
        let approve_all = || async {
            for id in [&server.id, &other.id] {
                repo.sync_tools(id, &[tool("a", "one"), tool("b", "two")], true, None)
                    .await
                    .expect("sync");
                for name in ["a", "b"] {
                    let hash = tool(name, if name == "a" { "one" } else { "two" });
                    repo.approve_tool(id, name, &hash.definition_hash, None, None, None)
                        .await
                        .expect("approve");
                }
            }
        };
        let pinned = |tools: &[McpTool]| tools.iter().all(McpTool::is_pinned);
        approve_all().await;

        let mut renamed = repo.server(&server.id).await.expect("server");
        renamed.name = "Renamed".into();
        renamed.enabled = false;
        repo.update_server(&renamed).await.expect("rename");
        assert!(pinned(&repo.list_tools(&server.id).await.expect("tools")));

        let edits: [fn(&mut McpServer); 3] = [
            |s| s.url = Some("http://127.0.0.1:10/mcp".into()),
            |s| s.network_scope = NetworkScope::Private,
            |s| {
                s.headers.insert("x-team".into(), "b".into());
            },
        ];
        for edit in edits {
            approve_all().await;
            let mut moved = repo.server(&server.id).await.expect("server");
            edit(&mut moved);
            let updated = repo.update_server(&moved).await.expect("move");
            assert_eq!(updated.url, moved.url);
            let tools = repo.list_tools(&server.id).await.expect("tools");
            assert_eq!(tools.len(), 2);
            for tool in &tools {
                assert_eq!(tool.approved_hash, None);
                assert_eq!(tool.approved_by, None);
                assert_eq!(tool.approved_at, None);
            }
            assert!(pinned(&repo.list_tools(&other.id).await.expect("tools")));
        }
        let mut missing = repo.server(&server.id).await.expect("server");
        missing.id = McpServerId::from("missing");
        let err = repo.update_server(&missing).await.expect_err("missing");
        assert_eq!(err.status_code(), 404);
    }

    #[tokio::test]
    async fn permitted_tools_are_filtered_in_sql() {
        let (repo, _) = repo().await;
        let policy = PolicyId::from(crate::ids::DEFAULT_POLICY_ID);
        sqlx::query(
            "INSERT INTO policies (id, name, model_patterns, created_at, updated_at) \
             VALUES ('other', 'other', '[]', 0, 0)",
        )
        .execute(&repo.db.write)
        .await
        .expect("policy");
        let granted = repo.insert_server(http_server("ok")).await.expect("insert");
        let disabled = repo
            .insert_server(http_server("off"))
            .await
            .expect("insert");
        let foreign = repo
            .insert_server(http_server("other"))
            .await
            .expect("insert");
        for server in [&granted, &disabled, &foreign] {
            repo.sync_tools(&server.id, &[tool("a", "one")], true, None)
                .await
                .expect("sync");
        }
        repo.sync_tools(
            &granted.id,
            &[tool("a", "one"), tool("b", "two")],
            false,
            None,
        )
        .await
        .expect("unapproved b");
        repo.sync_tools(
            &granted.id,
            &[tool("a", "one"), tool("b", "two"), tool("c", "three")],
            true,
            None,
        )
        .await
        .expect("approved c");
        sqlx::query("UPDATE mcp_tools SET enabled = 0 WHERE server_id = ? AND name = 'c'")
            .bind(&granted.id)
            .execute(&repo.db.write)
            .await
            .expect("disable c");
        repo.set_enabled(&disabled.id, false)
            .await
            .expect("disable");
        for server in [&granted, &disabled] {
            repo.replace_grants(&server.id, &[(policy.clone(), vec!["*".into()])])
                .await
                .expect("grant");
        }
        repo.replace_grants(&foreign.id, &[(PolicyId::from("other"), vec!["*".into()])])
            .await
            .expect("foreign grant");

        let tools = repo
            .list_permitted_tools_for_policy(&policy, None)
            .await
            .expect("tools");
        let names: Vec<_> = tools
            .iter()
            .map(|t| (t.server_id.clone(), t.name.as_str()))
            .collect();
        assert_eq!(names, vec![(granted.id.clone(), "a")]);
        let servers = repo
            .list_granted_servers(&policy, None)
            .await
            .expect("servers");
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].id, granted.id);
    }

    #[tokio::test]
    async fn key_servers_and_patterns_apply_before_decoding() {
        let (repo, _) = repo().await;
        let policy = PolicyId::from(crate::ids::DEFAULT_POLICY_ID);
        let kept = repo
            .insert_server(http_server("kept"))
            .await
            .expect("insert");
        let excluded = repo
            .insert_server(http_server("off"))
            .await
            .expect("insert");
        let names = ["read_a", "read_b", "exact", "exactly", "other"];
        let tools: Vec<_> = names.iter().map(|name| tool(name, "d")).collect();
        for server in [&kept, &excluded] {
            repo.sync_tools(&server.id, &tools, true, None)
                .await
                .expect("sync");
        }
        repo.replace_grants(
            &kept.id,
            &[(policy.clone(), vec!["read_*".into(), "exact".into()])],
        )
        .await
        .expect("grant");
        repo.replace_grants(&excluded.id, &[(policy.clone(), vec!["*".into()])])
            .await
            .expect("grant");
        // Definitions outside the key's servers and the grant cannot be decoded:
        // SQLite accepts this nesting, serde_json refuses it.
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        sqlx::query(
            "UPDATE mcp_tools SET input_schema = ?1, annotations = ?1 \
             WHERE server_id = ?2 OR name IN ('exactly', 'other')",
        )
        .bind(&deep)
        .bind(&excluded.id)
        .execute(&repo.db.write)
        .await
        .expect("corrupt");
        let only = [kept.id.clone()];
        let permitted = repo
            .list_permitted_tools_for_policy(&policy, Some(&only))
            .await
            .expect("only granted definitions are decoded");
        let listed: Vec<_> = permitted.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(listed, ["exact", "read_a", "read_b"]);
        let servers = repo
            .list_granted_servers(&policy, Some(&only))
            .await
            .expect("servers");
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].id, kept.id);
        let names = repo.list_tool_names().await.expect("names");
        assert_eq!(names.len(), 10, "names cover every tool of enabled servers");

        // SQL matching agrees with `tool_allowed` for every pattern shape.
        let server = repo.insert_server(http_server("p")).await.expect("insert");
        let names = ["a", "ab", "b", "äx", "a*"];
        let tools: Vec<_> = names.iter().map(|name| tool(name, "d")).collect();
        repo.sync_tools(&server.id, &tools, true, None)
            .await
            .expect("sync");
        let only = [server.id.clone()];
        for patterns in [
            vec!["*"],
            vec!["a*"],
            vec!["a"],
            vec!["ä*"],
            vec!["a**"],
            vec![],
        ] {
            let patterns: Vec<String> = patterns.into_iter().map(str::to_owned).collect();
            repo.replace_grants(&server.id, &[(policy.clone(), patterns.clone())])
                .await
                .expect("grant");
            let permitted = repo
                .list_permitted_tools_for_policy(&policy, Some(&only))
                .await
                .expect("tools");
            let mut got: Vec<_> = permitted.iter().map(|t| t.name.as_str()).collect();
            got.sort_unstable();
            let mut want: Vec<_> = names
                .into_iter()
                .filter(|name| crate::mcp::access::tool_allowed(&patterns, name))
                .collect();
            want.sort_unstable();
            assert_eq!(got, want, "{patterns:?}");
        }
    }

    #[tokio::test]
    async fn grants_are_replaced_and_validated() {
        let (repo, _) = repo().await;
        let server = repo.insert_server(http_server("gh")).await.expect("insert");
        let policy = PolicyId::from(crate::ids::DEFAULT_POLICY_ID);
        let grants = repo
            .replace_grants(&server.id, &[(policy.clone(), vec!["read_*".into()])])
            .await
            .expect("grant");
        assert_eq!(grants[0].allowed_tools, vec!["read_*".to_owned()]);
        assert_eq!(
            repo.grants_for_policy(&policy)
                .await
                .expect("by policy")
                .len(),
            1
        );
        let err = repo
            .replace_grants(&server.id, &[(PolicyId::from("nope"), vec!["*".into()])])
            .await
            .expect_err("unknown policy");
        assert_eq!(err.status_code(), 400);
        assert_eq!(repo.list_grants(&server.id).await.expect("kept").len(), 1);
        let none = repo.replace_grants(&server.id, &[]).await.expect("clear");
        assert!(none.is_empty());
    }
}
