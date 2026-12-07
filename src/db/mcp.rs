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

    /// Writes every editable column of `server` and bumps `updated_at`.
    pub async fn update_server(&self, server: &McpServer) -> Result<McpServer, AppError> {
        let result = sqlx::query(
            "UPDATE mcp_servers SET name = ?, url = ?, network_scope = ?, auth_secret_id = ?, \
             headers = ?, enabled = ?, tool_timeout_ms = ?, updated_at = ? WHERE id = ?",
        )
        .bind(&server.name)
        .bind(&server.url)
        .bind(server.network_scope.as_str())
        .bind(&server.auth_secret_id)
        .bind(serde_json::to_string(&server.headers)?)
        .bind(bool_to_int(server.enabled))
        .bind(server.tool_timeout_ms)
        .bind(self.clock.now_unix())
        .bind(&server.id)
        .execute(&self.db.write)
        .await
        .map_err(|e| unique_violation(e, "MCP server"))?;
        if result.rows_affected() == 0 {
            return Err(AppError::not_found("MCP server"));
        }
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
}
