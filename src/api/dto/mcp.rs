//! MCP DTOs (servers, tools, access, search and fetch settings).
//! Owned by the MCP hub, gateway and web search workstream.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::db::mcp::{McpGrant, McpServer, McpTool};
use crate::ids::{McpServerId, PolicyId};
use crate::mcp::fetch::FetchConfig;
use crate::mcp::names::qualified_name;
use crate::mcp::search::{SearchConfig, SearchProviderKind};
use crate::net::NetworkScope;
use crate::state::ToolDescriptor;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdminMcpToolDto {
    pub server_id: McpServerId,
    pub name: String,
    pub qualified_name: String,
    pub title: Option<String>,
    pub description: String,
    pub input_schema: Value,
    pub definition_hash: String,
    pub approved_hash: Option<String>,
    /// The approved hash equals the current definition hash.
    pub pinned: bool,
    pub enabled: bool,
    pub auto_run: bool,
    pub approved_at: Option<i64>,
}

impl AdminMcpToolDto {
    pub fn new(slug: &str, tool: McpTool) -> Self {
        Self {
            qualified_name: qualified_name(slug, &tool.name),
            pinned: tool.is_pinned(),
            server_id: tool.server_id,
            name: tool.name,
            title: tool.title,
            description: tool.description,
            input_schema: tool.input_schema,
            definition_hash: tool.definition_hash,
            approved_hash: tool.approved_hash,
            enabled: tool.enabled,
            auto_run: tool.auto_run,
            approved_at: tool.approved_at,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessGrantDto {
    pub policy_id: PolicyId,
    pub allowed_tools: Vec<String>,
}

impl From<McpGrant> for AccessGrantDto {
    fn from(grant: McpGrant) -> Self {
        Self {
            policy_id: grant.policy_id,
            allowed_tools: grant.allowed_tools,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdminMcpServerDto {
    pub id: McpServerId,
    pub slug: String,
    pub name: String,
    /// `http`, `stdio` or `builtin`.
    pub transport: String,
    pub url: Option<String>,
    pub network_scope: NetworkScope,
    pub has_auth_secret: bool,
    pub headers: BTreeMap<String, String>,
    pub config_key: Option<String>,
    pub enabled: bool,
    /// `admin`, `config` or `builtin`.
    pub source: String,
    pub tool_timeout_ms: i64,
    pub status: Option<String>,
    pub last_error: Option<String>,
    pub last_synced_at: Option<i64>,
    pub tools: Vec<AdminMcpToolDto>,
    pub access: Vec<AccessGrantDto>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl AdminMcpServerDto {
    pub fn new(server: McpServer, tools: Vec<McpTool>, grants: Vec<McpGrant>) -> Self {
        Self {
            tools: tools
                .into_iter()
                .map(|tool| AdminMcpToolDto::new(&server.slug, tool))
                .collect(),
            access: grants.into_iter().map(AccessGrantDto::from).collect(),
            transport: server.transport.as_str().to_owned(),
            source: server.source.as_str().to_owned(),
            has_auth_secret: server.auth_secret_id.is_some(),
            id: server.id,
            slug: server.slug,
            name: server.name,
            url: server.url,
            network_scope: server.network_scope,
            headers: server.headers,
            config_key: server.config_key,
            enabled: server.enabled,
            tool_timeout_ms: server.tool_timeout_ms,
            status: server.status,
            last_error: server.last_error,
            last_synced_at: server.last_synced_at,
            created_at: server.created_at,
            updated_at: server.updated_at,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServersResponse {
    pub servers: Vec<AdminMcpServerDto>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerResponse {
    pub server: AdminMcpServerDto,
}

/// `POST /api/admin/mcp/servers`. Only `transport: "http"` is accepted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateMcpServerRequest {
    pub slug: String,
    #[serde(default)]
    pub name: Option<String>,
    pub transport: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub network_scope: Option<NetworkScope>,
    /// Sent as `Authorization: Bearer`; stored encrypted, never returned.
    #[serde(default)]
    pub auth_secret: Option<String>,
    #[serde(default)]
    pub headers: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub tool_timeout_ms: Option<i64>,
    /// Approve the tools found by the first sync.
    #[serde(default)]
    pub auto_approve: bool,
}

/// `PATCH /api/admin/mcp/servers/{id}`. `auth_secret`: omitted or null keeps
/// the secret, an empty string clears it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateMcpServerRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub network_scope: Option<NetworkScope>,
    #[serde(default)]
    pub auth_secret: Option<String>,
    #[serde(default)]
    pub headers: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub tool_timeout_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncResponse {
    pub server: AdminMcpServerDto,
    pub tools_discovered: u64,
    pub tools_changed: u64,
}

/// `POST .../tools/{tool}/approve`. `definition_hash` is the definition the
/// admin reviewed; the request fails with 409 when the tool changed since.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproveToolRequest {
    pub definition_hash: String,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub auto_run: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolResponse {
    pub tool: AdminMcpToolDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessUpdateRequest {
    pub grants: Vec<AccessGrantDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessResponse {
    pub access: Vec<AccessGrantDto>,
}

/// `GET /api/admin/search`. The API key itself is never returned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchSettingsDto {
    pub enabled: bool,
    pub provider: SearchProviderKind,
    pub base_url: String,
    pub network_scope: NetworkScope,
    pub has_api_key: bool,
    pub max_results: u32,
    pub timeout_ms: u64,
    pub auto_run: bool,
}

impl From<&SearchConfig> for SearchSettingsDto {
    fn from(config: &SearchConfig) -> Self {
        Self {
            enabled: config.enabled,
            provider: config.provider,
            base_url: config.base_url.clone(),
            network_scope: config.network_scope,
            has_api_key: config.api_key_secret_id.is_some(),
            max_results: config.max_results,
            timeout_ms: config.timeout_ms,
            auto_run: config.auto_run,
        }
    }
}

/// `PUT /api/admin/search`. `api_key`: omitted or null keeps the key, an
/// empty string clears it. An empty `base_url` means the provider default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateSearchRequest {
    pub enabled: bool,
    pub provider: SearchProviderKind,
    #[serde(default)]
    pub base_url: String,
    pub network_scope: NetworkScope,
    pub max_results: u32,
    pub timeout_ms: u64,
    pub auto_run: bool,
    /// Accepted for symmetry with the `GET` shape and ignored.
    #[serde(default)]
    pub has_api_key: Option<bool>,
    #[serde(default)]
    pub api_key: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchTestRequest {
    #[serde(default)]
    pub query: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchTestResponse {
    pub ok: bool,
    pub results_count: usize,
    pub sample_titles: Vec<String>,
    pub error: Option<String>,
}

/// `GET` and `PUT /api/admin/fetch`. In a `PUT`, omitted fields take their
/// defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FetchConfigDto {
    pub enabled: bool,
    pub auto_run: bool,
    pub allow_http: bool,
    pub blocked_cidrs: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub blocked_domains: Vec<String>,
    pub max_response_bytes: usize,
    pub max_output_chars: usize,
    pub timeout_ms: u64,
    pub max_redirects: u8,
}

impl Default for FetchConfigDto {
    fn default() -> Self {
        Self::from(&FetchConfig::default())
    }
}

impl From<&FetchConfig> for FetchConfigDto {
    fn from(config: &FetchConfig) -> Self {
        Self {
            enabled: config.enabled,
            auto_run: config.auto_run,
            allow_http: config.allow_http,
            blocked_cidrs: config.blocked_cidrs.clone(),
            allowed_domains: config.allowed_domains.clone(),
            blocked_domains: config.blocked_domains.clone(),
            max_response_bytes: config.max_response_bytes,
            max_output_chars: config.max_output_chars,
            timeout_ms: config.timeout_ms,
            max_redirects: config.max_redirects,
        }
    }
}

impl From<FetchConfigDto> for FetchConfig {
    fn from(dto: FetchConfigDto) -> Self {
        Self {
            enabled: dto.enabled,
            auto_run: dto.auto_run,
            allow_http: dto.allow_http,
            blocked_cidrs: dto.blocked_cidrs,
            allowed_domains: dto.allowed_domains,
            blocked_domains: dto.blocked_domains,
            max_response_bytes: dto.max_response_bytes,
            max_output_chars: dto.max_output_chars,
            timeout_ms: dto.timeout_ms,
            max_redirects: dto.max_redirects,
        }
    }
}

/// `POST /api/admin/fetch/test`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchTestRequest {
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchTestResponse {
    pub ok: bool,
    pub status: Option<u16>,
    pub title: Option<String>,
    pub bytes_read: usize,
    pub excerpt: Option<String>,
    pub error: Option<String>,
}

/// `GET /api/portal/tools`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PortalToolsResponse {
    pub tools: Vec<ToolDescriptor>,
}
