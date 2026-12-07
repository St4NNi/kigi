//! Policy and API key access checks plus definition hash pinning.
//! Owned by the MCP hub, gateway and web search workstream.

use std::sync::Arc;

use crate::auth::principal::{AuthVia, KeyScope, Principal, UserStatus, matches_model_pattern};
use crate::db::mcp::{McpGrant, McpServer, McpTool};
use crate::db::{Db, users};
use crate::error::AppError;
use crate::ids::McpServerId;

/// Why a tool is not usable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    UserInactive,
    PolicyDisablesMcp,
    KeyLacksScope,
    KeyExcludesServer,
    ServerDisabled,
    NoPolicyGrant,
    ToolNotGranted,
    ToolDisabled,
    /// The definition changed since approval, or was never approved.
    NotApproved,
}

impl Denial {
    pub fn message(self) -> &'static str {
        match self {
            Self::UserInactive => "the account is disabled",
            Self::PolicyDisablesMcp => "the policy does not allow MCP tools",
            Self::KeyLacksScope => "the API key lacks the mcp scope",
            Self::KeyExcludesServer => "the API key does not allow this MCP server",
            Self::ServerDisabled => "the MCP server is disabled",
            Self::NoPolicyGrant => "the policy has no access to this MCP server",
            Self::ToolNotGranted => "the policy does not allow this tool",
            Self::ToolDisabled => "the tool is disabled",
            Self::NotApproved => "the tool definition is not approved",
        }
    }

    pub fn into_error(self) -> AppError {
        AppError::forbidden(self.message())
    }
}

/// Exact tool names, or a prefix with a trailing `*`.
pub fn tool_allowed(patterns: &[String], tool: &str) -> bool {
    patterns
        .iter()
        .any(|pattern| matches_model_pattern(pattern, tool))
}

/// The principal with account status, role and policy read again, so a change
/// applies to requests authenticated before it. `None` once the user is gone.
pub async fn current_principal(
    db: &Db,
    principal: &Principal,
) -> Result<Option<Principal>, AppError> {
    let Some(user) = users::get(db, &principal.user_id).await? else {
        return Ok(None);
    };
    let policy = users::load_policy(db, user.policy_id.as_ref()).await?;
    Ok(Some(Principal {
        status: user.status(),
        role: user.role(),
        policy: Arc::new(policy),
        ..principal.clone()
    }))
}

/// The API key's MCP server list, or `None` when every server is allowed.
pub fn key_servers(principal: &Principal) -> Option<&[McpServerId]> {
    match &principal.via {
        AuthVia::ApiKey { mcp_servers, .. } if !mcp_servers.is_empty() => Some(mcp_servers),
        _ => None,
    }
}

/// Checks that do not depend on a server: active user, policy and key scope.
pub fn check_principal(principal: &Principal) -> Result<(), Denial> {
    if principal.status != UserStatus::Active {
        return Err(Denial::UserInactive);
    }
    if !principal.policy.mcp_enabled {
        return Err(Denial::PolicyDisablesMcp);
    }
    if !principal.has_scope(KeyScope::Mcp) {
        return Err(Denial::KeyLacksScope);
    }
    Ok(())
}

/// Every check for one tool. `grant` is the principal's policy grant for the
/// tool's server, if any.
pub fn check_tool(
    principal: &Principal,
    server: &McpServer,
    grant: Option<&McpGrant>,
    tool: &McpTool,
) -> Result<(), Denial> {
    check_principal(principal)?;
    if !principal.key_allows_mcp_server(&server.id) {
        return Err(Denial::KeyExcludesServer);
    }
    if !server.enabled {
        return Err(Denial::ServerDisabled);
    }
    let grant = grant
        .filter(|grant| grant.server_id == server.id && grant.policy_id == principal.policy.id)
        .ok_or(Denial::NoPolicyGrant)?;
    if !tool_allowed(&grant.allowed_tools, &tool.name) {
        return Err(Denial::ToolNotGranted);
    }
    if !tool.enabled {
        return Err(Denial::ToolDisabled);
    }
    if !tool.is_pinned() {
        return Err(Denial::NotApproved);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    use serde_json::json;

    use super::*;
    use crate::auth::principal::{PolicySnapshot, UserRole};
    use crate::db::mcp::{McpSource, McpTransport};
    use crate::ids::{ApiKeyId, PolicyId, UserId};
    use crate::net::NetworkScope;

    fn principal(via: AuthVia) -> Principal {
        Principal {
            user_id: UserId::from("u"),
            login: "u".into(),
            display_name: "U".into(),
            role: UserRole::User,
            status: UserStatus::Active,
            policy: Arc::new(PolicySnapshot {
                id: PolicyId::from("p"),
                name: "p".into(),
                model_patterns: vec!["*".into()],
                max_api_keys: 1,
                api_key_max_ttl_secs: None,
                rpm_limit: None,
                tpm_limit: None,
                max_concurrency: None,
                max_output_tokens: None,
                daily_budget_nusd: None,
                monthly_budget_nusd: None,
                mcp_enabled: true,
            }),
            via,
        }
    }

    fn session() -> AuthVia {
        AuthVia::Session {
            session_hash: [0; 32],
            csrf_token: "c".into(),
        }
    }

    fn key(scopes: &[KeyScope], servers: &[&str]) -> AuthVia {
        AuthVia::ApiKey {
            key_id: ApiKeyId::from("k"),
            scopes: scopes.iter().copied().collect::<BTreeSet<_>>(),
            model_patterns: Vec::new(),
            mcp_servers: servers.iter().map(|s| McpServerId::from(*s)).collect(),
        }
    }

    fn server(id: &str) -> McpServer {
        McpServer {
            id: McpServerId::from(id),
            slug: id.into(),
            name: id.into(),
            transport: McpTransport::Http,
            url: Some("http://127.0.0.1/mcp".into()),
            network_scope: NetworkScope::Loopback,
            auth_secret_id: None,
            headers: BTreeMap::new(),
            config_key: None,
            enabled: true,
            source: McpSource::Admin,
            tool_timeout_ms: 1000,
            status: None,
            last_error: None,
            last_synced_at: None,
            created_at: 0,
            updated_at: 0,
        }
    }

    fn tool(server: &str, name: &str) -> McpTool {
        McpTool {
            server_id: McpServerId::from(server),
            name: name.into(),
            title: None,
            description: String::new(),
            input_schema: json!({}),
            annotations: json!({}),
            definition_hash: "h1".into(),
            approved_hash: Some("h1".into()),
            approved_by: None,
            approved_at: None,
            enabled: true,
            auto_run: false,
            first_seen_at: 0,
            last_seen_at: 0,
            updated_at: 0,
        }
    }

    fn grant(server: &str, tools: &[&str]) -> McpGrant {
        McpGrant {
            server_id: McpServerId::from(server),
            policy_id: PolicyId::from("p"),
            allowed_tools: tools.iter().map(|t| (*t).to_owned()).collect(),
        }
    }

    #[test]
    fn all_checks_pass_for_a_granted_pinned_tool() {
        let p = principal(session());
        let g = grant("s1", &["*"]);
        assert_eq!(
            check_tool(&p, &server("s1"), Some(&g), &tool("s1", "t")),
            Ok(())
        );
    }

    #[test]
    fn principal_checks() {
        let mut p = principal(session());
        p.status = UserStatus::Disabled;
        assert_eq!(check_principal(&p), Err(Denial::UserInactive));
        let mut p = principal(session());
        Arc::make_mut(&mut p.policy).mcp_enabled = false;
        assert_eq!(check_principal(&p), Err(Denial::PolicyDisablesMcp));
        let p = principal(key(&[KeyScope::Inference], &[]));
        assert_eq!(check_principal(&p), Err(Denial::KeyLacksScope));
        let p = principal(key(&[KeyScope::Mcp], &[]));
        assert_eq!(check_principal(&p), Ok(()));
    }

    #[test]
    fn key_server_list_narrows_access() {
        let p = principal(key(&[KeyScope::Mcp], &["s2"]));
        let g = grant("s1", &["*"]);
        assert_eq!(
            check_tool(&p, &server("s1"), Some(&g), &tool("s1", "t")),
            Err(Denial::KeyExcludesServer)
        );
        let g2 = grant("s2", &["*"]);
        assert_eq!(
            check_tool(&p, &server("s2"), Some(&g2), &tool("s2", "t")),
            Ok(())
        );
    }

    #[test]
    fn server_grant_and_tool_flags_are_enforced() {
        let p = principal(session());
        let mut disabled = server("s1");
        disabled.enabled = false;
        let g = grant("s1", &["read_*", "write_file"]);
        let t = tool("s1", "read_dir");
        assert_eq!(
            check_tool(&p, &disabled, Some(&g), &t),
            Err(Denial::ServerDisabled)
        );
        assert_eq!(
            check_tool(&p, &server("s1"), None, &t),
            Err(Denial::NoPolicyGrant)
        );
        let other_policy = McpGrant {
            policy_id: PolicyId::from("other"),
            ..g.clone()
        };
        assert_eq!(
            check_tool(&p, &server("s1"), Some(&other_policy), &t),
            Err(Denial::NoPolicyGrant)
        );
        assert_eq!(check_tool(&p, &server("s1"), Some(&g), &t), Ok(()));
        assert_eq!(
            check_tool(&p, &server("s1"), Some(&g), &tool("s1", "write_file")),
            Ok(())
        );
        assert_eq!(
            check_tool(&p, &server("s1"), Some(&g), &tool("s1", "write_files")),
            Err(Denial::ToolNotGranted)
        );
        let mut off = tool("s1", "read_dir");
        off.enabled = false;
        assert_eq!(
            check_tool(&p, &server("s1"), Some(&g), &off),
            Err(Denial::ToolDisabled)
        );
    }

    #[test]
    fn key_server_lists_are_exposed_for_queries() {
        assert_eq!(key_servers(&principal(session())), None);
        assert_eq!(key_servers(&principal(key(&[KeyScope::Mcp], &[]))), None);
        let narrowed = principal(key(&[KeyScope::Mcp], &["s1"]));
        assert_eq!(key_servers(&narrowed), Some(&[McpServerId::from("s1")][..]));
    }

    #[test]
    fn unapproved_or_changed_definitions_are_blocked() {
        let p = principal(session());
        let g = grant("s1", &["*"]);
        let mut changed = tool("s1", "t");
        changed.definition_hash = "h2".into();
        assert_eq!(
            check_tool(&p, &server("s1"), Some(&g), &changed),
            Err(Denial::NotApproved)
        );
        let mut never = tool("s1", "t");
        never.approved_hash = None;
        assert_eq!(
            check_tool(&p, &server("s1"), Some(&g), &never),
            Err(Denial::NotApproved)
        );
    }
}
