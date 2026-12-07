//! The authenticated caller and its effective permissions.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::ids::{ApiKeyId, McpServerId, PolicyId, UserId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserRole {
    Admin,
    User,
}

impl UserRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::User => "user",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "admin" => Some(Self::Admin),
            "user" => Some(Self::User),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserStatus {
    Active,
    Disabled,
}

impl UserStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Disabled => "disabled",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "active" => Some(Self::Active),
            "disabled" => Some(Self::Disabled),
            _ => None,
        }
    }
}

/// What an API key may be used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyScope {
    /// `/v1/*` inference endpoints.
    Inference,
    /// The `/mcp` gateway.
    Mcp,
}

impl KeyScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inference => "inference",
            Self::Mcp => "mcp",
        }
    }
}

/// How the request authenticated.
#[derive(Clone, PartialEq, Eq)]
pub enum AuthVia {
    /// Browser session (cookie). Used for `/api/*` and `/auth/*`.
    Session {
        /// SHA-256 of the session token (the `sessions.token_hash` value).
        session_hash: [u8; 32],
        /// The session's CSRF token, compared against `X-CSRF-Token`.
        csrf_token: String,
    },
    /// API key. Used for `/v1/*` and `/mcp`; never for `/api/*`.
    ApiKey {
        key_id: ApiKeyId,
        scopes: BTreeSet<KeyScope>,
        /// Extra model restriction; empty means "inherit the policy".
        model_patterns: Vec<String>,
        /// Extra MCP server restriction; empty means "inherit the policy".
        mcp_servers: Vec<McpServerId>,
    },
}

impl std::fmt::Debug for AuthVia {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Session { .. } => f.write_str("Session(<redacted>)"),
            Self::ApiKey { key_id, scopes, .. } => f
                .debug_struct("ApiKey")
                .field("key_id", key_id)
                .field("scopes", scopes)
                .finish_non_exhaustive(),
        }
    }
}

/// The effective policy, loaded with the principal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySnapshot {
    pub id: PolicyId,
    pub name: String,
    /// Allowed model name patterns (exact or trailing `*`).
    pub model_patterns: Vec<String>,
    pub max_api_keys: u32,
    pub api_key_max_ttl_secs: Option<i64>,
    pub rpm_limit: Option<u32>,
    pub tpm_limit: Option<u32>,
    pub max_concurrency: Option<u32>,
    pub max_output_tokens: Option<u32>,
    /// Budgets in nano-USD (1 USD = 1_000_000_000).
    pub daily_budget_nusd: Option<i64>,
    pub monthly_budget_nusd: Option<i64>,
    pub mcp_enabled: bool,
}

impl PolicySnapshot {
    pub fn allows_model(&self, model: &str) -> bool {
        self.model_patterns
            .iter()
            .any(|pattern| matches_model_pattern(pattern, model))
    }
}

/// An authenticated user, plus how they authenticated.
#[derive(Debug, Clone)]
pub struct Principal {
    pub user_id: UserId,
    pub login: String,
    pub display_name: String,
    pub role: UserRole,
    pub status: UserStatus,
    pub policy: Arc<PolicySnapshot>,
    pub via: AuthVia,
}

impl Principal {
    pub fn is_admin(&self) -> bool {
        self.role == UserRole::Admin && self.status == UserStatus::Active
    }

    pub fn is_session(&self) -> bool {
        matches!(self.via, AuthVia::Session { .. })
    }

    pub fn api_key_id(&self) -> Option<&ApiKeyId> {
        match &self.via {
            AuthVia::ApiKey { key_id, .. } => Some(key_id),
            AuthVia::Session { .. } => None,
        }
    }

    /// Sessions carry every scope; API keys only their granted scopes.
    pub fn has_scope(&self, scope: KeyScope) -> bool {
        match &self.via {
            AuthVia::Session { .. } => true,
            AuthVia::ApiKey { scopes, .. } => scopes.contains(&scope),
        }
    }

    /// The policy allows the model, and so does the API key restriction.
    pub fn can_use_model(&self, model: &str) -> bool {
        if self.status != UserStatus::Active || !self.policy.allows_model(model) {
            return false;
        }
        match &self.via {
            AuthVia::ApiKey { model_patterns, .. } if !model_patterns.is_empty() => model_patterns
                .iter()
                .any(|pattern| matches_model_pattern(pattern, model)),
            _ => true,
        }
    }

    /// The API key restriction on MCP servers (policy access is checked by
    /// the tool hub against `mcp_access`).
    pub fn key_allows_mcp_server(&self, server: &McpServerId) -> bool {
        match &self.via {
            AuthVia::ApiKey { mcp_servers, .. } if !mcp_servers.is_empty() => {
                mcp_servers.contains(server)
            }
            _ => true,
        }
    }

    pub fn csrf_token(&self) -> Option<&str> {
        match &self.via {
            AuthVia::Session { csrf_token, .. } => Some(csrf_token),
            AuthVia::ApiKey { .. } => None,
        }
    }
}

/// Exact match, or prefix match when `pattern` ends with `*`. `*` alone
/// matches everything. No other wildcard syntax exists (never a regex).
pub fn matches_model_pattern(pattern: &str, model: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => model.starts_with(prefix),
        None => pattern == model,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(patterns: &[&str]) -> Arc<PolicySnapshot> {
        Arc::new(PolicySnapshot {
            id: PolicyId::from("p"),
            name: "p".into(),
            model_patterns: patterns.iter().map(|p| (*p).to_owned()).collect(),
            max_api_keys: 10,
            api_key_max_ttl_secs: None,
            rpm_limit: None,
            tpm_limit: None,
            max_concurrency: None,
            max_output_tokens: None,
            daily_budget_nusd: None,
            monthly_budget_nusd: None,
            mcp_enabled: true,
        })
    }

    fn principal(policy: Arc<PolicySnapshot>, via: AuthVia) -> Principal {
        Principal {
            user_id: UserId::from("u1"),
            login: "alice".into(),
            display_name: "Alice".into(),
            role: UserRole::User,
            status: UserStatus::Active,
            policy,
            via,
        }
    }

    #[test]
    fn pattern_matching_is_exact_or_trailing_star() {
        assert!(matches_model_pattern("*", "anything"));
        assert!(matches_model_pattern("gpt-*", "gpt-6"));
        assert!(!matches_model_pattern("gpt-*", "my-gpt-6"));
        assert!(matches_model_pattern("llama3", "llama3"));
        assert!(!matches_model_pattern("llama3", "llama3.1"));
        assert!(!matches_model_pattern("llama.*", "llamaX"));
        assert!(!matches_model_pattern("*-mini", "o4-mini"));
    }

    #[test]
    fn api_key_patterns_narrow_the_policy() {
        let via = AuthVia::ApiKey {
            key_id: ApiKeyId::from("k1"),
            scopes: BTreeSet::from([KeyScope::Inference]),
            model_patterns: vec!["llama*".into()],
            mcp_servers: vec![McpServerId::from("s1")],
        };
        let p = principal(policy(&["llama*", "qwen*"]), via);
        assert!(p.can_use_model("llama3"));
        assert!(!p.can_use_model("qwen3"));
        assert!(p.has_scope(KeyScope::Inference));
        assert!(!p.has_scope(KeyScope::Mcp));
        assert!(p.key_allows_mcp_server(&McpServerId::from("s1")));
        assert!(!p.key_allows_mcp_server(&McpServerId::from("s2")));
        assert!(!p.is_session());
    }

    #[test]
    fn key_cannot_widen_policy_and_disabled_users_get_nothing() {
        let via = AuthVia::ApiKey {
            key_id: ApiKeyId::from("k1"),
            scopes: BTreeSet::from([KeyScope::Inference]),
            model_patterns: vec!["*".into()],
            mcp_servers: Vec::new(),
        };
        let mut p = principal(policy(&["llama*"]), via);
        assert!(!p.can_use_model("gpt-6"));
        p.status = UserStatus::Disabled;
        assert!(!p.can_use_model("llama3"));
    }

    #[test]
    fn session_debug_hides_tokens() {
        let via = AuthVia::Session {
            session_hash: [7u8; 32],
            csrf_token: "csrf-secret".into(),
        };
        let p = principal(policy(&["*"]), via);
        assert!(!format!("{p:?}").contains("csrf-secret"));
        assert_eq!(p.csrf_token(), Some("csrf-secret"));
        assert!(p.has_scope(KeyScope::Mcp));
    }
}
