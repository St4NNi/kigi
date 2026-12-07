//! Identity DTOs (auth status, login, me, users, keys, OIDC settings).
//! Request bodies reject unknown fields, so no column can be mass-assigned.

use std::collections::BTreeMap;

use secrecy::SecretString;
use serde::{Deserialize, Deserializer, Serialize};

use crate::auth::oidc::OidcSettings;
use crate::auth::principal::{KeyScope, PolicySnapshot, UserRole, UserStatus};
use crate::auth::session::AuthMethod;
use crate::config::LocalLoginMode;
use crate::db::keys::ApiKeyRow;
use crate::db::users::{UserRow, UserWithKeys};
use crate::ids::{ApiKeyId, McpServerId, PolicyId, UserId};
use crate::net::NetworkScope;

/// Tells an absent field (`None`) from an explicit `null` (`Some(None)`).
pub fn double_option<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// `GET /healthz`.
#[derive(Debug, Clone, Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub version: &'static str,
    pub uptime_secs: i64,
}

/// `GET /auth/status`.
#[derive(Debug, Clone, Serialize)]
pub struct AuthStatus {
    pub setup_required: bool,
    pub local_login: LocalLoginMode,
    pub oidc_enabled: bool,
    pub oidc_display_name: String,
    pub pq_tls_active: bool,
    pub pq_preferred_group: String,
}

/// `POST /auth/setup`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupRequest {
    pub setup_token: SecretString,
    pub login: String,
    pub display_name: String,
    #[serde(default)]
    pub email: Option<String>,
    pub password: SecretString,
}

/// `POST /auth/login`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginRequest {
    pub login: String,
    pub password: SecretString,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UserSummary {
    pub id: UserId,
    pub login: String,
    pub email: Option<String>,
    pub display_name: String,
    pub role: UserRole,
    pub status: UserStatus,
    /// The effective policy (the default policy when none is assigned).
    pub policy_id: PolicyId,
    pub auth_method: AuthMethod,
    pub created_at: i64,
    pub last_login_at: Option<i64>,
}

/// How an account signs in: `oidc` when linked to an identity provider.
pub fn account_method(user: &UserRow) -> AuthMethod {
    if user.is_oidc() {
        AuthMethod::Oidc
    } else {
        AuthMethod::Local
    }
}

impl UserSummary {
    pub fn new(user: &UserRow, default_policy: &PolicyId, auth_method: AuthMethod) -> Self {
        Self {
            id: user.id.clone(),
            login: user.login.clone(),
            email: user.email.clone(),
            display_name: user.display_name.clone(),
            role: user.role(),
            status: user.status(),
            policy_id: user
                .policy_id
                .clone()
                .unwrap_or_else(|| default_policy.clone()),
            auth_method,
            created_at: user.created_at,
            last_login_at: user.last_login_at,
        }
    }
}

/// `POST /auth/setup` and `POST /auth/login` responses.
#[derive(Debug, Clone, Serialize)]
pub struct SessionResponse {
    pub user: UserSummary,
    pub csrf_token: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicySummary {
    pub id: PolicyId,
    pub name: String,
    pub model_patterns: Vec<String>,
    pub max_api_keys: u32,
    pub api_key_max_ttl_secs: Option<i64>,
    pub rpm_limit: Option<u32>,
    pub tpm_limit: Option<u32>,
    pub max_concurrency: Option<u32>,
    pub max_output_tokens: Option<u32>,
    pub daily_budget_nusd: Option<i64>,
    pub monthly_budget_nusd: Option<i64>,
    pub mcp_enabled: bool,
}

impl From<&PolicySnapshot> for PolicySummary {
    fn from(policy: &PolicySnapshot) -> Self {
        Self {
            id: policy.id.clone(),
            name: policy.name.clone(),
            model_patterns: policy.model_patterns.clone(),
            max_api_keys: policy.max_api_keys,
            api_key_max_ttl_secs: policy.api_key_max_ttl_secs,
            rpm_limit: policy.rpm_limit,
            tpm_limit: policy.tpm_limit,
            max_concurrency: policy.max_concurrency,
            max_output_tokens: policy.max_output_tokens,
            daily_budget_nusd: policy.daily_budget_nusd,
            monthly_budget_nusd: policy.monthly_budget_nusd,
            mcp_enabled: policy.mcp_enabled,
        }
    }
}

/// `GET /api/portal/me`.
#[derive(Debug, Clone, Serialize)]
pub struct MeResponse {
    pub user: UserSummary,
    pub policy: PolicySummary,
    pub csrf_token: String,
}

/// `POST /api/portal/me/password`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangePasswordRequest {
    pub current_password: SecretString,
    pub new_password: SecretString,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApiKeySummary {
    pub id: ApiKeyId,
    pub name: String,
    pub display_hint: String,
    pub scopes: Vec<KeyScope>,
    pub model_patterns: Vec<String>,
    pub mcp_servers: Vec<McpServerId>,
    pub rpm_limit: Option<i64>,
    pub tpm_limit: Option<i64>,
    pub daily_budget_nusd: Option<i64>,
    pub monthly_budget_nusd: Option<i64>,
    pub expires_at: Option<i64>,
    pub last_used_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
}

impl From<&ApiKeyRow> for ApiKeySummary {
    fn from(key: &ApiKeyRow) -> Self {
        Self {
            id: key.id.clone(),
            name: key.name.clone(),
            display_hint: key.display_hint.clone(),
            scopes: key.scopes(),
            model_patterns: key.model_patterns(),
            mcp_servers: key.mcp_servers(),
            rpm_limit: key.rpm_limit,
            tpm_limit: key.tpm_limit,
            daily_budget_nusd: key.daily_budget_nusd,
            monthly_budget_nusd: key.monthly_budget_nusd,
            expires_at: key.expires_at,
            last_used_at: key.last_used_at,
            revoked_at: key.revoked_at,
            created_at: key.created_at,
        }
    }
}

/// `GET /api/portal/keys`.
#[derive(Debug, Clone, Serialize)]
pub struct KeyListResponse {
    pub keys: Vec<ApiKeySummary>,
}

/// `POST /api/portal/keys`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateKeyRequest {
    pub name: String,
    #[serde(default)]
    pub scopes: Option<Vec<KeyScope>>,
    #[serde(default)]
    pub model_patterns: Option<Vec<String>>,
    #[serde(default)]
    pub mcp_servers: Option<Vec<String>>,
    #[serde(default)]
    pub rpm_limit: Option<i64>,
    #[serde(default)]
    pub tpm_limit: Option<i64>,
    #[serde(default)]
    pub daily_budget_nusd: Option<i64>,
    #[serde(default)]
    pub monthly_budget_nusd: Option<i64>,
    #[serde(default)]
    pub ttl_secs: Option<i64>,
}

/// `POST /api/portal/keys` response. The plaintext key is shown only here.
#[derive(Debug, Clone, Serialize)]
pub struct CreatedKeyResponse {
    pub key: ApiKeySummary,
    pub plaintext_key: String,
}

/// `POST /api/portal/keys/{id}/rotate`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateKeyRequest {
    #[serde(default)]
    pub grace_secs: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RotatedKeyResponse {
    pub key: ApiKeySummary,
    pub plaintext_key: String,
    pub previous_key_id: ApiKeyId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdminUserSummary {
    #[serde(flatten)]
    pub user: UserSummary,
    pub oidc_issuer: Option<String>,
    pub oidc_groups: Vec<String>,
    pub failed_logins: i64,
    pub locked_until: Option<i64>,
    pub api_key_count: i64,
}

impl AdminUserSummary {
    pub fn new(row: &UserWithKeys, default_policy: &PolicyId) -> Self {
        let user = &row.user;
        Self {
            user: UserSummary::new(user, default_policy, account_method(user)),
            oidc_issuer: user.oidc_issuer.clone(),
            oidc_groups: user.groups(),
            failed_logins: user.failed_logins,
            locked_until: user.locked_until,
            api_key_count: row.api_key_count,
        }
    }
}

/// `GET /api/admin/users`.
#[derive(Debug, Clone, Serialize)]
pub struct UsersResponse {
    pub users: Vec<AdminUserSummary>,
}

/// `POST` and `PATCH /api/admin/users*` responses.
#[derive(Debug, Clone, Serialize)]
pub struct UserResponse {
    pub user: AdminUserSummary,
}

/// `POST /api/admin/users`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateUserRequest {
    pub login: String,
    pub display_name: String,
    #[serde(default)]
    pub email: Option<String>,
    pub password: SecretString,
    pub role: UserRole,
    #[serde(default)]
    pub policy_id: Option<PolicyId>,
}

/// `PATCH /api/admin/users/{id}`.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateUserRequest {
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default, deserialize_with = "double_option")]
    pub email: Option<Option<String>>,
    #[serde(default)]
    pub role: Option<UserRole>,
    #[serde(default)]
    pub status: Option<UserStatus>,
    #[serde(default, deserialize_with = "double_option")]
    pub policy_id: Option<Option<PolicyId>>,
    #[serde(default)]
    pub password: Option<SecretString>,
}

/// `POST /api/admin/users/{id}/revoke-sessions`.
#[derive(Debug, Clone, Serialize)]
pub struct RevokedResponse {
    pub revoked: u64,
}

/// `GET /api/admin/oidc`. Never carries the client secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OidcSettingsDto {
    pub enabled: bool,
    pub display_name: String,
    pub issuer_url: String,
    pub client_id: String,
    pub has_client_secret: bool,
    pub network_scope: NetworkScope,
    pub scopes: Vec<String>,
    pub groups_claim: String,
    pub admin_groups: Vec<String>,
    pub group_policies: BTreeMap<String, PolicyId>,
    pub auto_provision: bool,
}

impl From<&OidcSettings> for OidcSettingsDto {
    fn from(settings: &OidcSettings) -> Self {
        Self {
            enabled: settings.enabled,
            display_name: settings.display_name.clone(),
            issuer_url: settings.issuer_url.clone(),
            client_id: settings.client_id.clone(),
            has_client_secret: settings.has_client_secret(),
            network_scope: settings.network_scope,
            scopes: settings.scopes.clone(),
            groups_claim: settings.groups_claim.clone(),
            admin_groups: settings.admin_groups.clone(),
            group_policies: settings.group_policies.clone(),
            auto_provision: settings.auto_provision,
        }
    }
}

/// `PUT /api/admin/oidc`: the `GET` shape plus an optional client secret
/// (absent or `null` keeps it, `""` clears it). `has_client_secret` is ignored.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateOidcRequest {
    pub enabled: bool,
    pub display_name: String,
    pub issuer_url: String,
    pub client_id: String,
    pub network_scope: NetworkScope,
    pub scopes: Vec<String>,
    pub groups_claim: String,
    pub admin_groups: Vec<String>,
    pub group_policies: BTreeMap<String, PolicyId>,
    pub auto_provision: bool,
    #[serde(default)]
    pub client_secret: Option<SecretString>,
    #[serde(default)]
    pub has_client_secret: Option<bool>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_distinguishes_absent_from_null() {
        let absent: UpdateUserRequest = serde_json::from_str("{}").expect("absent");
        assert!(absent.email.is_none() && absent.policy_id.is_none());
        let null: UpdateUserRequest =
            serde_json::from_str(r#"{"email": null, "policy_id": null}"#).expect("null");
        assert_eq!(null.email, Some(None));
        assert_eq!(null.policy_id, Some(None));
        let set: UpdateUserRequest = serde_json::from_str(r#"{"email": "a@b.c"}"#).expect("set");
        assert_eq!(set.email, Some(Some("a@b.c".to_owned())));
        let mass_assignment =
            serde_json::from_str::<UpdateUserRequest>(r#"{"password_hash": "x"}"#);
        assert!(mass_assignment.is_err());
        let unknown_scope =
            serde_json::from_str::<CreateKeyRequest>(r#"{"name": "k", "scopes": ["admin"]}"#);
        assert!(unknown_scope.is_err());
    }
}
