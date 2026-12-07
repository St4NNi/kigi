//! OpenID Connect login: authorization code flow with PKCE (S256), nonce and
//! state through the guarded PQ-TLS client.
//!
//! The login state lives only in an AES-GCM sealed cookie (10 minutes), so
//! unauthenticated requests create no rows. Accounts are matched by
//! `(issuer, subject)` only, never by email. Group claims are mapped to the
//! admin role and policies on every login.

use std::collections::BTreeMap;

use http::HeaderValue;
use openidconnect::core::{
    CoreAuthDisplay, CoreAuthPrompt, CoreAuthenticationFlow, CoreErrorResponseType,
    CoreGenderClaim, CoreJsonWebKey, CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm,
    CoreProviderMetadata, CoreRevocableToken, CoreRevocationErrorResponse,
    CoreTokenIntrospectionResponse, CoreTokenType,
};
use openidconnect::{
    AdditionalClaims, AuthorizationCode, Client, ClientId, ClientSecret, CsrfToken, DiscoveryError,
    EmptyExtraTokenFields, EndpointMaybeSet, EndpointNotSet, EndpointSet, IdTokenFields, IssuerUrl,
    Nonce, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, RequestTokenError, Scope,
    StandardErrorResponse, StandardTokenResponse, TokenResponse,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use super::local::MAX_LOGIN_CHARS;
use super::principal::UserRole;
use super::session::CookiePolicy;
use super::{apikey, setup};
use crate::config::{Config, OidcConfig};
use crate::crypto::token::constant_time_eq;
use crate::db::SettingsRepo;
use crate::db::users::{self, NewUser, OidcLink, OidcProfile, UserRow};
use crate::error::AppError;
use crate::ids::{PolicyId, SecretId};
use crate::net::{GuardedOidcClient, NetworkScope};
use crate::state::{AppState, AuditActor, AuditEvent, AuditOutcome};

/// `settings` key of the runtime OIDC configuration.
pub const SETTINGS_KEY: &str = "oidc.config";
/// Base name of the sealed login state cookie.
pub const LOGIN_COOKIE: &str = "kigi_oidc";
pub const LOGIN_TTL_SECS: i64 = 600;
pub const CALLBACK_PATH: &str = "/auth/oidc/callback";
const SEAL_PURPOSE: &str = "oidc_login";
const MAX_RETURN_TO_CHARS: usize = 2048;
const MAX_ERROR_CHARS: usize = 300;

/// Every claim of the ID token, so the groups claim name can be configured.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExtraClaims {
    #[serde(flatten)]
    pub other: Map<String, Value>,
}

impl AdditionalClaims for ExtraClaims {}

type IdFields = IdTokenFields<
    ExtraClaims,
    EmptyExtraTokenFields,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJwsSigningAlgorithm,
>;

type OidcClient = Client<
    ExtraClaims,
    CoreAuthDisplay,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJsonWebKey,
    CoreAuthPrompt,
    StandardErrorResponse<CoreErrorResponseType>,
    StandardTokenResponse<IdFields, CoreTokenType>,
    CoreTokenIntrospectionResponse,
    CoreRevocableToken,
    CoreRevocationErrorResponse,
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

/// Runtime OIDC configuration. The client secret lives in the secret store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OidcSettings {
    pub enabled: bool,
    pub display_name: String,
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret_id: Option<SecretId>,
    /// Environment variable with the secret (static configuration only).
    pub client_secret_env: Option<String>,
    pub network_scope: NetworkScope,
    pub scopes: Vec<String>,
    /// Claim name, or a dotted path such as `realm_access.roles`.
    pub groups_claim: String,
    pub admin_groups: Vec<String>,
    /// Group to policy. The first matching group in name order wins.
    pub group_policies: BTreeMap<String, PolicyId>,
    /// When non-empty, only members of these groups may log in.
    pub allowed_groups: Vec<String>,
    pub auto_provision: bool,
}

impl Default for OidcSettings {
    fn default() -> Self {
        Self::from_static(&OidcConfig::default())
    }
}

impl OidcSettings {
    /// Bootstrap values from `[oidc]` in the static configuration.
    pub fn from_static(config: &OidcConfig) -> Self {
        let issuer_url = config
            .issuer_url
            .as_ref()
            .map(|url| {
                let text = url.as_str();
                if url.path() == "/" {
                    text.trim_end_matches('/').to_owned()
                } else {
                    text.to_owned()
                }
            })
            .unwrap_or_default();
        Self {
            enabled: config.enabled,
            display_name: config.provider_name.clone(),
            issuer_url,
            client_id: config.client_id.clone().unwrap_or_default(),
            client_secret_id: None,
            client_secret_env: config.client_secret_env.clone(),
            network_scope: config.network_scope,
            scopes: config.scopes.clone(),
            groups_claim: config.groups_claim.clone(),
            admin_groups: config.admin_groups.clone(),
            group_policies: BTreeMap::new(),
            allowed_groups: config.allowed_groups.clone(),
            auto_provision: true,
        }
    }

    /// Enabled with an issuer and a client ID.
    pub fn is_configured(&self) -> bool {
        self.enabled && !self.issuer_url.is_empty() && !self.client_id.is_empty()
    }

    pub fn has_client_secret(&self) -> bool {
        self.client_secret_id.is_some() || self.env_secret().is_some()
    }

    fn env_secret(&self) -> Option<SecretString> {
        let name = self.client_secret_env.as_deref()?;
        std::env::var(name)
            .ok()
            .filter(|value| !value.is_empty())
            .map(SecretString::from)
    }
}

/// The stored settings, or the static `[oidc]` section when none are stored.
pub async fn load_settings(state: &AppState) -> Result<OidcSettings, AppError> {
    let repo = SettingsRepo::new(state.db.clone(), state.clock.clone());
    Ok(repo
        .get_json::<OidcSettings>(SETTINGS_KEY)
        .await?
        .unwrap_or_else(|| OidcSettings::from_static(&state.config.oidc)))
}

pub async fn save_settings(state: &AppState, settings: &OidcSettings) -> Result<(), AppError> {
    SettingsRepo::new(state.db.clone(), state.clock.clone())
        .set_json(SETTINGS_KEY, settings)
        .await
}

pub async fn client_secret(
    state: &AppState,
    settings: &OidcSettings,
) -> Result<Option<SecretString>, AppError> {
    match &settings.client_secret_id {
        Some(id) => Ok(Some(state.secrets.get(id).await?)),
        None => Ok(settings.env_secret()),
    }
}

/// `<public_url>/auth/oidc/callback`, or the listener address without one.
pub fn redirect_url(config: &Config) -> Result<Url, AppError> {
    let base = match &config.server.public_url {
        Some(url) => url.clone(),
        None => {
            let listen = config.server.listen;
            if listen.ip().is_unspecified() {
                return Err(AppError::bad_request(
                    "server.public_url must be set for single sign-on",
                ));
            }
            let scheme = if config.tls.inbound_enabled() {
                "https"
            } else {
                "http"
            };
            Url::parse(&format!("{scheme}://{listen}/"))
                .map_err(|_| AppError::internal("invalid listen address"))?
        }
    };
    base.join(CALLBACK_PATH)
        .map_err(|_| AppError::bad_request("invalid server.public_url"))
}

/// A same-origin path: one leading `/`, no `//`, backslashes or controls.
pub fn is_safe_return_to(value: &str) -> bool {
    value.starts_with('/')
        && !value.starts_with("//")
        && value.len() <= MAX_RETURN_TO_CHARS
        && !value
            .chars()
            .any(|c| c == '\\' || c.is_control() || c.is_whitespace())
}

pub fn safe_return_to(raw: Option<&str>) -> String {
    raw.filter(|value| is_safe_return_to(value))
        .unwrap_or("/")
        .to_owned()
}

/// What the sealed login cookie carries between redirect and callback.
#[derive(Serialize, Deserialize)]
struct LoginState {
    state: String,
    nonce: String,
    pkce_verifier: String,
    return_to: String,
    expires_at: i64,
}

fn seal_login(state: &AppState, login: &LoginState) -> Result<String, AppError> {
    let plain = zeroize::Zeroizing::new(serde_json::to_vec(login)?);
    Ok(state.cookie_sealer.seal_ephemeral(SEAL_PURPOSE, &plain)?)
}

fn open_login(state: &AppState, sealed: &str) -> Result<LoginState, AppError> {
    let plain = state
        .cookie_sealer
        .open_ephemeral(SEAL_PURPOSE, sealed)
        .map_err(|_| AppError::bad_request("invalid login state, please try again"))?;
    serde_json::from_slice(&plain)
        .map_err(|_| AppError::bad_request("invalid login state, please try again"))
}

/// `Set-Cookie` value that removes the login state cookie.
pub fn clear_login_cookie(config: &Config) -> HeaderValue {
    CookiePolicy::from_config(config).clear_cookie(LOGIN_COOKIE)
}

fn truncated(text: String) -> String {
    text.chars().take(MAX_ERROR_CHARS).collect()
}

/// Logs the stage and a fixed category only: provider responses can carry
/// echoed codes and arbitrary text.
fn sso_failed(stage: &str, category: &'static str) -> AppError {
    tracing::warn!(stage, category, "single sign-on failed");
    AppError::forbidden("single sign-on failed")
}

/// A registered OAuth 2.0 or OpenID Connect error code, or `other`.
fn oauth_error_code(code: &str) -> &'static str {
    const KNOWN: [&str; 16] = [
        "invalid_request",
        "unauthorized_client",
        "access_denied",
        "unsupported_response_type",
        "invalid_scope",
        "server_error",
        "temporarily_unavailable",
        "invalid_client",
        "invalid_grant",
        "unsupported_grant_type",
        "interaction_required",
        "login_required",
        "account_selection_required",
        "consent_required",
        "invalid_request_uri",
        "invalid_request_object",
    ];
    KNOWN
        .into_iter()
        .find(|known| *known == code)
        .unwrap_or("other")
}

fn token_failure<RE: std::error::Error + 'static>(
    err: &RequestTokenError<RE, StandardErrorResponse<CoreErrorResponseType>>,
) -> &'static str {
    match err {
        RequestTokenError::ServerResponse(response) => oauth_error_code(response.error().as_ref()),
        RequestTokenError::Request(_) => "token_request_failed",
        RequestTokenError::Parse(..) => "token_response_unreadable",
        RequestTokenError::Other(_) => "token_exchange_failed",
    }
}

/// Only signatures with the provider's public keys; never HMAC or `none`.
fn asymmetric_algs(supported: &[CoreJwsSigningAlgorithm]) -> Vec<CoreJwsSigningAlgorithm> {
    use CoreJwsSigningAlgorithm as Alg;
    supported
        .iter()
        .filter(|alg| {
            matches!(
                alg,
                Alg::RsaSsaPkcs1V15Sha256
                    | Alg::RsaSsaPkcs1V15Sha384
                    | Alg::RsaSsaPkcs1V15Sha512
                    | Alg::RsaSsaPssSha256
                    | Alg::RsaSsaPssSha384
                    | Alg::RsaSsaPssSha512
                    | Alg::EcdsaP256Sha256
                    | Alg::EcdsaP384Sha384
                    | Alg::EcdsaP521Sha512
                    | Alg::EdDsa
            )
        })
        .cloned()
        .collect()
}

/// Every discovered endpoint that Kigi or the browser will use.
fn endpoints(metadata: &CoreProviderMetadata) -> Vec<(&'static str, &Url)> {
    let mut endpoints = vec![
        ("issuer", metadata.issuer().url()),
        (
            "authorization_endpoint",
            metadata.authorization_endpoint().url(),
        ),
        ("jwks_uri", metadata.jwks_uri().url()),
    ];
    if let Some(token) = metadata.token_endpoint() {
        endpoints.push(("token_endpoint", token.url()));
    }
    if let Some(userinfo) = metadata.userinfo_endpoint() {
        endpoints.push(("userinfo_endpoint", userinfo.url()));
    }
    endpoints
}

/// In public scope every endpoint, including the browser redirect, must use
/// HTTPS.
fn require_https(scope: NetworkScope, endpoints: &[(&str, &Url)]) -> Result<(), String> {
    match endpoints.iter().find(|(_, url)| url.scheme() != "https") {
        Some((name, _)) if scope == NetworkScope::Public => Err(format!("{name} must use https")),
        _ => Ok(()),
    }
}

/// Checks the discovered endpoints before any redirect or token exchange.
async fn check_endpoints(
    state: &AppState,
    scope: NetworkScope,
    metadata: &CoreProviderMetadata,
) -> Result<(), String> {
    let endpoints = endpoints(metadata);
    require_https(scope, &endpoints)?;
    for (name, url) in endpoints {
        state
            .http
            .guard()
            .check_url(url, scope)
            .await
            .map_err(|err| format!("{name} is not allowed: {err}"))?;
    }
    Ok(())
}

async fn discover(
    state: &AppState,
    settings: &OidcSettings,
) -> Result<(CoreProviderMetadata, GuardedOidcClient), AppError> {
    let http = state.http.oidc(settings.network_scope)?;
    let issuer = IssuerUrl::new(settings.issuer_url.clone())
        .map_err(|_| AppError::bad_request("invalid issuer URL"))?;
    if settings.network_scope == NetworkScope::Public && issuer.url().scheme() != "https" {
        return Err(sso_failed("discovery", "issuer_not_https"));
    }
    let metadata = CoreProviderMetadata::discover_async(issuer, &http)
        .await
        .map_err(|err| {
            let (category, status) = match &err {
                DiscoveryError::Request(_) => ("unreachable", None),
                DiscoveryError::Response(status, ..) => ("bad_status", Some(status.as_u16())),
                DiscoveryError::Parse(_) => ("unreadable", None),
                DiscoveryError::Validation(_) => ("invalid_metadata", None),
                _ => ("failed", None),
            };
            tracing::warn!(category, status, "OIDC discovery failed");
            AppError::Unavailable("the identity provider could not be reached".into())
        })?;
    check_endpoints(state, settings.network_scope, &metadata)
        .await
        .map_err(|_| sso_failed("discovery", "endpoint_not_allowed"))?;
    Ok((metadata, http))
}

struct Prepared {
    client: OidcClient,
    http: GuardedOidcClient,
    algs: Vec<CoreJwsSigningAlgorithm>,
}

async fn prepare(state: &AppState, settings: &OidcSettings) -> Result<Prepared, AppError> {
    let (metadata, http) = discover(state, settings).await?;
    let algs = asymmetric_algs(metadata.id_token_signing_alg_values_supported());
    let secret = client_secret(state, settings)
        .await?
        .map(|s| ClientSecret::new(s.expose_secret().to_owned()));
    let redirect = RedirectUrl::from_url(redirect_url(&state.config)?);
    let client = OidcClient::from_provider_metadata(
        metadata,
        ClientId::new(settings.client_id.clone()),
        secret,
    )
    .set_redirect_uri(redirect);
    Ok(Prepared { client, http, algs })
}

async fn configured_settings(state: &AppState) -> Result<OidcSettings, AppError> {
    let settings = load_settings(state).await?;
    if settings.is_configured() {
        Ok(settings)
    } else {
        Err(AppError::not_found("single sign-on is not enabled"))
    }
}

/// The IdP authorization URL and the sealed state cookie.
#[derive(Debug, Clone)]
pub struct LoginRedirect {
    pub location: String,
    pub set_cookie: HeaderValue,
}

pub async fn begin_login(
    state: &AppState,
    return_to: Option<&str>,
) -> Result<LoginRedirect, AppError> {
    let settings = configured_settings(state).await?;
    setup::require_complete(&state.db).await?;
    let prepared = prepare(state, &settings).await?;
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let mut request = prepared
        .client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .set_pkce_challenge(challenge);
    for scope in settings.scopes.iter().filter(|s| s.as_str() != "openid") {
        request = request.add_scope(Scope::new(scope.clone()));
    }
    let (url, csrf, nonce) = request.url();
    let login = LoginState {
        state: csrf.secret().clone(),
        nonce: nonce.secret().clone(),
        pkce_verifier: verifier.secret().clone(),
        return_to: safe_return_to(return_to),
        expires_at: state.clock.now_unix() + LOGIN_TTL_SECS,
    };
    let sealed = seal_login(state, &login)?;
    let set_cookie =
        CookiePolicy::from_config(&state.config).set_cookie(LOGIN_COOKIE, &sealed, LOGIN_TTL_SECS);
    Ok(LoginRedirect {
        location: url.to_string(),
        set_cookie,
    })
}

/// Query parameters of `GET /auth/oidc/callback`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CallbackParams {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

/// The verified identity from an ID token.
#[derive(Debug, Clone, Default)]
pub struct OidcIdentity {
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    pub name: Option<String>,
    pub preferred_username: Option<String>,
    pub groups: Vec<String>,
}

/// Completes a login: checks the sealed state, exchanges the code with the
/// PKCE verifier, verifies the ID token and provisions the account.
/// Returns the user and the validated `return_to` path.
pub async fn finish_login(
    state: &AppState,
    params: &CallbackParams,
    sealed: Option<&str>,
) -> Result<(UserRow, String), AppError> {
    let sealed =
        sealed.ok_or_else(|| AppError::bad_request("the login attempt expired, try again"))?;
    let login = open_login(state, sealed)?;
    if login.expires_at <= state.clock.now_unix() {
        return Err(AppError::bad_request(
            "the login attempt expired, try again",
        ));
    }
    let presented = params.state.as_deref().unwrap_or("");
    if !constant_time_eq(login.state.as_bytes(), presented.as_bytes()) {
        return Err(AppError::forbidden("login state mismatch"));
    }
    if let Some(error) = &params.error {
        return Err(sso_failed("authorization", oauth_error_code(error)));
    }
    let code = params
        .code
        .as_deref()
        .filter(|code| !code.is_empty())
        .ok_or_else(|| AppError::bad_request("missing authorization code"))?;
    let settings = configured_settings(state).await?;
    setup::require_complete(&state.db).await?;
    let prepared = prepare(state, &settings).await?;
    let token = prepared
        .client
        .exchange_code(AuthorizationCode::new(code.to_owned()))
        .map_err(|_| sso_failed("token endpoint", "token_endpoint_missing"))?
        .set_pkce_verifier(PkceCodeVerifier::new(login.pkce_verifier.clone()))
        .request_async(&prepared.http)
        .await
        .map_err(|err| sso_failed("code exchange", token_failure(&err)))?;
    let id_token = token
        .id_token()
        .ok_or_else(|| sso_failed("token response", "id_token_missing"))?;
    let clock = state.clock.clone();
    let verifier = prepared
        .client
        .id_token_verifier()
        .set_allowed_algs(prepared.algs.clone())
        .set_time_fn(move || clock.now_utc());
    let nonce = Nonce::new(login.nonce.clone());
    let claims = id_token
        .claims(&verifier, &nonce)
        .map_err(|_| sso_failed("ID token", "id_token_invalid"))?;
    let identity = OidcIdentity {
        issuer: claims.issuer().as_str().to_owned(),
        subject: claims.subject().as_str().to_owned(),
        email: claims.email().map(|email| email.as_str().to_owned()),
        name: claims
            .name()
            .and_then(|name| name.get(None))
            .map(|name| name.as_str().to_owned()),
        preferred_username: claims
            .preferred_username()
            .map(|name| name.as_str().to_owned()),
        groups: extract_groups(&claims.additional_claims().other, &settings.groups_claim),
    };
    let user = provision(state, &settings, &identity).await?;
    let event = AuditEvent::new(
        AuditActor::user(user.id.clone()),
        "auth.login",
        AuditOutcome::Success,
    )
    .target("user", user.id.as_str())
    .details(json!({ "method": "oidc", "reason": "ok" }));
    if let Err(err) = state.audit.record(event).await {
        tracing::error!(error = ?err, "could not record a login audit event");
    }
    Ok((user, login.return_to))
}

/// Group names from a claim (exact name first, then a dotted path). Arrays
/// and single strings are accepted.
pub fn extract_groups(claims: &Map<String, Value>, claim: &str) -> Vec<String> {
    let found = claims.get(claim).or_else(|| {
        let mut parts = claim.split('.');
        let first = claims.get(parts.next()?)?;
        parts.try_fold(first, |value, part| value.get(part))
    });
    match found {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        Some(Value::String(group)) => vec![group.clone()],
        _ => Vec::new(),
    }
}

/// Role and policy derived from groups. `None` keeps the stored value: the
/// role is group-driven only with `admin_groups`, the policy only with
/// `group_policies`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMapping {
    pub role: Option<UserRole>,
    pub policy_id: Option<Option<PolicyId>>,
}

pub fn map_groups(settings: &OidcSettings, groups: &[String]) -> GroupMapping {
    let has = |group: &String| groups.contains(group);
    let role = (!settings.admin_groups.is_empty()).then(|| {
        if settings.admin_groups.iter().any(has) {
            UserRole::Admin
        } else {
            UserRole::User
        }
    });
    let policy_id = (!settings.group_policies.is_empty()).then(|| {
        settings
            .group_policies
            .iter()
            .find(|(group, _)| has(group))
            .map(|(_, policy)| policy.clone())
    });
    GroupMapping { role, policy_id }
}

fn login_candidate(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))
        .take(MAX_LOGIN_CHARS - 9)
        .collect()
}

async fn choose_login(state: &AppState, identity: &OidcIdentity) -> Result<String, AppError> {
    let base = identity
        .preferred_username
        .as_deref()
        .or(identity.email.as_deref())
        .map(login_candidate)
        .filter(|login| !login.is_empty())
        .unwrap_or_else(|| "sso-user".to_owned());
    let digest = Sha256::digest(format!("{}\n{}", identity.issuer, identity.subject).as_bytes());
    let suffixed = format!("{base}-{}", hex::encode(&digest[..4]));
    for candidate in [base, suffixed] {
        if users::by_login(&state.db, &candidate).await?.is_none() {
            return Ok(candidate);
        }
    }
    Err(AppError::conflict("no free login name for this identity"))
}

/// Finds the account for `(issuer, subject)` and refreshes it, or creates
/// it when auto-provisioning is on.
pub async fn provision(
    state: &AppState,
    settings: &OidcSettings,
    identity: &OidcIdentity,
) -> Result<UserRow, AppError> {
    if !settings.allowed_groups.is_empty()
        && !settings
            .allowed_groups
            .iter()
            .any(|group| identity.groups.contains(group))
    {
        return Err(AppError::forbidden(
            "your groups are not allowed to use this service",
        ));
    }
    let mapping = map_groups(settings, &identity.groups);
    if let Some(Some(policy)) = &mapping.policy_id
        && !users::policy_exists(&state.db, policy).await?
    {
        tracing::warn!(policy = %policy, "OIDC group policy does not exist, login refused");
        return Err(AppError::forbidden(
            "the policy mapped to your groups does not exist",
        ));
    }
    let now = state.clock.now_unix();
    let existing = users::by_oidc(&state.db, &identity.issuer, &identity.subject).await?;
    let user = match existing {
        Some(user) => {
            if !user.is_active() {
                return Err(AppError::forbidden("this account is disabled"));
            }
            let profile = OidcProfile {
                email: identity.email.clone().or(user.email.clone()),
                display_name: identity
                    .name
                    .clone()
                    .unwrap_or_else(|| user.display_name.clone()),
                groups: identity.groups.clone(),
                role: mapping.role.unwrap_or(user.role()),
                policy_id: mapping.policy_id.unwrap_or(user.policy_id.clone()),
            };
            let synced = users::sync_oidc(&state.db, &user.id, &profile, now)
                .await?
                .user;
            if synced.role != user.role
                || synced.status != user.status
                || synced.policy_id != user.policy_id
            {
                apikey::invalidate_user(&state.db, &synced.id).await?;
            }
            synced
        }
        None => {
            if !settings.auto_provision {
                return Err(AppError::forbidden(
                    "no account exists for this identity, ask an administrator",
                ));
            }
            let login = choose_login(state, identity).await?;
            let user = users::insert(
                &state.db,
                &NewUser {
                    display_name: identity.name.clone().unwrap_or_else(|| login.clone()),
                    login,
                    email: identity.email.clone(),
                    role: mapping.role.unwrap_or(UserRole::User),
                    policy_id: mapping.policy_id.flatten(),
                    password_hash: None,
                    oidc: Some(OidcLink {
                        issuer: identity.issuer.clone(),
                        subject: identity.subject.clone(),
                    }),
                    oidc_groups: identity.groups.clone(),
                },
                now,
            )
            .await?;
            let event = AuditEvent::new(
                AuditActor::user(user.id.clone()),
                "user.provision",
                AuditOutcome::Success,
            )
            .target("user", user.id.as_str())
            .details(json!({ "login": user.login, "issuer": identity.issuer }));
            if let Err(err) = state.audit.record(event).await {
                tracing::error!(error = ?err, "could not record a provisioning audit event");
            }
            user
        }
    };
    users::record_login(&state.db, &user.id, now).await?;
    Ok(user)
}

/// `POST /api/admin/oidc/test`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionReport {
    pub ok: bool,
    pub issuer: Option<String>,
    pub authorization_endpoint: Option<String>,
    pub jwks_uri: Option<String>,
    pub error: Option<String>,
}

/// Runs discovery (and the JWKS fetch) against the configured issuer.
pub async fn test_connection(state: &AppState, settings: &OidcSettings) -> ConnectionReport {
    let failed = |error: String| ConnectionReport {
        ok: false,
        issuer: None,
        authorization_endpoint: None,
        jwks_uri: None,
        error: Some(truncated(error)),
    };
    if settings.issuer_url.is_empty() {
        return failed("no issuer URL is configured".into());
    }
    let http = match state.http.oidc(settings.network_scope) {
        Ok(http) => http,
        Err(err) => return failed(err.to_string()),
    };
    let issuer = match IssuerUrl::new(settings.issuer_url.clone()) {
        Ok(issuer) => issuer,
        Err(_) => return failed("invalid issuer URL".into()),
    };
    let metadata = match CoreProviderMetadata::discover_async(issuer, &http).await {
        Ok(metadata) => metadata,
        Err(err) => return failed(format!("discovery failed: {err}")),
    };
    if let Err(err) = check_endpoints(state, settings.network_scope, &metadata).await {
        return failed(err);
    }
    ConnectionReport {
        ok: true,
        issuer: Some(metadata.issuer().as_str().to_owned()),
        authorization_endpoint: Some(metadata.authorization_endpoint().as_str().to_owned()),
        jwks_uri: Some(metadata.jwks_uri().as_str().to_owned()),
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use hmac::{Hmac, KeyInit, Mac};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::auth::principal::KeyScope;
    use crate::auth::session::testing::{self, T0};
    use crate::auth::session::{self, AuthMethod};
    use crate::crypto::token::generate_api_key;
    use crate::db::keys::{self, NewApiKey};
    use crate::state::SecretPurpose;

    fn identity(subject: &str, groups: &[&str]) -> OidcIdentity {
        OidcIdentity {
            issuer: "https://idp.example.org".into(),
            subject: subject.into(),
            email: Some("shared@example.org".into()),
            name: Some("Sso User".into()),
            preferred_username: Some("sso".into()),
            groups: groups.iter().map(|g| (*g).to_owned()).collect(),
        }
    }

    fn settings() -> OidcSettings {
        OidcSettings {
            enabled: true,
            issuer_url: "https://idp.example.org".into(),
            client_id: "kigi".into(),
            ..OidcSettings::default()
        }
    }

    #[test]
    fn return_to_must_stay_on_this_origin() {
        for good in [
            "/",
            "/chat",
            "/admin/users?tab=keys#x",
            "/https://evil.test",
        ] {
            assert!(is_safe_return_to(good), "{good}");
        }
        for bad in [
            "",
            "//evil.test",
            "https://evil.test",
            "/\\evil.test",
            "/\t/evil.test",
            "javascript:alert(1)",
            "chat",
        ] {
            assert!(!is_safe_return_to(bad), "{bad:?}");
            assert_eq!(safe_return_to(Some(bad)), "/");
        }
        assert_eq!(safe_return_to(None), "/");
        assert_eq!(safe_return_to(Some("/keys")), "/keys");
    }

    #[test]
    fn groups_map_to_roles_and_policies() {
        let claims: Map<String, Value> = serde_json::from_value(json!({
            "groups": ["staff", "kigi-admins"],
            "realm_access": { "roles": ["ops"] },
            "https://example.org/groups": "flat",
        }))
        .expect("claims");
        assert_eq!(
            extract_groups(&claims, "groups"),
            vec!["staff", "kigi-admins"]
        );
        assert_eq!(extract_groups(&claims, "realm_access.roles"), vec!["ops"]);
        assert_eq!(
            extract_groups(&claims, "https://example.org/groups"),
            vec!["flat"]
        );
        assert!(extract_groups(&claims, "missing").is_empty());

        let mut settings = settings();
        assert_eq!(
            map_groups(&settings, &["x".into()]),
            GroupMapping {
                role: None,
                policy_id: None
            }
        );
        settings.admin_groups = vec!["kigi-admins".into()];
        settings.group_policies = BTreeMap::from([
            ("b-team".to_owned(), PolicyId::from("p-b")),
            ("a-team".to_owned(), PolicyId::from("p-a")),
        ]);
        let mapped = map_groups(&settings, &["b-team".into(), "a-team".into()]);
        assert_eq!(mapped.role, Some(UserRole::User));
        assert_eq!(mapped.policy_id, Some(Some(PolicyId::from("p-a"))));
        let admin = map_groups(&settings, &["kigi-admins".into()]);
        assert_eq!(admin.role, Some(UserRole::Admin));
        assert_eq!(admin.policy_id, Some(None));
    }

    #[tokio::test]
    async fn login_state_is_sealed_bound_and_short_lived() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let login = LoginState {
            state: "st".into(),
            nonce: "n".into(),
            pkce_verifier: "v".into(),
            return_to: "/chat".into(),
            expires_at: T0 + LOGIN_TTL_SECS,
        };
        let sealed = seal_login(state, &login).expect("seal");
        assert!(!sealed.contains("chat"), "the cookie is encrypted");
        assert_eq!(open_login(state, &sealed).expect("open").return_to, "/chat");
        let mut tampered = sealed.clone().into_bytes();
        tampered[20] = if tampered[20] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).expect("utf8");
        assert!(open_login(state, &tampered).is_err());
        let other_purpose = state
            .cookie_sealer
            .seal_ephemeral("other", &serde_json::to_vec(&login).expect("json"))
            .expect("seal");
        assert!(open_login(state, &other_purpose).is_err());

        let params = CallbackParams {
            code: Some("code".into()),
            state: Some("wrong".into()),
            error: None,
        };
        let mismatch = finish_login(state, &params, Some(&sealed)).await;
        assert!(matches!(mismatch, Err(AppError::Forbidden(_))));
        assert!(matches!(
            finish_login(state, &params, None).await,
            Err(AppError::BadRequest(_))
        ));
        ctx.clock.advance(LOGIN_TTL_SECS);
        let params = CallbackParams {
            state: Some("st".into()),
            ..params
        };
        let expired = finish_login(state, &params, Some(&sealed)).await;
        assert!(matches!(expired, Err(AppError::BadRequest(_))));
    }

    #[tokio::test]
    async fn accounts_match_issuer_and_subject_never_email() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let local = testing::user(state, "sso", UserRole::Admin).await;
        sqlx::query("UPDATE users SET email = 'shared@example.org' WHERE id = ?")
            .bind(local.id.as_str())
            .execute(&state.db.write)
            .await
            .expect("email");
        let settings = settings();
        let created = provision(state, &settings, &identity("sub-1", &[]))
            .await
            .expect("provision");
        assert_ne!(created.id, local.id, "same email never links accounts");
        assert_eq!(created.role(), UserRole::User);
        assert!(created.login.starts_with("sso-") && created.password_hash.is_none());
        let again = provision(state, &settings, &identity("sub-1", &[]))
            .await
            .expect("again");
        assert_eq!(again.id, created.id);
        assert_eq!(again.last_login_at, Some(T0));

        let closed = OidcSettings {
            auto_provision: false,
            ..settings.clone()
        };
        let refused = provision(state, &closed, &identity("sub-2", &[])).await;
        assert!(matches!(refused, Err(AppError::Forbidden(_))));
        let gated = OidcSettings {
            allowed_groups: vec!["kigi".into()],
            ..settings
        };
        let outsider = provision(state, &gated, &identity("sub-1", &["other"])).await;
        assert!(matches!(outsider, Err(AppError::Forbidden(_))));
    }

    #[tokio::test]
    async fn group_changes_apply_on_every_login() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        testing::user(state, "root", UserRole::Admin).await;
        sqlx::query(
            "INSERT INTO policies (id, name, created_at, updated_at) VALUES ('p-gpu', 'gpu', 0, 0)",
        )
        .execute(&state.db.write)
        .await
        .expect("policy");
        let mut settings = settings();
        settings.admin_groups = vec!["admins".into()];
        settings.group_policies = BTreeMap::from([
            ("gpu".to_owned(), PolicyId::from("p-gpu")),
            ("ghost".to_owned(), PolicyId::from("p-missing")),
        ]);
        let admin = provision(state, &settings, &identity("sub-9", &["admins", "gpu"]))
            .await
            .expect("provision");
        assert_eq!(admin.role(), UserRole::Admin);
        assert_eq!(admin.policy_id, Some(PolicyId::from("p-gpu")));
        let token = session::issue(state, &admin, AuthMethod::Oidc, None, None)
            .await
            .expect("session")
            .token;
        let key = api_key(state, &admin.id).await;
        let cached = apikey::authenticate(state, &key).await.expect("key");
        assert_eq!(cached.role, UserRole::Admin);
        let demoted = provision(state, &settings, &identity("sub-9", &["staff"]))
            .await
            .expect("demote");
        assert_eq!(demoted.role(), UserRole::User);
        assert_eq!(demoted.policy_id, None, "unmapped groups get the default");
        assert_eq!(demoted.groups(), vec!["staff".to_owned()]);
        assert!(
            session::authenticate(state, token.expose_secret())
                .await
                .expect("auth")
                .is_none(),
            "a role change ends existing sessions"
        );
        let fresh = apikey::authenticate(state, &key).await.expect("key");
        assert_eq!(fresh.role, UserRole::User, "the key cache was invalidated");
        let ghost = provision(state, &settings, &identity("sub-9", &["ghost"])).await;
        assert!(
            matches!(ghost, Err(AppError::Forbidden(_))),
            "a missing mapped policy fails closed"
        );
        let stored = users::get(&state.db, &admin.id).await.expect("get");
        assert_eq!(stored.expect("user").groups(), vec!["staff".to_owned()]);
    }

    async fn api_key(state: &AppState, user: &crate::ids::UserId) -> http::HeaderMap {
        let generated = generate_api_key(state.keys.api_key_pepper.expose());
        let new = NewApiKey {
            user_id: user.clone(),
            name: "sso".into(),
            digest: generated.digest,
            display_hint: generated.display_hint.clone(),
            scopes: vec![KeyScope::Inference],
            model_patterns: Vec::new(),
            mcp_servers: Vec::new(),
            rpm_limit: None,
            tpm_limit: None,
            daily_budget_nusd: None,
            monthly_budget_nusd: None,
            expires_at: None,
        };
        keys::create(&state.db, &new, 10, T0).await.expect("key");
        let mut headers = http::HeaderMap::new();
        let value = format!("Bearer {}", generated.secret.expose_secret());
        let value = HeaderValue::from_str(&value).expect("header");
        headers.insert(http::header::AUTHORIZATION, value);
        headers
    }

    #[tokio::test]
    async fn groups_cannot_demote_the_last_admin() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let mut settings = settings();
        settings.admin_groups = vec!["admins".into()];
        let admin = provision(state, &settings, &identity("sub-1", &["admins"]))
            .await
            .expect("admin");
        assert!(admin.is_active_admin());
        let refused = provision(state, &settings, &identity("sub-1", &[])).await;
        assert!(
            matches!(refused, Err(AppError::Forbidden(_))),
            "{refused:?}"
        );
        let stored = users::get(&state.db, &admin.id).await.expect("get");
        assert!(stored.expect("user").is_active_admin());
    }

    fn discovery(server: &MockServer, algs: &[&str]) -> Value {
        json!({
            "issuer": server.uri(),
            "authorization_endpoint": format!("{}/authorize", server.uri()),
            "token_endpoint": format!("{}/token", server.uri()),
            "jwks_uri": format!("{}/jwks", server.uri()),
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": algs,
        })
    }

    async fn idp(algs: &[&str]) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.well-known/openid-configuration"))
            .respond_with(ResponseTemplate::new(200).set_body_json(discovery(&server, algs)))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [] })))
            .mount(&server)
            .await;
        server
    }

    async fn configure(state: &AppState, server: &MockServer) {
        let secret = state
            .secrets
            .put(
                SecretPurpose::OidcClientSecret,
                SecretString::from("s3cret"),
            )
            .await
            .expect("secret");
        let settings = OidcSettings {
            issuer_url: server.uri(),
            client_secret_id: Some(secret),
            network_scope: NetworkScope::Loopback,
            ..settings()
        };
        save_settings(state, &settings).await.expect("save");
    }

    fn hs256_token(secret: &str, claims: &Value) -> String {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
        let signing_input = format!("{header}.{payload}");
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()).expect("mac");
        mac.update(signing_input.as_bytes());
        let signature = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        format!("{signing_input}.{signature}")
    }

    #[tokio::test]
    async fn login_redirect_uses_pkce_nonce_and_sealed_state() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        assert!(matches!(
            begin_login(state, None).await,
            Err(AppError::NotFound(_))
        ));
        let server = idp(&["RS256"]).await;
        configure(state, &server).await;
        testing::user(state, "root", UserRole::Admin).await;
        let redirect = begin_login(state, Some("//evil.test"))
            .await
            .expect("begin");
        let url = Url::parse(&redirect.location).expect("url");
        assert!(
            redirect
                .location
                .starts_with(&format!("{}/authorize", server.uri()))
        );
        let query: BTreeMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(query["response_type"], "code");
        assert_eq!(query["client_id"], "kigi");
        assert_eq!(query["code_challenge_method"], "S256");
        assert_eq!(
            query["redirect_uri"],
            "http://127.0.0.1:8080/auth/oidc/callback"
        );
        assert!(query["scope"].split(' ').any(|s| s == "openid"));
        assert!(query.contains_key("nonce") && query.contains_key("state"));
        let cookie = redirect.set_cookie.to_str().expect("ascii");
        assert!(cookie.starts_with("kigi_oidc=") && cookie.contains("Max-Age=600"));
        let sealed = cookie
            .split(';')
            .next()
            .and_then(|pair| pair.split_once('='))
            .map(|(_, value)| value)
            .expect("value");
        let login = open_login(state, sealed).expect("open");
        assert_eq!(login.return_to, "/");
        assert_eq!(login.state, query["state"]);
        assert_eq!(login.nonce, query["nonce"]);

        let report = test_connection(state, &load_settings(state).await.expect("load")).await;
        assert!(report.ok, "{report:?}");
        assert_eq!(report.issuer.as_deref(), Some(server.uri().as_str()));
        let public = OidcSettings {
            network_scope: NetworkScope::Public,
            ..load_settings(state).await.expect("load")
        };
        let blocked = test_connection(state, &public).await;
        assert!(!blocked.ok && blocked.error.is_some());
    }

    #[tokio::test]
    async fn symmetric_id_tokens_are_rejected() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let server = idp(&["HS256", "RS256"]).await;
        configure(state, &server).await;
        testing::user(state, "root", UserRole::Admin).await;
        let redirect = begin_login(state, Some("/chat")).await.expect("begin");
        let url = Url::parse(&redirect.location).expect("url");
        let query: BTreeMap<String, String> = url.query_pairs().into_owned().collect();
        let claims = json!({
            "iss": server.uri(),
            "sub": "attacker",
            "aud": "kigi",
            "iat": T0,
            "exp": T0 + 300,
            "nonce": query["nonce"],
        });
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "at",
                "token_type": "Bearer",
                "id_token": hs256_token("s3cret", &claims),
            })))
            .mount(&server)
            .await;
        let cookie = redirect.set_cookie.to_str().expect("ascii");
        let sealed = cookie
            .split(';')
            .next()
            .and_then(|pair| pair.split_once('='))
            .map(|(_, value)| value.to_owned())
            .expect("value");
        let params = CallbackParams {
            code: Some("code".into()),
            state: Some(query["state"].clone()),
            error: None,
        };
        let result = finish_login(state, &params, Some(&sealed)).await;
        assert!(matches!(result, Err(AppError::Forbidden(_))), "{result:?}");
        assert_eq!(users::count(&state.db).await.expect("count"), 1);
        let requests = server.received_requests().await.expect("recorded");
        let token_call = requests
            .iter()
            .find(|r| r.url.path() == "/token")
            .expect("token request");
        let body = String::from_utf8_lossy(&token_call.body);
        assert!(body.contains("code_verifier="), "PKCE verifier is sent");
    }

    #[derive(Clone, Default)]
    struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("lock").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn callback_failures_log_no_provider_text() {
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let ctx = testing::state().await;
        let state = &ctx.state;
        let server = idp(&["RS256"]).await;
        configure(state, &server).await;
        testing::user(state, "root", UserRole::Admin).await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "error": "invalid_grant",
                "error_description": "code c0de-echo is invalid",
                "error_uri": "https://idp.example.org/leak",
            })))
            .mount(&server)
            .await;
        let login = LoginState {
            state: "st".into(),
            nonce: "n".into(),
            pkce_verifier: "v".into(),
            return_to: "/".into(),
            expires_at: T0 + LOGIN_TTL_SECS,
        };
        let sealed = seal_login(state, &login).expect("seal");
        let exchange = CallbackParams {
            code: Some("c0de-echo".into()),
            state: Some("st".into()),
            error: None,
        };
        let result = finish_login(state, &exchange, Some(&sealed)).await;
        assert!(matches!(result, Err(AppError::Forbidden(_))), "{result:?}");
        let denied = CallbackParams {
            code: None,
            state: Some("st".into()),
            error: Some("access_denied: see https://idp.example.org/leak".into()),
        };
        let result = finish_login(state, &denied, Some(&sealed)).await;
        assert!(matches!(result, Err(AppError::Forbidden(_))), "{result:?}");
        let logs = String::from_utf8(captured.0.lock().expect("lock").clone()).expect("utf8");
        assert!(
            logs.contains("code exchange") && logs.contains("invalid_grant"),
            "{logs}"
        );
        assert!(
            logs.contains("authorization") && logs.contains("other"),
            "{logs}"
        );
        assert!(
            !logs.contains("c0de-echo") && !logs.contains("idp.example.org/leak"),
            "{logs}"
        );
    }

    #[tokio::test]
    async fn login_waits_for_first_run_setup() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let server = idp(&["RS256"]).await;
        configure(state, &server).await;
        let early = begin_login(state, None).await;
        assert!(matches!(early, Err(AppError::Forbidden(_))), "{early:?}");
        let login = LoginState {
            state: "st".into(),
            nonce: "n".into(),
            pkce_verifier: "v".into(),
            return_to: "/".into(),
            expires_at: T0 + LOGIN_TTL_SECS,
        };
        let sealed = seal_login(state, &login).expect("seal");
        let params = CallbackParams {
            code: Some("code".into()),
            state: Some("st".into()),
            error: None,
        };
        let callback = finish_login(state, &params, Some(&sealed)).await;
        assert!(matches!(callback, Err(AppError::Forbidden(_))));
        assert_eq!(users::count(&state.db).await.expect("count"), 0);
        let requests = server.received_requests().await.expect("recorded");
        assert!(requests.iter().all(|r| r.url.path() != "/token"));
        testing::user(state, "root", UserRole::Admin).await;
        begin_login(state, None).await.expect("after setup");
    }

    fn metadata(authorize: &str, token: &str, jwks: &str) -> CoreProviderMetadata {
        serde_json::from_value(json!({
            "issuer": "https://idp.example.org",
            "authorization_endpoint": authorize,
            "token_endpoint": token,
            "jwks_uri": jwks,
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
        }))
        .expect("metadata")
    }

    #[test]
    fn public_endpoints_must_use_https() {
        let (authorize, token, jwks) = (
            "https://idp.example.org/authorize",
            "https://idp.example.org/token",
            "https://idp.example.org/jwks",
        );
        let secure = metadata(authorize, token, jwks);
        assert!(require_https(NetworkScope::Public, &endpoints(&secure)).is_ok());
        let cleartext = [
            (
                "authorization_endpoint",
                metadata("http://idp.example.org/a", token, jwks),
            ),
            (
                "token_endpoint",
                metadata(authorize, "http://idp.example.org/t", jwks),
            ),
            (
                "jwks_uri",
                metadata(authorize, token, "http://idp.example.org/j"),
            ),
        ];
        for (name, advertised) in cleartext {
            let found = endpoints(&advertised);
            let err = require_https(NetworkScope::Public, &found).expect_err(name);
            assert!(err.contains(name), "{err}");
            assert!(require_https(NetworkScope::Private, &found).is_ok());
        }
    }

    #[tokio::test]
    async fn discovered_endpoints_must_fit_the_network_scope() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        testing::user(state, "root", UserRole::Admin).await;
        let server = MockServer::start().await;
        let mut document = discovery(&server, &["RS256"]);
        document["authorization_endpoint"] = json!("http://169.254.169.254/authorize");
        Mock::given(method("GET"))
            .and(path("/.well-known/openid-configuration"))
            .respond_with(ResponseTemplate::new(200).set_body_json(document))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [] })))
            .mount(&server)
            .await;
        configure(state, &server).await;
        let refused = begin_login(state, None).await;
        assert!(
            matches!(refused, Err(AppError::Forbidden(_))),
            "{refused:?}"
        );
        let report = test_connection(state, &load_settings(state).await.expect("load")).await;
        let error = report.error.unwrap_or_default();
        assert!(
            !report.ok && error.contains("authorization_endpoint"),
            "{error}"
        );
    }
}
