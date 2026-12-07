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
    AdditionalClaims, AuthorizationCode, Client, ClientId, ClientSecret, CsrfToken,
    EmptyExtraTokenFields, EndpointMaybeSet, EndpointNotSet, EndpointSet, IdTokenFields, IssuerUrl,
    Nonce, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope, StandardErrorResponse,
    StandardTokenResponse, TokenResponse,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use super::local::MAX_LOGIN_CHARS;
use super::principal::UserRole;
use super::session::CookiePolicy;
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

fn sso_failed(stage: &str, err: impl std::fmt::Display) -> AppError {
    tracing::warn!(stage, error = %err, "single sign-on failed");
    AppError::forbidden("single sign-on failed")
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

async fn discover(
    state: &AppState,
    settings: &OidcSettings,
) -> Result<(CoreProviderMetadata, GuardedOidcClient), AppError> {
    let http = state.http.oidc(settings.network_scope)?;
    let issuer = IssuerUrl::new(settings.issuer_url.clone())
        .map_err(|_| AppError::bad_request("invalid issuer URL"))?;
    let metadata = CoreProviderMetadata::discover_async(issuer, &http)
        .await
        .map_err(|err| {
            tracing::warn!(error = %err, "OIDC discovery failed");
            AppError::Unavailable("the identity provider could not be reached".into())
        })?;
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
        return Err(sso_failed("authorization", truncated(error.clone())));
    }
    let code = params
        .code
        .as_deref()
        .filter(|code| !code.is_empty())
        .ok_or_else(|| AppError::bad_request("missing authorization code"))?;
    let settings = configured_settings(state).await?;
    let prepared = prepare(state, &settings).await?;
    let token = prepared
        .client
        .exchange_code(AuthorizationCode::new(code.to_owned()))
        .map_err(|err| sso_failed("token endpoint", err))?
        .set_pkce_verifier(PkceCodeVerifier::new(login.pkce_verifier.clone()))
        .request_async(&prepared.http)
        .await
        .map_err(|err| sso_failed("code exchange", err))?;
    let id_token = token
        .id_token()
        .ok_or_else(|| sso_failed("token response", "no ID token"))?;
    let clock = state.clock.clone();
    let verifier = prepared
        .client
        .id_token_verifier()
        .set_allowed_algs(prepared.algs.clone())
        .set_time_fn(move || clock.now_utc());
    let nonce = Nonce::new(login.nonce.clone());
    let claims = id_token
        .claims(&verifier, &nonce)
        .map_err(|err| sso_failed("ID token", err))?;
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
    let mut mapping = map_groups(settings, &identity.groups);
    if let Some(Some(policy)) = &mapping.policy_id
        && !users::policy_exists(&state.db, policy).await?
    {
        tracing::warn!(policy = %policy, "OIDC group policy does not exist, using the default");
        mapping.policy_id = Some(None);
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
            users::sync_oidc(&state.db, &user.id, &profile, now)
                .await?
                .user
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
    match CoreProviderMetadata::discover_async(issuer, &http).await {
        Ok(metadata) => ConnectionReport {
            ok: true,
            issuer: Some(metadata.issuer().as_str().to_owned()),
            authorization_endpoint: Some(metadata.authorization_endpoint().as_str().to_owned()),
            jwks_uri: Some(metadata.jwks_uri().as_str().to_owned()),
            error: None,
        },
        Err(err) => failed(format!("discovery failed: {err}")),
    }
}

