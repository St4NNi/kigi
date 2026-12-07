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

