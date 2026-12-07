//! Session cookies: creation, lookup, idle/absolute expiry, revocation.
//!
//! The cookie is `__Host-kigi_session` with `Secure` when Kigi is reached
//! over HTTPS. The plain `kigi_session` name without `Secure` is used only on
//! a loopback listener or with `server.allow_insecure_http`.

use std::net::IpAddr;
use std::sync::Arc;

use cookie::{Cookie, SameSite};
use http::{HeaderMap, HeaderValue, header};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};

use super::principal::{AuthVia, Principal};
use crate::config::Config;
use crate::crypto::token::{generate_csrf_token, generate_session_token, session_token_hash};
use crate::db::sessions::{self, NewSession, SessionRow};
use crate::db::users::{self, UserRow};
use crate::error::AppError;
use crate::state::AppState;

pub const SESSION_COOKIE: &str = "kigi_session";
const HOST_PREFIX: &str = "__Host-";
/// Session tokens are 43 characters; anything much longer is not ours.
const MAX_TOKEN_CHARS: usize = 128;

/// How a session was established (`sessions.auth_method`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    Local,
    Oidc,
    Setup,
}

impl AuthMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Oidc => "oidc",
            Self::Setup => "setup",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "local" => Some(Self::Local),
            "oidc" => Some(Self::Oidc),
            "setup" => Some(Self::Setup),
            _ => None,
        }
    }
}

/// Cookie naming and the `Secure` flag, derived from the server config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CookiePolicy {
    pub secure: bool,
}

impl CookiePolicy {
    pub fn from_config(config: &Config) -> Self {
        let server = &config.server;
        let https = match &server.public_url {
            Some(url) => url.scheme() == "https",
            None => config.tls.inbound_enabled(),
        };
        let insecure_allowed = server.listen.ip().is_loopback() || server.allow_insecure_http;
        Self {
            secure: https || !insecure_allowed,
        }
    }

    /// `__Host-<base>` for secure cookies, `<base>` otherwise.
    pub fn name(self, base: &str) -> String {
        if self.secure {
            format!("{HOST_PREFIX}{base}")
        } else {
            base.to_owned()
        }
    }

    pub fn session_name(self) -> String {
        self.name(SESSION_COOKIE)
    }

    /// `Set-Cookie` value: `HttpOnly; SameSite=Lax; Path=/` (+ `Secure`).
    pub fn set_cookie(self, base: &str, value: &str, max_age_secs: i64) -> HeaderValue {
        let cookie = Cookie::build((self.name(base), value.to_owned()))
            .http_only(true)
            .secure(self.secure)
            .same_site(SameSite::Lax)
            .path("/")
            .max_age(cookie::time::Duration::seconds(max_age_secs))
            .build();
        header_value(&cookie)
    }

    /// `Set-Cookie` value that deletes the cookie.
    pub fn clear_cookie(self, base: &str) -> HeaderValue {
        self.set_cookie(base, "", 0)
    }
}

fn header_value(cookie: &Cookie<'_>) -> HeaderValue {
    HeaderValue::from_str(&cookie.to_string())
        .unwrap_or_else(|_| HeaderValue::from_static("invalid=; Max-Age=0; Path=/"))
}

/// The value of the named cookie from the request `Cookie` headers.
pub fn read_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(Cookie::split_parse)
        .filter_map(Result::ok)
        .find(|cookie| cookie.name() == name)
        .map(|cookie| cookie.value().to_owned())
        .filter(|value| !value.is_empty())
}

/// A freshly issued session. `token` goes only into the cookie.
pub struct IssuedSession {
    pub token: SecretString,
    pub csrf_token: String,
    pub set_cookie: HeaderValue,
    pub session: SessionRow,
}

impl std::fmt::Debug for IssuedSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedSession")
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

fn lifetimes(config: &Config) -> (i64, i64) {
    let idle = i64::try_from(config.auth.session_idle_secs).unwrap_or(i64::MAX);
    let absolute = i64::try_from(config.auth.session_absolute_secs).unwrap_or(i64::MAX);
    (idle, absolute)
}

/// Creates a session for `user` and the cookie that carries it.
pub async fn issue(
    state: &AppState,
    user: &UserRow,
    method: AuthMethod,
    ip: Option<IpAddr>,
    user_agent: Option<&str>,
) -> Result<IssuedSession, AppError> {
    let (token, hash) = generate_session_token();
    let csrf_token = generate_csrf_token();
    let (idle_secs, absolute_secs) = lifetimes(&state.config);
    let now = state.clock.now_unix();
    let session = sessions::create(
        &state.db,
        &NewSession {
            user_id: &user.id,
            token_hash: &hash,
            csrf_token: &csrf_token,
            auth_method: method,
            ip: ip.map(|ip| ip.to_string()),
            user_agent,
            idle_secs,
            absolute_secs,
        },
        now,
    )
    .await?;
    let set_cookie = CookiePolicy::from_config(&state.config).set_cookie(
        SESSION_COOKIE,
        token.expose_secret(),
        absolute_secs,
    );
    Ok(IssuedSession {
        token,
        csrf_token,
        set_cookie,
        session,
    })
}

/// A valid session with its active user and principal.
#[derive(Debug, Clone)]
pub struct AuthenticatedSession {
    pub principal: Arc<Principal>,
    pub session: SessionRow,
    pub user: UserRow,
}

/// Resolves a session token. `None` for unknown, revoked or expired
/// sessions and for users that are no longer active.
pub async fn authenticate(
    state: &AppState,
    token: &str,
) -> Result<Option<AuthenticatedSession>, AppError> {
    if token.is_empty() || token.len() > MAX_TOKEN_CHARS {
        return Ok(None);
    }
    let hash = session_token_hash(token);
    let now = state.clock.now_unix();
    let Some(session) = sessions::find_active(&state.db, &hash, now).await? else {
        return Ok(None);
    };
    let Some(user) = users::get(&state.db, &session.user_id).await? else {
        return Ok(None);
    };
    if !user.is_active() {
        return Ok(None);
    }
    let policy = users::load_policy(&state.db, user.policy_id.as_ref()).await?;
    if now - session.last_seen_at >= sessions::TOUCH_INTERVAL_SECS {
        let (idle_secs, _) = lifetimes(&state.config);
        sessions::touch(&state.db, &session.id, now, idle_secs).await?;
    }
    let principal = Principal {
        user_id: user.id.clone(),
        login: user.login.clone(),
        display_name: user.display_name.clone(),
        role: user.role(),
        status: user.status(),
        policy: Arc::new(policy),
        via: AuthVia::Session {
            session_hash: hash,
            csrf_token: session.csrf_token.clone(),
        },
    };
    Ok(Some(AuthenticatedSession {
        principal: Arc::new(principal),
        session,
        user,
    }))
}

/// Revokes the session behind `token`. Returns whether one was live.
pub async fn revoke(state: &AppState, token: &str) -> Result<bool, AppError> {
    let hash = session_token_hash(token);
    sessions::revoke_by_hash(&state.db, &hash, state.clock.now_unix()).await
}

