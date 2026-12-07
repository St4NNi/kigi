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

#[cfg(test)]
pub(crate) mod testing {
    //! Lib-level test harness: a real database, secret store and audit sink,
    //! a fixed clock and fakes for the other workstreams' services.

    use std::net::IpAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use async_trait::async_trait;
    use secrecy::SecretString;

    use crate::auth::principal::{Principal, UserRole};
    use crate::clock::{Clock, FixedClock};
    use crate::config::Config;
    use crate::crypto::pq::build_pq_client_tls_config_with_roots;
    use crate::crypto::{MasterKey, PasswordHasher, Sealer};
    use crate::db::users::{self, NewUser, UserRow};
    use crate::db::{Db, DbAuditSink, DbPqSecurity, DbSecretStore};
    use crate::error::AppError;
    use crate::llm::{ChatRequest, CompleteRequest, EmbedRequest, EmbedResponse, ModelKind};
    use crate::net::{HttpClientFactory, NetGuard};
    use crate::providers::ProviderFactory;
    use crate::state::{
        AdmissionPermit, AppState, CallContext, CatalogModel, Inference, InferenceContext,
        InferenceStream, ModelCatalog, QuotaGate, ReservationRequest, RoutedEmbedding,
        RoutedStream, TokenCount, ToolDescriptor, ToolHub, ToolInvocation, ToolOutput, UsageGuard,
    };

    pub const T0: i64 = 1_767_225_600;
    pub const PASSWORD: &str = "correct horse battery";

    fn unavailable() -> AppError {
        AppError::Unavailable("not part of this test".into())
    }

    /// Records IP checks; denies them all when `deny` is set.
    #[derive(Default)]
    pub struct TestQuota {
        pub ip_checks: AtomicUsize,
        pub deny: AtomicBool,
    }

    #[async_trait]
    impl QuotaGate for TestQuota {
        async fn admit(
            &self,
            _: &Principal,
            _: Option<IpAddr>,
        ) -> Result<AdmissionPermit, AppError> {
            Ok(AdmissionPermit::none())
        }

        async fn check_ip(&self, _: IpAddr) -> Result<(), AppError> {
            self.ip_checks.fetch_add(1, Ordering::SeqCst);
            if self.deny.load(Ordering::SeqCst) {
                return Err(AppError::RateLimited {
                    retry_after_secs: 30,
                });
            }
            Ok(())
        }

        async fn reserve(&self, _: ReservationRequest) -> Result<Box<dyn UsageGuard>, AppError> {
            Err(unavailable())
        }
    }

    struct NoCatalog;

    #[async_trait]
    impl ModelCatalog for NoCatalog {
        async fn list_models(&self, _: &Principal) -> Result<Vec<CatalogModel>, AppError> {
            Ok(Vec::new())
        }

        async fn resolve(
            &self,
            _: &Principal,
            model: &str,
            _: ModelKind,
        ) -> Result<CatalogModel, AppError> {
            Err(AppError::not_found(format!("model {model}")))
        }

        async fn open_chat(
            &self,
            _: &CatalogModel,
            _: ChatRequest,
            _: &CallContext,
        ) -> Result<RoutedStream, AppError> {
            Err(unavailable())
        }

        async fn open_complete(
            &self,
            _: &CatalogModel,
            _: CompleteRequest,
            _: &CallContext,
        ) -> Result<RoutedStream, AppError> {
            Err(unavailable())
        }

        async fn embed(
            &self,
            _: &CatalogModel,
            _: EmbedRequest,
            _: &CallContext,
        ) -> Result<RoutedEmbedding, AppError> {
            Err(unavailable())
        }

        async fn count_tokens(
            &self,
            _: &CatalogModel,
            _: ChatRequest,
            _: &CallContext,
        ) -> Result<Option<u64>, AppError> {
            Ok(None)
        }

        async fn reload(&self) -> Result<(), AppError> {
            Ok(())
        }
    }

    struct NoInference;

    #[async_trait]
    impl Inference for NoInference {
        async fn chat(
            &self,
            _: InferenceContext,
            _: ChatRequest,
        ) -> Result<InferenceStream, AppError> {
            Err(unavailable())
        }

        async fn complete(
            &self,
            _: InferenceContext,
            _: CompleteRequest,
        ) -> Result<InferenceStream, AppError> {
            Err(unavailable())
        }

        async fn embed(
            &self,
            _: InferenceContext,
            _: EmbedRequest,
        ) -> Result<EmbedResponse, AppError> {
            Err(unavailable())
        }

        async fn count_tokens(
            &self,
            _: InferenceContext,
            _: ChatRequest,
        ) -> Result<TokenCount, AppError> {
            Err(unavailable())
        }
    }

    struct NoTools;

    #[async_trait]
    impl ToolHub for NoTools {
        async fn list_tools(&self, _: &Principal) -> Result<Vec<ToolDescriptor>, AppError> {
            Ok(Vec::new())
        }

        async fn call_tool(
            &self,
            _: &Principal,
            _: ToolInvocation,
        ) -> Result<ToolOutput, AppError> {
            Err(unavailable())
        }
    }

    pub struct TestState {
        pub state: AppState,
        pub clock: Arc<FixedClock>,
        pub quota: Arc<TestQuota>,
    }

    pub async fn state() -> TestState {
        state_with(Config::default()).await
    }

    pub async fn state_with(config: Config) -> TestState {
        let db = Db::in_memory_for_tests().await.expect("db");
        let clock = Arc::new(FixedClock::new(T0));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let keys = Arc::new(MasterKey::generate().key_ring().expect("key ring"));
        let secrets = Arc::new(
            DbSecretStore::open(db.clone(), &keys, &config.crypto, dyn_clock.clone())
                .await
                .expect("secrets"),
        );
        let audit = Arc::new(
            DbAuditSink::open(db.clone(), &keys, &config.crypto, dyn_clock.clone())
                .await
                .expect("audit"),
        );
        let pq = Arc::new(DbPqSecurity::new(
            secrets.clone(),
            audit.clone(),
            config.tls.clone(),
        ));
        let tls =
            build_pq_client_tls_config_with_roots(&config.tls, rustls::RootCertStore::empty())
                .expect("tls");
        let http = HttpClientFactory::new(
            Arc::new(NetGuard::new(vec![config.server.listen])),
            Arc::new(tls),
        );
        let quota = Arc::new(TestQuota::default());
        let state = AppState {
            config: Arc::new(config),
            clock: dyn_clock,
            db,
            cookie_sealer: Sealer::new(keys.oidc_cookie.expose()),
            keys,
            passwords: PasswordHasher::with_params(1024, 1, 1).expect("hasher"),
            providers: ProviderFactory::new(http.clone()),
            http,
            secrets,
            audit,
            pq,
            catalog: Arc::new(NoCatalog),
            quota: quota.clone(),
            inference: Arc::new(NoInference),
            tools: Arc::new(NoTools),
            started_at: T0,
        };
        TestState {
            state,
            clock,
            quota,
        }
    }

    /// A local user with [`PASSWORD`].
    pub async fn user(state: &AppState, login: &str, role: UserRole) -> UserRow {
        let hash = state
            .passwords
            .hash(&SecretString::from(PASSWORD))
            .await
            .expect("hash");
        users::insert(
            &state.db,
            &NewUser {
                login: login.to_owned(),
                email: Some(format!("{login}@example.org")),
                display_name: login.to_owned(),
                role,
                policy_id: None,
                password_hash: Some(hash),
                oidc: None,
                oidc_groups: Vec::new(),
            },
            state.clock.now_unix(),
        )
        .await
        .expect("user")
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{self, T0};
    use super::*;
    use crate::auth::principal::{UserRole, UserStatus};
    use crate::db::users::UserPatch;
    use url::Url;

    fn config(listen: &str, public_url: Option<&str>, allow_insecure: bool) -> Config {
        let mut config = Config::default();
        config.server.listen = listen.parse().expect("listen");
        config.server.public_url = public_url.map(|u| Url::parse(u).expect("url"));
        config.server.allow_insecure_http = allow_insecure;
        config
    }

    #[test]
    fn cookie_policy_follows_the_deployment() {
        let https = CookiePolicy::from_config(&config(
            "0.0.0.0:8080",
            Some("https://kigi.example.org"),
            false,
        ));
        assert!(https.secure);
        assert_eq!(https.session_name(), "__Host-kigi_session");
        let cookie = https.set_cookie(SESSION_COOKIE, "tok", 60);
        let text = cookie.to_str().expect("ascii");
        for part in [
            "__Host-kigi_session=tok",
            "HttpOnly",
            "SameSite=Lax",
            "Path=/",
            "Secure",
            "Max-Age=60",
        ] {
            assert!(text.contains(part), "{text} lacks {part}");
        }
        assert!(!text.contains("Domain"), "__Host- cookies carry no Domain");

        let loopback = CookiePolicy::from_config(&config("127.0.0.1:8080", None, false));
        assert!(!loopback.secure);
        assert_eq!(loopback.session_name(), "kigi_session");
        let text = loopback.set_cookie(SESSION_COOKIE, "tok", 60);
        assert!(!text.to_str().expect("ascii").contains("Secure"));

        let exposed = CookiePolicy::from_config(&config("0.0.0.0:8080", None, false));
        assert!(exposed.secure, "plain HTTP off loopback stays Secure");
        let opted_in =
            CookiePolicy::from_config(&config("0.0.0.0:8080", Some("http://kigi.lan:8080"), true));
        assert!(!opted_in.secure);
    }

    #[test]
    fn reads_cookies_from_all_cookie_headers() {
        let mut headers = HeaderMap::new();
        headers.append(header::COOKIE, HeaderValue::from_static("a=1; b=2"));
        headers.append(
            header::COOKIE,
            HeaderValue::from_static("kigi_session=abc; c="),
        );
        assert_eq!(
            read_cookie(&headers, "kigi_session").as_deref(),
            Some("abc")
        );
        assert_eq!(read_cookie(&headers, "b").as_deref(), Some("2"));
        assert_eq!(read_cookie(&headers, "c"), None);
        assert_eq!(read_cookie(&headers, "__Host-kigi_session"), None);
    }

    #[tokio::test]
    async fn session_lifecycle_and_expiry() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let user = testing::user(state, "fay", UserRole::User).await;
        let issued = issue(state, &user, AuthMethod::Local, None, Some("ua"))
            .await
            .expect("issue");
        assert!(
            issued
                .set_cookie
                .to_str()
                .expect("ascii")
                .starts_with("kigi_session=")
        );
        let token = issued.token.expose_secret().to_owned();
        let auth = authenticate(state, &token)
            .await
            .expect("auth")
            .expect("valid");
        assert_eq!(auth.principal.user_id, user.id);
        assert_eq!(
            auth.principal.csrf_token(),
            Some(issued.csrf_token.as_str())
        );
        assert_eq!(auth.session.auth_method(), AuthMethod::Local);
        assert!(authenticate(state, "forged").await.expect("auth").is_none());

        let idle = i64::try_from(state.config.auth.session_idle_secs).expect("idle");
        ctx.clock.set(T0 + idle - 1);
        assert!(authenticate(state, &token).await.expect("auth").is_some());
        ctx.clock.set(T0 + 2 * idle - 2);
        assert!(
            authenticate(state, &token).await.expect("auth").is_some(),
            "use slides the idle expiry"
        );
        ctx.clock.set(T0 + 3 * idle);
        assert!(authenticate(state, &token).await.expect("auth").is_none());

        let issued = issue(state, &user, AuthMethod::Local, None, None)
            .await
            .expect("issue");
        let token = issued.token.expose_secret().to_owned();
        assert!(revoke(state, &token).await.expect("revoke"));
        assert!(authenticate(state, &token).await.expect("auth").is_none());
    }

    #[tokio::test]
    async fn status_and_password_changes_end_sessions() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let user = testing::user(state, "gil", UserRole::User).await;
        let token = issue(state, &user, AuthMethod::Local, None, None)
            .await
            .expect("issue")
            .token;
        let patch = UserPatch {
            password_hash: Some("$argon2id$other".into()),
            ..UserPatch::default()
        };
        let changed = users::update(&state.db, &user.id, &patch, T0 + 1)
            .await
            .expect("update");
        assert_eq!(changed.sessions_revoked, 1);
        assert!(
            authenticate(state, token.expose_secret())
                .await
                .expect("auth")
                .is_none()
        );

        let token = issue(state, &user, AuthMethod::Local, None, None)
            .await
            .expect("issue")
            .token;
        let disable = UserPatch {
            status: Some(UserStatus::Disabled),
            ..UserPatch::default()
        };
        users::update(&state.db, &user.id, &disable, T0 + 2)
            .await
            .expect("disable");
        assert!(
            authenticate(state, token.expose_secret())
                .await
                .expect("auth")
                .is_none()
        );
    }
}
