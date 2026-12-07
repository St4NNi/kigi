//! `/healthz`, `/auth/status`, `/auth/setup`, `/auth/login`, `/auth/logout`,
//! `/auth/oidc/*`, plus small helpers shared by the identity handlers.

use std::net::IpAddr;

use axum::extract::{FromRequest, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use secrecy::ExposeSecret;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;

use super::dto::identity::{
    AuthStatus, HealthResponse, LoginRequest, SessionResponse, SetupRequest, UserSummary,
};
use super::errors::ApiError;
use super::extract::RequestContext;
use crate::auth::local::VerifiedLogin;
use crate::auth::oidc::{self, CallbackParams};
use crate::auth::principal::Principal;
use crate::auth::session::{self, AuthMethod, CookiePolicy, IssuedSession};
use crate::auth::setup::{self, SetupInput};
use crate::auth::{csrf, local};
use crate::crypto::pq_tls_posture;
use crate::crypto::token::{generate_csrf_token, generate_session_token};
use crate::db::sessions::{self, NewSession};
use crate::db::users::{self, UserRow};
use crate::error::AppError;
use crate::state::{AppState, AuditActor, AuditEvent, AuditOutcome};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/auth/status", get(status))
        .route("/auth/setup", post(setup_admin))
        .route("/auth/login", post(login))
        .route("/auth/logout", post(logout))
        .route("/auth/oidc/login", get(oidc_login))
        .route("/auth/oidc/callback", get(oidc_callback))
}

/// JSON body whose rejections use the portal error format.
pub struct ApiJson<T>(pub T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        Json::<T>::from_request(request, state)
            .await
            .map(|Json(value)| Self(value))
            .map_err(|rejection| ApiError::portal(AppError::bad_request(rejection.body_text())))
    }
}

/// Records an audit event; failures are logged, never returned.
pub async fn record_audit(state: &AppState, event: AuditEvent) {
    let action = event.action.clone();
    if let Err(err) = state.audit.record(event).await {
        tracing::error!(error = ?err, action, "could not record an audit event");
    }
}

/// An audit event by `principal` with the request's IP and ID.
pub fn audit_event(
    principal: &Principal,
    ctx: &RequestContext,
    action: &str,
    outcome: AuditOutcome,
) -> AuditEvent {
    let actor = match principal.api_key_id() {
        Some(key) => AuditActor::api_key(principal.user_id.clone(), key.clone()),
        None => AuditActor::user(principal.user_id.clone()),
    };
    let event = AuditEvent::new(actor, action, outcome).request_id(ctx.request_id.clone());
    match ctx.client_ip {
        Some(ip) => event.ip(ip.to_string()),
        None => event,
    }
}

/// Marks a response as never cacheable (it carries tokens).
pub fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn user_agent(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
}

async fn session_response(
    state: &AppState,
    status: StatusCode,
    user: &UserRow,
    method: AuthMethod,
    issued: &IssuedSession,
) -> Result<Response, ApiError> {
    let default_policy = users::default_policy_id(&state.db).await?;
    let body = SessionResponse {
        user: UserSummary::new(user, &default_policy, method),
        csrf_token: issued.csrf_token.clone(),
    };
    let mut response = (status, Json(body)).into_response();
    response
        .headers_mut()
        .append(header::SET_COOKIE, issued.set_cookie.clone());
    Ok(no_store(response))
}

async fn healthz(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        uptime_secs: (state.clock.now_unix() - state.started_at).max(0),
    })
}

async fn status(State(state): State<AppState>) -> Result<Json<AuthStatus>, ApiError> {
    let settings = oidc::load_settings(&state).await?;
    let posture = pq_tls_posture(&state.config.tls);
    Ok(Json(AuthStatus {
        setup_required: setup::setup_required(&state.db).await?,
        local_login: state.config.auth.local_login,
        oidc_enabled: settings.is_configured(),
        oidc_display_name: settings.display_name,
        pq_tls_active: posture.hybrid_pq_preferred,
        pq_preferred_group: posture.preferred_group.unwrap_or_default(),
    }))
}

async fn setup_admin(
    State(state): State<AppState>,
    ctx: RequestContext,
    headers: HeaderMap,
    ApiJson(request): ApiJson<SetupRequest>,
) -> Result<Response, ApiError> {
    csrf::check_origin_if_present(&headers, &state.config)?;
    let input = SetupInput {
        setup_token: request.setup_token,
        login: request.login,
        display_name: request.display_name,
        email: request.email,
        password: request.password,
    };
    let user = setup::complete_setup(&state, &input, ctx.client_ip).await?;
    let issued = session::issue(
        &state,
        &user,
        AuthMethod::Setup,
        ctx.client_ip,
        user_agent(&headers),
    )
    .await?;
    session_response(
        &state,
        StatusCode::CREATED,
        &user,
        AuthMethod::Setup,
        &issued,
    )
    .await
}

/// Like [`session::issue`], but the session is created only while the user
/// is still active and still has the password state that login verified.
async fn issue_local(
    state: &AppState,
    verified: &VerifiedLogin,
    ip: Option<IpAddr>,
    user_agent: Option<&str>,
) -> Result<IssuedSession, AppError> {
    let (token, hash) = generate_session_token();
    let csrf_token = generate_csrf_token();
    let auth = &state.config.auth;
    let idle_secs = i64::try_from(auth.session_idle_secs).unwrap_or(i64::MAX);
    let absolute_secs = i64::try_from(auth.session_absolute_secs).unwrap_or(i64::MAX);
    let new = NewSession {
        user_id: &verified.user.id,
        token_hash: &hash,
        csrf_token: &csrf_token,
        auth_method: AuthMethod::Local,
        ip: ip.map(|ip| ip.to_string()),
        user_agent,
        idle_secs,
        absolute_secs,
    };
    let session = sessions::create_session_if_password_matches(
        &state.db,
        &new,
        &verified.password_hash,
        verified.password_changed_at,
        state.clock.now_unix(),
    )
    .await?;
    let set_cookie = CookiePolicy::from_config(&state.config).set_cookie(
        session::SESSION_COOKIE,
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

async fn login(
    State(state): State<AppState>,
    ctx: RequestContext,
    headers: HeaderMap,
    ApiJson(request): ApiJson<LoginRequest>,
) -> Result<Response, ApiError> {
    csrf::check_origin_if_present(&headers, &state.config)?;
    let verified = local::login(&state, &request.login, &request.password, ctx.client_ip).await?;
    let issued = issue_local(&state, &verified, ctx.client_ip, user_agent(&headers)).await?;
    let user = &verified.user;
    session_response(&state, StatusCode::OK, user, AuthMethod::Local, &issued).await
}

/// Revokes the current session (CSRF required) and clears the cookie.
/// Without a live session it only clears the cookie.
async fn logout(
    State(state): State<AppState>,
    ctx: RequestContext,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let policy = CookiePolicy::from_config(&state.config);
    if let Some(token) = session::read_cookie(&headers, &policy.session_name())
        && let Some(auth) = session::authenticate(&state, &token).await?
    {
        csrf::verify(
            &Method::POST,
            &headers,
            &state.config,
            auth.principal.csrf_token(),
        )?;
        session::revoke(&state, &token).await?;
        let event = audit_event(&auth.principal, &ctx, "auth.logout", AuditOutcome::Success);
        record_audit(&state, event).await;
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().append(
        header::SET_COOKIE,
        policy.clear_cookie(session::SESSION_COOKIE),
    );
    Ok(no_store(response))
}

#[derive(Debug, Deserialize)]
struct OidcLoginQuery {
    #[serde(default)]
    return_to: Option<String>,
}

fn redirect(location: &str) -> Response {
    let mut response = StatusCode::FOUND.into_response();
    let value = HeaderValue::from_str(location).unwrap_or_else(|_| HeaderValue::from_static("/"));
    response.headers_mut().insert(header::LOCATION, value);
    no_store(response)
}

async fn oidc_login(
    State(state): State<AppState>,
    ctx: RequestContext,
    Query(query): Query<OidcLoginQuery>,
) -> Result<Response, ApiError> {
    if let Some(ip) = ctx.client_ip {
        state.quota.check_ip(ip).await?;
    }
    let started = oidc::begin_login(&state, query.return_to.as_deref()).await?;
    let mut response = redirect(&started.location);
    response
        .headers_mut()
        .append(header::SET_COOKIE, started.set_cookie);
    Ok(response)
}

async fn finish_oidc(
    state: &AppState,
    ctx: &RequestContext,
    headers: &HeaderMap,
    params: &CallbackParams,
) -> Result<(IssuedSession, String), AppError> {
    if let Some(ip) = ctx.client_ip {
        state.quota.check_ip(ip).await?;
    }
    let cookie_name = CookiePolicy::from_config(&state.config).name(oidc::LOGIN_COOKIE);
    let sealed = session::read_cookie(headers, &cookie_name);
    let (user, return_to) = oidc::finish_login(state, params, sealed.as_deref()).await?;
    let issued = session::issue(
        state,
        &user,
        AuthMethod::Oidc,
        ctx.client_ip,
        user_agent(headers),
    )
    .await?;
    Ok((issued, return_to))
}

/// Success: 302 to the validated `return_to` with the session cookie.
/// Failure: 302 to `/login?error=<code>`. The state cookie is always cleared.
async fn oidc_callback(
    State(state): State<AppState>,
    ctx: RequestContext,
    headers: HeaderMap,
    Query(params): Query<CallbackParams>,
) -> Response {
    let clear = oidc::clear_login_cookie(&state.config);
    let mut response = match finish_oidc(&state, &ctx, &headers, &params).await {
        Ok((issued, return_to)) => {
            let mut response = redirect(&return_to);
            response
                .headers_mut()
                .append(header::SET_COOKIE, issued.set_cookie);
            response
        }
        Err(err) => {
            tracing::info!(error = %err, "OIDC callback rejected");
            let event =
                AuditEvent::new(AuditActor::anonymous(), "auth.login", AuditOutcome::Failure)
                    .details(json!({ "method": "oidc", "reason": err.code() }));
            record_audit(&state, event).await;
            redirect(&format!("/login?error={}", err.code()))
        }
    };
    response.headers_mut().append(header::SET_COOKIE, clear);
    response
}

#[cfg(test)]
pub(crate) mod http_testing {
    //! Drives the full application router like a browser on the same origin.

    use axum::body::Body;
    use axum::http::{HeaderMap, Method, Request, StatusCode, header};
    use http_body_util::BodyExt;
    use secrecy::ExposeSecret;
    use serde_json::Value;
    use tower::ServiceExt;

    use crate::auth::session::{self, AuthMethod};
    use crate::db::users::UserRow;
    use crate::state::AppState;

    pub const HOST: &str = "127.0.0.1:8080";
    pub const ORIGIN: &str = "http://127.0.0.1:8080";

    /// A signed-in browser: its session cookie and CSRF token.
    #[derive(Debug, Clone, Default)]
    pub struct Browser {
        pub cookie: Option<String>,
        pub csrf: Option<String>,
    }

    impl Browser {
        /// The same cookie without the CSRF token.
        pub fn without_csrf(&self) -> Self {
            Self {
                cookie: self.cookie.clone(),
                csrf: None,
            }
        }
    }

    #[derive(Debug)]
    pub struct Reply {
        pub status: StatusCode,
        pub headers: HeaderMap,
        pub json: Value,
    }

    impl Reply {
        pub fn set_cookies(&self) -> Vec<String> {
            self.headers
                .get_all(header::SET_COOKIE)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .map(str::to_owned)
                .collect()
        }

        /// A browser holding the session cookie this reply set.
        pub fn browser(&self) -> Browser {
            let cookie = self
                .set_cookies()
                .iter()
                .find(|c| c.starts_with("kigi_session="))
                .and_then(|c| c.split(';').next())
                .map(str::to_owned);
            Browser {
                cookie,
                csrf: self.json["csrf_token"].as_str().map(str::to_owned),
            }
        }
    }

    pub async fn call(
        state: &AppState,
        method: Method,
        path: &str,
        browser: Option<&Browser>,
        body: Option<Value>,
    ) -> Reply {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, HOST)
            .header(header::ORIGIN, ORIGIN);
        if let Some(browser) = browser {
            if let Some(cookie) = &browser.cookie {
                builder = builder.header(header::COOKIE, cookie);
            }
            if let Some(csrf) = &browser.csrf {
                builder = builder.header("x-csrf-token", csrf);
            }
        }
        let body = match body {
            Some(json) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Body::from(json.to_string())
            }
            None => Body::empty(),
        };
        let request = builder.body(body).expect("request");
        let response = crate::api::router(state.clone())
            .oneshot(request)
            .await
            .expect("response");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Reply {
            status,
            headers,
            json,
        }
    }

    /// A browser with a fresh session for `user`.
    pub async fn sign_in(state: &AppState, user: &UserRow) -> Browser {
        let issued = session::issue(state, user, AuthMethod::Local, None, None)
            .await
            .expect("session");
        Browser {
            cookie: Some(format!("kigi_session={}", issued.token.expose_secret())),
            csrf: Some(issued.csrf_token),
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::http::Method;
    use secrecy::SecretString;
    use serde_json::json;

    use super::http_testing::{Browser, call};
    use crate::auth::local;
    use crate::auth::principal::UserRole;
    use crate::auth::session::testing::{self, PASSWORD, T0};
    use crate::auth::setup::init_setup_token;
    use crate::db::users;
    use crate::error::AppError;

    #[tokio::test]
    async fn health_and_status_are_public() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let health = call(state, Method::GET, "/healthz", None, None).await;
        assert_eq!(health.status, 200);
        assert_eq!(health.json["status"], "ok");
        assert_eq!(health.json["uptime_secs"], 0);
        let status = call(state, Method::GET, "/auth/status", None, None).await;
        assert_eq!(status.status, 200);
        assert_eq!(status.json["setup_required"], true);
        assert_eq!(status.json["local_login"], "enabled");
        assert_eq!(status.json["oidc_enabled"], false);
        assert_eq!(status.json["pq_tls_active"], true);
        assert_eq!(status.json["pq_preferred_group"], "X25519MLKEM768");
        assert!(status.json["oidc_display_name"].is_string());
    }

    #[tokio::test]
    async fn setup_login_and_logout_flow() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let token = init_setup_token(&state.db, state.clock.as_ref())
            .await
            .expect("init")
            .expect("token");
        let mut body = json!({
            "setup_token": "f".repeat(64),
            "login": "root",
            "display_name": "Root",
            "password": PASSWORD,
        });
        let wrong = call(state, Method::POST, "/auth/setup", None, Some(body.clone())).await;
        assert_eq!(wrong.status, 401);
        body["setup_token"] = json!(token);
        let created = call(state, Method::POST, "/auth/setup", None, Some(body.clone())).await;
        assert_eq!(created.status, 201, "{:?}", created.json);
        assert_eq!(created.json["user"]["role"], "admin");
        assert_eq!(created.json["user"]["auth_method"], "setup");
        assert_eq!(created.json["user"]["policy_id"], "policy_default");
        assert!(created.json["csrf_token"].is_string());
        let cookies = created.set_cookies();
        assert!(
            cookies
                .iter()
                .any(|c| c.starts_with("kigi_session=") && c.contains("HttpOnly"))
        );
        assert_eq!(created.headers["cache-control"], "no-store");
        let again = call(state, Method::POST, "/auth/setup", None, Some(body)).await;
        assert_eq!(again.status, 409);
        let status = call(state, Method::GET, "/auth/status", None, None).await;
        assert_eq!(status.json["setup_required"], false);

        let bad = json!({ "login": "root", "password": "wrong password!" });
        let denied = call(state, Method::POST, "/auth/login", None, Some(bad)).await;
        assert_eq!(denied.status, 401);
        assert_eq!(denied.json["error"]["code"], "unauthorized");
        let good = json!({ "login": "root", "password": PASSWORD });
        let signed_in = call(state, Method::POST, "/auth/login", None, Some(good)).await;
        assert_eq!(signed_in.status, 200);
        assert_eq!(signed_in.json["user"]["login"], "root");
        assert_eq!(signed_in.json["user"]["auth_method"], "local");
        let browser = signed_in.browser();
        let me = call(state, Method::GET, "/api/portal/me", Some(&browser), None).await;
        assert_eq!(me.status, 200);

        let forged = call(
            state,
            Method::POST,
            "/auth/logout",
            Some(&browser.without_csrf()),
            None,
        )
        .await;
        assert_eq!(forged.status, 403);
        let out = call(state, Method::POST, "/auth/logout", Some(&browser), None).await;
        assert_eq!(out.status, 204);
        assert!(out.set_cookies().iter().any(|c| c.contains("Max-Age=0")));
        let me = call(state, Method::GET, "/api/portal/me", Some(&browser), None).await;
        assert_eq!(me.status, 401);
        let anonymous = call(
            state,
            Method::POST,
            "/auth/logout",
            Some(&Browser::default()),
            None,
        )
        .await;
        assert_eq!(anonymous.status, 204);
    }

    #[tokio::test]
    async fn password_reset_during_login_blocks_the_session() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let user = testing::user(state, "vic", UserRole::User).await;
        let verified = local::login(state, "vic", &SecretString::from(PASSWORD), None)
            .await
            .expect("verified");
        let fresh = SecretString::from("a password set by an admin");
        let reset = users::UserPatch {
            password_hash: Some(state.passwords.hash(&fresh).await.expect("hash")),
            ..users::UserPatch::default()
        };
        users::update(&state.db, &user.id, &reset, T0)
            .await
            .expect("reset");
        let issued = super::issue_local(state, &verified, None, None).await;
        assert!(matches!(issued, Err(AppError::Unauthorized)));
        let again = local::login(state, "vic", &fresh, None)
            .await
            .expect("new password");
        super::issue_local(state, &again, None, None)
            .await
            .expect("session for the current password");
    }

    #[tokio::test]
    async fn malformed_bodies_use_the_portal_error_format() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        testing::user(state, "una", UserRole::User).await;
        let extra = json!({ "login": "una", "password": PASSWORD, "role": "admin" });
        let reply = call(state, Method::POST, "/auth/login", None, Some(extra)).await;
        assert_eq!(reply.status, 400);
        assert_eq!(reply.json["error"]["code"], "bad_request");
    }

    #[tokio::test]
    async fn oidc_endpoints_fail_safely_when_disabled() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let login = call(
            state,
            Method::GET,
            "/auth/oidc/login?return_to=/x",
            None,
            None,
        )
        .await;
        assert_eq!(login.status, 404);
        let callback = call(
            state,
            Method::GET,
            "/auth/oidc/callback?code=c&state=s",
            None,
            None,
        )
        .await;
        assert_eq!(callback.status, 302);
        assert_eq!(callback.headers["location"], "/login?error=bad_request");
        assert!(
            callback
                .set_cookies()
                .iter()
                .any(|c| c.starts_with("kigi_oidc=") && c.contains("Max-Age=0"))
        );
    }
}
