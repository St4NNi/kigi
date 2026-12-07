//! Auth middleware mounted by `api::router`.
//!
//! On success each function inserts `Arc<Principal>` into the request
//! extensions and calls `next`. Failures use the error format of the path.

use std::sync::Arc;

use axum::extract::{OriginalUri, Request, State};
use axum::http::{HeaderMap, Method};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use super::principal::Principal;
use super::session::{self, CookiePolicy};
use super::{apikey, csrf};
use crate::api::errors::{ApiError, ErrorFormat};
use crate::error::AppError;
use crate::state::AppState;

fn format_of(request: &Request) -> ErrorFormat {
    let path = request
        .extensions()
        .get::<OriginalUri>()
        .map_or_else(|| request.uri().path(), |uri| uri.0.path());
    ErrorFormat::for_path(path)
}

async fn run_with(
    mut request: Request,
    next: Next,
    principal: Result<Arc<Principal>, AppError>,
) -> Response {
    match principal {
        Ok(principal) => {
            request.extensions_mut().insert(principal);
            next.run(request).await
        }
        Err(error) => ApiError::new(error, format_of(&request)).into_response(),
    }
}

/// `/v1/*` and `/mcp`: API key from `Authorization: Bearer` or `x-api-key`.
/// Never reads cookies.
pub async fn require_api_key(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let principal = apikey::authenticate(&state, request.headers())
        .await
        .map(Arc::new);
    run_with(request, next, principal).await
}

/// Session cookie, active user, and CSRF + Origin on mutating methods.
async fn session_principal(
    state: &AppState,
    method: &Method,
    headers: &HeaderMap,
    admin: bool,
) -> Result<Arc<Principal>, AppError> {
    let name = CookiePolicy::from_config(&state.config).session_name();
    let token = session::read_cookie(headers, &name).ok_or(AppError::Unauthorized)?;
    let auth = session::authenticate(state, &token)
        .await?
        .ok_or(AppError::Unauthorized)?;
    if admin && !auth.principal.is_admin() {
        return Err(AppError::forbidden("administrator session required"));
    }
    csrf::verify(method, headers, &state.config, auth.principal.csrf_token())?;
    Ok(auth.principal)
}

/// `/api/portal/*`: session cookie, plus CSRF on mutating methods.
pub async fn require_session(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let principal = session_principal(&state, request.method(), request.headers(), false).await;
    run_with(request, next, principal).await
}

/// `/api/admin/*`: admin session cookie, plus CSRF on mutating methods.
pub async fn require_admin_session(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let principal = session_principal(&state, request.method(), request.headers(), true).await;
    run_with(request, next, principal).await
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::http::{HeaderValue, StatusCode, header};
    use axum::middleware::from_fn_with_state;
    use axum::routing::get;
    use secrecy::ExposeSecret;
    use tower::ServiceExt;

    use super::*;
    use crate::auth::principal::UserRole;
    use crate::auth::session::{AuthMethod, testing};
    use crate::crypto::token::generate_api_key;
    use crate::db::keys::{self, NewApiKey};

    async fn whoami(axum::Extension(principal): axum::Extension<Arc<Principal>>) -> String {
        principal.login.clone()
    }

    fn app(state: &AppState) -> Router {
        let v1 = Router::new()
            .route("/v1/whoami", get(whoami).post(whoami))
            .route("/v1/messages", get(whoami))
            .route_layer(from_fn_with_state(state.clone(), require_api_key));
        let portal = Router::new()
            .route("/api/portal/whoami", get(whoami).post(whoami))
            .route_layer(from_fn_with_state(state.clone(), require_session));
        let admin = Router::new()
            .route("/api/admin/whoami", get(whoami).post(whoami))
            .route_layer(from_fn_with_state(state.clone(), require_admin_session));
        Router::new()
            .merge(v1)
            .merge(portal)
            .merge(admin)
            .with_state(state.clone())
    }

    fn request(method: Method, path: &str, headers: &[(&str, String)]) -> Request {
        let mut request = axum::http::Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "127.0.0.1:8080")
            .body(Body::empty())
            .expect("request");
        for (name, value) in headers {
            request.headers_mut().insert(
                axum::http::HeaderName::from_bytes(name.as_bytes()).expect("name"),
                HeaderValue::from_str(value).expect("value"),
            );
        }
        request
    }

    async fn status(app: &Router, request: Request) -> StatusCode {
        app.clone()
            .oneshot(request)
            .await
            .expect("response")
            .status()
    }

    #[tokio::test]
    async fn api_key_routes_ignore_cookies() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let user = testing::user(state, "rae", UserRole::User).await;
        let issued = session::issue(state, &user, AuthMethod::Local, None, None)
            .await
            .expect("session");
        let app = app(state);
        let cookie = format!("kigi_session={}", issued.token.expose_secret());
        let with_cookie = request(Method::GET, "/v1/whoami", &[("cookie", cookie)]);
        let response = app.clone().oneshot(with_cookie).await.expect("response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()[header::WWW_AUTHENTICATE], "Bearer");
        let anthropic = request(Method::GET, "/v1/messages", &[]);
        let response = app.clone().oneshot(anthropic).await.expect("response");
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .expect("body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json["type"], "error", "Anthropic error format");

        let generated = generate_api_key(state.keys.api_key_pepper.expose());
        keys::create(
            &state.db,
            &NewApiKey {
                user_id: user.id.clone(),
                name: "k".into(),
                digest: generated.digest,
                display_hint: generated.display_hint.clone(),
                scopes: vec![crate::auth::principal::KeyScope::Inference],
                model_patterns: Vec::new(),
                mcp_servers: Vec::new(),
                rpm_limit: None,
                tpm_limit: None,
                daily_budget_nusd: None,
                monthly_budget_nusd: None,
                expires_at: None,
            },
            10,
            testing::T0,
        )
        .await
        .expect("key");
        let key = generated.secret.expose_secret().to_owned();
        let ok = request(Method::POST, "/v1/whoami", &[("x-api-key", key)]);
        assert_eq!(status(&app, ok).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn sessions_need_csrf_and_admin_routes_need_admins() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let app = app(state);
        let user = testing::user(state, "sam", UserRole::User).await;
        let admin = testing::user(state, "root", UserRole::Admin).await;
        let user_session = session::issue(state, &user, AuthMethod::Local, None, None)
            .await
            .expect("session");
        let admin_session = session::issue(state, &admin, AuthMethod::Local, None, None)
            .await
            .expect("session");
        let user_cookie = format!("kigi_session={}", user_session.token.expose_secret());
        let admin_cookie = format!("kigi_session={}", admin_session.token.expose_secret());
        let origin = ("origin", "http://127.0.0.1:8080".to_owned());

        let anonymous = request(Method::GET, "/api/portal/whoami", &[]);
        assert_eq!(status(&app, anonymous).await, StatusCode::UNAUTHORIZED);
        let read = request(
            Method::GET,
            "/api/portal/whoami",
            &[("cookie", user_cookie.clone())],
        );
        assert_eq!(status(&app, read).await, StatusCode::OK);
        let no_csrf = request(
            Method::POST,
            "/api/portal/whoami",
            &[("cookie", user_cookie.clone()), origin.clone()],
        );
        assert_eq!(status(&app, no_csrf).await, StatusCode::FORBIDDEN);
        let csrf = ("x-csrf-token", user_session.csrf_token.clone());
        let cross_site = request(
            Method::POST,
            "/api/portal/whoami",
            &[
                ("cookie", user_cookie.clone()),
                csrf.clone(),
                ("origin", "http://evil.test".to_owned()),
            ],
        );
        assert_eq!(status(&app, cross_site).await, StatusCode::FORBIDDEN);
        let good = request(
            Method::POST,
            "/api/portal/whoami",
            &[
                ("cookie", user_cookie.clone()),
                csrf.clone(),
                origin.clone(),
            ],
        );
        assert_eq!(status(&app, good).await, StatusCode::OK);

        let user_on_admin = request(Method::GET, "/api/admin/whoami", &[("cookie", user_cookie)]);
        assert_eq!(status(&app, user_on_admin).await, StatusCode::FORBIDDEN);
        let admin_read = request(
            Method::GET,
            "/api/admin/whoami",
            &[("cookie", admin_cookie.clone())],
        );
        assert_eq!(status(&app, admin_read).await, StatusCode::OK);
        let admin_write = request(
            Method::POST,
            "/api/admin/whoami",
            &[
                ("cookie", admin_cookie),
                ("x-csrf-token", admin_session.csrf_token.clone()),
                origin,
            ],
        );
        assert_eq!(status(&app, admin_write).await, StatusCode::OK);
    }
}
