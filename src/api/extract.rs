//! Extractors for the authenticated principal and request context.
//!
//! The auth middleware inserts `Arc<Principal>` into request extensions;
//! [`client_context`] inserts [`ClientIp`] and the [`RequestId`]. Rejections
//! use the error format of the request path.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::{ConnectInfo, FromRequestParts, OriginalUri, Request, State};
use axum::http::HeaderValue;
use axum::http::request::Parts;
use axum::middleware::Next;
use axum::response::Response;

use super::errors::{ApiError, ErrorFormat};
use crate::auth::principal::{KeyScope, Principal};
use crate::error::AppError;
use crate::ids::RequestId;
use crate::net::client_ip;
use crate::state::AppState;

/// The resolved client address (see `net::inbound::client_ip`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientIp(pub IpAddr);

/// Response header carrying the request ID.
pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// Outermost middleware: assigns a request ID and resolves the client IP,
/// honoring forwarding headers only from `server.trusted_proxies`. Serve the
/// router with `into_make_service_with_connect_info::<SocketAddr>()`.
pub async fn client_context(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0);
    if let Some(peer) = peer {
        let ip = client_ip(
            peer,
            request.headers(),
            &state.config.server.trusted_proxies,
        );
        request.extensions_mut().insert(ClientIp(ip));
    }
    let request_id = RequestId::new_v7();
    request.extensions_mut().insert(request_id.clone());
    let mut response = next.run(request).await;
    if let Ok(value) = HeaderValue::from_str(request_id.as_str()) {
        response.headers_mut().insert(REQUEST_ID_HEADER, value);
    }
    response
}

/// The error format for this request's path.
pub fn error_format(parts: &Parts) -> ErrorFormat {
    let path = parts
        .extensions
        .get::<OriginalUri>()
        .map(|uri| uri.0.path().to_owned())
        .unwrap_or_else(|| parts.uri.path().to_owned());
    ErrorFormat::for_path(&path)
}

fn principal(parts: &Parts) -> Result<Arc<Principal>, ApiError> {
    parts
        .extensions
        .get::<Arc<Principal>>()
        .cloned()
        .ok_or_else(|| ApiError::new(AppError::Unauthorized, error_format(parts)))
}

fn deny(parts: &Parts, message: &str) -> ApiError {
    ApiError::new(AppError::Forbidden(message.to_owned()), error_format(parts))
}

/// Any authenticated principal (session or API key).
#[derive(Debug, Clone)]
pub struct RequirePrincipal(pub Arc<Principal>);

impl<S: Send + Sync> FromRequestParts<S> for RequirePrincipal {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        principal(parts).map(Self)
    }
}

/// A browser session (portal routes).
#[derive(Debug, Clone)]
pub struct RequireSession(pub Arc<Principal>);

impl<S: Send + Sync> FromRequestParts<S> for RequireSession {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let principal = principal(parts)?;
        if principal.is_session() {
            Ok(Self(principal))
        } else {
            Err(deny(parts, "a browser session is required"))
        }
    }
}

/// An active admin with a browser session (admin routes never accept API keys).
#[derive(Debug, Clone)]
pub struct RequireAdmin(pub Arc<Principal>);

impl<S: Send + Sync> FromRequestParts<S> for RequireAdmin {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let principal = principal(parts)?;
        if principal.is_session() && principal.is_admin() {
            Ok(Self(principal))
        } else {
            Err(deny(parts, "administrator session required"))
        }
    }
}

/// A principal with the `inference` scope.
#[derive(Debug, Clone)]
pub struct RequireInferenceScope(pub Arc<Principal>);

impl<S: Send + Sync> FromRequestParts<S> for RequireInferenceScope {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let principal = principal(parts)?;
        if principal.has_scope(KeyScope::Inference) {
            Ok(Self(principal))
        } else {
            Err(deny(parts, "the API key lacks the inference scope"))
        }
    }
}

/// A principal with the `mcp` scope.
#[derive(Debug, Clone)]
pub struct RequireMcpScope(pub Arc<Principal>);

impl<S: Send + Sync> FromRequestParts<S> for RequireMcpScope {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let principal = principal(parts)?;
        if principal.has_scope(KeyScope::Mcp) {
            Ok(Self(principal))
        } else {
            Err(deny(parts, "the API key lacks the mcp scope"))
        }
    }
}

/// Request ID and client IP. Never rejects.
#[derive(Debug, Clone)]
pub struct RequestContext {
    pub request_id: RequestId,
    pub client_ip: Option<IpAddr>,
}

impl<S: Send + Sync> FromRequestParts<S> for RequestContext {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self {
            request_id: parts
                .extensions
                .get::<RequestId>()
                .cloned()
                .unwrap_or_else(RequestId::new_v7),
            client_ip: parts.extensions.get::<ClientIp>().map(|ip| ip.0),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::auth::principal::{AuthVia, PolicySnapshot, UserRole, UserStatus};
    use crate::ids::{ApiKeyId, PolicyId, UserId};

    fn principal_with(role: UserRole, via: AuthVia) -> Arc<Principal> {
        Arc::new(Principal {
            user_id: UserId::from("u"),
            login: "u".into(),
            display_name: "U".into(),
            role,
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
        })
    }

    fn parts(path: &str, principal: Option<Arc<Principal>>) -> Parts {
        let mut request = axum::http::Request::builder()
            .uri(path)
            .body(())
            .expect("request");
        if let Some(principal) = principal {
            request.extensions_mut().insert(principal);
        }
        request.into_parts().0
    }

    fn key_via(scopes: &[KeyScope]) -> AuthVia {
        AuthVia::ApiKey {
            key_id: ApiKeyId::from("k"),
            scopes: scopes.iter().copied().collect::<BTreeSet<_>>(),
            model_patterns: Vec::new(),
            mcp_servers: Vec::new(),
        }
    }

    #[tokio::test]
    async fn missing_principal_is_401_in_path_format() {
        let mut p = parts("/v1/messages", None);
        let err = RequirePrincipal::from_request_parts(&mut p, &())
            .await
            .expect_err("401");
        assert_eq!(err.status().as_u16(), 401);
        assert_eq!(err.format, ErrorFormat::Anthropic);
    }

    #[tokio::test]
    async fn admin_requires_session_and_role() {
        let session = AuthVia::Session {
            session_hash: [0u8; 32],
            csrf_token: "c".into(),
        };
        let mut p = parts(
            "/api/admin/users",
            Some(principal_with(UserRole::Admin, session.clone())),
        );
        assert!(RequireAdmin::from_request_parts(&mut p, &()).await.is_ok());
        let mut p = parts(
            "/api/admin/users",
            Some(principal_with(UserRole::User, session)),
        );
        let err = RequireAdmin::from_request_parts(&mut p, &())
            .await
            .expect_err("403");
        assert_eq!(err.status().as_u16(), 403);
        let api_key_admin = principal_with(UserRole::Admin, key_via(&[KeyScope::Inference]));
        let mut p = parts("/api/admin/users", Some(api_key_admin));
        assert!(RequireAdmin::from_request_parts(&mut p, &()).await.is_err());
    }

    #[tokio::test]
    async fn scopes_are_checked() {
        let only_mcp = principal_with(UserRole::User, key_via(&[KeyScope::Mcp]));
        let mut p = parts("/v1/chat/completions", Some(only_mcp.clone()));
        let err = RequireInferenceScope::from_request_parts(&mut p, &())
            .await
            .expect_err("403");
        assert_eq!(err.format, ErrorFormat::OpenAi);
        let mut p = parts("/mcp", Some(only_mcp));
        assert!(
            RequireMcpScope::from_request_parts(&mut p, &())
                .await
                .is_ok()
        );
    }
}
