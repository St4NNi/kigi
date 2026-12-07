//! Auth middleware mounted by `api::router`.
//! Owned by the identity and auth workstream.
//!
//! Contract: on success each function inserts `Arc<Principal>` into the
//! request extensions and calls `next`. Until implemented they fail closed
//! with 401 in the error format of the request path.

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::api::errors::{ApiError, ErrorFormat};
use crate::error::AppError;
use crate::state::AppState;

fn reject(request: &Request) -> Response {
    ApiError::new(
        AppError::Unauthorized,
        ErrorFormat::for_path(request.uri().path()),
    )
    .into_response()
}

/// `/v1/*` and `/mcp`: API key from `Authorization: Bearer` or `x-api-key`.
/// Must never read cookies.
pub async fn require_api_key(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let _ = (state, next);
    reject(&request)
}

/// `/api/portal/*`: session cookie, plus CSRF on mutating methods.
pub async fn require_session(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let _ = (state, next);
    reject(&request)
}

/// `/api/admin/*`: admin session cookie, plus CSRF on mutating methods.
pub async fn require_admin_session(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let _ = (state, next);
    reject(&request)
}
