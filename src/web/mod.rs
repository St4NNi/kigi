//! Embedded web UI and security headers.
//! Owned by the web UI and static serving workstream.

pub mod assets;
pub mod headers;

use axum::Router;

use crate::state::AppState;

/// SPA routes and fallback. Merged last into the application router.
pub fn routes(state: &AppState) -> Router<AppState> {
    let _ = state;
    Router::new()
}
