//! `GET /api/portal/models`.
//! Owned by the routing, discovery and health workstream.

use axum::Router;

use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
}
