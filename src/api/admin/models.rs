//! `/api/admin/models` including prices and routes.
//! Owned by the routing, discovery and health workstream.

use axum::Router;

use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
}
