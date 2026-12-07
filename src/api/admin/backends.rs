//! `/api/admin/backends` including test, discover and probe-local.
//! Owned by the routing, discovery and health workstream.

use axum::Router;

use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
}
