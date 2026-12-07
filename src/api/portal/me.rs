//! `GET /api/portal/me`.
//! Owned by the identity and auth workstream.

use axum::Router;

use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
}
