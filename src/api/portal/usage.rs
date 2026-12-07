//! `GET /api/portal/usage`.
//! Owned by the quota, pricing and usage workstream.

use axum::Router;

use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
}
