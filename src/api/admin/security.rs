//! `/api/admin/security/*` and `GET /api/admin/audit` (uses `AppState::pq` and `AppState::audit`).
//! Owned by the identity and auth workstream.

use axum::Router;

use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
}
