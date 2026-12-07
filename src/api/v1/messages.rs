//! `POST /v1/messages`, `POST /v1/messages/count_tokens`.
//! Owned by the Anthropic dialect and provider workstream.

use axum::Router;

use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
}
