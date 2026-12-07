//! `POST /v1/chat/completions`.
//! Owned by the inference pipeline and Lite Chat workstream.

use axum::Router;

use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
}
