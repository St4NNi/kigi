//! OpenAI- and Anthropic-compatible data plane (`/v1/*`).

pub mod chat;
pub mod completions;
pub mod embeddings;
pub mod messages;
pub mod models;

use axum::Router;

use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
        .merge(chat::routes())
        .merge(completions::routes())
        .merge(embeddings::routes())
        .merge(models::routes())
        .merge(messages::routes())
}
