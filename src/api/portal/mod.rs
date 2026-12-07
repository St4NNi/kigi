//! User self-service portal (`/api/portal/*`).

pub mod chat;
pub mod keys;
pub mod me;
pub mod models;
pub mod tools;
pub mod usage;

use axum::Router;

use crate::state::AppState;

/// Every portal route except Lite Chat, which `api::router` mounts with a
/// larger body limit.
pub fn routes() -> Router<AppState> {
    Router::new()
        .merge(me::routes())
        .merge(keys::routes())
        .merge(usage::routes())
        .merge(models::routes())
        .merge(tools::routes())
}
