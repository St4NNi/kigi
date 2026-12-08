//! Admin console API (`/api/admin/*`).

pub mod auth;
pub mod backends;
pub mod fetch;
pub mod mcp;
pub mod models;
pub mod oidc;
pub mod policies;
pub mod search;
pub mod security;
pub mod usage;
pub mod users;

use axum::Router;

use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
        .merge(users::routes())
        .merge(oidc::routes())
        .merge(auth::routes())
        .merge(policies::routes())
        .merge(usage::routes())
        .merge(backends::routes())
        .merge(models::routes())
        .merge(mcp::routes())
        .merge(search::routes())
        .merge(fetch::routes())
        .merge(security::routes())
}
