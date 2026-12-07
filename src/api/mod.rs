//! HTTP API: route composition, error encoders and extractors.
//!
//! Every leaf module exposes `pub fn routes() -> Router<AppState>` with full
//! paths (for example `/v1/chat/completions`). This file applies the auth
//! layers per route group, so leaf modules never mount their own auth.

pub mod admin;
pub mod authn;
pub mod dto;
pub mod errors;
pub mod extract;
pub mod portal;
pub mod v1;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware::from_fn_with_state;

pub use errors::{ApiError, ErrorFormat};
pub use extract::{
    ClientIp, RequestContext, RequireAdmin, RequireInferenceScope, RequireMcpScope,
    RequirePrincipal, RequireSession,
};

use crate::auth::middleware;
use crate::state::AppState;

/// Smallest body limit for Lite Chat requests, so long prompts fit even when
/// `server.max_api_body_bytes` is tight.
const CHAT_BODY_BYTES: usize = 2 * 1024 * 1024;

/// The complete application router.
///
/// - `/healthz`, `/auth/*`: public (session handled inside `authn`).
/// - `/v1/*`, `/mcp`: API keys only, never cookies.
/// - `/api/portal/*`: session + CSRF on mutations.
/// - `/api/admin/*`: admin session + CSRF on mutations.
/// - everything else: the embedded web UI.
pub fn router(state: AppState) -> Router {
    let limits = &state.config.server;
    // axum panics on `route_layer` over a router without routes.
    let mut data_plane = Router::new()
        .merge(v1::routes())
        .merge(crate::mcp::gateway::routes(&state));
    if data_plane.has_routes() {
        data_plane = data_plane
            .route_layer(from_fn_with_state(
                state.clone(),
                middleware::require_api_key,
            ))
            .layer(DefaultBodyLimit::max(limits.max_v1_body_bytes));
    }
    let chat_limit = limits.max_api_body_bytes.max(CHAT_BODY_BYTES);
    let mut portal = portal::routes()
        .layer(DefaultBodyLimit::max(limits.max_api_body_bytes))
        .merge(portal::chat::routes().layer(DefaultBodyLimit::max(chat_limit)));
    if portal.has_routes() {
        portal = portal.route_layer(from_fn_with_state(
            state.clone(),
            middleware::require_session,
        ));
    }
    let mut admin = admin::routes();
    if admin.has_routes() {
        admin = admin
            .route_layer(from_fn_with_state(
                state.clone(),
                middleware::require_admin_session,
            ))
            .layer(DefaultBodyLimit::max(limits.max_api_body_bytes));
    }
    let public = authn::routes().layer(DefaultBodyLimit::max(limits.max_api_body_bytes));

    Router::new()
        .merge(public)
        .merge(data_plane)
        .merge(portal)
        .merge(admin)
        .merge(crate::web::routes(&state))
        .layer(from_fn_with_state(state.clone(), extract::client_context))
        .with_state(state)
}
