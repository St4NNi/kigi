//! Stateless authenticated Streamable HTTP MCP gateway (`/mcp`).
//! Owned by the MCP hub, gateway and web search workstream.

use axum::Router;

use crate::state::AppState;

/// Routes for `/mcp`. Receives the state so the rmcp service can be built once.
pub fn routes(state: &AppState) -> Router<AppState> {
    let _ = state;
    Router::new()
}
