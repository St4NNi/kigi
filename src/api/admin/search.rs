//! `/api/admin/search` (SearXNG, Brave, Tavily).
//! Owned by the MCP hub, gateway and web search workstream.

use axum::Router;

use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
}
