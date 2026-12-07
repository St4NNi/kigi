//! `GET /api/portal/tools`.
//! Owned by the MCP hub, gateway and web search workstream.

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};

use crate::api::dto::mcp::PortalToolsResponse;
use crate::api::{ApiError, RequirePrincipal};
use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new().route("/api/portal/tools", get(list_tools))
}

/// Approved MCP tools the current user may use.
async fn list_tools(
    State(state): State<AppState>,
    RequirePrincipal(principal): RequirePrincipal,
) -> Result<Json<PortalToolsResponse>, ApiError> {
    let tools = state.tools.list_tools(&principal).await?;
    Ok(Json(PortalToolsResponse { tools }))
}

#[cfg(test)]
mod tests {
    use axum::http::{Method, StatusCode};

    use super::routes;
    use crate::api::admin::mcp::tests::{admin_app, send};
    use crate::mcp::hub::testing::{add_upstream, harness, upstream};

    #[tokio::test]
    async fn lists_the_tools_the_user_may_use() {
        let h = harness().await;
        let up = upstream().await;
        let server = add_upstream(&h, &up).await;
        let app = admin_app(&h, routes()).await;
        let (status, body) = send(&app, Method::GET, "/api/portal/tools", None).await;
        assert_eq!(status, StatusCode::OK);
        let tools = body["tools"].as_array().expect("tools");
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["qualified_name"], "up__echo");
        assert_eq!(tools[0]["server_id"], server.id.as_str());
        assert_eq!(tools[0]["auto_run"], false);
    }
}
