//! `GET /api/portal/models`.

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};

use crate::api::dto::routing::PortalModelsResponse;
use crate::api::{ApiError, RequirePrincipal};
use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new().route("/api/portal/models", get(list))
}

/// Models the current user may use, with live local, loaded and pricing data.
async fn list(
    State(state): State<AppState>,
    RequirePrincipal(principal): RequirePrincipal,
) -> Result<Json<PortalModelsResponse>, ApiError> {
    let models = state.catalog.list_models(&principal).await?;
    Ok(Json(PortalModelsResponse { models }))
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;

    use super::*;
    use crate::api::admin::backends::send;
    use crate::auth::principal::UserRole;
    use crate::llm::ModelKind;
    use crate::net::NetworkScope;
    use crate::router::catalog::testing::{Harness, principal};

    #[tokio::test]
    async fn lists_only_permitted_models() {
        let h = Harness::new().await;
        let backend = h.backend("local", NetworkScope::Loopback).await;
        for name in ["team-a", "other-b"] {
            let model = h.model(name, ModelKind::Chat).await;
            h.route(&model, &backend).await;
        }
        h.reload().await;
        let app = routes().with_state(h.app_state().await);
        let user = principal(UserRole::User, &["team-*"]);
        let (status, reply) = send(&app, "GET", "/api/portal/models", None, user).await;
        assert_eq!(status, StatusCode::OK);
        let models = reply["models"].as_array().expect("models");
        assert_eq!(models.len(), 1);
        assert_eq!(models[0]["name"], "team-a");
        assert_eq!(models[0]["is_local"], true);
        assert_eq!(models[0]["available"], true);
        assert_eq!(models[0]["pricing"], serde_json::json!({"tiers": []}));
    }
}
