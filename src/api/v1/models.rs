//! `GET /v1/models` and `GET /v1/models/{id}`.
//! Owned by the inference pipeline and Lite Chat workstream.

use axum::Json;
use axum::Router;
use axum::extract::{Path, State};
use axum::routing::get;
use serde_json::{Value, json};

use crate::api::errors::ApiError;
use crate::api::extract::RequireInferenceScope;
use crate::error::AppError;
use crate::state::{AppState, CatalogModel};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/models", get(list_models))
        // Model names may contain slashes (`org/model`).
        .route("/v1/models/{*id}", get(get_model))
}

fn model_json(model: &CatalogModel, created: i64) -> Value {
    json!({
        "id": model.name,
        "object": "model",
        "created": created,
        "owned_by": "kigi",
    })
}

async fn list_models(
    State(state): State<AppState>,
    RequireInferenceScope(principal): RequireInferenceScope,
) -> Result<Json<Value>, ApiError> {
    let models = state
        .catalog
        .list_models(&principal)
        .await
        .map_err(ApiError::openai)?;
    let data: Vec<Value> = models
        .iter()
        .map(|model| model_json(model, state.started_at))
        .collect();
    Ok(Json(json!({"object": "list", "data": data})))
}

async fn get_model(
    State(state): State<AppState>,
    RequireInferenceScope(principal): RequireInferenceScope,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let models = state
        .catalog
        .list_models(&principal)
        .await
        .map_err(ApiError::openai)?;
    models
        .iter()
        .find(|model| model.name == id)
        .map(|model| Json(model_json(model, state.started_at)))
        .ok_or_else(|| ApiError::openai(AppError::not_found(format!("model {id}"))))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::http::StatusCode;

    use super::super::chat::test_support::*;
    use super::*;
    use crate::auth::principal::KeyScope;
    use crate::inference::service::testkit::*;
    use crate::llm::ModelKind;

    #[tokio::test]
    async fn lists_and_gets_permitted_models() {
        let mut harness = Harness::chat(Vec::new(), Vec::new());
        Arc::get_mut(&mut harness.catalog)
            .expect("unique")
            .models
            .push(model("org/model", ModelKind::Chat));
        let app = app(
            harness.state().await,
            routes(),
            key_principal(&[KeyScope::Inference]),
        );
        let (status, bytes) = get_body(&app, "/v1/models").await;
        assert_eq!(status, StatusCode::OK);
        let list = json(&bytes);
        assert_eq!(list["object"], "list");
        let ids: Vec<_> = list["data"]
            .as_array()
            .expect("data")
            .iter()
            .map(|m| m["id"].as_str().unwrap_or_default().to_owned())
            .collect();
        assert_eq!(ids, ["test-model", "embed-model", "org/model"]);
        assert_eq!(list["data"][0]["created"], T0);

        let (status, bytes) = get_body(&app, "/v1/models/org/model").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json(&bytes)["id"], "org/model");
        let (status, bytes) = get_body(&app, "/v1/models/missing").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(json(&bytes)["error"]["type"], "not_found_error");
    }

    #[tokio::test]
    async fn hides_models_outside_the_policy() {
        let harness = Harness::chat(Vec::new(), Vec::new());
        let mut policy = policy();
        policy.model_patterns = vec!["embed-*".into()];
        let principal = principal_with(
            "u",
            policy,
            key_principal(&[KeyScope::Inference]).via.clone(),
        );
        let app = app(harness.state().await, routes(), principal);
        let (_, bytes) = get_body(&app, "/v1/models").await;
        assert_eq!(json(&bytes)["data"].as_array().map(Vec::len), Some(1));
        let (status, _) = get_body(&app, "/v1/models/test-model").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}
