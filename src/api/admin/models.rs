//! `/api/admin/models` including prices and routes.

use std::collections::{HashMap, HashSet};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use serde_json::json;

use super::backends::record_audit;
use crate::api::dto::routing::{
    AdminModelDto, ModelListResponse, ModelRequest, ModelResponse, ModelRouteDto, PricesRequest,
    PricesResponse, RouteRequest, RouteResponse,
};
use crate::api::{ApiError, RequestContext, RequireAdmin};
use crate::db::Db;
use crate::db::backends;
use crate::db::models::{self, ModelRecord, ModelSource, RouteRecord, is_valid_model_name};
use crate::error::AppError;
use crate::ids::{BackendId, ModelId, RouteId};
use crate::llm::ModelKind;
use crate::state::{AppState, PriceTier};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/admin/models", get(list).post(create))
        .route("/api/admin/models/{id}", patch(update).delete(remove))
        .route("/api/admin/models/{id}/prices", put(set_prices))
        .route("/api/admin/models/{id}/routes", post(add_route))
        .route(
            "/api/admin/models/{id}/routes/{route_id}",
            delete(remove_route),
        )
}

fn bad(message: impl Into<String>) -> AppError {
    AppError::bad_request(message)
}

fn positive_u32(value: Option<i64>, field: &str) -> Result<Option<u32>, AppError> {
    value
        .map(|n| {
            u32::try_from(n)
                .ok()
                .filter(|&n| n > 0)
                .ok_or_else(|| bad(format!("{field} must be a positive 32-bit number")))
        })
        .transpose()
}

/// Copies the fields present in `req` onto `record` and validates the result.
fn apply(record: &mut ModelRecord, req: &ModelRequest) -> Result<(), AppError> {
    if let Some(name) = &req.name {
        record.name = name.trim().to_owned();
    }
    if let Some(display_name) = &req.display_name {
        record.display_name = display_name.trim().to_owned();
    }
    if let Some(description) = &req.description {
        record.description.clone_from(description);
    }
    if let Some(capabilities) = &req.capabilities {
        record.capabilities.clone_from(capabilities);
        record.capabilities.sort();
        record.capabilities.dedup();
    }
    if let Some(window) = req.context_window {
        record.context_window = positive_u32(window, "context_window")?;
    }
    if let Some(max) = req.max_output_tokens {
        record.max_output_tokens = positive_u32(max, "max_output_tokens")?;
    }
    record.kind = req.kind.unwrap_or(record.kind);
    record.enabled = req.enabled.unwrap_or(record.enabled);
    record.visible = req.visible.unwrap_or(record.visible);
    if !is_valid_model_name(&record.name) {
        return Err(bad("name must match ^[A-Za-z0-9._:/@-]{1,128}$"));
    }
    if record.display_name.chars().count() > 128 || record.description.chars().count() > 4096 {
        return Err(bad("display_name or description is too long"));
    }
    Ok(())
}

fn validate_tiers(tiers: &[PriceTier]) -> Result<(), AppError> {
    let mut thresholds = HashSet::new();
    for tier in tiers {
        let prices = [
            tier.input_micro_usd_per_mtok,
            tier.output_micro_usd_per_mtok,
            tier.cache_read_micro_usd_per_mtok,
            tier.cache_write_micro_usd_per_mtok,
        ];
        if prices.iter().any(|&price| price < 0) {
            return Err(bad("prices must not be negative"));
        }
        if i64::try_from(tier.min_input_tokens).is_err() {
            return Err(bad("min_input_tokens is out of range"));
        }
        if !thresholds.insert(tier.min_input_tokens) {
            return Err(bad("min_input_tokens must be unique across tiers"));
        }
    }
    Ok(())
}

async fn backend_names(db: &Db) -> Result<HashMap<BackendId, String>, AppError> {
    Ok(backends::list(db)
        .await?
        .into_iter()
        .map(|backend| (backend.id, backend.name))
        .collect())
}

async fn model_dto(db: &Db, record: ModelRecord) -> Result<AdminModelDto, AppError> {
    let names = backend_names(db).await?;
    let prices = models::model_prices(db, &record.id).await?;
    let routes = models::model_routes(db, &record.id)
        .await?
        .into_iter()
        .map(|route| ModelRouteDto::new(route, &names))
        .collect();
    Ok(AdminModelDto::new(record, prices, routes))
}

async fn load(db: &Db, id: &ModelId) -> Result<ModelRecord, AppError> {
    models::get_model(db, id)
        .await?
        .ok_or_else(|| AppError::not_found("model"))
}

async fn list(
    State(state): State<AppState>,
    RequireAdmin(_): RequireAdmin,
) -> Result<Json<ModelListResponse>, ApiError> {
    let names = backend_names(&state.db).await?;
    let mut prices: HashMap<ModelId, Vec<PriceTier>> = HashMap::new();
    for (model_id, tier) in models::list_prices(&state.db).await? {
        prices.entry(model_id).or_default().push(tier);
    }
    let mut routes: HashMap<ModelId, Vec<ModelRouteDto>> = HashMap::new();
    for route in models::list_routes(&state.db).await? {
        let model_id = route.model_id.clone();
        routes
            .entry(model_id)
            .or_default()
            .push(ModelRouteDto::new(route, &names));
    }
    let models = models::list_models(&state.db)
        .await?
        .into_iter()
        .map(|record| {
            let tiers = prices.remove(&record.id).unwrap_or_default();
            let model_routes = routes.remove(&record.id).unwrap_or_default();
            AdminModelDto::new(record, tiers, model_routes)
        })
        .collect();
    Ok(Json(ModelListResponse { models }))
}

async fn create(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    Json(req): Json<ModelRequest>,
) -> Result<(StatusCode, Json<ModelResponse>), ApiError> {
    let name = req.name.clone().ok_or_else(|| bad("name is required"))?;
    let kind = req.kind.unwrap_or(ModelKind::Chat);
    let mut record = ModelRecord::new(name, kind, ModelSource::Admin, state.clock.now_unix());
    apply(&mut record, &req)?;
    models::insert_model(&state.db, &record).await?;
    let details = json!({ "name": record.name, "kind": record.kind });
    record_audit(
        &state,
        &admin,
        &ctx,
        "model.create",
        ("model", record.id.as_str()),
        details,
    )
    .await?;
    state.catalog.reload().await?;
    let model = model_dto(&state.db, record).await?;
    Ok((StatusCode::CREATED, Json(ModelResponse { model })))
}

async fn update(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    Path(id): Path<ModelId>,
    Json(req): Json<ModelRequest>,
) -> Result<Json<ModelResponse>, ApiError> {
    let mut record = load(&state.db, &id).await?;
    apply(&mut record, &req)?;
    let now = state.clock.now_unix();
    models::update_model(&state.db, &record, now).await?;
    record.updated_at = now;
    let details = json!({ "name": record.name, "enabled": record.enabled });
    record_audit(
        &state,
        &admin,
        &ctx,
        "model.update",
        ("model", id.as_str()),
        details,
    )
    .await?;
    state.catalog.reload().await?;
    let model = model_dto(&state.db, record).await?;
    Ok(Json(ModelResponse { model }))
}

async fn remove(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    Path(id): Path<ModelId>,
) -> Result<StatusCode, ApiError> {
    models::delete_model(&state.db, &id).await?;
    record_audit(
        &state,
        &admin,
        &ctx,
        "model.delete",
        ("model", id.as_str()),
        json!({}),
    )
    .await?;
    state.catalog.reload().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn set_prices(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    Path(id): Path<ModelId>,
    Json(req): Json<PricesRequest>,
) -> Result<Json<PricesResponse>, ApiError> {
    validate_tiers(&req.tiers)?;
    let now = state.clock.now_unix();
    let prices = models::replace_prices(&state.db, &id, &req.tiers, now).await?;
    let details = json!({ "tiers": prices });
    record_audit(
        &state,
        &admin,
        &ctx,
        "model.prices.update",
        ("model", id.as_str()),
        details,
    )
    .await?;
    state.catalog.reload().await?;
    Ok(Json(PricesResponse { prices }))
}

async fn add_route(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    Path(id): Path<ModelId>,
    Json(req): Json<RouteRequest>,
) -> Result<(StatusCode, Json<RouteResponse>), ApiError> {
    let model = load(&state.db, &id).await?;
    let backend = backends::get(&state.db, &req.backend_id)
        .await?
        .ok_or_else(|| AppError::not_found("backend"))?;
    let upstream = req.upstream_model.trim();
    let upstream_ok = (1..=256).contains(&upstream.len())
        && !upstream
            .chars()
            .any(|c| c.is_control() || c.is_whitespace());
    if !upstream_ok {
        return Err(bad("upstream_model must be 1 to 256 characters without spaces").into());
    }
    let mut route = RouteRecord::new(model.id, &backend, upstream, state.clock.now_unix());
    route.priority = req.priority.unwrap_or(route.priority);
    route.enabled = req.enabled.unwrap_or(route.enabled);
    if let Some(weight) = req.weight {
        route.weight =
            u32::try_from(weight).map_err(|_| bad("weight must be between 0 and 4294967295"))?;
    }
    models::insert_route(&state.db, &route).await?;
    let details = json!({ "backend_id": backend.id, "upstream_model": route.upstream_model });
    record_audit(
        &state,
        &admin,
        &ctx,
        "model.route.create",
        ("model", id.as_str()),
        details,
    )
    .await?;
    state.catalog.reload().await?;
    let names = HashMap::from([(backend.id, backend.name)]);
    let route = ModelRouteDto::new(route, &names);
    Ok((StatusCode::CREATED, Json(RouteResponse { route })))
}

async fn remove_route(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ctx: RequestContext,
    Path((id, route_id)): Path<(ModelId, RouteId)>,
) -> Result<StatusCode, ApiError> {
    models::delete_route(&state.db, &id, &route_id).await?;
    let details = json!({ "route_id": route_id });
    record_audit(
        &state,
        &admin,
        &ctx,
        "model.route.delete",
        ("model", id.as_str()),
        details,
    )
    .await?;
    state.catalog.reload().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::Value;

    use super::*;
    use crate::api::admin::backends::send;
    use crate::auth::principal::{Principal, UserRole};
    use crate::net::NetworkScope;
    use crate::router::catalog::testing::{Harness, principal};

    fn admin() -> Arc<Principal> {
        principal(UserRole::Admin, &["*"])
    }

    async fn app(h: &Harness) -> axum::Router {
        routes().with_state(h.app_state().await)
    }

    async fn create(app: &axum::Router, body: Value) -> (StatusCode, Value) {
        send(app, "POST", "/api/admin/models", Some(body), admin()).await
    }

    #[tokio::test]
    async fn model_crud_validates_names_and_numbers() {
        let h = Harness::new().await;
        let app = app(&h).await;
        for body in [
            json!({"name": "bad name"}),
            json!({"name": "x".repeat(129)}),
            json!({"name": "ok", "context_window": 0}),
            json!({"name": "ok", "max_output_tokens": -5}),
            json!({"display_name": "no name"}),
        ] {
            let (status, reply) = create(&app, body.clone()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body} -> {reply}");
        }
        let body = json!({"name": "qwen3:8b", "capabilities": ["tools", "vision", "tools"], "context_window": 32768});
        let (status, reply) = create(&app, body).await;
        assert_eq!(status, StatusCode::CREATED, "{reply}");
        assert_eq!(reply["model"]["source"], "admin");
        assert_eq!(reply["model"]["kind"], "chat");
        assert_eq!(reply["model"]["capabilities"], json!(["tools", "vision"]));
        assert!(h.router.snapshot().model_by_name("qwen3:8b").is_some());
        let (status, _) = create(&app, json!({"name": "qwen3:8b"})).await;
        assert_eq!(status, StatusCode::CONFLICT);

        let id = reply["model"]["id"].as_str().expect("id").to_owned();
        let uri = format!("/api/admin/models/{id}");
        let patch = json!({"visible": false, "context_window": null});
        let (status, reply) = send(&app, "PATCH", &uri, Some(patch), admin()).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        assert_eq!(reply["model"]["visible"], false);
        assert_eq!(reply["model"]["context_window"], Value::Null);
        let (status, _) = send(&app, "PATCH", &uri, Some(json!({"name": "a b"})), admin()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, _) = send(&app, "DELETE", &uri, None, admin()).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (_, listed) = send(&app, "GET", "/api/admin/models", None, admin()).await;
        assert_eq!(listed, json!({"models": []}));
        assert!(h.router.snapshot().models.is_empty());
        let (status, _) = send(&app, "DELETE", &uri, None, admin()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn prices_replace_atomically_and_reach_the_catalog() {
        let h = Harness::new().await;
        let app = app(&h).await;
        let (_, reply) = create(&app, json!({"name": "cloud-x"})).await;
        let id = reply["model"]["id"].as_str().expect("id").to_owned();
        let uri = format!("/api/admin/models/{id}/prices");
        let tier = |min: u64, input: i64| {
            json!({"min_input_tokens": min, "input_micro_usd_per_mtok": input,
                   "output_micro_usd_per_mtok": 15_000_000, "cache_read_micro_usd_per_mtok": 0,
                   "cache_write_micro_usd_per_mtok": 0})
        };
        for tiers in [json!([tier(0, -1)]), json!([tier(0, 1), tier(0, 2)])] {
            let (status, _) = send(&app, "PUT", &uri, Some(json!({"tiers": tiers})), admin()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
        let body = json!({"tiers": [tier(200_000, 6_000_000), tier(0, 3_000_000)]});
        let (status, reply) = send(&app, "PUT", &uri, Some(body), admin()).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        assert_eq!(reply["prices"][0]["min_input_tokens"], 0);
        assert_eq!(reply["prices"][1]["input_micro_usd_per_mtok"], 6_000_000);
        let snapshot = h.router.snapshot();
        let entry = snapshot.model_by_name("cloud-x").expect("model");
        assert_eq!(entry.pricing.tiers.len(), 2);
        let (_, listed) = send(&app, "GET", "/api/admin/models", None, admin()).await;
        assert_eq!(
            listed["models"][0]["prices"].as_array().map(Vec::len),
            Some(2)
        );
        let missing = "/api/admin/models/missing/prices";
        let (status, _) = send(&app, "PUT", missing, Some(json!({"tiers": []})), admin()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn routes_attach_backends_and_detach_again() {
        let h = Harness::new().await;
        let app = app(&h).await;
        let backend = h.backend("gpu", NetworkScope::Loopback).await;
        let (_, reply) = create(&app, json!({"name": "llama"})).await;
        let id = reply["model"]["id"].as_str().expect("id").to_owned();
        let uri = format!("/api/admin/models/{id}/routes");
        let route = |backend_id: &str, weight: i64| json!({"backend_id": backend_id, "upstream_model": "llama3:70b", "weight": weight});
        let (status, _) = send(&app, "POST", &uri, Some(route("nope", 1)), admin()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = send(
            &app,
            "POST",
            &uri,
            Some(route(backend.id.as_str(), -1)),
            admin(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, reply) = send(
            &app,
            "POST",
            &uri,
            Some(route(backend.id.as_str(), 2)),
            admin(),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{reply}");
        assert_eq!(reply["route"]["backend_name"], "gpu");
        assert_eq!(reply["route"]["priority"], 0);
        assert_eq!(reply["route"]["weight"], 2);
        let (status, _) = send(
            &app,
            "POST",
            &uri,
            Some(route(backend.id.as_str(), 2)),
            admin(),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        let snapshot = h.router.snapshot();
        assert_eq!(
            snapshot.model_by_name("llama").expect("model").routes.len(),
            1
        );

        let route_id = reply["route"]["id"].as_str().expect("route id").to_owned();
        let one = format!("{uri}/{route_id}");
        let (status, _) = send(&app, "DELETE", &one, None, admin()).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, _) = send(&app, "DELETE", &one, None, admin()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(
            h.router
                .snapshot()
                .model_by_name("llama")
                .expect("model")
                .routes
                .is_empty()
        );
    }
}
