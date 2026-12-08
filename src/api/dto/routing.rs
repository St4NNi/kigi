//! Routing DTOs (backends, models, prices, routes, discovery).

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Deserializer, Serialize};

use crate::config::ProviderKind;
use crate::db::backends::{BackendRecord, BackendSource, HealthStatus};
use crate::db::models::{ModelRecord, ModelSource, RouteRecord};
use crate::ids::{BackendId, ModelId, RouteId};
use crate::llm::{LoadedModelInfo, ModelCapability, ModelKind};
use crate::net::NetworkScope;
use crate::router::catalog::BackendThroughput;
use crate::router::discovery::LocalCandidate;
use crate::state::{CatalogModel, PriceTier};

/// Tells an absent field (`None`) from an explicit `null` (`Some(None)`).
fn nullable<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// A backend as the admin console sees it. The API key never leaves the
/// server; only `has_api_key` does.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackendDto {
    pub id: BackendId,
    pub name: String,
    pub kind: ProviderKind,
    pub preset: Option<String>,
    pub base_url: String,
    pub network_scope: NetworkScope,
    pub has_api_key: bool,
    pub headers: BTreeMap<String, String>,
    pub extra_params: Vec<String>,
    pub api_version: Option<String>,
    pub enabled: bool,
    pub is_local: bool,
    pub priority: i64,
    pub weight: u32,
    pub max_concurrency: Option<u32>,
    pub connect_timeout_ms: u64,
    pub first_byte_timeout_ms: u64,
    pub idle_timeout_ms: u64,
    pub total_timeout_ms: u64,
    pub discovery_enabled: bool,
    pub source: BackendSource,
    pub health_status: Option<HealthStatus>,
    pub health_checked_at: Option<i64>,
    pub last_error: Option<String>,
    pub loaded_models: Vec<LoadedModelInfo>,
    /// Calls running on the backend now.
    pub in_flight: u32,
    /// Output tokens per second over all current calls.
    pub live_tokens_per_sec: f64,
    /// Mean generation speed of recent completed calls.
    pub avg_tokens_per_sec: Option<f64>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl BackendDto {
    pub fn new(
        record: BackendRecord,
        loaded_models: Vec<LoadedModelInfo>,
        throughput: BackendThroughput,
    ) -> Self {
        Self {
            has_api_key: record.api_key_secret_id.is_some(),
            id: record.id,
            name: record.name,
            kind: record.kind,
            preset: record.preset,
            base_url: record.base_url,
            network_scope: record.network_scope,
            headers: record.headers,
            extra_params: record.extra_params,
            api_version: record.api_version,
            enabled: record.enabled,
            is_local: record.is_local,
            priority: record.priority,
            weight: record.weight,
            max_concurrency: record.max_concurrency,
            connect_timeout_ms: record.connect_timeout_ms,
            first_byte_timeout_ms: record.first_byte_timeout_ms,
            idle_timeout_ms: record.idle_timeout_ms,
            total_timeout_ms: record.total_timeout_ms,
            discovery_enabled: record.discovery_enabled,
            source: record.source,
            health_status: record.health_status,
            health_checked_at: record.health_checked_at,
            last_error: record.last_error,
            loaded_models,
            in_flight: throughput.in_flight,
            live_tokens_per_sec: throughput.live_tokens_per_sec,
            avg_tokens_per_sec: throughput.avg_request_tokens_per_sec,
            created_at: record.created_at,
            updated_at: record.updated_at,
        }
    }
}

/// Body of `POST` and `PATCH /api/admin/backends`. On `PATCH` every field is
/// optional. `api_key`: omitted or `null` keeps the key, `""` removes it.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct BackendRequest {
    pub name: Option<String>,
    pub kind: Option<ProviderKind>,
    #[serde(default, deserialize_with = "nullable")]
    pub preset: Option<Option<String>>,
    pub base_url: Option<String>,
    pub network_scope: Option<NetworkScope>,
    pub api_key: Option<String>,
    pub headers: Option<BTreeMap<String, String>>,
    pub extra_params: Option<Vec<String>>,
    #[serde(default, deserialize_with = "nullable")]
    pub api_version: Option<Option<String>>,
    pub enabled: Option<bool>,
    pub is_local: Option<bool>,
    pub priority: Option<i64>,
    pub weight: Option<i64>,
    #[serde(default, deserialize_with = "nullable")]
    pub max_concurrency: Option<Option<i64>>,
    pub connect_timeout_ms: Option<i64>,
    pub first_byte_timeout_ms: Option<i64>,
    pub idle_timeout_ms: Option<i64>,
    pub total_timeout_ms: Option<i64>,
    pub discovery_enabled: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackendListResponse {
    pub backends: Vec<BackendDto>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackendResponse {
    pub backend: BackendDto,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackendTestResponse {
    pub ok: bool,
    pub latency_ms: u64,
    pub models_found: usize,
    pub loaded_models: Vec<LoadedModelInfo>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoverResponse {
    pub discovered: usize,
    pub created_models: usize,
    pub updated_routes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeLocalResponse {
    pub candidates: Vec<LocalCandidate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelRouteDto {
    pub id: RouteId,
    pub model_id: ModelId,
    pub backend_id: BackendId,
    pub backend_name: String,
    pub upstream_model: String,
    pub priority: i64,
    pub weight: u32,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

impl ModelRouteDto {
    /// `backend_names` maps backend IDs to names (missing names stay empty).
    pub fn new(route: RouteRecord, backend_names: &HashMap<BackendId, String>) -> Self {
        Self {
            backend_name: backend_names
                .get(&route.backend_id)
                .cloned()
                .unwrap_or_default(),
            id: route.id,
            model_id: route.model_id,
            backend_id: route.backend_id,
            upstream_model: route.upstream_model,
            priority: route.priority,
            weight: route.weight,
            enabled: route.enabled,
            created_at: route.created_at,
            updated_at: route.updated_at,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminModelDto {
    pub id: ModelId,
    pub name: String,
    pub display_name: String,
    pub description: String,
    pub kind: ModelKind,
    pub capabilities: Vec<ModelCapability>,
    pub context_window: Option<u32>,
    pub max_output_tokens: Option<u32>,
    pub enabled: bool,
    pub visible: bool,
    pub source: ModelSource,
    pub prices: Vec<PriceTier>,
    pub routes: Vec<ModelRouteDto>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl AdminModelDto {
    pub fn new(record: ModelRecord, prices: Vec<PriceTier>, routes: Vec<ModelRouteDto>) -> Self {
        Self {
            id: record.id,
            name: record.name,
            display_name: record.display_name,
            description: record.description,
            kind: record.kind,
            capabilities: record.capabilities,
            context_window: record.context_window,
            max_output_tokens: record.max_output_tokens,
            enabled: record.enabled,
            visible: record.visible,
            source: record.source,
            prices,
            routes,
            created_at: record.created_at,
            updated_at: record.updated_at,
        }
    }
}

/// Body of `POST` and `PATCH /api/admin/models`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ModelRequest {
    pub name: Option<String>,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub kind: Option<ModelKind>,
    pub capabilities: Option<Vec<ModelCapability>>,
    #[serde(default, deserialize_with = "nullable")]
    pub context_window: Option<Option<i64>>,
    #[serde(default, deserialize_with = "nullable")]
    pub max_output_tokens: Option<Option<i64>>,
    pub enabled: Option<bool>,
    pub visible: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelListResponse {
    pub models: Vec<AdminModelDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelResponse {
    pub model: AdminModelDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PricesRequest {
    pub tiers: Vec<PriceTier>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PricesResponse {
    pub prices: Vec<PriceTier>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RouteRequest {
    pub backend_id: BackendId,
    pub upstream_model: String,
    pub priority: Option<i64>,
    pub weight: Option<i64>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteResponse {
    pub route: ModelRouteDto,
}

/// `GET /api/portal/models`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PortalModelsResponse {
    pub models: Vec<CatalogModel>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nullable_fields_distinguish_absent_from_null() {
        let absent: BackendRequest = serde_json::from_str("{}").expect("absent");
        assert_eq!(absent.max_concurrency, None);
        let null: BackendRequest =
            serde_json::from_str(r#"{"max_concurrency": null, "preset": null}"#).expect("null");
        assert_eq!(null.max_concurrency, Some(None));
        assert_eq!(null.preset, Some(None));
        let set: ModelRequest = serde_json::from_str(r#"{"context_window": 8192}"#).expect("set");
        assert_eq!(set.context_window, Some(Some(8192)));
    }
}
