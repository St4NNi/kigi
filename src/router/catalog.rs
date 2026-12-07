//! `ArcSwap` snapshot of backends, models, routes and prices, plus the live
//! state of each backend (breaker, in-flight calls, loaded models, health),
//! which survives reloads.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use arc_swap::ArcSwap;
use rand::SeedableRng;
use rand::rngs::StdRng;
use url::Url;

use super::breaker::{BreakerConfig, CircuitBreaker};
use super::select::{Candidate, select};
use crate::clock::Clock;
use crate::config::InferenceConfig;
use crate::db::Db;
use crate::db::backends::{self, BackendRecord, HealthStatus};
use crate::db::models::{self, ModelRecord, RouteRecord};
use crate::error::AppError;
use crate::ids::{BackendId, ModelId};
use crate::llm::{LoadedModelInfo, ProviderError};
use crate::providers::{BackendSnapshot, BackendTimeouts, LlmProvider, ProviderFactory};
use crate::state::{CatalogModel, ModelPricing, PriceTier, SecretStore};

/// Builds a provider for a backend. [`ProviderFactory`] in production; tests
/// pass scripted fakes.
pub trait ProviderBuilder: Send + Sync {
    fn build(&self, backend: BackendSnapshot) -> Result<Arc<dyn LlmProvider>, ProviderError>;
}

impl ProviderBuilder for ProviderFactory {
    fn build(&self, backend: BackendSnapshot) -> Result<Arc<dyn LlmProvider>, ProviderError> {
        ProviderFactory::build(self, backend)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Ollama treats `name` and `name:latest` as the same model.
fn same_model(a: &str, b: &str) -> bool {
    a == b || a.strip_suffix(":latest") == Some(b) || b.strip_suffix(":latest") == Some(a)
}

/// Live state of one backend, kept across reloads.
pub struct BackendRuntime {
    pub breaker: Arc<CircuitBreaker>,
    in_flight: AtomicU32,
    /// 0 means unlimited.
    max_concurrency: AtomicU32,
    loaded: Mutex<Vec<LoadedModelInfo>>,
    health: Mutex<Option<HealthStatus>>,
}

impl BackendRuntime {
    fn new(breaker: CircuitBreaker) -> Self {
        Self {
            breaker: Arc::new(breaker),
            in_flight: AtomicU32::new(0),
            max_concurrency: AtomicU32::new(0),
            loaded: Mutex::new(Vec::new()),
            health: Mutex::new(None),
        }
    }

    pub fn in_flight(&self) -> u32 {
        self.in_flight.load(Ordering::Acquire)
    }

    pub fn has_capacity(&self) -> bool {
        let max = self.max_concurrency.load(Ordering::Acquire);
        max == 0 || self.in_flight() < max
    }

    /// Takes a concurrency slot until the guard drops; `None` when the
    /// backend is at `max_concurrency`.
    pub fn try_acquire(self: &Arc<Self>) -> Option<InFlightGuard> {
        let max = self.max_concurrency.load(Ordering::Acquire);
        self.in_flight
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (max == 0 || n < max).then_some(n + 1)
            })
            .ok()?;
        Some(InFlightGuard {
            runtime: self.clone(),
        })
    }

    pub fn loaded_models(&self) -> Vec<LoadedModelInfo> {
        lock(&self.loaded).clone()
    }

    pub fn set_loaded_models(&self, models: Vec<LoadedModelInfo>) {
        *lock(&self.loaded) = models;
    }

    /// The upstream model is in backend memory and not past its unload time.
    pub fn is_loaded(&self, upstream_model: &str, now: i64) -> bool {
        lock(&self.loaded).iter().any(|model| {
            same_model(&model.id, upstream_model) && model.expires_at.is_none_or(|at| at > now)
        })
    }

    pub fn health(&self) -> Option<HealthStatus> {
        *lock(&self.health)
    }

    pub fn set_health(&self, status: Option<HealthStatus>) {
        *lock(&self.health) = status;
    }
}

/// One running call on a backend; releases the slot on drop.
pub struct InFlightGuard {
    runtime: Arc<BackendRuntime>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.runtime.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct BackendEntry {
    pub record: BackendRecord,
    /// `None` when the backend is disabled or its provider failed to build.
    pub provider: Option<Arc<dyn LlmProvider>>,
    pub runtime: Arc<BackendRuntime>,
}

pub struct ModelEntry {
    pub record: ModelRecord,
    pub pricing: ModelPricing,
    pub routes: Vec<RouteRecord>,
}

/// An immutable view of the catalog tables, swapped atomically on reload.
#[derive(Default)]
pub struct CatalogSnapshot {
    /// Sorted by name.
    pub models: Vec<Arc<ModelEntry>>,
    pub backends: HashMap<BackendId, Arc<BackendEntry>>,
}

impl CatalogSnapshot {
    pub fn model_by_name(&self, name: &str) -> Option<&Arc<ModelEntry>> {
        self.models
            .binary_search_by(|entry| entry.record.name.as_str().cmp(name))
            .ok()
            .map(|index| &self.models[index])
    }

    pub fn model_by_id(&self, id: &ModelId) -> Option<&Arc<ModelEntry>> {
        self.models.iter().find(|entry| &entry.record.id == id)
    }
}

/// Decrypts the backend's API key and builds the adapter configuration.
pub async fn reveal_snapshot(
    record: &BackendRecord,
    secrets: &dyn SecretStore,
) -> Result<BackendSnapshot, AppError> {
    let base_url = Url::parse(&record.base_url)
        .map_err(|e| AppError::internal(format!("backend {} base_url: {e}", record.name)))?;
    let api_key = match &record.api_key_secret_id {
        Some(id) => Some(secrets.get(id).await?),
        None => None,
    };
    Ok(BackendSnapshot {
        id: record.id.clone(),
        name: record.name.clone(),
        kind: record.kind,
        preset: record.preset.clone(),
        base_url,
        network_scope: record.network_scope,
        api_key,
        headers: record.headers.clone(),
        extra_params: record.extra_params.clone(),
        api_version: record.api_version.clone(),
        enabled: record.enabled,
        is_local: record.is_local,
        priority: record.priority,
        weight: record.weight,
        max_concurrency: record.max_concurrency,
        timeouts: BackendTimeouts {
            connect: Duration::from_millis(record.connect_timeout_ms),
            first_byte: Duration::from_millis(record.first_byte_timeout_ms),
            idle: Duration::from_millis(record.idle_timeout_ms),
            total: Duration::from_millis(record.total_timeout_ms),
        },
    })
}

/// The model catalog and router. Implements [`crate::state::ModelCatalog`]
/// (see `engine`); call `reload` once before serving.
pub struct RouterCatalog {
    db: Db,
    clock: Arc<dyn Clock>,
    secrets: Arc<dyn SecretStore>,
    providers: Arc<dyn ProviderBuilder>,
    inference: InferenceConfig,
    breaker: BreakerConfig,
    snapshot: ArcSwap<CatalogSnapshot>,
    runtimes: Mutex<HashMap<BackendId, Arc<BackendRuntime>>>,
    rng: Mutex<StdRng>,
    reloading: tokio::sync::Mutex<()>,
}

impl RouterCatalog {
    pub fn new(
        db: Db,
        clock: Arc<dyn Clock>,
        secrets: Arc<dyn SecretStore>,
        providers: Arc<dyn ProviderBuilder>,
        inference: InferenceConfig,
    ) -> Self {
        Self {
            db,
            clock,
            secrets,
            providers,
            inference,
            breaker: BreakerConfig::default(),
            snapshot: ArcSwap::from_pointee(CatalogSnapshot::default()),
            runtimes: Mutex::new(HashMap::new()),
            rng: Mutex::new(rand::make_rng()),
            reloading: tokio::sync::Mutex::new(()),
        }
    }

    /// Seeds route selection so tests are deterministic.
    pub fn with_seed(self, seed: u64) -> Self {
        Self {
            rng: Mutex::new(StdRng::seed_from_u64(seed)),
            ..self
        }
    }

    pub fn db(&self) -> &Db {
        &self.db
    }

    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    pub fn inference_config(&self) -> &InferenceConfig {
        &self.inference
    }

    pub fn snapshot(&self) -> Arc<CatalogSnapshot> {
        self.snapshot.load_full()
    }

    /// The live state of a backend, created on first use.
    pub fn runtime(&self, id: &BackendId) -> Arc<BackendRuntime> {
        lock(&self.runtimes)
            .entry(id.clone())
            .or_insert_with(|| {
                Arc::new(BackendRuntime::new(CircuitBreaker::new(
                    self.clock.clone(),
                    self.breaker,
                )))
            })
            .clone()
    }

    /// Models the last discovery found loaded in the backend's memory.
    pub fn loaded_models_for_backend(&self, id: &BackendId) -> Vec<LoadedModelInfo> {
        lock(&self.runtimes)
            .get(id)
            .map(|runtime| runtime.loaded_models())
            .unwrap_or_default()
    }

    pub(crate) fn pick(&self, candidates: &[Candidate]) -> Option<usize> {
        select(candidates, &mut *lock(&self.rng))
    }

    pub async fn build_provider(
        &self,
        record: &BackendRecord,
    ) -> Result<Arc<dyn LlmProvider>, AppError> {
        let snapshot = reveal_snapshot(record, self.secrets.as_ref()).await?;
        self.providers.build(snapshot).map_err(AppError::Upstream)
    }

    /// The client view of a model with live `is_local`, `loaded` and
    /// `available` flags.
    pub fn describe(&self, snapshot: &CatalogSnapshot, entry: &ModelEntry) -> CatalogModel {
        let now = self.clock.now_unix();
        let (mut is_local, mut loaded, mut available) = (false, false, false);
        for route in entry.routes.iter().filter(|route| route.enabled) {
            let Some(backend) = snapshot.backends.get(&route.backend_id) else {
                continue;
            };
            if !backend.record.enabled {
                continue;
            }
            let runtime = &backend.runtime;
            is_local |= backend.record.is_local;
            loaded |= runtime.is_loaded(&route.upstream_model, now);
            available |= backend.provider.is_some()
                && runtime.breaker.allows()
                && runtime.health() != Some(HealthStatus::Down);
        }
        let record = &entry.record;
        CatalogModel {
            id: record.id.clone(),
            name: record.name.clone(),
            display_name: if record.display_name.is_empty() {
                record.name.clone()
            } else {
                record.display_name.clone()
            },
            description: record.description.clone(),
            kind: record.kind,
            capabilities: record.capabilities.clone(),
            context_window: record.context_window,
            max_output_tokens: record.max_output_tokens,
            is_local,
            loaded,
            available,
            pricing: entry.pricing.clone(),
        }
    }

    /// Reloads all catalog tables, decrypts backend keys, builds providers
    /// and swaps the snapshot atomically.
    pub async fn reload_snapshot(&self) -> Result<(), AppError> {
        let _serial = self.reloading.lock().await;
        let backend_rows = backends::list(&self.db).await?;
        let model_rows = models::list_models(&self.db).await?;
        let mut tiers: HashMap<ModelId, Vec<PriceTier>> = HashMap::new();
        for (model_id, tier) in models::list_prices(&self.db).await? {
            tiers.entry(model_id).or_default().push(tier);
        }
        let mut routes: HashMap<ModelId, Vec<RouteRecord>> = HashMap::new();
        for route in models::list_routes(&self.db).await? {
            routes
                .entry(route.model_id.clone())
                .or_default()
                .push(route);
        }

        let mut backends = HashMap::new();
        for record in backend_rows {
            let provider = if record.enabled {
                match self.build_provider(&record).await {
                    Ok(provider) => Some(provider),
                    Err(err) => {
                        tracing::warn!(backend = %record.name, error = %err, "backend unusable");
                        None
                    }
                }
            } else {
                None
            };
            let runtime = self.runtime(&record.id);
            runtime
                .max_concurrency
                .store(record.max_concurrency.unwrap_or(0), Ordering::Release);
            runtime.set_health(record.health_status);
            let entry = BackendEntry {
                record,
                provider,
                runtime,
            };
            backends.insert(entry.record.id.clone(), Arc::new(entry));
        }
        let mut models: Vec<Arc<ModelEntry>> = model_rows
            .into_iter()
            .map(|record| {
                let pricing = ModelPricing {
                    tiers: tiers.remove(&record.id).unwrap_or_default(),
                };
                let routes = routes.remove(&record.id).unwrap_or_default();
                Arc::new(ModelEntry {
                    record,
                    pricing,
                    routes,
                })
            })
            .collect();
        models.sort_by(|a, b| a.record.name.cmp(&b.record.name));
        lock(&self.runtimes).retain(|id, _| backends.contains_key(id));
        self.snapshot
            .store(Arc::new(CatalogSnapshot { models, backends }));
        Ok(())
    }
}
