//! `ArcSwap` snapshot of backends, models, routes and prices, plus the live
//! state of each backend (breaker, in-flight calls, loaded models, health,
//! output throughput), which survives reloads.

use std::collections::{HashMap, VecDeque};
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
    pub throughput: ThroughputMeter,
}

impl BackendRuntime {
    fn new(breaker: CircuitBreaker) -> Self {
        Self {
            breaker: Arc::new(breaker),
            in_flight: AtomicU32::new(0),
            max_concurrency: AtomicU32::new(0),
            loaded: Mutex::new(Vec::new()),
            health: Mutex::new(None),
            throughput: ThroughputMeter::new(),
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

/// Seconds of per-second output totals a backend keeps.
const WINDOW_SECS: i64 = 60;
/// Recent seconds that count for the live throughput.
const LIVE_SECS: i64 = 10;
/// Completed calls the per-request average covers.
const SPEED_SAMPLES: usize = 64;

/// Output speed of one backend, summed over all calls of all users.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct BackendThroughput {
    /// Calls running on the backend now.
    pub in_flight: u32,
    /// Output tokens per second from the first busy second of the last 10
    /// seconds until now; 0 after 10 idle seconds.
    pub live_tokens_per_sec: f64,
    /// Output tokens of the last 60 seconds, divided by 60.
    pub window_tokens_per_sec_60s: f64,
    /// Mean generation speed of the last 64 completed calls.
    pub avg_request_tokens_per_sec: Option<f64>,
}

/// Output tokens per Unix second over the last minute, plus the generation
/// speeds of recent completed calls. Its memory is fixed.
pub struct ThroughputMeter {
    state: Mutex<MeterState>,
}

struct MeterState {
    /// `(second, tokens)`, indexed by the second modulo [`WINDOW_SECS`].
    seconds: [(i64, u64); WINDOW_SECS as usize],
    /// Tokens per second of recent completed calls, oldest first.
    speeds: VecDeque<f64>,
}

impl ThroughputMeter {
    fn new() -> Self {
        Self {
            state: Mutex::new(MeterState {
                seconds: [(i64::MIN, 0); WINDOW_SECS as usize],
                speeds: VecDeque::with_capacity(SPEED_SAMPLES),
            }),
        }
    }

    /// Adds output tokens emitted during the Unix second `now`.
    pub fn record_tokens(&self, now: i64, tokens: u64) {
        let index = usize::try_from(now.rem_euclid(WINDOW_SECS)).unwrap_or(0);
        let mut state = lock(&self.state);
        let slot = &mut state.seconds[index];
        if slot.0 != now {
            *slot = (now, 0);
        }
        slot.1 = slot.1.saturating_add(tokens);
    }

    /// Adds the speed of one completed call. A call without output tokens
    /// or duration has no speed and is skipped.
    pub fn record_sample(&self, output_tokens: u64, duration_ms: u64) {
        if output_tokens == 0 || duration_ms == 0 {
            return;
        }
        let speed = output_tokens as f64 * 1000.0 / duration_ms as f64;
        let mut state = lock(&self.state);
        if state.speeds.len() == SPEED_SAMPLES {
            state.speeds.pop_front();
        }
        state.speeds.push_back(speed);
    }

    /// The speeds as seen at the Unix second `now`.
    pub fn read(&self, now: i64, in_flight: u32) -> BackendThroughput {
        let state = lock(&self.state);
        let (mut live, mut live_span, mut minute) = (0u64, 0i64, 0u64);
        for &(second, tokens) in &state.seconds {
            let age = now.saturating_sub(second);
            if !(0..WINDOW_SECS).contains(&age) {
                continue;
            }
            minute = minute.saturating_add(tokens);
            if age < LIVE_SECS && tokens > 0 {
                live = live.saturating_add(tokens);
                live_span = live_span.max(age + 1);
            }
        }
        let speeds = &state.speeds;
        BackendThroughput {
            in_flight,
            live_tokens_per_sec: if live_span > 0 {
                live as f64 / live_span as f64
            } else {
                0.0
            },
            window_tokens_per_sec_60s: minute as f64 / WINDOW_SECS as f64,
            avg_request_tokens_per_sec: (!speeds.is_empty())
                .then(|| speeds.iter().sum::<f64>() / speeds.len() as f64),
        }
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

    /// The live state of a backend in the catalog, without creating one.
    pub(crate) fn known_runtime(&self, id: &BackendId) -> Option<Arc<BackendRuntime>> {
        lock(&self.runtimes).get(id).cloned()
    }

    /// Calls in flight and output speed of a backend; zero when unknown.
    pub fn throughput(&self, id: &BackendId) -> BackendThroughput {
        let now = self.clock.now_unix();
        self.known_runtime(id)
            .map(|runtime| runtime.throughput.read(now, runtime.in_flight()))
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
    /// `available` flags. `is_local` holds only when every enabled route,
    /// including routes on disabled backends, goes to a local backend.
    pub fn describe(&self, snapshot: &CatalogSnapshot, entry: &ModelEntry) -> CatalogModel {
        let now = self.clock.now_unix();
        let (mut loaded, mut available) = (false, false);
        let mut routes = 0usize;
        let mut is_local = true;
        for route in entry.routes.iter().filter(|route| route.enabled) {
            let Some(backend) = snapshot.backends.get(&route.backend_id) else {
                continue;
            };
            routes += 1;
            is_local &= backend.record.is_local;
            if !backend.record.enabled {
                continue;
            }
            let runtime = &backend.runtime;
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
            is_local: is_local && routes > 0,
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

/// Scripted providers and a catalog harness for router and API tests.
#[cfg(test)]
pub(crate) mod testing {
    use std::collections::{HashMap, VecDeque};
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use futures::stream;

    use super::{ProviderBuilder, RouterCatalog, lock};
    use crate::auth::principal::{AuthVia, PolicySnapshot, Principal, UserRole, UserStatus};
    use crate::clock::{Clock, FixedClock};
    use crate::config::{Config, ProviderKind};
    use crate::crypto::{KeyRing, MasterKey, PasswordHasher, Sealer};
    use crate::db::backends::{self, BackendRecord};
    use crate::db::models::{self, ModelRecord, ModelSource, RouteRecord};
    use crate::db::{Db, DbAuditSink, DbPqSecurity, DbSecretStore};
    use crate::error::AppError;
    use crate::ids::{PolicyId, UserId};
    use crate::llm::{
        ChatEvent, ChatRequest, ChatStream, CompleteRequest, Dialect, DiscoveredModel,
        EmbedRequest, EmbedResponse, LoadedModelInfo, ModelKind, ProviderError, StreamFrame, Usage,
    };
    use crate::net::{HttpClientFactory, NetGuard, NetworkScope};
    use crate::providers::{
        BackendSnapshot, ChatCall, CompleteCall, EmbedCall, LlmProvider, ProviderFactory,
    };
    use crate::state::{
        AdmissionPermit, AppState, Inference, InferenceContext, InferenceStream, QuotaGate,
        ReservationRequest, TokenCount, ToolDescriptor, ToolHub, ToolInvocation, ToolOutput,
        UsageGuard,
    };

    pub const T0: i64 = 1_767_225_600;

    /// Scripted behavior of the fake provider for one backend name.
    pub struct Behavior {
        pub dialect: Mutex<Dialect>,
        failures: Mutex<VecDeque<ProviderError>>,
        calls: AtomicU32,
        pub passthrough: Mutex<Vec<bool>>,
        pub models: Mutex<Vec<DiscoveredModel>>,
        pub loaded: Mutex<Vec<LoadedModelInfo>>,
        pub down: AtomicBool,
        /// Frames every chat call streams; one text delta when empty.
        pub reply: Mutex<Vec<StreamFrame>>,
    }

    impl Default for Behavior {
        fn default() -> Self {
            Self {
                dialect: Mutex::new(Dialect::OpenAi),
                failures: Mutex::new(VecDeque::new()),
                calls: AtomicU32::new(0),
                passthrough: Mutex::new(Vec::new()),
                models: Mutex::new(Vec::new()),
                loaded: Mutex::new(Vec::new()),
                down: AtomicBool::new(false),
                reply: Mutex::new(Vec::new()),
            }
        }
    }

    impl Behavior {
        /// The next call fails with `err` (calls succeed once the queue is empty).
        pub fn fail_next(&self, err: ProviderError) {
            lock(&self.failures).push_back(err);
        }

        pub fn calls(&self) -> u32 {
            self.calls.load(Ordering::SeqCst)
        }

        /// The backend lists `names` and has `loaded` in memory.
        pub fn serve(&self, names: &[&str], loaded: &[&str]) {
            *lock(&self.models) = names
                .iter()
                .map(|name| DiscoveredModel {
                    id: (*name).to_owned(),
                    display_name: None,
                    kind: ModelKind::Chat,
                    capabilities: Vec::new(),
                    context_window: None,
                    max_output_tokens: None,
                    owned_by: None,
                })
                .collect();
            *lock(&self.loaded) = loaded
                .iter()
                .map(|name| LoadedModelInfo {
                    id: (*name).to_owned(),
                    size_vram_bytes: Some(1),
                    context_length: None,
                    expires_at: None,
                })
                .collect();
        }

        fn next(&self) -> Result<(), ProviderError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            lock(&self.failures).pop_front().map_or(Ok(()), Err)
        }

        fn reachable(&self) -> Result<(), ProviderError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.down.load(Ordering::SeqCst) {
                return Err(ProviderError::Connect("connection refused".into()));
            }
            Ok(())
        }
    }

    pub struct FakeProvider {
        backend: BackendSnapshot,
        behavior: Arc<Behavior>,
    }

    fn text_stream() -> ChatStream {
        let frame = StreamFrame::event(ChatEvent::TextDelta { text: "hi".into() });
        Box::pin(stream::iter(vec![Ok(frame)]))
    }

    #[async_trait]
    impl LlmProvider for FakeProvider {
        fn kind(&self) -> ProviderKind {
            self.backend.kind
        }

        fn dialect(&self) -> Dialect {
            *lock(&self.behavior.dialect)
        }

        fn backend(&self) -> &BackendSnapshot {
            &self.backend
        }

        async fn chat(&self, call: ChatCall) -> Result<ChatStream, ProviderError> {
            lock(&self.behavior.passthrough).push(call.passthrough);
            self.behavior.next()?;
            let reply = lock(&self.behavior.reply).clone();
            if reply.is_empty() {
                return Ok(text_stream());
            }
            Ok(Box::pin(stream::iter(reply.into_iter().map(Ok))))
        }

        async fn complete(&self, call: CompleteCall) -> Result<ChatStream, ProviderError> {
            lock(&self.behavior.passthrough).push(call.passthrough);
            self.behavior.next()?;
            Ok(text_stream())
        }

        async fn embed(&self, call: EmbedCall) -> Result<EmbedResponse, ProviderError> {
            self.behavior.next()?;
            Ok(EmbedResponse {
                model: call.upstream_model,
                data: Vec::new(),
                usage: Usage::default(),
            })
        }

        async fn count_tokens(&self, _: ChatCall) -> Result<Option<u64>, ProviderError> {
            self.behavior.next()?;
            Ok(Some(42))
        }

        async fn list_models(&self) -> Result<Vec<DiscoveredModel>, ProviderError> {
            self.behavior.reachable()?;
            Ok(lock(&self.behavior.models).clone())
        }

        async fn loaded_models(&self) -> Result<Vec<LoadedModelInfo>, ProviderError> {
            Ok(lock(&self.behavior.loaded).clone())
        }

        async fn health(&self) -> Result<(), ProviderError> {
            self.behavior.reachable()
        }
    }

    /// Builds fake providers; behavior is shared per backend name.
    #[derive(Default)]
    pub struct FakeBuilder {
        behaviors: Mutex<HashMap<String, Arc<Behavior>>>,
    }

    impl FakeBuilder {
        pub fn behavior(&self, backend_name: &str) -> Arc<Behavior> {
            lock(&self.behaviors)
                .entry(backend_name.to_owned())
                .or_default()
                .clone()
        }
    }

    impl ProviderBuilder for FakeBuilder {
        fn build(&self, backend: BackendSnapshot) -> Result<Arc<dyn LlmProvider>, ProviderError> {
            let behavior = self.behavior(&backend.name);
            Ok(Arc::new(FakeProvider { backend, behavior }))
        }
    }

    pub fn principal(role: UserRole, patterns: &[&str]) -> Arc<Principal> {
        Arc::new(Principal {
            user_id: UserId::from("user-1"),
            login: "alice".into(),
            display_name: "Alice".into(),
            role,
            status: UserStatus::Active,
            policy: Arc::new(PolicySnapshot {
                id: PolicyId::from(crate::ids::DEFAULT_POLICY_ID),
                name: "default".into(),
                model_patterns: patterns.iter().map(|p| (*p).to_owned()).collect(),
                max_api_keys: 10,
                api_key_max_ttl_secs: None,
                rpm_limit: None,
                tpm_limit: None,
                max_concurrency: None,
                max_output_tokens: None,
                daily_budget_nusd: None,
                monthly_budget_nusd: None,
                mcp_enabled: true,
            }),
            via: AuthVia::Session {
                session_hash: [1u8; 32],
                csrf_token: "csrf".into(),
            },
        })
    }

    pub struct Harness {
        pub db: Db,
        pub clock: Arc<FixedClock>,
        pub keys: Arc<KeyRing>,
        pub secrets: Arc<DbSecretStore>,
        pub http: HttpClientFactory,
        pub builder: Arc<FakeBuilder>,
        pub router: Arc<RouterCatalog>,
    }

    impl Harness {
        pub async fn new() -> Self {
            let config = Config::default();
            let db = Db::in_memory_for_tests().await.expect("db");
            let clock = Arc::new(FixedClock::new(T0));
            let dyn_clock: Arc<dyn Clock> = clock.clone();
            let keys = Arc::new(MasterKey::from_bytes([9u8; 32]).key_ring().expect("keys"));
            let secrets = Arc::new(
                DbSecretStore::open(db.clone(), &keys, &config.crypto, dyn_clock.clone())
                    .await
                    .expect("secrets"),
            );
            let tls = crate::crypto::pq::build_pq_client_tls_config_with_roots(
                &config.tls,
                rustls::RootCertStore::empty(),
            )
            .expect("tls");
            let guard = Arc::new(NetGuard::new(vec![config.server.listen]));
            let http = HttpClientFactory::new(guard, Arc::new(tls));
            let builder = Arc::new(FakeBuilder::default());
            let router = RouterCatalog::new(
                db.clone(),
                dyn_clock,
                secrets.clone(),
                builder.clone(),
                config.inference.clone(),
            )
            .with_seed(11);
            Self {
                db,
                clock,
                keys,
                secrets,
                http,
                builder,
                router: Arc::new(router),
            }
        }

        /// Inserts an OpenAI-compatible backend; public ones are cloud backends.
        pub async fn backend(&self, name: &str, scope: NetworkScope) -> BackendRecord {
            let url = match scope {
                NetworkScope::Public => format!("https://{name}.example.com/v1"),
                _ => "http://127.0.0.1:11434/v1".to_owned(),
            };
            let record = BackendRecord::new(name, ProviderKind::OpenaiCompat, url, scope, T0);
            backends::insert(&self.db, &record).await.expect("backend");
            record
        }

        pub async fn model(&self, name: &str, kind: ModelKind) -> ModelRecord {
            let record = ModelRecord::new(name, kind, ModelSource::Admin, T0);
            models::insert_model(&self.db, &record)
                .await
                .expect("model");
            record
        }

        pub async fn route(&self, model: &ModelRecord, backend: &BackendRecord) -> RouteRecord {
            let route = RouteRecord::new(model.id.clone(), backend, &model.name, T0);
            models::insert_route(&self.db, &route).await.expect("route");
            route
        }

        pub async fn reload(&self) {
            self.router.reload_snapshot().await.expect("reload");
        }

        /// A full application state around this harness's router.
        pub async fn app_state(&self) -> AppState {
            let config = Config::default();
            let clock: Arc<dyn Clock> = self.clock.clone();
            let audit = Arc::new(
                DbAuditSink::open(self.db.clone(), &self.keys, &config.crypto, clock.clone())
                    .await
                    .expect("audit"),
            );
            let pq = Arc::new(DbPqSecurity::new(
                self.secrets.clone(),
                audit.clone(),
                config.tls.clone(),
            ));
            AppState {
                config: Arc::new(config),
                clock,
                db: self.db.clone(),
                cookie_sealer: Sealer::new(self.keys.oidc_cookie.expose()),
                keys: self.keys.clone(),
                passwords: PasswordHasher::with_params(1024, 1, 1).expect("hasher"),
                providers: ProviderFactory::new(self.http.clone()),
                http: self.http.clone(),
                secrets: self.secrets.clone(),
                audit,
                pq,
                catalog: self.router.clone(),
                quota: Arc::new(Unused),
                inference: Arc::new(Unused),
                tools: Arc::new(Unused),
                started_at: T0,
            }
        }
    }

    /// Quota, inference and tool services that routing tests never call.
    pub struct Unused;

    fn unused() -> AppError {
        AppError::Unavailable("not used by routing tests".into())
    }

    #[async_trait]
    impl QuotaGate for Unused {
        async fn admit(
            &self,
            _: &Principal,
            _: Option<IpAddr>,
        ) -> Result<AdmissionPermit, AppError> {
            Err(unused())
        }

        async fn check_ip(&self, _: IpAddr) -> Result<(), AppError> {
            Err(unused())
        }

        async fn reserve(&self, _: ReservationRequest) -> Result<Box<dyn UsageGuard>, AppError> {
            Err(unused())
        }
    }

    #[async_trait]
    impl Inference for Unused {
        async fn chat(
            &self,
            _: InferenceContext,
            _: ChatRequest,
        ) -> Result<InferenceStream, AppError> {
            Err(unused())
        }

        async fn complete(
            &self,
            _: InferenceContext,
            _: CompleteRequest,
        ) -> Result<InferenceStream, AppError> {
            Err(unused())
        }

        async fn embed(
            &self,
            _: InferenceContext,
            _: EmbedRequest,
        ) -> Result<EmbedResponse, AppError> {
            Err(unused())
        }

        async fn count_tokens(
            &self,
            _: InferenceContext,
            _: ChatRequest,
        ) -> Result<TokenCount, AppError> {
            Err(unused())
        }
    }

    #[async_trait]
    impl ToolHub for Unused {
        async fn list_tools(&self, _: &Principal) -> Result<Vec<ToolDescriptor>, AppError> {
            Err(unused())
        }

        async fn call_tool(
            &self,
            _: &Principal,
            _: ToolInvocation,
        ) -> Result<ToolOutput, AppError> {
            Err(unused())
        }
    }
}
