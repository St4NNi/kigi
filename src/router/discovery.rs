//! Local backend discovery (Ollama, llama.cpp, vLLM, LM Studio) and the
//! background health loop for local backends. Cloud backends get passive
//! health from their circuit breakers only.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use url::Url;

use super::catalog::RouterCatalog;
use crate::clock::Clock;
use crate::config::ProviderKind;
use crate::db::Db;
use crate::db::backends::{self, BackendRecord, HealthStatus};
use crate::db::models;
use crate::error::AppError;
use crate::ids::BackendId;
use crate::llm::LoadedModelInfo;
use crate::net::client::read_limited;
use crate::net::{GuardedHttpClient, HttpClientFactory, HttpClientOptions, NetworkScope};
use crate::providers::{LlmProvider, presets};

/// Whole-request limit for one local probe.
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
/// Poll interval for healthy local backends.
pub const DISCOVERY_INTERVAL_SECS: i64 = 15;
const MAX_BACKOFF_SECS: i64 = 300;
const PROBE_MAX_BYTES: usize = 4 * 1024 * 1024;
/// Presets probed by `POST /api/admin/backends/probe-local`.
const LOCAL_PRESETS: [&str; 4] = ["ollama", "llamacpp", "lmstudio", "vllm"];

/// One well-known local server address and what answered there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalCandidate {
    pub preset: String,
    pub kind: ProviderKind,
    pub base_url: String,
    pub reachable: bool,
    pub models_count: usize,
    pub already_configured: bool,
}

/// An address to probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeTarget {
    pub preset: String,
    pub kind: ProviderKind,
    pub base_url: String,
}

/// Comparable form of a base URL (`localhost` and `127.0.0.1` are equal).
fn normalized(url: &str) -> String {
    url.trim_end_matches('/')
        .to_ascii_lowercase()
        .replacen("://localhost", "://127.0.0.1", 1)
}

/// Probes the default loopback addresses of the local presets.
pub async fn probe_local_candidates(
    http: &HttpClientFactory,
    db: &Db,
) -> Result<Vec<LocalCandidate>, AppError> {
    let targets: Vec<ProbeTarget> = LOCAL_PRESETS
        .iter()
        .filter_map(|id| presets::find(id))
        .map(|preset| ProbeTarget {
            preset: preset.id.to_owned(),
            kind: preset.kind,
            base_url: preset.default_base_url.to_owned(),
        })
        .collect();
    probe_targets(http, db, &targets).await
}

/// Probes `targets` concurrently with a loopback-only client.
pub async fn probe_targets(
    http: &HttpClientFactory,
    db: &Db,
    targets: &[ProbeTarget],
) -> Result<Vec<LocalCandidate>, AppError> {
    let mut options = HttpClientOptions::new(NetworkScope::Loopback);
    options.connect_timeout = PROBE_TIMEOUT;
    options.request_timeout = Some(PROBE_TIMEOUT);
    let client = http.build(&options)?;
    let configured: Vec<String> = backends::list(db)
        .await?
        .iter()
        .map(|backend| normalized(&backend.base_url))
        .collect();
    let counts = futures::future::join_all(targets.iter().map(|t| count_models(&client, t))).await;
    Ok(targets
        .iter()
        .zip(counts)
        .map(|(target, count)| LocalCandidate {
            preset: target.preset.clone(),
            kind: target.kind,
            base_url: target.base_url.clone(),
            reachable: count.is_some(),
            models_count: count.unwrap_or(0),
            already_configured: configured.contains(&normalized(&target.base_url)),
        })
        .collect())
}

/// Number of models a server lists, or `None` if it did not answer properly.
async fn count_models(client: &GuardedHttpClient, target: &ProbeTarget) -> Option<usize> {
    let (path, field) = match target.kind {
        ProviderKind::Ollama => ("api/tags", "models"),
        _ => ("models", "data"),
    };
    let url = Url::parse(&format!("{}/{path}", target.base_url.trim_end_matches('/'))).ok()?;
    let response = client.get(url).ok()?.send().await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    let body = read_limited(response, PROBE_MAX_BYTES).await.ok()?;
    let json: serde_json::Value = serde_json::from_slice(&body).ok()?;
    json.get(field)?.as_array().map(Vec::len)
}

/// What one discovery run found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryReport {
    pub status: HealthStatus,
    /// Client-safe error summary when not healthy.
    pub error: Option<String>,
    pub discovered: usize,
    pub created_models: usize,
    pub updated_routes: usize,
    pub loaded: Vec<LoadedModelInfo>,
}

/// Checks health, lists and loaded models, stores the health status and,
/// when `discovery_enabled`, upserts the discovered models and routes.
pub async fn discover_backend(
    backend: &BackendRecord,
    provider: &dyn LlmProvider,
    db: &Db,
    clock: &dyn Clock,
) -> Result<DiscoveryReport, AppError> {
    let mut report = DiscoveryReport {
        status: HealthStatus::Healthy,
        error: None,
        discovered: 0,
        created_models: 0,
        updated_routes: 0,
        loaded: Vec::new(),
    };
    let listed = match provider.health().await {
        Err(err) => {
            report.status = HealthStatus::Down;
            report.error = Some(err.public_message());
            None
        }
        Ok(()) => match provider.list_models().await {
            Ok(found) => Some(found),
            Err(err) => {
                report.status = HealthStatus::Degraded;
                report.error = Some(err.public_message());
                None
            }
        },
    };
    if let Some(found) = listed {
        report.discovered = found.len();
        report.loaded = provider.loaded_models().await.unwrap_or_default();
        if backend.discovery_enabled {
            let now = clock.now_unix();
            for model in &found {
                let outcome = models::upsert_discovered(db, backend, model, now).await?;
                report.created_models += usize::from(outcome.model_created);
                report.updated_routes += usize::from(outcome.route_created);
            }
        }
    }
    backends::set_health(
        db,
        &backend.id,
        report.status,
        report.error.as_deref(),
        clock.now_unix(),
    )
    .await?;
    Ok(report)
}

impl RouterCatalog {
    /// Runs discovery for one backend and caches its health and loaded
    /// models. Callers reload the catalog when models or routes changed.
    pub async fn discover(&self, id: &BackendId) -> Result<DiscoveryReport, AppError> {
        let record = backends::get(self.db(), id)
            .await?
            .ok_or_else(|| AppError::not_found("backend"))?;
        let cached = self
            .snapshot()
            .backends
            .get(id)
            .filter(|entry| entry.record.updated_at == record.updated_at)
            .and_then(|entry| entry.provider.clone());
        let provider = match cached {
            Some(provider) => provider,
            None => self.build_provider(&record).await?,
        };
        let report =
            discover_backend(&record, provider.as_ref(), self.db(), self.clock().as_ref()).await?;
        let runtime = self.runtime(id);
        runtime.set_loaded_models(report.loaded.clone());
        runtime.set_health(Some(report.status));
        Ok(report)
    }
}

/// When each local backend is due, with exponential backoff while it is
/// not healthy (15s, 30s, 60s, ... up to 300s).
#[derive(Debug, Default)]
pub struct DiscoverySchedule {
    due: HashMap<BackendId, (i64, u32)>,
}

impl DiscoverySchedule {
    fn is_due(&self, id: &BackendId, now: i64) -> bool {
        self.due.get(id).is_none_or(|(at, _)| *at <= now)
    }

    fn record(&mut self, id: &BackendId, now: i64, healthy: bool) {
        let failures = if healthy {
            0
        } else {
            self.due.get(id).map_or(0, |(_, failures)| *failures) + 1
        };
        let delay = (DISCOVERY_INTERVAL_SECS << failures.min(5)).min(MAX_BACKOFF_SECS);
        self.due.insert(id.clone(), (now + delay, failures));
    }
}

/// Polls every due, enabled local backend once; reloads the catalog when
/// discovery added models or routes.
pub async fn discovery_tick(
    router: &RouterCatalog,
    schedule: &mut DiscoverySchedule,
) -> Result<(), AppError> {
    let now = router.clock().now_unix();
    let local: Vec<BackendRecord> = backends::list_enabled(router.db())
        .await?
        .into_iter()
        .filter(|backend| backend.is_local)
        .collect();
    schedule
        .due
        .retain(|id, _| local.iter().any(|backend| &backend.id == id));
    let due: Vec<&BackendRecord> = local
        .iter()
        .filter(|b| schedule.is_due(&b.id, now))
        .collect();
    let mut changed = false;
    for backend in due {
        let healthy = match router.discover(&backend.id).await {
            Ok(report) => {
                changed |= report.created_models + report.updated_routes > 0;
                report.status == HealthStatus::Healthy
            }
            Err(err) => {
                tracing::warn!(backend = %backend.name, error = %err, "discovery failed");
                false
            }
        };
        schedule.record(&backend.id, now, healthy);
    }
    if changed {
        router.reload_snapshot().await?;
    }
    Ok(())
}

/// Polls local backends every 15 seconds until the task is aborted.
pub fn spawn_discovery_loop(router: Arc<RouterCatalog>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut schedule = DiscoverySchedule::default();
        let period = Duration::from_secs(DISCOVERY_INTERVAL_SECS.unsigned_abs());
        let mut ticker = tokio::time::interval(period);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            if let Err(err) = discovery_tick(&router, &mut schedule).await {
                tracing::warn!(error = %err, "discovery tick failed");
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::auth::principal::UserRole;
    use crate::llm::ModelKind;
    use crate::router::catalog::testing::{Harness, principal};
    use crate::state::ModelCatalog;

    #[tokio::test]
    async fn two_hosts_serving_one_model_become_two_routes() {
        let h = Harness::new().await;
        let first = h.backend("gpu-a", NetworkScope::Loopback).await;
        let second = h.backend("gpu-b", NetworkScope::Loopback).await;
        h.builder
            .behavior("gpu-a")
            .serve(&["qwen3:8b", "llama3"], &[]);
        h.builder
            .behavior("gpu-b")
            .serve(&["qwen3:8b"], &["qwen3:8b"]);
        h.reload().await;

        let report = h.router.discover(&first.id).await.expect("first");
        assert_eq!(
            (
                report.discovered,
                report.created_models,
                report.updated_routes
            ),
            (2, 2, 2)
        );
        let report = h.router.discover(&second.id).await.expect("second");
        assert_eq!((report.created_models, report.updated_routes), (0, 1));
        assert_eq!(report.status, HealthStatus::Healthy);
        h.reload().await;

        let snapshot = h.router.snapshot();
        let entry = snapshot.model_by_name("qwen3:8b").expect("model");
        assert_eq!(entry.routes.len(), 2);
        assert_eq!(h.router.loaded_models_for_backend(&second.id).len(), 1);
        let model = h
            .router
            .resolve(
                &principal(UserRole::User, &["*"]),
                "qwen3:8b",
                ModelKind::Chat,
            )
            .await
            .expect("resolve");
        assert!(model.loaded && model.is_local && model.available);
        let stored = backends::get(&h.db, &second.id)
            .await
            .expect("get")
            .expect("row");
        assert_eq!(stored.health_status, Some(HealthStatus::Healthy));
    }

    #[tokio::test]
    async fn disabled_discovery_reports_without_creating_models() {
        let h = Harness::new().await;
        let mut quiet = h.backend("quiet", NetworkScope::Loopback).await;
        quiet.discovery_enabled = false;
        backends::update(&h.db, &quiet, 1).await.expect("update");
        h.builder.behavior("quiet").serve(&["a", "b"], &["a"]);
        h.reload().await;
        let report = h.router.discover(&quiet.id).await.expect("discover");
        assert_eq!((report.discovered, report.created_models), (2, 0));
        assert_eq!(report.loaded.len(), 1);
        assert!(models::list_models(&h.db).await.expect("models").is_empty());
    }

    #[tokio::test]
    async fn down_local_backends_back_off_and_cloud_backends_are_skipped() {
        let h = Harness::new().await;
        let local = h.backend("local", NetworkScope::Loopback).await;
        h.backend("cloud", NetworkScope::Public).await;
        h.builder
            .behavior("local")
            .down
            .store(true, Ordering::SeqCst);
        h.reload().await;
        let mut schedule = DiscoverySchedule::default();

        discovery_tick(&h.router, &mut schedule)
            .await
            .expect("tick");
        let stored = backends::get(&h.db, &local.id)
            .await
            .expect("get")
            .expect("row");
        assert_eq!(stored.health_status, Some(HealthStatus::Down));
        assert!(stored.last_error.is_some_and(|e| e.contains("refused")));
        let calls = h.builder.behavior("local").calls();
        assert_eq!(calls, 1);

        h.clock.advance(29);
        discovery_tick(&h.router, &mut schedule)
            .await
            .expect("tick");
        assert_eq!(h.builder.behavior("local").calls(), calls, "backing off");
        h.clock.advance(1);
        discovery_tick(&h.router, &mut schedule)
            .await
            .expect("tick");
        assert_eq!(h.builder.behavior("local").calls(), calls + 1);
        assert_eq!(h.builder.behavior("cloud").calls(), 0);

        h.builder
            .behavior("local")
            .down
            .store(false, Ordering::SeqCst);
        h.clock.advance(60);
        discovery_tick(&h.router, &mut schedule)
            .await
            .expect("tick");
        h.clock.advance(15);
        discovery_tick(&h.router, &mut schedule)
            .await
            .expect("tick");
        assert_eq!(
            h.builder.behavior("local").calls(),
            calls + 5,
            "healthy every 15s"
        );
    }

    #[tokio::test]
    async fn probe_reports_reachable_and_configured_servers() {
        let h = Harness::new().await;
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/tags"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"models": [{}, {}]})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/models"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"data": [{}]})),
            )
            .mount(&server)
            .await;
        let mut known = BackendRecord::new(
            "known",
            ProviderKind::Ollama,
            format!("{}/", server.uri()),
            NetworkScope::Loopback,
            1,
        );
        known.base_url = known.base_url.replace("127.0.0.1", "localhost");
        backends::insert(&h.db, &known).await.expect("backend");
        let target = |preset: &str, kind, suffix: &str| ProbeTarget {
            preset: preset.into(),
            kind,
            base_url: format!("{}{suffix}", server.uri()),
        };
        let targets = [
            target("ollama", ProviderKind::Ollama, ""),
            target("vllm", ProviderKind::OpenaiCompat, "/v1"),
            target("lmstudio", ProviderKind::OpenaiCompat, "/missing"),
        ];
        let found = probe_targets(&h.http, &h.db, &targets)
            .await
            .expect("probe");
        let summary: Vec<_> = found
            .iter()
            .map(|c| (c.reachable, c.models_count, c.already_configured))
            .collect();
        assert_eq!(
            summary,
            vec![(true, 2, true), (true, 1, false), (false, 0, false)]
        );
    }
}
