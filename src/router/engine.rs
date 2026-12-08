//! Retry and fallback orchestration; implements `state::ModelCatalog`.

use std::collections::HashSet;
use std::future::Future;
use std::sync::Arc;

use async_trait::async_trait;
use futures::StreamExt;

use super::breaker::CircuitBreaker;
use super::catalog::{BackendEntry, InFlightGuard, ModelEntry, RouterCatalog};
use super::select::Candidate;
use crate::auth::principal::Principal;
use crate::db::models::RouteRecord;
use crate::error::AppError;
use crate::ids::{BackendId, RouteId};
use crate::llm::{
    ChatRequest, ChatStream, CompleteRequest, EmbedRequest, ModelKind, OriginBody, ProviderError,
};
use crate::providers::{CallLimits, ChatCall, CompleteCall, EmbedCall, LlmProvider};
use crate::state::{
    CallContext, CatalogModel, ModelCatalog, RouteTarget, RoutedEmbedding, RoutedStream,
};

/// Provider calls per request, including retries and fallbacks.
const MAX_ATTEMPTS: u32 = 3;

/// A call that succeeded on one route, with the backend slot it holds.
struct Routed<T> {
    value: T,
    target: RouteTarget,
    attempts: u32,
    slot: InFlightGuard,
    breaker: Arc<CircuitBreaker>,
}

fn target(
    entry: &ModelEntry,
    route: &RouteRecord,
    backend: &BackendEntry,
    provider: &dyn LlmProvider,
) -> RouteTarget {
    RouteTarget {
        model_id: entry.record.id.clone(),
        route_id: route.id.clone(),
        backend_id: backend.record.id.clone(),
        backend_name: backend.record.name.clone(),
        provider_kind: provider.kind(),
        dialect: provider.dialect(),
        upstream_model: route.upstream_model.clone(),
        is_local: backend.record.is_local,
    }
}

/// Same-dialect passthrough is only possible when the client body matches
/// the backend's wire format.
fn passthrough(ctx: &CallContext, origin: Option<&OriginBody>, provider: &dyn LlmProvider) -> bool {
    ctx.allow_passthrough && origin.is_some_and(|origin| origin.dialect == provider.dialect())
}

/// Keeps the backend slot until the stream drops and reports mid-stream
/// backend failures to the breaker.
fn hold_stream(
    stream: ChatStream,
    slot: InFlightGuard,
    breaker: Arc<CircuitBreaker>,
) -> ChatStream {
    Box::pin(stream.inspect(move |item| {
        let _slot = &slot;
        if let Err(err) = item
            && err.trips_breaker()
        {
            breaker.record_failure();
        }
    }))
}

impl RouterCatalog {
    fn limits(&self, provider: &dyn LlmProvider) -> CallLimits {
        CallLimits::from_backend(&provider.backend().timeouts, self.inference_config())
    }

    /// Runs `call` on the best route, retrying retryable errors on other
    /// routes (up to [`MAX_ATTEMPTS`] calls) and updating breakers. A model
    /// shown as local only ever uses local backends, also on retries.
    async fn route_call<T, F, Fut>(
        &self,
        model: &CatalogModel,
        mut call: F,
    ) -> Result<Routed<T>, AppError>
    where
        F: FnMut(Arc<dyn LlmProvider>, String) -> Fut + Send,
        Fut: Future<Output = Result<T, ProviderError>> + Send,
        T: Send,
    {
        let snapshot = self.snapshot();
        let entry = snapshot
            .model_by_id(&model.id)
            .ok_or_else(|| AppError::not_found(format!("model {}", model.name)))?;
        let mut tried: HashSet<&RouteId> = HashSet::new();
        let mut attempts = 0;
        let mut last_error = None;
        while attempts < MAX_ATTEMPTS {
            let now = self.clock().now_unix();
            let eligible: Vec<(&RouteRecord, &Arc<BackendEntry>)> = entry
                .routes
                .iter()
                .filter(|route| route.enabled && !tried.contains(&route.id))
                .filter_map(|route| {
                    let backend = snapshot.backends.get(&route.backend_id)?;
                    let runtime = &backend.runtime;
                    let ready = backend.record.enabled
                        && (backend.record.is_local || !model.is_local)
                        && backend.provider.is_some()
                        && runtime.breaker.allows()
                        && runtime.has_capacity();
                    ready.then_some((route, backend))
                })
                .collect();
            let candidates: Vec<Candidate> = eligible
                .iter()
                .map(|(route, backend)| Candidate {
                    priority: route.priority,
                    weight: route.weight,
                    in_flight: backend.runtime.in_flight(),
                    loaded: backend.runtime.is_loaded(&route.upstream_model, now),
                })
                .collect();
            let Some(index) = self.pick(&candidates) else {
                break;
            };
            let (route, backend) = eligible[index];
            tried.insert(&route.id);
            let Some(provider) = backend.provider.clone() else {
                continue;
            };
            // Both can lose a race with concurrent calls; then try another route.
            let Some(slot) = backend.runtime.try_acquire() else {
                continue;
            };
            let Some(permit) = backend.runtime.breaker.try_acquire() else {
                continue;
            };
            attempts += 1;
            match call(provider.clone(), route.upstream_model.clone()).await {
                Ok(value) => {
                    permit.success();
                    return Ok(Routed {
                        value,
                        target: target(entry, route, backend, provider.as_ref()),
                        attempts,
                        slot,
                        breaker: backend.runtime.breaker.clone(),
                    });
                }
                Err(err) => {
                    if err.trips_breaker() {
                        permit.failure();
                    } else {
                        drop(permit);
                    }
                    tracing::warn!(
                        model = %model.name,
                        backend = %backend.record.name,
                        attempt = attempts,
                        error = %err,
                        "upstream call failed"
                    );
                    if !err.retryable() {
                        return Err(AppError::Upstream(err));
                    }
                    last_error = Some(err);
                }
            }
        }
        let err = last_error.unwrap_or_else(|| {
            ProviderError::NoRoute(format!("no healthy backend for model {}", model.name))
        });
        Err(AppError::Upstream(err))
    }
}

#[async_trait]
impl ModelCatalog for RouterCatalog {
    async fn list_models(&self, principal: &Principal) -> Result<Vec<CatalogModel>, AppError> {
        let snapshot = self.snapshot();
        Ok(snapshot
            .models
            .iter()
            .filter(|entry| {
                entry.record.enabled
                    && entry.record.visible
                    && principal.can_use_model(&entry.record.name)
            })
            .map(|entry| self.describe(&snapshot, entry))
            .collect())
    }

    async fn resolve(
        &self,
        principal: &Principal,
        model: &str,
        kind: ModelKind,
    ) -> Result<CatalogModel, AppError> {
        let snapshot = self.snapshot();
        snapshot
            .model_by_name(model)
            .filter(|entry| {
                entry.record.enabled
                    && entry.record.kind == kind
                    && principal.can_use_model(&entry.record.name)
            })
            .map(|entry| self.describe(&snapshot, entry))
            .ok_or_else(|| AppError::not_found(format!("model {model}")))
    }

    async fn open_chat(
        &self,
        model: &CatalogModel,
        request: ChatRequest,
        ctx: &CallContext,
    ) -> Result<RoutedStream, AppError> {
        let routed = self
            .route_call(model, |provider, upstream_model| {
                let passthrough = passthrough(ctx, request.origin.as_ref(), provider.as_ref());
                let call = ChatCall {
                    request_id: ctx.request_id.clone(),
                    request: request.clone(),
                    upstream_model,
                    passthrough,
                    limits: self.limits(provider.as_ref()),
                };
                async move { Ok((provider.chat(call).await?, passthrough)) }
            })
            .await?;
        let (stream, passthrough) = routed.value;
        Ok(RoutedStream {
            stream: hold_stream(stream, routed.slot, routed.breaker),
            target: routed.target,
            passthrough,
            attempts: routed.attempts,
        })
    }

    async fn open_chat_local_only(
        &self,
        model: &CatalogModel,
        request: ChatRequest,
        ctx: &CallContext,
    ) -> Result<RoutedStream, AppError> {
        // `route_call` keeps a model shown as local on local backends.
        let local = CatalogModel {
            is_local: true,
            ..model.clone()
        };
        self.open_chat(&local, request, ctx).await
    }

    async fn open_complete(
        &self,
        model: &CatalogModel,
        request: CompleteRequest,
        ctx: &CallContext,
    ) -> Result<RoutedStream, AppError> {
        let routed = self
            .route_call(model, |provider, upstream_model| {
                let passthrough = passthrough(ctx, request.origin.as_ref(), provider.as_ref());
                let call = CompleteCall {
                    request_id: ctx.request_id.clone(),
                    request: request.clone(),
                    upstream_model,
                    passthrough,
                    limits: self.limits(provider.as_ref()),
                };
                async move { Ok((provider.complete(call).await?, passthrough)) }
            })
            .await?;
        let (stream, passthrough) = routed.value;
        Ok(RoutedStream {
            stream: hold_stream(stream, routed.slot, routed.breaker),
            target: routed.target,
            passthrough,
            attempts: routed.attempts,
        })
    }

    async fn embed(
        &self,
        model: &CatalogModel,
        request: EmbedRequest,
        ctx: &CallContext,
    ) -> Result<RoutedEmbedding, AppError> {
        let routed = self
            .route_call(model, |provider, upstream_model| {
                let call = EmbedCall {
                    request_id: ctx.request_id.clone(),
                    request: request.clone(),
                    upstream_model,
                    limits: self.limits(provider.as_ref()),
                };
                async move { provider.embed(call).await }
            })
            .await?;
        Ok(RoutedEmbedding {
            response: routed.value,
            target: routed.target,
        })
    }

    async fn count_tokens(
        &self,
        model: &CatalogModel,
        request: ChatRequest,
        ctx: &CallContext,
    ) -> Result<Option<u64>, AppError> {
        let routed = self
            .route_call(model, |provider, upstream_model| {
                let call = ChatCall {
                    request_id: ctx.request_id.clone(),
                    passthrough: passthrough(ctx, request.origin.as_ref(), provider.as_ref()),
                    request: request.clone(),
                    upstream_model,
                    limits: self.limits(provider.as_ref()),
                };
                async move { provider.count_tokens(call).await }
            })
            .await?;
        Ok(routed.value)
    }

    async fn reload(&self) -> Result<(), AppError> {
        self.reload_snapshot().await
    }

    fn record_output_tokens(&self, backend_id: &BackendId, tokens: u64) {
        if let Some(runtime) = self.known_runtime(backend_id) {
            runtime
                .throughput
                .record_tokens(self.clock().now_unix(), tokens);
        }
    }

    fn record_generation_sample(
        &self,
        backend_id: &BackendId,
        output_tokens: u64,
        duration_ms: u64,
    ) {
        if let Some(runtime) = self.known_runtime(backend_id) {
            runtime.throughput.record_sample(output_tokens, duration_ms);
        }
    }
}

#[cfg(test)]
mod tests {
    use futures::StreamExt;

    use super::*;
    use crate::auth::principal::UserRole;
    use crate::db::backends::{self, BackendRecord};
    use crate::db::models::{self, ModelRecord};
    use crate::ids::RequestId;
    use crate::llm::{Dialect, LoadedModelInfo};
    use crate::net::NetworkScope;
    use crate::router::catalog::BackendThroughput;
    use crate::router::catalog::testing::{Harness, T0, principal};
    use crate::state::PriceTier;

    const T0_PLUS: i64 = T0 + 1;

    fn ctx(allow_passthrough: bool) -> CallContext {
        CallContext {
            request_id: RequestId::from("req-1"),
            client_dialect: Dialect::OpenAi,
            allow_passthrough,
        }
    }

    fn http(status: u16) -> ProviderError {
        ProviderError::Http {
            status,
            message: "upstream".into(),
        }
    }

    /// Model `m` routed to a local backend (priority 0) and a cloud backend
    /// (priority 100).
    async fn two_tier() -> (Harness, CatalogModel, BackendRecord, BackendRecord) {
        let h = Harness::new().await;
        let local = h.backend("local", NetworkScope::Loopback).await;
        let cloud = h.backend("cloud", NetworkScope::Public).await;
        let model = h.model("m", ModelKind::Chat).await;
        h.route(&model, &local).await;
        h.route(&model, &cloud).await;
        h.reload().await;
        let resolved = h
            .router
            .resolve(&principal(UserRole::User, &["*"]), "m", ModelKind::Chat)
            .await
            .expect("resolve");
        (h, resolved, local, cloud)
    }

    #[tokio::test]
    async fn retryable_error_fails_over_to_the_backup_route() {
        let (h, model, local, cloud) = two_tier().await;
        h.builder.behavior("local").fail_next(http(503));
        let routed = h
            .router
            .open_chat(&model, ChatRequest::default(), &ctx(false))
            .await
            .expect("fallback");
        assert_eq!(routed.target.backend_id, cloud.id);
        assert_eq!(routed.attempts, 2);
        assert_eq!(h.builder.behavior("local").calls(), 1);
        let local_runtime = h.router.runtime(&local.id);
        assert_eq!(local_runtime.in_flight(), 0);

        let routed = h
            .router
            .open_chat(&model, ChatRequest::default(), &ctx(false))
            .await
            .expect("local again");
        assert_eq!(routed.target.backend_id, local.id, "lower tier preferred");
        assert!(routed.target.is_local);
    }

    #[tokio::test]
    async fn local_models_never_route_to_cloud_backends() {
        let (h, mixed, _, cloud) = two_tier().await;
        assert!(
            !mixed.is_local,
            "one cloud route makes the model cloud or hybrid"
        );
        let private = h.backend("private", NetworkScope::Loopback).await;
        let record = h.model("private-model", ModelKind::Chat).await;
        h.route(&record, &private).await;
        h.reload().await;
        let user = principal(UserRole::User, &["*"]);
        let model = h
            .router
            .resolve(&user, "private-model", ModelKind::Chat)
            .await
            .expect("model");
        assert!(model.is_local);

        // A cloud route added after the model was resolved as local.
        h.route(&record, &cloud).await;
        h.reload().await;
        h.builder.behavior("private").fail_next(http(503));
        h.router
            .open_chat(&model, ChatRequest::default(), &ctx(false))
            .await
            .expect_err("no cloud fallback on retry");
        assert_eq!(h.builder.behavior("private").calls(), 1);
        assert_eq!(h.builder.behavior("cloud").calls(), 0);

        let mut off = private.clone();
        off.enabled = false;
        backends::update(&h.db, &off, T0_PLUS)
            .await
            .expect("disable");
        h.reload().await;
        let err = h
            .router
            .open_chat(&model, ChatRequest::default(), &ctx(false))
            .await
            .expect_err("no cloud route on first selection");
        assert_eq!(err.code(), "no_available_backend");
        assert_eq!(h.builder.behavior("cloud").calls(), 0);

        let fresh = h
            .router
            .resolve(&user, "private-model", ModelKind::Chat)
            .await
            .expect("model");
        assert!(!fresh.is_local, "routes on disabled backends still count");
        let routed = h
            .router
            .open_chat(&fresh, ChatRequest::default(), &ctx(false))
            .await
            .expect("cloud");
        assert_eq!(routed.target.backend_id, cloud.id);
    }

    #[tokio::test]
    async fn local_only_calls_skip_cloud_routes() {
        let (h, mixed, local, _) = two_tier().await;
        let routed = h
            .router
            .open_chat_local_only(&mixed, ChatRequest::default(), &ctx(false))
            .await
            .expect("local");
        assert_eq!(routed.target.backend_id, local.id);
        drop(routed);

        h.builder.behavior("local").fail_next(http(503));
        h.router
            .open_chat_local_only(&mixed, ChatRequest::default(), &ctx(false))
            .await
            .expect_err("no cloud fallback on retry");
        assert_eq!(h.builder.behavior("local").calls(), 2);

        let mut off = local.clone();
        off.enabled = false;
        backends::update(&h.db, &off, T0_PLUS)
            .await
            .expect("disable");
        h.reload().await;
        let err = h
            .router
            .open_chat_local_only(&mixed, ChatRequest::default(), &ctx(false))
            .await
            .expect_err("no cloud route on first selection");
        assert_eq!(err.code(), "no_available_backend");
        assert_eq!(h.builder.behavior("cloud").calls(), 0);
    }

    #[tokio::test]
    async fn non_retryable_error_is_returned_without_fallback() {
        let (h, model, _, _) = two_tier().await;
        h.builder
            .behavior("local")
            .fail_next(ProviderError::InvalidRequest("bad".into()));
        let err = h
            .router
            .open_chat(&model, ChatRequest::default(), &ctx(false))
            .await
            .expect_err("400");
        assert_eq!(err.status_code(), 400);
        assert_eq!(h.builder.behavior("cloud").calls(), 0);
    }

    #[tokio::test]
    async fn breaker_opens_after_consecutive_failures_and_probes_after_cooldown() {
        let h = Harness::new().await;
        let only = h.backend("only", NetworkScope::Loopback).await;
        let record = h.model("solo", ModelKind::Chat).await;
        h.route(&record, &only).await;
        h.reload().await;
        let user = principal(UserRole::User, &["*"]);
        let model = h
            .router
            .resolve(&user, "solo", ModelKind::Chat)
            .await
            .expect("model");
        let behavior = h.builder.behavior("only");
        for _ in 0..3 {
            behavior.fail_next(http(502));
            let err = h
                .router
                .open_chat(&model, ChatRequest::default(), &ctx(false))
                .await
                .expect_err("502");
            assert_eq!(err.code(), "upstream_error");
        }
        let err = h
            .router
            .open_chat(&model, ChatRequest::default(), &ctx(false))
            .await
            .expect_err("open");
        assert_eq!(err.code(), "no_available_backend");
        assert_eq!(behavior.calls(), 3, "open breaker skips the backend");
        let listed = h
            .router
            .resolve(&user, "solo", ModelKind::Chat)
            .await
            .expect("model");
        assert!(!listed.available);

        h.clock.advance(5);
        h.router
            .open_chat(&model, ChatRequest::default(), &ctx(false))
            .await
            .expect("probe succeeds");
        assert!(h.router.runtime(&only.id).breaker.allows());
    }

    #[tokio::test]
    async fn stream_holds_the_concurrency_slot_until_dropped() {
        let h = Harness::new().await;
        let mut busy = h.backend("busy", NetworkScope::Loopback).await;
        busy.max_concurrency = Some(1);
        backends::update(&h.db, &busy, T0_PLUS)
            .await
            .expect("update");
        let record = h.model("slot", ModelKind::Chat).await;
        h.route(&record, &busy).await;
        h.reload().await;
        let model = h
            .router
            .resolve(&principal(UserRole::User, &["*"]), "slot", ModelKind::Chat)
            .await
            .expect("model");
        let mut first = h
            .router
            .open_chat(&model, ChatRequest::default(), &ctx(false))
            .await
            .expect("first");
        let err = h
            .router
            .open_chat(&model, ChatRequest::default(), &ctx(false))
            .await
            .expect_err("busy");
        assert_eq!(err.code(), "no_available_backend");
        assert!(first.stream.next().await.is_some());
        drop(first);
        h.router
            .open_chat(&model, ChatRequest::default(), &ctx(false))
            .await
            .expect("slot released");
    }

    #[tokio::test]
    async fn passthrough_requires_matching_dialect_and_permission() {
        let (h, model, _, _) = two_tier().await;
        let origin = |dialect| ChatRequest {
            origin: Some(OriginBody {
                dialect,
                body: serde_json::json!({}),
            }),
            ..ChatRequest::default()
        };
        for (request, allow, expected) in [
            (origin(Dialect::OpenAi), true, true),
            (origin(Dialect::Anthropic), true, false),
            (origin(Dialect::OpenAi), false, false),
        ] {
            let routed = h
                .router
                .open_chat(&model, request, &ctx(allow))
                .await
                .expect("chat");
            assert_eq!(routed.passthrough, expected);
        }
        let seen = h
            .builder
            .behavior("local")
            .passthrough
            .lock()
            .expect("lock")
            .clone();
        assert_eq!(seen, vec![true, false, false]);
    }

    #[tokio::test]
    async fn embed_and_count_tokens_fall_back() {
        let (h, model, _, cloud) = two_tier().await;
        h.builder
            .behavior("local")
            .fail_next(ProviderError::Timeout("first byte".into()));
        let embedded = h
            .router
            .embed(&model, EmbedRequest::default(), &ctx(false))
            .await
            .expect("embed");
        assert_eq!(embedded.target.backend_id, cloud.id);
        let count = h
            .router
            .count_tokens(&model, ChatRequest::default(), &ctx(false))
            .await
            .expect("count");
        assert_eq!(count, Some(42));
    }

    #[tokio::test]
    async fn resolution_hides_unpermitted_disabled_and_wrong_kind_models() {
        let h = Harness::new().await;
        let backend = h.backend("b", NetworkScope::Loopback).await;
        for (name, kind) in [
            ("team-chat", ModelKind::Chat),
            ("secret-chat", ModelKind::Chat),
            ("team-embed", ModelKind::Embedding),
        ] {
            let model = h.model(name, kind).await;
            h.route(&model, &backend).await;
        }
        let mut off = h.model("team-off", ModelKind::Chat).await;
        off.enabled = false;
        models::update_model(&h.db, &off, T0_PLUS)
            .await
            .expect("disable");
        let mut hidden = h.model("team-hidden", ModelKind::Chat).await;
        hidden.visible = false;
        models::update_model(&h.db, &hidden, T0_PLUS)
            .await
            .expect("hide");
        h.reload().await;

        let user = principal(UserRole::User, &["team-*"]);
        for (name, kind) in [
            ("secret-chat", ModelKind::Chat),
            ("team-off", ModelKind::Chat),
            ("team-embed", ModelKind::Chat),
            ("missing", ModelKind::Chat),
        ] {
            let err = h.router.resolve(&user, name, kind).await.expect_err(name);
            assert_eq!(err.status_code(), 404, "{name}");
        }
        assert!(
            h.router
                .resolve(&user, "team-embed", ModelKind::Embedding)
                .await
                .is_ok()
        );
        assert!(
            h.router
                .resolve(&user, "team-hidden", ModelKind::Chat)
                .await
                .is_ok()
        );
        let names: Vec<String> = h
            .router
            .list_models(&user)
            .await
            .expect("list")
            .into_iter()
            .map(|m| m.name)
            .collect();
        assert_eq!(names, vec!["team-chat", "team-embed"]);
    }

    #[tokio::test]
    async fn listing_reports_live_local_loaded_and_pricing() {
        let (h, _, local, _) = two_tier().await;
        let record: ModelRecord = models::find_model(&h.db, "m")
            .await
            .expect("find")
            .expect("m");
        let tiers = [PriceTier {
            input_micro_usd_per_mtok: 3_000_000,
            ..PriceTier::default()
        }];
        models::replace_prices(&h.db, &record.id, &tiers, T0_PLUS)
            .await
            .expect("prices");
        h.reload().await;
        h.router
            .runtime(&local.id)
            .set_loaded_models(vec![LoadedModelInfo {
                id: "m:latest".into(),
                size_vram_bytes: None,
                context_length: None,
                expires_at: Some(T0_PLUS + 60),
            }]);
        let user = principal(UserRole::User, &["*"]);
        let listed = h.router.list_models(&user).await.expect("list");
        assert_eq!(listed.len(), 1);
        let model = &listed[0];
        assert!(
            !model.is_local,
            "a cloud route makes the model cloud or hybrid"
        );
        assert!(model.loaded && model.available);
        assert_eq!(model.pricing.tiers, tiers.to_vec());
        assert_eq!(model.display_name, "m");
        assert_eq!(h.router.loaded_models_for_backend(&local.id).len(), 1);

        h.clock.advance(120);
        let listed = h.router.list_models(&user).await.expect("list");
        assert!(!listed[0].loaded, "unload time passed");
        assert_eq!(h.router.runtime(&local.id).in_flight(), 0);
    }

    #[tokio::test]
    async fn throughput_adds_up_concurrent_calls_on_one_backend() {
        let h = Harness::new().await;
        let gpu = h.backend("gpu", NetworkScope::Loopback).await;
        let record = h.model("shared", ModelKind::Chat).await;
        h.route(&record, &gpu).await;
        h.reload().await;
        let user = principal(UserRole::User, &["*"]);
        let model = h
            .router
            .resolve(&user, "shared", ModelKind::Chat)
            .await
            .expect("model");

        h.router.record_output_tokens(&gpu.id, 16);
        assert_eq!(h.router.throughput(&gpu.id).live_tokens_per_sec, 16.0);
        h.clock.advance(10);
        assert_eq!(h.router.throughput(&gpu.id).live_tokens_per_sec, 0.0);

        let mut streams = Vec::new();
        for _ in 0..3 {
            let routed = h
                .router
                .open_chat(&model, ChatRequest::default(), &ctx(false))
                .await
                .expect("open");
            streams.push(routed);
        }
        // Three users get 16 tokens per second each for two seconds.
        for routed in &streams {
            h.router.record_output_tokens(&routed.target.backend_id, 16);
        }
        h.clock.advance(1);
        for routed in &streams {
            h.router.record_output_tokens(&routed.target.backend_id, 16);
        }
        for _ in &streams {
            h.router.record_generation_sample(&gpu.id, 32, 2_000);
        }
        assert_eq!(
            h.router.throughput(&gpu.id),
            BackendThroughput {
                in_flight: 3,
                live_tokens_per_sec: 48.0,
                window_tokens_per_sec_60s: (16.0 + 96.0) / 60.0,
                avg_request_tokens_per_sec: Some(16.0),
            }
        );
        drop(streams);
        assert_eq!(h.router.throughput(&gpu.id).in_flight, 0);
    }

    #[tokio::test]
    async fn live_throughput_decays_to_zero_when_idle() {
        let h = Harness::new().await;
        let gpu = h.backend("gpu", NetworkScope::Loopback).await;
        h.reload().await;
        let live = || h.router.throughput(&gpu.id).live_tokens_per_sec;
        h.router.record_output_tokens(&gpu.id, 100);
        h.clock.advance(1);
        h.router.record_output_tokens(&gpu.id, 100);
        assert_eq!(live(), 100.0, "a two second burst");
        h.clock.advance(4);
        assert_eq!(live(), 200.0 / 6.0);
        h.clock.advance(5);
        assert_eq!(live(), 10.0, "the first second left the live window");
        h.clock.advance(1);
        assert_eq!(live(), 0.0);
        let minute = h.router.throughput(&gpu.id).window_tokens_per_sec_60s;
        assert_eq!(minute, 200.0 / 60.0);

        h.clock.advance(50);
        assert_eq!(h.router.throughput(&gpu.id), BackendThroughput::default());
        // The slot of the second a minute ago starts again from zero.
        h.router.record_output_tokens(&gpu.id, 6);
        assert_eq!(live(), 6.0);
        let minute = h.router.throughput(&gpu.id).window_tokens_per_sec_60s;
        assert_eq!(minute, 0.1);
    }

    #[tokio::test]
    async fn speed_samples_are_bounded_and_survive_reloads() {
        let h = Harness::new().await;
        let gpu = h.backend("gpu", NetworkScope::Loopback).await;
        h.reload().await;
        let average = || h.router.throughput(&gpu.id).avg_request_tokens_per_sec;
        h.router.record_generation_sample(&gpu.id, 0, 1_000);
        h.router.record_generation_sample(&gpu.id, 10, 0);
        assert_eq!(average(), None, "calls without output or time");
        h.router.record_generation_sample(&gpu.id, 1_000, 1_000);
        for _ in 0..64 {
            h.router.record_generation_sample(&gpu.id, 20, 1_000);
        }
        h.reload().await;
        assert_eq!(average(), Some(20.0), "the oldest sample dropped out");

        let unknown = crate::ids::BackendId::from("missing");
        h.router.record_output_tokens(&unknown, 5);
        h.router.record_generation_sample(&unknown, 5, 1_000);
        assert_eq!(h.router.throughput(&unknown), BackendThroughput::default());
        assert!(h.router.known_runtime(&unknown).is_none());
    }
}
