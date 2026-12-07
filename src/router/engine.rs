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
use crate::ids::RouteId;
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
    /// routes (up to [`MAX_ATTEMPTS`] calls) and updating breakers.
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
}
