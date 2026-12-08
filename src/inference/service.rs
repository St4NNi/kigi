//! The unified inference pipeline behind `/v1/*`, `/v1/messages` and Lite
//! Chat: model resolution, output limits, admission, budget reservation,
//! routing, the server-side MCP tool loop and usage settlement.

use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use futures::StreamExt;
use serde_json::json;

use super::toolloop::{self, AutoLoop, LoopServices};
use crate::auth::principal::{KeyScope, Principal};
use crate::clock::Clock;
use crate::config::Config;
use crate::error::AppError;
use crate::llm::{
    ChatEvent, ChatRequest, ChatStream, CompleteRequest, Dialect, EmbedRequest, EmbedResponse,
    ModelKind, OriginBody, ProviderError, StreamFrame, Usage,
};
use crate::quota::estimate;
use crate::state::{
    AdmissionPermit, CallContext, CatalogModel, Inference, InferenceContext, InferenceStream,
    McpMode, ModelCatalog, QuotaGate, ReservationRequest, RouteTarget, RoutedStream, TokenCount,
    ToolHub, UsageGuard, UsageOutcome, UsageStatus,
};

/// Output tokens reserved (and enforced when a budget applies) when neither
/// the client, the policy nor the model sets a limit.
pub const DEFAULT_OUTPUT_TOKENS: u32 = 4096;

/// About four bytes per token; estimates output a stream delivered without
/// reporting usage.
pub fn estimate_text_tokens(bytes: usize) -> u64 {
    u64::try_from(bytes.div_ceil(4)).unwrap_or(u64::MAX)
}

/// Conservative prompt token estimate of a chat request, for reservations.
pub fn estimate_input_tokens(request: &ChatRequest) -> u64 {
    estimate::estimate_chat_request_tokens(request)
}

/// A USD budget or token rate limit may apply: the policy sets one, or the
/// caller uses an API key, whose own limits only the quota service reads.
fn hard_limited(principal: &Principal) -> bool {
    let policy = &principal.policy;
    policy.daily_budget_nusd.is_some()
        || policy.monthly_budget_nusd.is_some()
        || policy.tpm_limit.is_some()
        || principal.api_key_id().is_some()
}

/// Prompt tokens to reserve for a chat request: a strict upper bound when a
/// hard limit may apply, otherwise the estimate.
pub(super) fn reserved_input_tokens(principal: &Principal, request: &ChatRequest) -> u64 {
    if hard_limited(principal) {
        estimate::upper_bound_input_tokens(request)
    } else {
        estimate_input_tokens(request)
    }
}

/// Maps a pipeline error onto the provider error a stream can carry.
pub fn provider_error(err: AppError) -> ProviderError {
    match err {
        AppError::Upstream(err) => err,
        AppError::RateLimited { retry_after_secs } => ProviderError::RateLimited {
            retry_after_secs: Some(retry_after_secs),
            message: "rate limited".to_owned(),
        },
        AppError::QuotaExceeded { message, .. } => ProviderError::RateLimited {
            retry_after_secs: None,
            message,
        },
        other => ProviderError::Internal(other.public_message()),
    }
}

pub(crate) fn settle_status(err: &ProviderError) -> UsageStatus {
    match err {
        ProviderError::Cancelled => UsageStatus::Cancelled,
        _ => UsageStatus::Failed,
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Settles a reservation whose upstream call never started.
pub(crate) async fn settle_open_failure(
    guard: Box<dyn UsageGuard>,
    err: &AppError,
    started: Instant,
) {
    let outcome = UsageOutcome {
        status: UsageStatus::Failed,
        usage: Usage::default(),
        usage_estimated: false,
        target: None,
        error_code: Some(err.code().to_owned()),
        latency_ms: Some(elapsed_ms(started)),
    };
    if let Err(err) = guard.settle(outcome).await {
        tracing::warn!(error = %err, "usage settlement failed");
    }
}

/// Tracks one upstream call's usage and settles its reservation once.
pub(crate) struct Meter {
    guard: Option<Box<dyn UsageGuard>>,
    target: Option<RouteTarget>,
    estimated_input: u64,
    started: Instant,
    usage: Usage,
    output_bytes: usize,
    /// Output bytes delivered after the last usage report (all of them
    /// before the first report).
    unreported_bytes: usize,
    /// Receives live output tokens and the generation speed of the call.
    throughput: Option<Arc<dyn ModelCatalog>>,
    /// Output tokens already sent to `throughput`.
    live_tokens: u64,
    /// When the first output arrived.
    first_output: Option<Instant>,
}

impl Meter {
    pub(crate) fn new(
        guard: Box<dyn UsageGuard>,
        target: Option<RouteTarget>,
        estimated_input: u64,
        started: Instant,
    ) -> Self {
        Self {
            guard: Some(guard),
            target,
            estimated_input,
            started,
            usage: Usage::default(),
            output_bytes: 0,
            unreported_bytes: 0,
            throughput: None,
            live_tokens: 0,
            first_output: None,
        }
    }

    /// Reports the call's output tokens live and its generation speed on
    /// completion to the catalog, for the backend in `target`.
    pub(crate) fn with_throughput(mut self, catalog: Arc<dyn ModelCatalog>) -> Self {
        self.throughput = Some(catalog);
        self
    }

    pub(crate) fn started(&self) -> Instant {
        self.started
    }

    /// Counts a frame before it is delivered and records the usage so far on
    /// the guard, so a consumer that disconnects is still charged for it.
    pub(crate) fn observe(&mut self, frame: &StreamFrame) {
        let mut metered = false;
        for event in &frame.events {
            let bytes = match event {
                ChatEvent::Usage(usage) => {
                    self.usage.merge_cumulative(usage);
                    self.unreported_bytes = 0;
                    metered = true;
                    continue;
                }
                ChatEvent::TextDelta { text } | ChatEvent::ReasoningDelta { text } => text.len(),
                ChatEvent::RedactedReasoning { data } => data.len(),
                ChatEvent::ToolCallStart { name, .. } => name.len(),
                ChatEvent::ToolCallDelta { arguments, .. } => arguments.len(),
                _ => continue,
            };
            self.output_bytes += bytes;
            self.unreported_bytes += bytes;
            if bytes > 0 && self.first_output.is_none() {
                self.first_output = Some(Instant::now());
            }
            metered = true;
        }
        if !metered {
            return;
        }
        let (usage, estimated) = self.progress_usage();
        self.record_live(usage.output_tokens);
        if let Some(guard) = &self.guard {
            guard.record_progress(usage, estimated, self.target.clone());
        }
    }

    /// Sends the output tokens beyond those already sent, so a final usage
    /// report after estimated deltas never counts tokens twice.
    fn record_live(&mut self, output_tokens: u64) {
        let (Some(catalog), Some(target)) = (&self.throughput, &self.target) else {
            return;
        };
        let delta = output_tokens.saturating_sub(self.live_tokens);
        if delta > 0 {
            catalog.record_output_tokens(&target.backend_id, delta);
            self.live_tokens = output_tokens;
        }
    }

    /// Reconciles the live count with the final output and reports the
    /// speed over the time after the first output.
    fn record_generation(&mut self, output_tokens: u64) {
        self.record_live(output_tokens);
        let (Some(catalog), Some(target)) = (&self.throughput, &self.target) else {
            return;
        };
        let duration_ms = elapsed_ms(self.started);
        let ttft_ms = self.first_output.map_or(0, |at| {
            u64::try_from(at.duration_since(self.started).as_millis()).unwrap_or(u64::MAX)
        });
        let generating_ms = match duration_ms.saturating_sub(ttft_ms) {
            0 => duration_ms,
            ms => ms,
        };
        catalog.record_generation_sample(&target.backend_id, output_tokens, generating_ms);
    }

    /// Usage delivered so far: the last report as is, plus an estimate of
    /// the output delivered after it (Anthropic first reports one token).
    fn progress_usage(&self) -> (Usage, bool) {
        let (mut usage, mut estimated) = self.final_usage();
        if self.unreported_bytes > 0 {
            usage.output_tokens = self
                .usage
                .output_tokens
                .saturating_add(estimate_text_tokens(self.unreported_bytes));
            estimated = true;
        }
        (usage, estimated)
    }

    /// Reported usage, with local estimates where the upstream reported none.
    pub(crate) fn final_usage(&self) -> (Usage, bool) {
        let mut usage = self.usage;
        let mut estimated = false;
        if usage.total_input_tokens() == 0 {
            usage.input_tokens = self.estimated_input;
            estimated = true;
        }
        if usage.output_tokens == 0 && self.output_bytes > 0 {
            usage.output_tokens = estimate_text_tokens(self.output_bytes);
            estimated = true;
        }
        (usage, estimated)
    }

    /// Settles the reservation (only the first call does) and returns the
    /// usage it was settled with.
    pub(crate) async fn settle(
        &mut self,
        status: UsageStatus,
        error_code: Option<String>,
    ) -> Usage {
        let (usage, usage_estimated) = self.final_usage();
        if let Some(guard) = self.guard.take() {
            if status == UsageStatus::Completed {
                self.record_generation(usage.output_tokens);
            }
            let outcome = UsageOutcome {
                status,
                usage,
                usage_estimated,
                target: self.target.clone(),
                error_code,
                latency_ms: Some(elapsed_ms(self.started)),
            };
            if let Err(err) = guard.settle(outcome).await {
                tracing::warn!(error = %err, "usage settlement failed");
            }
        }
        usage
    }
}

/// Fills a missing `created` on `Start` events from the clock.
pub(crate) fn fill_created(frame: &mut StreamFrame, clock: &dyn Clock) {
    for event in &mut frame.events {
        if let ChatEvent::Start { created, .. } = event
            && created.is_none()
        {
            *created = Some(clock.now_unix());
        }
    }
}

/// Wraps an upstream stream: meters it, holds the admission permit and
/// settles the reservation on end (`Completed`) or error (`Failed`). If the
/// consumer drops the stream early, the guard's `Drop` settles `Cancelled`.
fn metered_stream(
    mut upstream: ChatStream,
    mut meter: Meter,
    permit: AdmissionPermit,
    clock: Arc<dyn Clock>,
) -> ChatStream {
    Box::pin(async_stream::stream! {
        let _permit = permit;
        while let Some(item) = upstream.next().await {
            match item {
                Ok(mut frame) => {
                    fill_created(&mut frame, clock.as_ref());
                    meter.observe(&frame);
                    yield Ok(frame);
                }
                Err(err) => {
                    meter.settle(settle_status(&err), Some(err.code().to_owned())).await;
                    yield Err(err);
                    return;
                }
            }
        }
        meter.settle(UsageStatus::Completed, None).await;
    })
}

/// The output token limit sent upstream and the amount reserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputLimit {
    /// `max_tokens` for the upstream request (`None` leaves it unset).
    pub max_tokens: Option<u32>,
    pub reserve_tokens: u64,
}

/// Clamps the requested limit to the policy and model caps. When a budget,
/// price or token rate limit applies, an unset limit is filled so the worst
/// case is bounded and the upstream gets the limit that was reserved.
pub fn output_limit(
    principal: &Principal,
    model: &CatalogModel,
    requested: Option<u32>,
    default: Option<u32>,
) -> OutputLimit {
    let policy = &principal.policy;
    let policy_cap = policy.max_output_tokens;
    let cap = [policy_cap, model.max_output_tokens]
        .into_iter()
        .flatten()
        .min();
    let budgeted = !model.pricing.is_free()
        || policy.daily_budget_nusd.is_some()
        || policy.monthly_budget_nusd.is_some()
        || policy.tpm_limit.is_some();
    let max_tokens = match (requested.or(default), cap) {
        (Some(requested), Some(cap)) => Some(requested.min(cap)),
        (Some(requested), None) => Some(requested),
        (None, cap) if policy_cap.is_some() || budgeted => {
            Some(cap.unwrap_or(DEFAULT_OUTPUT_TOKENS))
        }
        (None, _) => None,
    };
    OutputLimit {
        max_tokens,
        reserve_tokens: u64::from(max_tokens.or(cap).unwrap_or(DEFAULT_OUTPUT_TOKENS)),
    }
}

/// Applies the enforced limit to a passthrough body. A body without a limit
/// field is dropped, so the provider encodes the request from the IR.
fn bound_origin(origin: &mut Option<OriginBody>, max_tokens: Option<u32>) {
    let (Some(max_tokens), Some(body)) = (max_tokens, origin.as_mut()) else {
        return;
    };
    let value = json!(max_tokens);
    let mut found = false;
    match body.dialect {
        Dialect::OpenAi | Dialect::Anthropic => {
            if let Some(object) = body.body.as_object_mut() {
                for key in ["max_tokens", "max_completion_tokens"] {
                    if let Some(slot) = object.get_mut(key) {
                        *slot = value.clone();
                        found = true;
                    }
                }
            }
        }
        Dialect::Ollama => {
            if let Some(slot) = body.body.pointer_mut("/options/num_predict") {
                *slot = value;
                found = true;
            }
        }
    }
    if !found {
        *origin = None;
    }
}

/// The [`Inference`] implementation.
pub struct InferenceService {
    config: Arc<Config>,
    clock: Arc<dyn Clock>,
    catalog: Arc<dyn ModelCatalog>,
    quota: Arc<dyn QuotaGate>,
    tools: Arc<dyn ToolHub>,
}

impl std::fmt::Debug for InferenceService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InferenceService")
    }
}

impl InferenceService {
    pub fn new(
        config: Arc<Config>,
        clock: Arc<dyn Clock>,
        catalog: Arc<dyn ModelCatalog>,
        quota: Arc<dyn QuotaGate>,
        tools: Arc<dyn ToolHub>,
    ) -> Self {
        Self {
            config,
            clock,
            catalog,
            quota,
            tools,
        }
    }

    fn call_context(ctx: &InferenceContext, allow_passthrough: bool) -> CallContext {
        CallContext {
            request_id: ctx.request_id.clone(),
            client_dialect: ctx.client_dialect,
            allow_passthrough,
        }
    }

    fn limit(
        &self,
        ctx: &InferenceContext,
        model: &CatalogModel,
        requested: Option<u32>,
    ) -> OutputLimit {
        output_limit(
            &ctx.principal,
            model,
            requested,
            self.config.inference.default_max_output_tokens,
        )
    }

    async fn reserve(
        &self,
        ctx: &InferenceContext,
        model: &CatalogModel,
        estimated_input_tokens: u64,
        max_output_tokens: u64,
    ) -> Result<Box<dyn UsageGuard>, AppError> {
        self.quota
            .reserve(ReservationRequest {
                principal: ctx.principal.clone(),
                request_id: ctx.request_id.clone(),
                endpoint: ctx.endpoint,
                model: model.clone(),
                estimated_input_tokens,
                max_output_tokens,
                client_ip: ctx.client_ip,
            })
            .await
    }

    fn services(&self) -> LoopServices {
        LoopServices {
            catalog: self.catalog.clone(),
            quota: self.quota.clone(),
            tools: self.tools.clone(),
            clock: self.clock.clone(),
        }
    }

    async fn auto_chat(
        &self,
        ctx: InferenceContext,
        model: CatalogModel,
        mut request: ChatRequest,
        limit: OutputLimit,
    ) -> Result<InferenceStream, AppError> {
        let tools =
            toolloop::prepare_auto_tools(self.tools.as_ref(), &ctx.principal, &mut request).await?;
        let permit = self.quota.admit(&ctx.principal, ctx.client_ip).await?;
        let estimated = reserved_input_tokens(&ctx.principal, &request);
        let guard = self
            .reserve(&ctx, &model, estimated, limit.reserve_tokens)
            .await?;
        let name = model.name.clone();
        let plan = AutoLoop {
            services: self.services(),
            ctx,
            model,
            request,
            tools,
            max_iterations: toolloop::max_iterations(&self.config.inference),
            reserve_output_tokens: limit.reserve_tokens,
        };
        let (stream, target) = toolloop::run_auto_tool_loop(plan, permit, guard, estimated).await?;
        Ok(InferenceStream {
            stream,
            model: name,
            target,
            passthrough: false,
        })
    }

    /// Admission and reservation for one metered upstream call.
    async fn admit_and_reserve(
        &self,
        ctx: &InferenceContext,
        model: &CatalogModel,
        estimated: u64,
        limit: OutputLimit,
    ) -> Result<(AdmissionPermit, Box<dyn UsageGuard>), AppError> {
        let permit = self.quota.admit(&ctx.principal, ctx.client_ip).await?;
        let guard = self
            .reserve(ctx, model, estimated, limit.reserve_tokens)
            .await?;
        Ok((permit, guard))
    }

    /// Wraps an opened upstream stream in metering, or settles the
    /// reservation as failed when opening failed.
    async fn finish_open(
        &self,
        model: CatalogModel,
        estimated: u64,
        (permit, guard): (AdmissionPermit, Box<dyn UsageGuard>),
        started: Instant,
        opened: Result<RoutedStream, AppError>,
    ) -> Result<InferenceStream, AppError> {
        let routed = match opened {
            Ok(routed) => routed,
            Err(err) => {
                settle_open_failure(guard, &err, started).await;
                return Err(err);
            }
        };
        let meter = Meter::new(guard, Some(routed.target.clone()), estimated, started)
            .with_throughput(self.catalog.clone());
        Ok(InferenceStream {
            stream: metered_stream(routed.stream, meter, permit, self.clock.clone()),
            model: model.name,
            target: routed.target,
            passthrough: routed.passthrough,
        })
    }

    /// One chat call; `local_only` keeps every attempt on local backends.
    async fn run_chat(
        &self,
        ctx: InferenceContext,
        mut request: ChatRequest,
        local_only: bool,
    ) -> Result<InferenceStream, AppError> {
        let principal = &ctx.principal;
        if local_only && ctx.mcp == McpMode::Auto {
            return Err(AppError::bad_request(
                "server-side MCP tools are not available for local-only calls",
            ));
        }
        if ctx.mcp == McpMode::Auto
            && (!principal.policy.mcp_enabled || !principal.has_scope(KeyScope::Mcp))
        {
            return Err(AppError::forbidden(
                "server-side MCP tools need the mcp scope and an MCP-enabled policy",
            ));
        }
        if ctx.mcp == McpMode::Auto && !request.tools.is_empty() {
            return Err(AppError::bad_request(
                "client tools cannot be combined with server-side MCP tools (X-Kigi-MCP: auto)",
            ));
        }
        let model = self
            .catalog
            .resolve(&ctx.principal, &request.model, ModelKind::Chat)
            .await?;
        let limit = self.limit(&ctx, &model, request.max_tokens);
        request.max_tokens = limit.max_tokens;
        bound_origin(&mut request.origin, limit.max_tokens);
        if ctx.mcp == McpMode::Auto {
            return self.auto_chat(ctx, model, request, limit).await;
        }
        let estimated = reserved_input_tokens(&ctx.principal, &request);
        let reserved = self
            .admit_and_reserve(&ctx, &model, estimated, limit)
            .await?;
        let started = Instant::now();
        let call = Self::call_context(&ctx, true);
        let opened = if local_only {
            self.catalog
                .open_chat_local_only(&model, request, &call)
                .await
        } else {
            self.catalog.open_chat(&model, request, &call).await
        };
        self.finish_open(model, estimated, reserved, started, opened)
            .await
    }
}

#[async_trait]
impl Inference for InferenceService {
    async fn chat(
        &self,
        ctx: InferenceContext,
        request: ChatRequest,
    ) -> Result<InferenceStream, AppError> {
        self.run_chat(ctx, request, false).await
    }

    async fn chat_local_only(
        &self,
        ctx: InferenceContext,
        request: ChatRequest,
    ) -> Result<InferenceStream, AppError> {
        self.run_chat(ctx, request, true).await
    }

    async fn complete(
        &self,
        ctx: InferenceContext,
        mut request: CompleteRequest,
    ) -> Result<InferenceStream, AppError> {
        let principal = ctx.principal.as_ref();
        let model = match self
            .catalog
            .resolve(principal, &request.model, ModelKind::Completion)
            .await
        {
            Err(AppError::NotFound(_)) => {
                self.catalog
                    .resolve(principal, &request.model, ModelKind::Chat)
                    .await?
            }
            other => other?,
        };
        let limit = self.limit(&ctx, &model, request.max_tokens);
        request.max_tokens = limit.max_tokens;
        bound_origin(&mut request.origin, limit.max_tokens);
        let estimated = if hard_limited(principal) {
            estimate::upper_bound_complete_tokens(&request)
        } else {
            estimate::estimate_complete_request_tokens(&request)
        };
        let reserved = self
            .admit_and_reserve(&ctx, &model, estimated, limit)
            .await?;
        let started = Instant::now();
        let opened = self
            .catalog
            .open_complete(&model, request, &Self::call_context(&ctx, true))
            .await;
        self.finish_open(model, estimated, reserved, started, opened)
            .await
    }

    async fn embed(
        &self,
        ctx: InferenceContext,
        request: EmbedRequest,
    ) -> Result<EmbedResponse, AppError> {
        let model = self
            .catalog
            .resolve(&ctx.principal, &request.model, ModelKind::Embedding)
            .await?;
        let _permit = self.quota.admit(&ctx.principal, ctx.client_ip).await?;
        let estimated = if hard_limited(&ctx.principal) {
            estimate::upper_bound_embed_tokens(&request)
        } else {
            estimate::estimate_embed_request_tokens(&request)
        };
        let guard = self.reserve(&ctx, &model, estimated, 0).await?;
        let started = Instant::now();
        let routed = match self
            .catalog
            .embed(&model, request, &Self::call_context(&ctx, true))
            .await
        {
            Ok(routed) => routed,
            Err(err) => {
                settle_open_failure(guard, &err, started).await;
                return Err(err);
            }
        };
        let mut meter = Meter::new(guard, Some(routed.target), estimated, started);
        meter.usage = routed.response.usage;
        meter.settle(UsageStatus::Completed, None).await;
        Ok(routed.response)
    }

    async fn count_tokens(
        &self,
        ctx: InferenceContext,
        request: ChatRequest,
    ) -> Result<TokenCount, AppError> {
        let model = self
            .catalog
            .resolve(&ctx.principal, &request.model, ModelKind::Chat)
            .await?;
        let _permit = self.quota.admit(&ctx.principal, ctx.client_ip).await?;
        let estimate = estimate_input_tokens(&request);
        match self
            .catalog
            .count_tokens(&model, request, &Self::call_context(&ctx, true))
            .await
        {
            Ok(Some(input_tokens)) => Ok(TokenCount {
                input_tokens,
                estimated: false,
            }),
            Ok(None) => Ok(TokenCount {
                input_tokens: estimate,
                estimated: true,
            }),
            Err(err) => {
                tracing::debug!(error = %err, "upstream token count failed, using estimate");
                Ok(TokenCount {
                    input_tokens: estimate,
                    estimated: true,
                })
            }
        }
    }
}

/// Fakes and an `AppState` builder shared by the inference, chat and API
/// tests of this workstream.
#[cfg(test)]
pub(crate) mod testkit {
    use std::collections::{BTreeSet, HashSet, VecDeque};
    use std::net::IpAddr;
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use futures::{StreamExt, stream};

    use super::InferenceService;
    use crate::auth::principal::{
        AuthVia, KeyScope, PolicySnapshot, Principal, UserRole, UserStatus,
    };
    use crate::clock::{Clock, FixedClock};
    use crate::config::{Config, ProviderKind};
    use crate::crypto::{
        MasterKey, PasswordHasher, Sealer, pq::build_pq_client_tls_config_with_roots,
    };
    use crate::db::{Db, DbAuditSink, DbPqSecurity, DbSecretStore};
    use crate::error::AppError;
    use crate::ids::{
        ApiKeyId, BackendId, McpServerId, ModelId, PolicyId, RequestId, RouteId, UsageEventId,
        UserId,
    };
    use crate::llm::{
        ChatEvent, ChatRequest, ChatStream, CompleteRequest, Dialect, EmbedRequest, EmbedResponse,
        Embedding, FinishReason, Message, ModelKind, RawFrame, Role, StreamFrame, Usage,
    };
    use crate::net::{HttpClientFactory, NetGuard};
    use crate::providers::ProviderFactory;
    use crate::state::{
        AdmissionPermit, AppState, CallContext, CatalogModel, InferenceContext, McpMode,
        ModelCatalog, ModelPricing, QuotaGate, ReservationRequest, RouteTarget, RoutedEmbedding,
        RoutedStream, SettledUsage, ToolDescriptor, ToolHub, ToolInvocation, ToolOutput,
        UsageEndpoint, UsageGuard, UsageOutcome,
    };

    pub const T0: i64 = 1_767_225_600;

    pub fn policy() -> PolicySnapshot {
        PolicySnapshot {
            id: PolicyId::from(crate::ids::DEFAULT_POLICY_ID),
            name: "default".into(),
            model_patterns: vec!["*".into()],
            max_api_keys: 10,
            api_key_max_ttl_secs: None,
            rpm_limit: None,
            tpm_limit: None,
            max_concurrency: None,
            max_output_tokens: None,
            daily_budget_nusd: None,
            monthly_budget_nusd: None,
            mcp_enabled: true,
        }
    }

    pub fn principal_with(user: &str, policy: PolicySnapshot, via: AuthVia) -> Arc<Principal> {
        Arc::new(Principal {
            user_id: UserId::from(user),
            login: user.to_owned(),
            display_name: user.to_owned(),
            role: UserRole::User,
            status: UserStatus::Active,
            policy: Arc::new(policy),
            via,
        })
    }

    pub fn session_principal(user: &str) -> Arc<Principal> {
        let via = AuthVia::Session {
            session_hash: [1u8; 32],
            csrf_token: "csrf".into(),
        };
        principal_with(user, policy(), via)
    }

    pub fn key_principal(scopes: &[KeyScope]) -> Arc<Principal> {
        let via = AuthVia::ApiKey {
            key_id: ApiKeyId::from("key-1"),
            scopes: scopes.iter().copied().collect::<BTreeSet<_>>(),
            model_patterns: Vec::new(),
            mcp_servers: Vec::new(),
        };
        principal_with("user-1", policy(), via)
    }

    pub fn model(name: &str, kind: ModelKind) -> CatalogModel {
        CatalogModel {
            id: ModelId::from(format!("model-{name}")),
            name: name.to_owned(),
            display_name: name.to_owned(),
            description: String::new(),
            kind,
            capabilities: Vec::new(),
            context_window: Some(8192),
            max_output_tokens: Some(2048),
            is_local: true,
            loaded: true,
            available: true,
            pricing: ModelPricing::free(),
        }
    }

    pub fn target(model: &CatalogModel) -> RouteTarget {
        RouteTarget {
            model_id: model.id.clone(),
            route_id: RouteId::from("route-1"),
            backend_id: BackendId::from("backend-1"),
            backend_name: "fake".into(),
            provider_kind: ProviderKind::OpenaiCompat,
            dialect: Dialect::OpenAi,
            upstream_model: format!("upstream-{}", model.name),
            is_local: true,
        }
    }

    pub fn tool(name: &str, auto_run: bool) -> ToolDescriptor {
        ToolDescriptor {
            qualified_name: name.to_owned(),
            server_id: McpServerId::from("server-1"),
            server_slug: "srv".into(),
            tool_name: name.to_owned(),
            title: None,
            description: format!("{name} tool"),
            input_schema: serde_json::json!({"type": "object"}),
            auto_run,
            definition_hash: "hash".into(),
        }
    }

    fn start() -> StreamFrame {
        StreamFrame::event(ChatEvent::Start {
            id: "chatcmpl-1".into(),
            model: "upstream".into(),
            created: Some(T0),
        })
    }

    fn end(reason: FinishReason, input: u64, output: u64) -> StreamFrame {
        StreamFrame::events(vec![
            ChatEvent::Usage(Usage {
                input_tokens: input,
                output_tokens: output,
                ..Usage::default()
            }),
            ChatEvent::Finish { reason },
        ])
    }

    pub fn text_reply(text: &str) -> Vec<StreamFrame> {
        vec![
            start(),
            StreamFrame::event(ChatEvent::TextDelta { text: text.into() }),
            end(FinishReason::Stop, 10, 5),
        ]
    }

    /// A reply calling `(id, name, arguments)` tools.
    pub fn tool_reply(calls: &[(&str, &str, &str)]) -> Vec<StreamFrame> {
        let mut frames = vec![start()];
        for (index, (id, name, arguments)) in calls.iter().enumerate() {
            let index = u32::try_from(index).unwrap_or(u32::MAX);
            frames.push(StreamFrame::events(vec![
                ChatEvent::ToolCallStart {
                    index,
                    id: (*id).into(),
                    name: (*name).into(),
                },
                ChatEvent::ToolCallDelta {
                    index,
                    arguments: (*arguments).into(),
                },
            ]));
        }
        frames.push(end(FinishReason::ToolCalls, 20, 8));
        frames
    }

    /// Marks every frame as a raw OpenAI passthrough frame.
    pub fn with_raw(frames: Vec<StreamFrame>) -> Vec<StreamFrame> {
        frames
            .into_iter()
            .enumerate()
            .map(|(index, frame)| {
                frame.with_raw(RawFrame {
                    dialect: Dialect::OpenAi,
                    event: None,
                    data: format!("{{\"raw\":{index}}}").into(),
                })
            })
            .collect()
    }

    /// Plays scripted replies in order (the last one repeats) and records
    /// every request.
    pub struct ScriptedCatalog {
        pub models: Vec<CatalogModel>,
        pub replies: Mutex<VecDeque<Vec<StreamFrame>>>,
        pub last: Mutex<Vec<StreamFrame>>,
        pub requests: Mutex<Vec<(ChatRequest, CallContext)>>,
        pub passthrough: bool,
        pub token_count: Option<u64>,
        /// Live output tokens and completed-call output tokens it was sent.
        pub live: Mutex<Vec<u64>>,
        pub samples: Mutex<Vec<u64>>,
    }

    impl ScriptedCatalog {
        pub fn new(models: Vec<CatalogModel>, replies: Vec<Vec<StreamFrame>>) -> Self {
            Self {
                models,
                last: Mutex::new(replies.last().cloned().unwrap_or_default()),
                replies: Mutex::new(replies.into()),
                requests: Mutex::new(Vec::new()),
                passthrough: false,
                token_count: None,
                live: Mutex::new(Vec::new()),
                samples: Mutex::new(Vec::new()),
            }
        }

        pub fn requests(&self) -> Vec<(ChatRequest, CallContext)> {
            self.requests.lock().expect("lock").clone()
        }

        fn next_reply(&self) -> Vec<StreamFrame> {
            let next = self.replies.lock().expect("lock").pop_front();
            next.unwrap_or_else(|| self.last.lock().expect("lock").clone())
        }

        fn routed(&self, model: &CatalogModel) -> RoutedStream {
            RoutedStream {
                stream: Box::pin(stream::iter(self.next_reply().into_iter().map(Ok))),
                target: target(model),
                passthrough: self.passthrough,
                attempts: 1,
            }
        }
    }

    #[async_trait]
    impl ModelCatalog for ScriptedCatalog {
        async fn list_models(&self, principal: &Principal) -> Result<Vec<CatalogModel>, AppError> {
            Ok(self
                .models
                .iter()
                .filter(|model| principal.can_use_model(&model.name))
                .cloned()
                .collect())
        }

        async fn resolve(
            &self,
            principal: &Principal,
            model: &str,
            kind: ModelKind,
        ) -> Result<CatalogModel, AppError> {
            self.list_models(principal)
                .await?
                .into_iter()
                .find(|m| m.name == model && m.kind == kind)
                .ok_or_else(|| AppError::not_found(format!("model {model}")))
        }

        async fn open_chat(
            &self,
            model: &CatalogModel,
            request: ChatRequest,
            ctx: &CallContext,
        ) -> Result<RoutedStream, AppError> {
            self.requests
                .lock()
                .expect("lock")
                .push((request, ctx.clone()));
            Ok(self.routed(model))
        }

        async fn open_complete(
            &self,
            model: &CatalogModel,
            request: CompleteRequest,
            ctx: &CallContext,
        ) -> Result<RoutedStream, AppError> {
            let chat = ChatRequest {
                model: request.model,
                max_tokens: request.max_tokens,
                ..ChatRequest::default()
            };
            self.requests
                .lock()
                .expect("lock")
                .push((chat, ctx.clone()));
            Ok(self.routed(model))
        }

        async fn embed(
            &self,
            model: &CatalogModel,
            request: EmbedRequest,
            _: &CallContext,
        ) -> Result<RoutedEmbedding, AppError> {
            let data = (0..request.input.len())
                .map(|index| Embedding {
                    index: u32::try_from(index).unwrap_or(u32::MAX),
                    vector: vec![0.5, -1.0],
                })
                .collect();
            Ok(RoutedEmbedding {
                response: EmbedResponse {
                    model: format!("upstream-{}", model.name),
                    data,
                    usage: Usage {
                        input_tokens: 3,
                        ..Usage::default()
                    },
                },
                target: target(model),
            })
        }

        async fn count_tokens(
            &self,
            _: &CatalogModel,
            _: ChatRequest,
            _: &CallContext,
        ) -> Result<Option<u64>, AppError> {
            Ok(self.token_count)
        }

        async fn reload(&self) -> Result<(), AppError> {
            Ok(())
        }

        fn record_output_tokens(&self, _: &BackendId, tokens: u64) {
            self.live.lock().expect("lock").push(tokens);
        }

        fn record_generation_sample(&self, _: &BackendId, output_tokens: u64, _: u64) {
            self.samples.lock().expect("lock").push(output_tokens);
        }
    }

    /// Records reservations and settlements; can refuse reservations.
    #[derive(Default)]
    pub struct CountingQuota {
        pub reservations: Mutex<Vec<ReservationRequest>>,
        pub settled: Arc<Mutex<Vec<UsageOutcome>>>,
        /// Refuse every reservation after this many.
        pub limit: Option<usize>,
    }

    impl CountingQuota {
        pub fn reservations(&self) -> Vec<ReservationRequest> {
            self.reservations.lock().expect("lock").clone()
        }

        pub fn settled(&self) -> Vec<UsageOutcome> {
            self.settled.lock().expect("lock").clone()
        }
    }

    struct RecordingGuard {
        id: UsageEventId,
        settled: Arc<Mutex<Vec<UsageOutcome>>>,
    }

    #[async_trait]
    impl UsageGuard for RecordingGuard {
        fn usage_event_id(&self) -> &UsageEventId {
            &self.id
        }

        fn reserved_nusd(&self) -> i64 {
            0
        }

        async fn settle(self: Box<Self>, outcome: UsageOutcome) -> Result<SettledUsage, AppError> {
            let settled = SettledUsage {
                usage_event_id: self.id.clone(),
                status: outcome.status,
                cost_nusd: 0,
                usage: outcome.usage,
            };
            self.settled.lock().expect("lock").push(outcome);
            Ok(settled)
        }
    }

    #[async_trait]
    impl QuotaGate for CountingQuota {
        async fn admit(
            &self,
            _: &Principal,
            _: Option<IpAddr>,
        ) -> Result<AdmissionPermit, AppError> {
            Ok(AdmissionPermit::none())
        }

        async fn check_ip(&self, _: IpAddr) -> Result<(), AppError> {
            Ok(())
        }

        async fn reserve(
            &self,
            request: ReservationRequest,
        ) -> Result<Box<dyn UsageGuard>, AppError> {
            let mut reservations = self.reservations.lock().expect("lock");
            if self.limit.is_some_and(|limit| reservations.len() >= limit) {
                return Err(AppError::QuotaExceeded {
                    scope: crate::error::QuotaScope::User,
                    period: crate::error::QuotaPeriod::Day,
                    message: "daily budget exhausted".into(),
                });
            }
            reservations.push(request);
            Ok(Box::new(RecordingGuard {
                id: UsageEventId::new_v7(),
                settled: self.settled.clone(),
            }))
        }
    }

    /// Lists fixed tools, records calls; tools named in `failing` error.
    #[derive(Default)]
    pub struct RecordingTools {
        pub tools: Vec<ToolDescriptor>,
        pub failing: HashSet<String>,
        pub calls: Mutex<Vec<ToolInvocation>>,
    }

    impl RecordingTools {
        pub fn new(tools: Vec<ToolDescriptor>) -> Self {
            Self {
                tools,
                ..Self::default()
            }
        }

        pub fn calls(&self) -> Vec<ToolInvocation> {
            self.calls.lock().expect("lock").clone()
        }
    }

    #[async_trait]
    impl ToolHub for RecordingTools {
        async fn list_tools(&self, _: &Principal) -> Result<Vec<ToolDescriptor>, AppError> {
            Ok(self.tools.clone())
        }

        async fn call_tool(
            &self,
            _: &Principal,
            invocation: ToolInvocation,
        ) -> Result<ToolOutput, AppError> {
            let name = invocation.qualified_name.clone();
            self.calls.lock().expect("lock").push(invocation);
            if self.failing.contains(&name) {
                return Err(AppError::Unavailable("tool server down".into()));
            }
            Ok(ToolOutput::text(format!("result of {name}"), false))
        }
    }

    /// The fakes behind one test, plus the service and state built on them.
    pub struct Harness {
        pub catalog: Arc<ScriptedCatalog>,
        pub quota: Arc<CountingQuota>,
        pub tools: Arc<RecordingTools>,
        pub clock: Arc<FixedClock>,
        pub config: Arc<Config>,
    }

    impl Harness {
        pub fn new(catalog: ScriptedCatalog, quota: CountingQuota, tools: RecordingTools) -> Self {
            Self {
                catalog: Arc::new(catalog),
                quota: Arc::new(quota),
                tools: Arc::new(tools),
                clock: Arc::new(FixedClock::new(T0)),
                config: Arc::new(Config::default()),
            }
        }

        /// A chat model `test-model` replying with `replies`.
        pub fn chat(replies: Vec<Vec<StreamFrame>>, tools: Vec<ToolDescriptor>) -> Self {
            let models = vec![
                model("test-model", ModelKind::Chat),
                model("embed-model", ModelKind::Embedding),
            ];
            Self::new(
                ScriptedCatalog::new(models, replies),
                CountingQuota::default(),
                RecordingTools::new(tools),
            )
        }

        pub fn service(&self) -> InferenceService {
            let clock: Arc<dyn Clock> = self.clock.clone();
            InferenceService::new(
                self.config.clone(),
                clock,
                self.catalog.clone(),
                self.quota.clone(),
                self.tools.clone(),
            )
        }

        /// A full `AppState` with an in-memory database and the real service.
        pub async fn state(&self) -> AppState {
            let config = self.config.clone();
            let db = Db::in_memory_for_tests().await.expect("db");
            let clock: Arc<dyn Clock> = self.clock.clone();
            let keys = Arc::new(MasterKey::from_bytes([7u8; 32]).key_ring().expect("keys"));
            let secrets = Arc::new(
                DbSecretStore::open(db.clone(), &keys, &config.crypto, clock.clone())
                    .await
                    .expect("secrets"),
            );
            let audit = Arc::new(
                DbAuditSink::open(db.clone(), &keys, &config.crypto, clock.clone())
                    .await
                    .expect("audit"),
            );
            let pq = Arc::new(DbPqSecurity::new(
                secrets.clone(),
                audit.clone(),
                config.tls.clone(),
            ));
            let tls =
                build_pq_client_tls_config_with_roots(&config.tls, rustls::RootCertStore::empty())
                    .expect("tls");
            let http = HttpClientFactory::new(
                Arc::new(NetGuard::new(vec![config.server.listen])),
                Arc::new(tls),
            );
            AppState {
                config: config.clone(),
                clock,
                db,
                cookie_sealer: Sealer::new(keys.oidc_cookie.expose()),
                keys,
                passwords: PasswordHasher::with_params(1024, 1, 1).expect("hasher"),
                providers: ProviderFactory::new(http.clone()),
                http,
                secrets,
                audit,
                pq,
                catalog: self.catalog.clone(),
                quota: self.quota.clone(),
                inference: Arc::new(self.service()),
                tools: self.tools.clone(),
                started_at: T0,
            }
        }
    }

    pub fn inference_ctx(principal: Arc<Principal>, mcp: McpMode) -> InferenceContext {
        InferenceContext {
            principal,
            request_id: RequestId::from("req-1"),
            client_dialect: Dialect::OpenAi,
            endpoint: UsageEndpoint::Chat,
            client_ip: None,
            mcp,
        }
    }

    pub fn user_request(text: &str) -> ChatRequest {
        ChatRequest {
            model: "test-model".into(),
            messages: vec![Message::text(Role::User, text)],
            ..ChatRequest::default()
        }
    }

    /// Collects a stream, failing the test on a stream error.
    pub async fn events(stream: ChatStream) -> Vec<ChatEvent> {
        let frames: Vec<_> = stream.collect().await;
        frames
            .into_iter()
            .flat_map(|frame| frame.expect("frame").events)
            .collect()
    }

    /// Inserts a user row (conversations reference users).
    pub async fn insert_user(db: &Db, id: &str) {
        sqlx::query(
            "INSERT INTO users (id, login, display_name, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(id)
        .bind(id)
        .bind(T0)
        .bind(T0)
        .execute(&db.write)
        .await
        .expect("insert user");
    }
}

#[cfg(test)]
mod tests {
    use futures::stream;
    use serde_json::json;

    use super::testkit::*;
    use super::*;
    use crate::auth::principal::KeyScope;
    use crate::llm::{ContentPart, EmbedInput, FinishReason, ToolDefinition};
    use crate::state::{ModelPricing, PriceTier};

    #[tokio::test]
    async fn plain_chat_streams_and_settles_completed() {
        let harness = Harness::chat(vec![text_reply("hi")], Vec::new());
        let response = harness
            .service()
            .chat(
                inference_ctx(key_principal(&[KeyScope::Inference]), McpMode::Off),
                user_request("hello"),
            )
            .await
            .expect("chat");
        assert_eq!(response.model, "test-model");
        assert!(!response.passthrough);
        let events = events(response.stream).await;
        assert!(events.contains(&ChatEvent::TextDelta { text: "hi".into() }));
        let requests = harness.catalog.requests();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].1.allow_passthrough);
        assert_eq!(requests[0].0.max_tokens, None);
        let reservations = harness.quota.reservations();
        assert_eq!(reservations.len(), 1);
        assert_eq!(reservations[0].max_output_tokens, 2048);
        assert!(reservations[0].estimated_input_tokens > 0);
        let settled = harness.quota.settled();
        assert_eq!(settled.len(), 1);
        assert_eq!(settled[0].status, UsageStatus::Completed);
        assert_eq!(
            (
                settled[0].usage.input_tokens,
                settled[0].usage.output_tokens
            ),
            (10, 5)
        );
        assert!(!settled[0].usage_estimated);
    }

    #[tokio::test]
    async fn reservations_use_the_estimate_or_a_strict_bound() {
        let harness = Harness::chat(vec![text_reply("ok")], Vec::new());
        let mut request = user_request(&"7".repeat(1_000));
        request.messages[0].content.push(ContentPart::Image {
            source: crate::llm::ImageSource::Url {
                url: "https://example.invalid/a.png".into(),
            },
            detail: None,
        });
        let callers = [
            session_principal("user-1"),
            key_principal(&[KeyScope::Inference]),
        ];
        for principal in callers {
            let ctx = inference_ctx(principal, McpMode::Off);
            let response = harness
                .service()
                .chat(ctx, request.clone())
                .await
                .expect("chat");
            events(response.stream).await;
        }
        let reservations = harness.quota.reservations();
        let reserved = reservations[0].estimated_input_tokens;
        // 1000 digits are at least 500 tokens; an image at least 1600.
        assert!(reserved >= 2_100, "{reserved}");
        assert_eq!(reserved, estimate::estimate_chat_request_tokens(&request));
        // An API key may carry a budget: every byte and the image count in full.
        let bound = reservations[1].estimated_input_tokens;
        assert_eq!(bound, estimate::upper_bound_input_tokens(&request));
        assert!(bound >= 1_000 + 16_384, "{bound}");
    }

    #[tokio::test]
    async fn auto_mode_rejects_client_tools() {
        let harness = Harness::chat(vec![text_reply("hi")], Vec::new());
        let mut request = user_request("hello");
        request.tools = vec![ToolDefinition {
            name: "client_tool".into(),
            description: None,
            parameters: json!({"type": "object"}),
            strict: None,
        }];
        let err = harness
            .service()
            .chat(
                inference_ctx(key_principal(&[KeyScope::Inference]), McpMode::Auto),
                request.clone(),
            )
            .await
            .expect_err("forbidden");
        assert_eq!(err.status_code(), 403);
        let err = harness
            .service()
            .chat(
                inference_ctx(
                    key_principal(&[KeyScope::Inference, KeyScope::Mcp]),
                    McpMode::Auto,
                ),
                request,
            )
            .await
            .expect_err("rejected");
        assert_eq!(err.status_code(), 400);
        assert!(harness.quota.reservations().is_empty());
        assert!(harness.catalog.requests().is_empty());
    }

    #[test]
    fn output_limit_clamps_and_fills() {
        let free = testkit::model("m", ModelKind::Chat);
        let user = key_principal(&[KeyScope::Inference]);
        let limit = output_limit(&user, &free, Some(9000), None);
        assert_eq!(limit.max_tokens, Some(2048));
        let limit = output_limit(&user, &free, None, None);
        assert_eq!((limit.max_tokens, limit.reserve_tokens), (None, 2048));

        let mut capped = policy();
        capped.max_output_tokens = Some(100);
        let capped = principal_with("u", capped, user.via.clone());
        assert_eq!(
            output_limit(&capped, &free, Some(500), None).max_tokens,
            Some(100)
        );
        assert_eq!(
            output_limit(&capped, &free, None, None).max_tokens,
            Some(100)
        );

        let mut priced = free.clone();
        priced.max_output_tokens = None;
        priced.pricing = ModelPricing {
            tiers: vec![PriceTier {
                output_micro_usd_per_mtok: 1,
                ..PriceTier::default()
            }],
        };
        let limit = output_limit(&user, &priced, None, None);
        assert_eq!(limit.max_tokens, Some(DEFAULT_OUTPUT_TOKENS));
        assert_eq!(limit.reserve_tokens, u64::from(DEFAULT_OUTPUT_TOKENS));
        assert_eq!(
            output_limit(&user, &priced, None, Some(64)).max_tokens,
            Some(64)
        );

        let mut budget = policy();
        budget.daily_budget_nusd = Some(1);
        let budget = principal_with("u", budget, user.via.clone());
        assert_eq!(
            output_limit(&budget, &free, None, None).max_tokens,
            Some(2048)
        );
        let mut rate = policy();
        rate.tpm_limit = Some(10_000);
        let rate = principal_with("u", rate, user.via.clone());
        let limit = output_limit(&rate, &free, None, None);
        assert_eq!((limit.max_tokens, limit.reserve_tokens), (Some(2048), 2048));
    }

    #[tokio::test]
    async fn token_rate_limits_send_the_reserved_output_cap() {
        let mut harness = Harness::chat(vec![text_reply("ok")], Vec::new());
        // A free local model without an output cap.
        Arc::get_mut(&mut harness.catalog).expect("unique").models[0].max_output_tokens = None;
        let mut rate = policy();
        rate.tpm_limit = Some(100_000);
        let principal = principal_with("u", rate, session_principal("u").via.clone());
        let response = harness
            .service()
            .chat(inference_ctx(principal, McpMode::Off), user_request("hi"))
            .await
            .expect("chat");
        events(response.stream).await;
        let sent = harness.catalog.requests()[0].0.max_tokens;
        let reserved = harness.quota.reservations()[0].max_output_tokens;
        assert_eq!(sent, Some(DEFAULT_OUTPUT_TOKENS));
        assert_eq!(sent.map(u64::from), Some(reserved));
    }

    #[tokio::test]
    async fn dense_prompts_never_settle_above_the_reservation() {
        use crate::error::{QuotaPeriod, QuotaScope};
        use crate::quota::budget::{QuotaService, testing as quota};
        use crate::quota::pricing;

        let db = crate::db::Db::in_memory_for_tests().await.expect("db");
        quota::add_user(&db, "u1").await;
        let model = quota::add_model(&db, "m", quota::ONE_USD_PER_MTOK).await;
        // One token per byte, punctuation, and a large image.
        let mut request = user_request(&"a.b,c;".repeat(200));
        request.model = "m".into();
        request.max_tokens = Some(100);
        request.messages[0].content.push(ContentPart::Image {
            source: crate::llm::ImageSource::Base64 {
                media_type: "image/png".into(),
                data: "iVBORw0KGgo=".into(),
            },
            detail: Some("high".into()),
        });
        let bound = estimate::upper_bound_input_tokens(&request);
        let reserved = pricing::reservation_nusd(bound, 100, &model.pricing);
        let estimated = estimate::estimate_chat_request_tokens(&request);
        assert!(pricing::reservation_nusd(estimated, 100, &model.pricing) < reserved - 1);
        // The upstream bills the worst case: every prompt byte, the largest
        // image allowance and the whole output cap.
        let worst = StreamFrame::events(vec![
            ChatEvent::Usage(Usage {
                input_tokens: bound - 2,
                cache_read_input_tokens: 1,
                cache_creation_input_tokens: 1,
                output_tokens: 100,
                ..Usage::default()
            }),
            ChatEvent::Finish {
                reason: FinishReason::Stop,
            },
        ]);
        let catalog = Arc::new(ScriptedCatalog::new(vec![model.clone()], vec![vec![worst]]));
        let clock = Arc::new(crate::clock::FixedClock::new(quota::T0));
        let config = crate::config::QuotaConfig::default();
        let quota_service = Arc::new(QuotaService::new(db.clone(), clock.clone(), &config));
        let service = InferenceService::new(
            Arc::new(Config::default()),
            clock,
            catalog.clone(),
            quota_service.clone(),
            Arc::new(RecordingTools::default()),
        );

        // A budget one nano-USD short of the bound refuses before dispatch.
        let short = quota::principal("u1", None, Some(reserved - 1));
        let err = service
            .chat(inference_ctx(short, McpMode::Off), request.clone())
            .await
            .expect_err("over budget");
        assert!(matches!(err, AppError::QuotaExceeded { .. }), "{err:?}");
        assert!(catalog.requests().is_empty());

        let exact = quota::principal("u1", None, Some(reserved));
        let response = service
            .chat(inference_ctx(exact, McpMode::Off), request)
            .await
            .expect("the bound fits the budget");
        events(response.stream).await;
        let (booked, cost): (i64, i64) = sqlx::query_as(
            "SELECT reserved_nusd, cost_nusd FROM usage_events WHERE status = 'completed'",
        )
        .fetch_one(&db.read)
        .await
        .expect("event");
        assert_eq!(booked, reserved);
        assert!(cost <= booked, "{cost} > {booked}");
        let day = quota::window(&db, QuotaScope::User, "u1", QuotaPeriod::Day, quota::T0)
            .await
            .expect("day");
        assert!(
            day.spent_nusd <= reserved,
            "{} > {reserved}",
            day.spent_nusd
        );
        assert_eq!(day.reserved_nusd, 0);
    }

    #[test]
    fn passthrough_bodies_get_the_enforced_limit() {
        let mut origin = Some(OriginBody {
            dialect: Dialect::OpenAi,
            body: json!({"model": "m", "max_completion_tokens": 9000}),
        });
        bound_origin(&mut origin, Some(100));
        let body = &origin.as_ref().expect("kept").body;
        assert_eq!(body["max_completion_tokens"], 100);
        assert!(body.get("max_tokens").is_none());

        let mut origin = Some(OriginBody {
            dialect: Dialect::OpenAi,
            body: json!({"model": "m"}),
        });
        bound_origin(&mut origin, Some(100));
        assert!(origin.is_none());

        let mut origin = Some(OriginBody {
            dialect: Dialect::Ollama,
            body: json!({"options": {"num_predict": 7}}),
        });
        bound_origin(&mut origin, Some(5));
        assert_eq!(origin.expect("kept").body["options"]["num_predict"], 5);

        let mut origin = Some(OriginBody {
            dialect: Dialect::OpenAi,
            body: json!({"model": "m"}),
        });
        bound_origin(&mut origin, None);
        assert!(origin.is_some());
    }

    #[tokio::test]
    async fn missing_upstream_usage_is_estimated() {
        let reply = vec![
            StreamFrame::event(ChatEvent::TextDelta {
                text: "abcdefgh".into(),
            }),
            StreamFrame::event(ChatEvent::Finish {
                reason: FinishReason::Stop,
            }),
        ];
        let harness = Harness::chat(vec![reply], Vec::new());
        let response = harness
            .service()
            .chat(
                inference_ctx(key_principal(&[KeyScope::Inference]), McpMode::Off),
                user_request("hello"),
            )
            .await
            .expect("chat");
        events(response.stream).await;
        let settled = harness.quota.settled();
        assert!(settled[0].usage_estimated);
        assert_eq!(settled[0].usage.output_tokens, 2);
        assert_eq!(
            settled[0].usage.input_tokens,
            harness.quota.reservations()[0].estimated_input_tokens
        );
    }

    async fn reserve_guard(harness: &Harness, ctx: &InferenceContext) -> Box<dyn UsageGuard> {
        let request = ReservationRequest {
            principal: ctx.principal.clone(),
            request_id: ctx.request_id.clone(),
            endpoint: ctx.endpoint,
            model: testkit::model("test-model", ModelKind::Chat),
            estimated_input_tokens: 1,
            max_output_tokens: 1,
            client_ip: None,
        };
        harness.quota.reserve(request).await.expect("reserve")
    }

    #[tokio::test]
    async fn stream_errors_settle_failed_and_drops_do_not_complete() {
        let harness = Harness::chat(Vec::new(), Vec::new());
        let ctx = inference_ctx(key_principal(&[KeyScope::Inference]), McpMode::Off);
        let upstream: ChatStream = Box::pin(stream::iter(vec![
            Ok(StreamFrame::event(ChatEvent::TextDelta {
                text: "x".into(),
            })),
            Err(ProviderError::Timeout("idle".into())),
        ]));
        let meter = Meter::new(reserve_guard(&harness, &ctx).await, None, 1, Instant::now());
        let clock: Arc<dyn Clock> = harness.clock.clone();
        let items: Vec<_> = metered_stream(upstream, meter, AdmissionPermit::none(), clock.clone())
            .collect()
            .await;
        assert!(items[1].is_err());
        let settled = harness.quota.settled();
        assert_eq!(settled[0].status, UsageStatus::Failed);
        assert_eq!(settled[0].error_code.as_deref(), Some("upstream_timeout"));

        let upstream: ChatStream = Box::pin(stream::iter(text_reply("x").into_iter().map(Ok)));
        let meter = Meter::new(reserve_guard(&harness, &ctx).await, None, 1, Instant::now());
        let mut stream = metered_stream(upstream, meter, AdmissionPermit::none(), clock);
        assert!(stream.next().await.is_some());
        drop(stream);
        assert_eq!(harness.quota.settled().len(), 1);
    }

    #[tokio::test]
    async fn dropped_streams_charge_the_delivered_output() {
        use crate::error::{QuotaPeriod, QuotaScope};
        use crate::quota::budget::{QuotaService, testing as quota};

        let db = crate::db::Db::in_memory_for_tests().await.expect("db");
        quota::add_user(&db, "u1").await;
        let model = quota::add_model(&db, "m", quota::ONE_USD_PER_MTOK).await;
        let clock = Arc::new(crate::clock::FixedClock::new(quota::T0));
        let config = crate::config::QuotaConfig::default();
        let service = QuotaService::new(db.clone(), clock.clone(), &config);
        let principal = quota::principal("u1", None, Some(100_000_000));
        let guard = service
            .reserve(quota::request(&principal, &model, 1_000, 4_000))
            .await
            .expect("reserve");
        let id = guard.usage_event_id().to_string();
        // Anthropic-style streams report one output token up front.
        let started = Usage {
            input_tokens: 900,
            output_tokens: 1,
            ..Usage::default()
        };
        let frames = vec![
            Ok(StreamFrame::event(ChatEvent::Usage(started))),
            Ok(StreamFrame::event(ChatEvent::TextDelta {
                text: "x".repeat(400),
            })),
            Ok(StreamFrame::event(ChatEvent::TextDelta {
                text: "y".repeat(400),
            })),
        ];
        let upstream: ChatStream = Box::pin(stream::iter(frames).chain(stream::pending()));
        let meter = Meter::new(guard, Some(target(&model)), 1_000, Instant::now());
        let mut stream = metered_stream(upstream, meter, AdmissionPermit::none(), clock);
        for _ in 0..3 {
            assert!(stream.next().await.is_some());
        }
        drop(stream);
        service.wait_settlements().await;

        // The reported token plus 200 for 800 later bytes; the input is reported.
        let (status, cost, input, estimated) = quota::event_status(&db, &id).await;
        assert_eq!(
            (status.as_str(), input, estimated),
            ("cancelled", 900, true)
        );
        let output: (i64, Option<String>) =
            sqlx::query_as("SELECT output_tokens, upstream_model FROM usage_events WHERE id = ?")
                .bind(&id)
                .fetch_one(&db.read)
                .await
                .expect("event");
        assert_eq!(output, (201, Some("upstream-m".to_owned())));
        assert_eq!(cost, 1_101_000);
        let day = quota::window(&db, QuotaScope::User, "u1", QuotaPeriod::Day, quota::T0)
            .await
            .expect("day");
        assert_eq!((day.spent_nusd, day.reserved_nusd), (1_101_000, 0));
    }

    /// Keeps the last progress a meter recorded.
    struct ProgressGuard {
        id: crate::ids::UsageEventId,
        last: Arc<std::sync::Mutex<Option<(Usage, bool)>>>,
    }

    #[async_trait]
    impl UsageGuard for ProgressGuard {
        fn usage_event_id(&self) -> &crate::ids::UsageEventId {
            &self.id
        }

        fn reserved_nusd(&self) -> i64 {
            0
        }

        fn record_progress(&self, usage: Usage, estimated: bool, _: Option<RouteTarget>) {
            *self.last.lock().expect("lock") = Some((usage, estimated));
        }

        async fn settle(
            self: Box<Self>,
            _: UsageOutcome,
        ) -> Result<crate::state::SettledUsage, AppError> {
            Err(AppError::internal("not settled in this test"))
        }
    }

    #[test]
    fn cancel_progress_bills_redacted_reasoning_and_keeps_reported_usage() {
        let last = Arc::new(std::sync::Mutex::new(None));
        let guard = ProgressGuard {
            id: crate::ids::UsageEventId::new_v7(),
            last: last.clone(),
        };
        let mut meter = Meter::new(Box::new(guard), None, 7, Instant::now());
        let progress = || last.lock().expect("lock").expect("progress");
        let observe =
            |meter: &mut Meter, event: ChatEvent| meter.observe(&StreamFrame::event(event));

        observe(
            &mut meter,
            ChatEvent::RedactedReasoning {
                data: "z".repeat(400),
            },
        );
        let (usage, estimated) = progress();
        assert_eq!(
            (usage.input_tokens, usage.output_tokens, estimated),
            (7, 100, true)
        );

        observe(
            &mut meter,
            ChatEvent::TextDelta {
                text: "x".repeat(800),
            },
        );
        // The final report counts fewer tokens than the bytes suggest; it wins.
        let reported = Usage {
            input_tokens: 900,
            output_tokens: 50,
            ..Usage::default()
        };
        observe(&mut meter, ChatEvent::Usage(reported));
        assert_eq!(progress(), (reported, false));

        // Output after a report adds to the reported count.
        observe(
            &mut meter,
            ChatEvent::TextDelta {
                text: "y".repeat(40),
            },
        );
        let (usage, estimated) = progress();
        assert_eq!((usage.output_tokens, estimated), (60, true));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn tpm_limit_rejects_parallel_requests_before_upstream_calls() {
        use crate::quota::budget::{QuotaService, testing as quota};

        let db = crate::db::Db::in_memory_for_tests().await.expect("db");
        quota::add_user(&db, "u1").await;
        quota::add_key(&db, "k1", "u1", None).await;
        // Each request reserves its prompt bound plus the model's 2048 output tokens.
        let per_request = estimate::upper_bound_input_tokens(&user_request("hello")) + 2048;
        sqlx::query("UPDATE api_keys SET tpm_limit = ? WHERE id = 'k1'")
            .bind(i64::try_from(3 * per_request).expect("limit"))
            .execute(&db.write)
            .await
            .expect("tpm limit");
        let harness = Harness::chat(vec![text_reply("ok")], Vec::new());
        let clock: Arc<dyn Clock> = harness.clock.clone();
        let config = crate::config::QuotaConfig::default();
        let quota_service = Arc::new(QuotaService::new(db.clone(), clock.clone(), &config));
        let service = Arc::new(InferenceService::new(
            harness.config.clone(),
            clock,
            harness.catalog.clone(),
            quota_service.clone(),
            harness.tools.clone(),
        ));
        let principal = quota::principal("u1", Some("k1"), None);

        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..10 {
            let (service, ctx) = (
                service.clone(),
                inference_ctx(principal.clone(), McpMode::Off),
            );
            tasks.spawn(async move { service.chat(ctx, user_request("hello")).await });
        }
        // Open streams keep their reservations in flight.
        let mut open = Vec::new();
        let mut limited = 0;
        while let Some(result) = tasks.join_next().await {
            match result.expect("join") {
                Ok(stream) => open.push(stream),
                Err(AppError::RateLimited { .. }) => limited += 1,
                Err(other) => panic!("unexpected error: {other:?}"),
            }
        }
        assert_eq!((open.len(), limited), (3, 7));
        assert_eq!(
            harness.catalog.requests().len(),
            3,
            "no upstream call for rejected requests"
        );

        drop(open);
        quota_service.wait_settlements().await;
        let ctx = inference_ctx(principal, McpMode::Off);
        let response = service
            .chat(ctx, user_request("hello"))
            .await
            .expect("tokens released after settlement");
        events(response.stream).await;
    }

    #[tokio::test]
    async fn complete_embed_and_count_tokens() {
        let mut harness = Harness::chat(vec![text_reply("done")], Vec::new());
        Arc::get_mut(&mut harness.catalog)
            .expect("unique")
            .token_count = Some(42);
        let service = harness.service();
        let principal = key_principal(&[KeyScope::Inference]);
        let request = CompleteRequest {
            model: "test-model".into(),
            prompt: "once upon".into(),
            ..CompleteRequest::default()
        };
        let response = service
            .complete(inference_ctx(principal.clone(), McpMode::Off), request)
            .await
            .expect("chat model serves completions");
        assert_eq!(events(response.stream).await.len(), 4);

        let embedded = service
            .embed(
                inference_ctx(principal.clone(), McpMode::Off),
                EmbedRequest {
                    model: "embed-model".into(),
                    input: vec![EmbedInput::Text("a".into()), EmbedInput::Text("b".into())],
                    ..EmbedRequest::default()
                },
            )
            .await
            .expect("embed");
        assert_eq!(embedded.data.len(), 2);
        let settled = harness.quota.settled();
        assert_eq!(settled.len(), 2);
        assert_eq!(settled[1].usage.input_tokens, 3);
        assert!(!settled[1].usage_estimated);

        let count = service
            .count_tokens(
                inference_ctx(principal.clone(), McpMode::Off),
                user_request("hello"),
            )
            .await
            .expect("count");
        assert_eq!(
            count,
            TokenCount {
                input_tokens: 42,
                estimated: false
            }
        );
        let missing = service
            .embed(
                inference_ctx(principal, McpMode::Off),
                EmbedRequest {
                    model: "test-model".into(),
                    ..EmbedRequest::default()
                },
            )
            .await
            .expect_err("chat model is not an embedding model");
        assert_eq!(missing.status_code(), 404);
    }

    #[tokio::test]
    async fn live_output_is_never_counted_twice() {
        let text = |bytes: usize| {
            StreamFrame::event(ChatEvent::TextDelta {
                text: "x".repeat(bytes),
            })
        };
        let usage = |output_tokens| {
            StreamFrame::event(ChatEvent::Usage(Usage {
                input_tokens: 10,
                output_tokens,
                ..Usage::default()
            }))
        };
        // Usage only at the end (Ollama, OpenAI) above and below the estimate,
        // and cumulative usage along the way (Anthropic).
        let cases = [
            (vec![text(40), text(40), usage(25)], vec![10, 10, 5], 25),
            (vec![text(40), text(40), usage(12)], vec![10, 10], 12),
            (vec![usage(1), text(8), usage(30)], vec![1, 2, 27], 30),
        ];
        for (reply, live, output) in cases {
            let harness = Harness::chat(vec![reply], Vec::new());
            let response = harness
                .service()
                .chat(
                    inference_ctx(session_principal("u"), McpMode::Off),
                    user_request("hi"),
                )
                .await
                .expect("chat");
            events(response.stream).await;
            assert_eq!(*harness.catalog.live.lock().expect("lock"), live);
            assert_eq!(*harness.catalog.samples.lock().expect("lock"), [output]);
            assert_eq!(harness.quota.settled()[0].usage.output_tokens, output);
        }
    }

    #[tokio::test]
    async fn concurrent_streams_add_up_on_one_backend() {
        use crate::net::NetworkScope;
        use crate::router::catalog::testing::Harness as RouterHarness;

        let h = RouterHarness::new().await;
        let gpu = h.backend("gpu", NetworkScope::Loopback).await;
        let record = h.model("test-model", ModelKind::Chat).await;
        h.route(&record, &gpu).await;
        h.reload().await;
        // 64 bytes of text (16 estimated tokens), then the reported usage.
        *h.builder.behavior("gpu").reply.lock().expect("lock") = vec![
            StreamFrame::event(ChatEvent::TextDelta {
                text: "x".repeat(64),
            }),
            StreamFrame::event(ChatEvent::Usage(Usage {
                input_tokens: 5,
                output_tokens: 16,
                ..Usage::default()
            })),
        ];
        let clock: Arc<dyn Clock> = h.clock.clone();
        let service = InferenceService::new(
            Arc::new(Config::default()),
            clock,
            h.router.clone(),
            Arc::new(CountingQuota::default()),
            Arc::new(RecordingTools::default()),
        );
        let chat = || {
            service.chat(
                inference_ctx(session_principal("u"), McpMode::Off),
                user_request("hi"),
            )
        };

        let single = chat().await.expect("chat");
        assert_eq!(h.router.throughput(&gpu.id).in_flight, 1);
        events(single.stream).await;
        let alone = h.router.throughput(&gpu.id);
        assert_eq!((alone.in_flight, alone.live_tokens_per_sec), (0, 16.0));

        h.clock.advance(10);
        let mut streams = Vec::new();
        for _ in 0..3 {
            streams.push(chat().await.expect("chat").stream);
        }
        assert_eq!(h.router.throughput(&gpu.id).in_flight, 3);
        futures::future::join_all(streams.into_iter().map(events)).await;
        let busy = h.router.throughput(&gpu.id);
        assert_eq!(busy.in_flight, 0);
        assert_eq!(busy.live_tokens_per_sec, 3.0 * alone.live_tokens_per_sec);
    }
}
