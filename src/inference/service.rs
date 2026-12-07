//! The unified inference pipeline behind `/v1/*`, `/v1/messages` and Lite
//! Chat: model resolution, output limits, admission, budget reservation,
//! routing, the server-side MCP tool loop and usage settlement.

use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use futures::StreamExt;
use serde_json::json;

use super::toolloop::{self, AutoLoop, LoopServices};
use crate::auth::principal::Principal;
use crate::clock::Clock;
use crate::config::Config;
use crate::error::AppError;
use crate::llm::{
    ChatEvent, ChatRequest, ChatStream, CompleteRequest, ContentPart, Dialect, EmbedInput,
    EmbedRequest, EmbedResponse, ModelKind, OriginBody, ProviderError, StreamFrame, Usage,
};
use crate::state::{
    AdmissionPermit, CallContext, CatalogModel, Inference, InferenceContext, InferenceStream,
    McpMode, ModelCatalog, QuotaGate, ReservationRequest, RouteTarget, RoutedStream, TokenCount,
    ToolHub, UsageGuard, UsageOutcome, UsageStatus,
};

/// Output tokens reserved (and enforced when a budget applies) when neither
/// the client, the policy nor the model sets a limit.
pub const DEFAULT_OUTPUT_TOKENS: u32 = 4096;

/// Rough tokens per image, used only for reservation estimates.
const IMAGE_TOKENS: u64 = 1000;
/// Per-message framing overhead in tokens.
const MESSAGE_TOKENS: u64 = 4;
/// Per-tool-definition overhead in tokens.
const TOOL_TOKENS: u64 = 10;

/// About four bytes per token. Bytes overestimate non-ASCII text slightly,
/// which keeps reservations on the safe side.
pub fn estimate_text_tokens(bytes: usize) -> u64 {
    u64::try_from(bytes.div_ceil(4)).unwrap_or(u64::MAX)
}

/// Fast local estimate of a chat request's prompt tokens.
pub fn estimate_input_tokens(request: &ChatRequest) -> u64 {
    let mut bytes = 0usize;
    let mut extra = 3u64;
    for message in &request.messages {
        extra = extra.saturating_add(MESSAGE_TOKENS);
        for part in &message.content {
            match part {
                ContentPart::Text { text, .. } | ContentPart::Thinking { text, .. } => {
                    bytes += text.len();
                }
                ContentPart::RedactedThinking { data } => bytes += data.len() / 4,
                ContentPart::Image { .. } => extra = extra.saturating_add(IMAGE_TOKENS),
            }
        }
        for call in &message.tool_calls {
            bytes += call.name.len() + call.arguments.len();
        }
    }
    for tool in &request.tools {
        extra = extra.saturating_add(TOOL_TOKENS);
        bytes += tool.name.len() + tool.description.as_ref().map_or(0, String::len);
        bytes += tool.parameters.to_string().len();
    }
    estimate_text_tokens(bytes).saturating_add(extra)
}

fn estimate_prompt_tokens(request: &CompleteRequest) -> u64 {
    let suffix = request.suffix.as_ref().map_or(0, String::len);
    estimate_text_tokens(request.prompt.len() + suffix).saturating_add(MESSAGE_TOKENS)
}

fn estimate_embed_tokens(request: &EmbedRequest) -> u64 {
    request
        .input
        .iter()
        .map(|input| match input {
            EmbedInput::Text(text) => estimate_text_tokens(text.len()),
            EmbedInput::Tokens(tokens) => u64::try_from(tokens.len()).unwrap_or(u64::MAX),
        })
        .fold(0u64, u64::saturating_add)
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
        }
    }

    pub(crate) fn started(&self) -> Instant {
        self.started
    }

    pub(crate) fn observe(&mut self, frame: &StreamFrame) {
        for event in &frame.events {
            match event {
                ChatEvent::Usage(usage) => self.usage.merge_cumulative(usage),
                ChatEvent::TextDelta { text } | ChatEvent::ReasoningDelta { text } => {
                    self.output_bytes += text.len();
                }
                ChatEvent::ToolCallStart { name, .. } => self.output_bytes += name.len(),
                ChatEvent::ToolCallDelta { arguments, .. } => self.output_bytes += arguments.len(),
                _ => {}
            }
        }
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

/// Clamps the requested limit to the policy and model caps. When a budget
/// or price applies, an unset limit is filled so the worst case is bounded.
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
        || policy.monthly_budget_nusd.is_some();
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
        let estimated = estimate_input_tokens(&request);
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
        let meter = Meter::new(guard, Some(routed.target.clone()), estimated, started);
        Ok(InferenceStream {
            stream: metered_stream(routed.stream, meter, permit, self.clock.clone()),
            model: model.name,
            target: routed.target,
            passthrough: routed.passthrough,
        })
    }
}

#[async_trait]
impl Inference for InferenceService {
    async fn chat(
        &self,
        ctx: InferenceContext,
        mut request: ChatRequest,
    ) -> Result<InferenceStream, AppError> {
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
        let estimated = estimate_input_tokens(&request);
        let reserved = self
            .admit_and_reserve(&ctx, &model, estimated, limit)
            .await?;
        let started = Instant::now();
        let opened = self
            .catalog
            .open_chat(&model, request, &Self::call_context(&ctx, true))
            .await;
        self.finish_open(model, estimated, reserved, started, opened)
            .await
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
        let estimated = estimate_prompt_tokens(&request);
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
        let estimated = estimate_embed_tokens(&request);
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
