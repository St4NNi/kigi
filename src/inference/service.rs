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
