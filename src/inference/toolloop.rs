//! Bounded server-side MCP tool execution.
//!
//! The building blocks (tool execution, loop guard, limits) are shared with
//! Lite Chat, which adds approval pauses; [`run_auto_tool_loop`] drives the
//! unattended loop behind `X-Kigi-MCP: auto`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use futures::future::BoxFuture;
use futures::{FutureExt, StreamExt};
use serde_json::Value;

use super::aggregate::{AggregatedChat, Aggregator};
use super::service::{
    Meter, estimate_input_tokens, provider_error, settle_open_failure, settle_status,
};
use crate::auth::principal::Principal;
use crate::clock::Clock;
use crate::config::InferenceConfig;
use crate::error::AppError;
use crate::ids::RequestId;
use crate::llm::{
    ChatEvent, ChatRequest, ChatStream, FinishReason, Message, StreamFrame, ToolCall, ToolChoice,
    Usage,
};
use crate::state::{
    AdmissionPermit, CallContext, CatalogModel, InferenceContext, ModelCatalog, QuotaGate,
    ReservationRequest, RouteTarget, ToolDescriptor, ToolHub, ToolInvocation, UsageGuard,
    UsageStatus,
};

/// Hard upper bound for `inference.max_tool_iterations`.
pub const MAX_TOOL_ITERATIONS: u32 = 25;
/// Tool calls executed from one model turn; the rest get error results.
pub const MAX_CALLS_PER_TURN: usize = 16;
/// Tool calls running at the same time.
pub const MAX_CONCURRENT_CALLS: usize = 4;
/// The loop stops when one `(name, arguments)` pair is requested this often.
pub const LOOP_GUARD_REPEATS: u32 = 3;

/// Model calls allowed in one loop (at least 1, at most 25).
pub fn max_iterations(config: &InferenceConfig) -> u32 {
    config.max_tool_iterations.clamp(1, MAX_TOOL_ITERATIONS)
}

/// The outcome of one tool call, ready to send back to the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolResult {
    pub call_id: String,
    pub name: String,
    pub content: String,
    pub is_error: bool,
}

impl ToolResult {
    pub fn error(call: &ToolCall, message: impl Into<String>) -> Self {
        Self {
            call_id: call.id.clone(),
            name: call.name.clone(),
            content: message.into(),
            is_error: true,
        }
    }

    pub fn to_message(&self) -> Message {
        Message::tool_result(self.call_id.clone(), self.content.clone(), self.is_error)
    }
}

/// Tool calls are worth running: the model finished its turn normally.
/// Truncated (`Length`) or filtered turns never run tools.
pub fn runnable_tool_calls(chat: &AggregatedChat) -> bool {
    !chat.tool_calls.is_empty()
        && matches!(
            chat.finish_reason,
            FinishReason::ToolCalls | FinishReason::Stop
        )
}

fn sorted_value(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(String, Value)> = map.into_iter().collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            Value::Object(
                entries
                    .into_iter()
                    .map(|(key, value)| (key, sorted_value(value)))
                    .collect(),
            )
        }
        Value::Array(items) => Value::Array(items.into_iter().map(sorted_value).collect()),
        other => other,
    }
}

/// Arguments with sorted keys and no whitespace, so equal calls compare equal.
fn canonical_arguments(arguments: &str) -> String {
    serde_json::from_str::<Value>(arguments)
        .map(|value| sorted_value(value).to_string())
        .unwrap_or_else(|_| arguments.trim().to_owned())
}

/// Detects a model repeating the same tool call.
#[derive(Debug, Default)]
pub struct LoopGuard {
    seen: HashMap<(String, String), u32>,
}

impl LoopGuard {
    /// Records one batch of calls. True when any call reached the limit.
    pub fn record(&mut self, calls: &[ToolCall]) -> bool {
        let mut tripped = false;
        for call in calls {
            let key = (call.name.clone(), canonical_arguments(&call.arguments));
            let count = self.seen.entry(key).or_default();
            *count += 1;
            tripped |= *count >= LOOP_GUARD_REPEATS;
        }
        tripped
    }
}

fn parse_arguments(arguments: &str) -> Result<Value, String> {
    if arguments.trim().is_empty() {
        return Ok(Value::Object(serde_json::Map::new()));
    }
    match serde_json::from_str::<Value>(arguments) {
        Ok(value @ Value::Object(_)) => Ok(value),
        Ok(_) => Err("tool arguments must be a JSON object".to_owned()),
        Err(err) => Err(format!("tool arguments are not valid JSON: {err}")),
    }
}

async fn execute_one(
    hub: &dyn ToolHub,
    principal: &Principal,
    request_id: &RequestId,
    call: &ToolCall,
    known: &HashMap<String, ToolDescriptor>,
) -> ToolResult {
    if !known.contains_key(&call.name) {
        return ToolResult::error(call, format!("tool {} is not available", call.name));
    }
    let arguments = match parse_arguments(&call.arguments) {
        Ok(arguments) => arguments,
        Err(message) => return ToolResult::error(call, message),
    };
    let invocation = ToolInvocation {
        qualified_name: call.name.clone(),
        arguments,
        request_id: request_id.clone(),
        call_id: Some(call.id.clone()),
    };
    match hub.call_tool(principal, invocation).await {
        Ok(output) => ToolResult {
            call_id: call.id.clone(),
            name: call.name.clone(),
            content: output.to_text(),
            is_error: output.is_error,
        },
        Err(err) => ToolResult::error(call, format!("tool call failed: {}", err.public_message())),
    }
}

/// Runs tool calls with bounded concurrency, results in call order. Errors
/// become error results; calls beyond the per-turn limit are not run.
pub async fn execute_tool_calls(
    hub: &dyn ToolHub,
    principal: &Principal,
    request_id: &RequestId,
    calls: &[ToolCall],
    known: &HashMap<String, ToolDescriptor>,
) -> Vec<ToolResult> {
    // Boxed up front: a lazily mapped stream trips higher-ranked `Send` checks.
    let pending: Vec<BoxFuture<'_, ToolResult>> = calls
        .iter()
        .enumerate()
        .map(|(index, call)| {
            async move {
                if index >= MAX_CALLS_PER_TURN {
                    ToolResult::error(
                        call,
                        format!("not run: more than {MAX_CALLS_PER_TURN} tool calls in one turn"),
                    )
                } else {
                    execute_one(hub, principal, request_id, call, known).await
                }
            }
            .boxed()
        })
        .collect();
    futures::stream::iter(pending)
        .buffered(MAX_CONCURRENT_CALLS)
        .collect()
        .await
}

/// Lists the principal's tools by qualified name.
pub async fn permitted_tools(
    hub: &dyn ToolHub,
    principal: &Principal,
) -> Result<HashMap<String, ToolDescriptor>, AppError> {
    Ok(hub
        .list_tools(principal)
        .await?
        .into_iter()
        .map(|tool| (tool.qualified_name.clone(), tool))
        .collect())
}

/// Tool definitions for a model request, sorted by name.
pub fn tool_definitions(
    tools: &HashMap<String, ToolDescriptor>,
) -> Vec<crate::llm::ToolDefinition> {
    let mut definitions: Vec<_> = tools.values().map(ToolDescriptor::to_definition).collect();
    definitions.sort_by(|a, b| a.name.cmp(&b.name));
    definitions
}

/// Injects the permitted `auto_run` tools and disables passthrough.
pub async fn prepare_auto_tools(
    hub: &dyn ToolHub,
    principal: &Principal,
    request: &mut ChatRequest,
) -> Result<HashMap<String, ToolDescriptor>, AppError> {
    let mut tools = permitted_tools(hub, principal).await?;
    tools.retain(|_, tool| tool.auto_run);
    request.tools = tool_definitions(&tools);
    request.origin = None;
    Ok(tools)
}

/// Services the loop calls between iterations.
#[derive(Clone)]
pub struct LoopServices {
    pub catalog: Arc<dyn ModelCatalog>,
    pub quota: Arc<dyn QuotaGate>,
    pub tools: Arc<dyn ToolHub>,
    pub clock: Arc<dyn Clock>,
}

/// One unattended tool loop, ready to run.
pub struct AutoLoop {
    pub services: LoopServices,
    pub ctx: InferenceContext,
    pub model: CatalogModel,
    /// The request with the auto-run tools already injected.
    pub request: ChatRequest,
    /// The injected tools by qualified name.
    pub tools: HashMap<String, ToolDescriptor>,
    pub max_iterations: u32,
    pub reserve_output_tokens: u64,
}

/// Runs the model, executes its `auto_run` tool calls and feeds the results
/// back until it answers, the iteration limit or the loop guard stops it.
///
/// The first call opens eagerly so its errors return here; later calls each
/// get their own reservation. The client sees text and reasoning from every
/// iteration, one `Start`, and a final `Usage` (summed) and `Finish`.
pub async fn run_auto_tool_loop(
    plan: AutoLoop,
    permit: AdmissionPermit,
    first_guard: Box<dyn UsageGuard>,
    first_estimate: u64,
) -> Result<(ChatStream, RouteTarget), AppError> {
    let AutoLoop {
        services,
        ctx,
        model,
        mut request,
        tools,
        max_iterations,
        reserve_output_tokens,
    } = plan;
    let call = CallContext {
        request_id: ctx.request_id.clone(),
        client_dialect: ctx.client_dialect,
        allow_passthrough: false,
    };
    if max_iterations <= 1 {
        request.tool_choice = Some(ToolChoice::None);
    }
    let started = Instant::now();
    let routed = match services
        .catalog
        .open_chat(&model, request.clone(), &call)
        .await
    {
        Ok(routed) => routed,
        Err(err) => {
            settle_open_failure(first_guard, &err, started).await;
            return Err(err);
        }
    };
    let target = routed.target.clone();
    let stream = async_stream::stream! {
        let _permit = permit;
        let mut upstream = routed.stream;
        let mut meter = Meter::new(first_guard, Some(routed.target), first_estimate, started);
        let mut total = Usage::default();
        let mut guard = LoopGuard::default();
        let mut sent_start = false;
        let mut sent_text = false;
        let mut iteration = 1u32;
        loop {
            let mut aggregator = Aggregator::started_at(&model.name, meter.started());
            let mut iteration_text = false;
            let mut failure = None;
            while let Some(item) = upstream.next().await {
                let frame = match item {
                    Ok(frame) => frame,
                    Err(err) => {
                        failure = Some(err);
                        break;
                    }
                };
                meter.observe(&frame);
                let mut out = Vec::new();
                for event in frame.events {
                    aggregator.push(&event);
                    match event {
                        ChatEvent::Start { id, model, created } if !sent_start => {
                            sent_start = true;
                            let created = created.or_else(|| Some(services.clock.now_unix()));
                            out.push(ChatEvent::Start { id, model, created });
                        }
                        ChatEvent::TextDelta { text } => {
                            if sent_text && !iteration_text {
                                out.push(ChatEvent::TextDelta { text: "\n\n".to_owned() });
                            }
                            iteration_text = true;
                            out.push(ChatEvent::TextDelta { text });
                        }
                        event @ (ChatEvent::ReasoningDelta { .. }
                        | ChatEvent::ReasoningSignature { .. }
                        | ChatEvent::RedactedReasoning { .. }) => out.push(event),
                        _ => {}
                    }
                }
                if !out.is_empty() {
                    yield Ok(StreamFrame::events(out));
                }
            }
            if let Some(err) = failure {
                meter.settle(settle_status(&err), Some(err.code().to_owned())).await;
                yield Err(err);
                return;
            }
            total.add(&meter.settle(UsageStatus::Completed, None).await);
            sent_text |= iteration_text;
            let chat = aggregator.finish();
            let runnable = runnable_tool_calls(&chat);
            if !runnable || iteration >= max_iterations || guard.record(&chat.tool_calls) {
                if runnable {
                    tracing::warn!(iteration, "server-side tool loop stopped by its limits");
                }
                let reason = if runnable { FinishReason::Stop } else { chat.finish_reason };
                yield Ok(StreamFrame::events(vec![
                    ChatEvent::Usage(total),
                    ChatEvent::Finish { reason },
                ]));
                return;
            }
            let results = execute_tool_calls(
                services.tools.as_ref(),
                &ctx.principal,
                &ctx.request_id,
                &chat.tool_calls,
                &tools,
            )
            .await;
            request.messages.push(chat.to_message());
            request.messages.extend(results.iter().map(ToolResult::to_message));
            iteration += 1;
            if iteration >= max_iterations {
                request.tool_choice = Some(ToolChoice::None);
            }
            let estimate = estimate_input_tokens(&request);
            let reserved = services
                .quota
                .reserve(ReservationRequest {
                    principal: ctx.principal.clone(),
                    request_id: ctx.request_id.clone(),
                    endpoint: ctx.endpoint,
                    model: model.clone(),
                    estimated_input_tokens: estimate,
                    max_output_tokens: reserve_output_tokens,
                    client_ip: ctx.client_ip,
                })
                .await;
            let next_guard = match reserved {
                Ok(next_guard) => next_guard,
                Err(err) => {
                    yield Err(provider_error(err));
                    return;
                }
            };
            let started = Instant::now();
            match services.catalog.open_chat(&model, request.clone(), &call).await {
                Ok(routed) => {
                    meter = Meter::new(next_guard, Some(routed.target), estimate, started);
                    upstream = routed.stream;
                }
                Err(err) => {
                    settle_open_failure(next_guard, &err, started).await;
                    yield Err(provider_error(err));
                    return;
                }
            }
        }
    };
    Ok((Box::pin(stream), target))
}
