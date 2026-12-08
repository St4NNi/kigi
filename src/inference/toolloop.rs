//! Bounded server-side MCP tool execution.
//!
//! The building blocks (tool execution, loop guard, limits) are shared with
//! Lite Chat, which adds approval pauses; [`run_auto_tool_loop`] drives the
//! unattended loop behind `X-Kigi-MCP: auto`.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Instant;

use futures::future::BoxFuture;
use futures::{FutureExt, StreamExt};
use serde_json::Value;

use super::aggregate::{AggregatedChat, Aggregator};
use super::service::{
    Meter, provider_error, reserved_input_tokens, settle_open_failure, settle_status,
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

/// How the tool calls of one model turn were authorized. The hub checks the
/// stored tool against it when each call runs.
#[derive(Debug, Clone, Copy)]
pub enum CallApproval<'a> {
    /// No one approved the calls: each tool must still be `auto_run` with
    /// the definition the model was shown.
    AutoRun,
    /// The user approved the calls: each runs only the definition pinned
    /// for its call ID when the approval was requested.
    UserApproved(&'a BTreeMap<String, String>),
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
    approval: CallApproval<'_>,
) -> ToolResult {
    let Some(descriptor) = known.get(&call.name) else {
        return ToolResult::error(call, format!("tool {} is not available", call.name));
    };
    let (expected, require_auto_run) = match approval {
        CallApproval::AutoRun => (descriptor.definition_hash.clone(), true),
        CallApproval::UserApproved(pins) => match pins.get(&call.id) {
            Some(hash) => (hash.clone(), false),
            None => {
                return ToolResult::error(call, format!("tool {} was not approved", call.name));
            }
        },
    };
    let arguments = match parse_arguments(&call.arguments) {
        Ok(arguments) => arguments,
        Err(message) => return ToolResult::error(call, message),
    };
    let invocation = ToolInvocation {
        qualified_name: call.name.clone(),
        arguments,
        request_id: request_id.clone(),
        call_id: Some(call.id.clone()),
        expected_definition_hash: Some(expected),
        require_auto_run,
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
    approval: CallApproval<'_>,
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
                    execute_one(hub, principal, request_id, call, known, approval).await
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
        let mut meter = Meter::new(first_guard, Some(routed.target), first_estimate, started)
            .with_throughput(services.catalog.clone());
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
                CallApproval::AutoRun,
            )
            .await;
            request.messages.push(chat.to_message());
            request.messages.extend(results.iter().map(ToolResult::to_message));
            iteration += 1;
            if iteration >= max_iterations {
                request.tool_choice = Some(ToolChoice::None);
            }
            let estimate = reserved_input_tokens(&ctx.principal, &request);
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
                    meter = Meter::new(next_guard, Some(routed.target), estimate, started)
                        .with_throughput(services.catalog.clone());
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

#[cfg(test)]
mod tests {
    use futures::StreamExt;

    use super::*;
    use crate::auth::principal::KeyScope;
    use crate::config::Config;
    use crate::inference::service::testkit::*;
    use crate::llm::{Role, StreamFrame};
    use crate::state::{Inference, McpMode};

    fn harness(replies: Vec<Vec<StreamFrame>>, max_iterations: u32) -> Harness {
        let mut harness = Harness::chat(
            replies,
            vec![tool("srv__search", true), tool("srv__write", false)],
        );
        let mut config = Config::default();
        config.inference.max_tool_iterations = max_iterations;
        harness.config = Arc::new(config);
        harness
    }

    async fn run(harness: &Harness) -> Vec<ChatEvent> {
        let response = harness
            .service()
            .chat(
                inference_ctx(
                    key_principal(&[KeyScope::Inference, KeyScope::Mcp]),
                    McpMode::Auto,
                ),
                user_request("what is new?"),
            )
            .await
            .expect("chat");
        assert!(!response.passthrough);
        events(response.stream).await
    }

    fn finish(events: &[ChatEvent]) -> Option<&FinishReason> {
        events.iter().rev().find_map(|event| match event {
            ChatEvent::Finish { reason } => Some(reason),
            _ => None,
        })
    }

    #[tokio::test]
    async fn runs_auto_tools_then_answers() {
        let harness = harness(
            vec![
                tool_reply(&[("c1", "srv__search", "{\"q\":\"x\"}")]),
                text_reply("done"),
            ],
            8,
        );
        let events = run(&harness).await;
        let starts = events
            .iter()
            .filter(|e| matches!(e, ChatEvent::Start { .. }))
            .count();
        assert_eq!(starts, 1);
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, ChatEvent::ToolCallStart { .. }))
        );
        assert!(events.contains(&ChatEvent::TextDelta {
            text: "done".into()
        }));
        assert!(events.contains(&ChatEvent::Usage(Usage {
            input_tokens: 30,
            output_tokens: 13,
            ..Usage::default()
        })));
        assert_eq!(finish(&events), Some(&FinishReason::Stop));

        let calls = harness.tools.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].arguments, serde_json::json!({"q": "x"}));
        assert_eq!(calls[0].call_id.as_deref(), Some("c1"));
        assert_eq!(calls[0].expected_definition_hash.as_deref(), Some("hash"));
        assert!(calls[0].require_auto_run, "unattended calls need auto_run");

        let requests = harness.catalog.requests();
        assert_eq!(requests.len(), 2);
        let names: Vec<_> = requests[0]
            .0
            .tools
            .iter()
            .map(|t| t.name.as_str())
            .collect();
        assert_eq!(names, ["srv__search"]);
        assert!(!requests[0].1.allow_passthrough && requests[0].0.origin.is_none());
        let history = &requests[1].0.messages;
        assert_eq!(history.len(), 3);
        assert_eq!(history[1].tool_calls[0].id, "c1");
        assert_eq!(history[2].role, Role::Tool);
        assert_eq!(history[2].text_content(), "result of srv__search");

        // An API key may carry a budget: every iteration reserves the strict bound.
        let reservations = harness.quota.reservations();
        assert_eq!(reservations.len(), 2);
        for (reservation, (request, _)) in reservations.iter().zip(&requests) {
            let bound = crate::quota::estimate::upper_bound_input_tokens(request);
            assert_eq!(reservation.estimated_input_tokens, bound);
        }
        let settled = harness.quota.settled();
        assert_eq!(settled.len(), 2);
        assert!(settled.iter().all(|o| o.status == UsageStatus::Completed));
    }

    #[tokio::test]
    async fn iteration_limit_stops_the_loop() {
        let harness = harness(
            vec![
                tool_reply(&[("c1", "srv__search", "{\"q\":1}")]),
                tool_reply(&[("c2", "srv__search", "{\"q\":2}")]),
                tool_reply(&[("c3", "srv__search", "{\"q\":3}")]),
            ],
            3,
        );
        let events = run(&harness).await;
        assert_eq!(finish(&events), Some(&FinishReason::Stop));
        assert_eq!(harness.tools.calls().len(), 2);
        let requests = harness.catalog.requests();
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[2].0.tool_choice, Some(ToolChoice::None));
        assert_eq!(harness.quota.settled().len(), 3);
    }

    #[tokio::test]
    async fn loop_guard_stops_repeated_calls() {
        let harness = harness(
            vec![tool_reply(&[("c1", "srv__search", "{\"a\":1,\"b\":2}")])],
            8,
        );
        let events = run(&harness).await;
        assert_eq!(finish(&events), Some(&FinishReason::Stop));
        assert_eq!(harness.catalog.requests().len(), 3);
        assert_eq!(harness.tools.calls().len(), 2);

        let mut guard = LoopGuard::default();
        let call = |arguments: &str| ToolCall {
            id: "c".into(),
            name: "t".into(),
            arguments: arguments.into(),
        };
        assert!(!guard.record(&[call("{\"a\":1,\"b\":2}")]));
        assert!(!guard.record(&[call("{ \"b\": 2, \"a\": 1 }"), call("{\"a\":2}")]));
        assert!(guard.record(&[call("{\"b\":2,\"a\":1}")]));
    }

    #[tokio::test]
    async fn truncated_turns_never_run_tools() {
        let mut reply = tool_reply(&[("c1", "srv__search", "{\"q\":")]);
        let last = reply.len() - 1;
        reply[last] = StreamFrame::event(ChatEvent::Finish {
            reason: FinishReason::Length,
        });
        let harness = harness(vec![reply], 8);
        let events = run(&harness).await;
        assert_eq!(finish(&events), Some(&FinishReason::Length));
        assert!(harness.tools.calls().is_empty());
        assert_eq!(harness.catalog.requests().len(), 1);
    }

    #[tokio::test]
    async fn tool_failures_become_error_results() {
        let mut harness = harness(
            vec![
                tool_reply(&[
                    ("c1", "srv__search", "{}"),
                    ("c2", "srv__write", "{}"),
                    ("c3", "srv__search", "[1]"),
                ]),
                text_reply("sorry"),
            ],
            8,
        );
        Arc::get_mut(&mut harness.tools)
            .expect("unique")
            .failing
            .insert("srv__search".into());
        run(&harness).await;
        let requests = harness.catalog.requests();
        let results: Vec<_> = requests[1].0.messages[2..]
            .iter()
            .map(|m| (m.is_error, m.text_content()))
            .collect();
        assert_eq!(results.len(), 3);
        assert!(results.iter().all(|(is_error, _)| *is_error));
        assert!(results[0].1.contains("tool server down"));
        assert!(results[1].1.contains("not available"));
        assert!(results[2].1.contains("JSON object"));
        assert_eq!(harness.tools.calls().len(), 1);
    }

    #[tokio::test]
    async fn refused_follow_up_reservation_ends_the_stream() {
        let mut harness = harness(
            vec![tool_reply(&[("c1", "srv__search", "{}")]), text_reply("x")],
            8,
        );
        Arc::get_mut(&mut harness.quota).expect("unique").limit = Some(1);
        let response = harness
            .service()
            .chat(
                inference_ctx(
                    key_principal(&[KeyScope::Inference, KeyScope::Mcp]),
                    McpMode::Auto,
                ),
                user_request("hi"),
            )
            .await
            .expect("first iteration is admitted");
        let items: Vec<_> = response.stream.collect().await;
        let err = items
            .last()
            .and_then(|item| item.as_ref().err())
            .expect("stream error");
        assert_eq!(err.code(), "upstream_rate_limited");
        assert_eq!(harness.quota.settled().len(), 1);
        assert_eq!(harness.catalog.requests().len(), 1);
    }

    #[tokio::test]
    async fn calls_beyond_the_turn_limit_are_not_run() {
        let tools = RecordingTools::new(vec![tool("t", true)]);
        let known = permitted_tools(&tools, &key_principal(&[]))
            .await
            .expect("tools");
        let calls: Vec<ToolCall> = (0..MAX_CALLS_PER_TURN + 2)
            .map(|index| ToolCall {
                id: format!("c{index}"),
                name: "t".into(),
                arguments: String::new(),
            })
            .collect();
        let results = execute_tool_calls(
            &tools,
            &key_principal(&[]),
            &RequestId::from("r"),
            &calls,
            &known,
            CallApproval::AutoRun,
        )
        .await;
        assert_eq!(results.len(), calls.len());
        assert_eq!(tools.calls().len(), MAX_CALLS_PER_TURN);
        assert_eq!(results[3].call_id, "c3");
        assert!(!results[3].is_error);
        assert!(results[MAX_CALLS_PER_TURN].is_error);
        assert_eq!(max_iterations(&InferenceConfig::default()), 8);
        let huge = InferenceConfig {
            max_tool_iterations: 1000,
            ..InferenceConfig::default()
        };
        assert_eq!(max_iterations(&huge), MAX_TOOL_ITERATIONS);
    }

    #[tokio::test]
    async fn approved_calls_run_only_their_pinned_definition() {
        let tools = RecordingTools::new(vec![tool("t", false)]);
        let known = permitted_tools(&tools, &key_principal(&[]))
            .await
            .expect("tools");
        let call = |id: &str| ToolCall {
            id: id.into(),
            name: "t".into(),
            arguments: String::new(),
        };
        let pins = BTreeMap::from([("c1".to_owned(), "shown-hash".to_owned())]);
        let results = execute_tool_calls(
            &tools,
            &key_principal(&[]),
            &RequestId::from("r"),
            &[call("c1"), call("c2")],
            &known,
            CallApproval::UserApproved(&pins),
        )
        .await;
        assert!(!results[0].is_error);
        assert!(results[1].is_error, "no pin, no call");
        let calls = tools.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].expected_definition_hash.as_deref(),
            Some("shown-hash")
        );
        assert!(!calls[0].require_auto_run);
    }
}
