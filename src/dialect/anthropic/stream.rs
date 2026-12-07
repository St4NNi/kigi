//! Anthropic SSE: upstream stream decoding, client stream encoding and
//! non-streaming message aggregation.

use std::collections::HashMap;

use bytes::Bytes;
use futures::StreamExt;
use serde_json::{Value, json};

use super::{finish_reason, stop_reason, upstream_error};
use crate::dialect::sse::{SseEvent, encode_event, encode_json};
use crate::llm::error::redact_secret;
use crate::llm::{
    ChatEvent, ChatStream, Dialect, FinishReason, ProviderError, RawFrame, StreamFrame, Usage,
};

/// What an open upstream content block is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockState {
    Text,
    Thinking,
    RedactedThinking,
    ToolUse {
        tool_index: u32,
    },
    /// Server tool blocks and future block types; not in the IR.
    Other,
}

/// Turns upstream Anthropic SSE events into [`ChatEvent`]s.
#[derive(Debug, Default)]
pub struct StreamDecoder {
    blocks: HashMap<u64, BlockState>,
    next_tool_index: u32,
    usage: Usage,
    finished: bool,
    stopped: bool,
}

fn parse_usage(value: &Value) -> Usage {
    let count = |field: &str| value.get(field).and_then(Value::as_u64).unwrap_or(0);
    // Anthropic `input_tokens` already excludes cache reads and writes.
    Usage {
        input_tokens: count("input_tokens"),
        output_tokens: count("output_tokens"),
        cache_read_input_tokens: count("cache_read_input_tokens"),
        cache_creation_input_tokens: count("cache_creation_input_tokens"),
        reasoning_tokens: 0,
    }
}

fn text(value: &Value, field: &str) -> String {
    value
        .get(field)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

impl StreamDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// A `stop_reason` arrived; the message is complete.
    pub fn finished(&self) -> bool {
        self.finished || self.stopped
    }

    /// `message_stop` arrived; the upstream sends nothing more.
    pub fn stopped(&self) -> bool {
        self.stopped
    }

    /// Decodes one event. In passthrough mode every event becomes a frame
    /// carrying the raw event; otherwise only events with IR content do.
    pub fn frame(
        &mut self,
        event: &SseEvent,
        passthrough: bool,
    ) -> Result<Option<StreamFrame>, ProviderError> {
        let events = self.decode(event)?;
        if passthrough {
            let raw = RawFrame {
                dialect: Dialect::Anthropic,
                event: event.event.clone(),
                data: Bytes::from(event.data.clone()),
            };
            Ok(Some(StreamFrame::events(events).with_raw(raw)))
        } else if events.is_empty() {
            Ok(None)
        } else {
            Ok(Some(StreamFrame::events(events)))
        }
    }

    /// Decodes one event into IR events. Unknown event types are ignored.
    pub fn decode(&mut self, event: &SseEvent) -> Result<Vec<ChatEvent>, ProviderError> {
        if event.data.trim().is_empty() {
            return Ok(Vec::new());
        }
        let value: Value = serde_json::from_str(&event.data)
            .map_err(|_| ProviderError::Decode("invalid JSON in Anthropic stream event".into()))?;
        let kind = value
            .get("type")
            .and_then(Value::as_str)
            .or(event.event.as_deref())
            .unwrap_or_default();
        let index = value.get("index").and_then(Value::as_u64).unwrap_or(0);
        let mut out = Vec::new();
        match kind {
            "message_start" => {
                let message = &value["message"];
                self.usage.merge_cumulative(&parse_usage(&message["usage"]));
                out.push(ChatEvent::Start {
                    id: text(message, "id"),
                    model: text(message, "model"),
                    created: None,
                });
                out.push(ChatEvent::Usage(self.usage));
            }
            "content_block_start" => self.block_start(index, &value["content_block"], &mut out),
            "content_block_delta" => self.block_delta(index, &value["delta"], &mut out),
            "content_block_stop" => {
                self.blocks.remove(&index);
            }
            "message_delta" => {
                self.usage.merge_cumulative(&parse_usage(&value["usage"]));
                out.push(ChatEvent::Usage(self.usage));
                if let Some(reason) = value["delta"]["stop_reason"].as_str() {
                    self.finished = true;
                    out.push(ChatEvent::Finish {
                        reason: finish_reason(reason),
                    });
                }
            }
            "message_stop" => self.stopped = true,
            "error" => {
                let error = &value["error"];
                let message = error["message"].as_str().unwrap_or("upstream stream error");
                return Err(upstream_error(
                    error["type"].as_str().unwrap_or("api_error"),
                    &redact_secret(message, None),
                ));
            }
            _ => {}
        }
        Ok(out)
    }

    fn block_start(&mut self, index: u64, block: &Value, out: &mut Vec<ChatEvent>) {
        let state = match block["type"].as_str().unwrap_or_default() {
            "text" => {
                let initial = text(block, "text");
                if !initial.is_empty() {
                    out.push(ChatEvent::TextDelta { text: initial });
                }
                BlockState::Text
            }
            "thinking" => {
                let initial = text(block, "thinking");
                if !initial.is_empty() {
                    out.push(ChatEvent::ReasoningDelta { text: initial });
                }
                let signature = text(block, "signature");
                if !signature.is_empty() {
                    out.push(ChatEvent::ReasoningSignature { signature });
                }
                BlockState::Thinking
            }
            "redacted_thinking" => {
                out.push(ChatEvent::RedactedReasoning {
                    data: text(block, "data"),
                });
                BlockState::RedactedThinking
            }
            "tool_use" => {
                let tool_index = self.next_tool_index;
                self.next_tool_index += 1;
                out.push(ChatEvent::ToolCallStart {
                    index: tool_index,
                    id: text(block, "id"),
                    name: text(block, "name"),
                });
                if let Some(input) = block.get("input").and_then(Value::as_object)
                    && !input.is_empty()
                {
                    out.push(ChatEvent::ToolCallDelta {
                        index: tool_index,
                        arguments: Value::Object(input.clone()).to_string(),
                    });
                }
                BlockState::ToolUse { tool_index }
            }
            _ => BlockState::Other,
        };
        self.blocks.insert(index, state);
    }

    fn block_delta(&mut self, index: u64, delta: &Value, out: &mut Vec<ChatEvent>) {
        let state = self.blocks.get(&index).copied();
        match delta["type"].as_str().unwrap_or_default() {
            "text_delta" => out.push(ChatEvent::TextDelta {
                text: text(delta, "text"),
            }),
            "thinking_delta" => out.push(ChatEvent::ReasoningDelta {
                text: text(delta, "thinking"),
            }),
            "signature_delta" => out.push(ChatEvent::ReasoningSignature {
                signature: text(delta, "signature"),
            }),
            "input_json_delta" => {
                let arguments = text(delta, "partial_json");
                if let Some(BlockState::ToolUse { tool_index }) = state
                    && !arguments.is_empty()
                {
                    out.push(ChatEvent::ToolCallDelta {
                        index: tool_index,
                        arguments,
                    });
                }
            }
            _ => {}
        }
    }
}

fn usage_json(usage: &Usage) -> Value {
    json!({
        "input_tokens": usage.input_tokens,
        "cache_creation_input_tokens": usage.cache_creation_input_tokens,
        "cache_read_input_tokens": usage.cache_read_input_tokens,
        "output_tokens": usage.output_tokens,
    })
}

fn message_id(id: Option<String>) -> String {
    id.filter(|id| !id.is_empty())
        .unwrap_or_else(|| format!("msg_{}", uuid::Uuid::now_v7().simple()))
}

/// The content block the encoder has open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenBlock {
    Text,
    Thinking { signed: bool },
    ToolUse { tool_index: u32 },
}

/// Turns [`StreamFrame`]s into Anthropic SSE bytes for a client. Raw
/// Anthropic frames (same-dialect passthrough) are forwarded verbatim.
#[derive(Debug)]
pub struct StreamEncoder {
    model: String,
    id: Option<String>,
    started: bool,
    open: Option<(u32, OpenBlock)>,
    next_block: u32,
    usage: Usage,
    finish: Option<FinishReason>,
    forwarded_raw: bool,
    done: bool,
}

impl StreamEncoder {
    /// `model` is the client-visible model name.
    pub fn new(model: impl Into<String>) -> Self {
        Self {
            model: model.into(),
            id: None,
            started: false,
            open: None,
            next_block: 0,
            usage: Usage::default(),
            finish: None,
            forwarded_raw: false,
            done: false,
        }
    }

    pub fn encode(&mut self, frame: &StreamFrame) -> Vec<Bytes> {
        if let Some(raw) = frame
            .raw
            .as_ref()
            .filter(|raw| raw.dialect == Dialect::Anthropic)
        {
            self.forwarded_raw = true;
            return vec![encode_event(&SseEvent {
                event: raw.event.clone(),
                data: String::from_utf8_lossy(&raw.data).into_owned(),
                ..SseEvent::default()
            })];
        }
        for event in &frame.events {
            if let ChatEvent::Usage(usage) = event {
                self.usage.merge_cumulative(usage);
            }
        }
        let mut out = Vec::new();
        for event in &frame.events {
            self.encode_event(event, &mut out);
        }
        out
    }

    /// Closing frames after the upstream stream ended cleanly. Nothing when
    /// raw frames were forwarded (they carry their own `message_stop`).
    pub fn finish(&mut self) -> Vec<Bytes> {
        if self.forwarded_raw || self.done {
            return Vec::new();
        }
        self.done = true;
        let mut out = Vec::new();
        self.start(&mut out);
        self.close(&mut out);
        let reason = self.finish.as_ref().map_or("end_turn", stop_reason);
        out.push(encode_json(
            Some("message_delta"),
            &json!({
                "type": "message_delta",
                "delta": {"stop_reason": reason, "stop_sequence": null},
                "usage": usage_json(&self.usage),
            }),
        ));
        out.push(encode_json(
            Some("message_stop"),
            &json!({"type": "message_stop"}),
        ));
        out
    }

    fn encode_event(&mut self, event: &ChatEvent, out: &mut Vec<Bytes>) {
        match event {
            ChatEvent::Start { id, .. } => {
                if self.id.is_none() {
                    self.id = Some(id.clone());
                }
                self.start(out);
            }
            ChatEvent::TextDelta { text } if !text.is_empty() => {
                let index = self.ensure(OpenBlock::Text, out);
                self.delta(index, json!({"type": "text_delta", "text": text}), out);
            }
            ChatEvent::ReasoningDelta { text } if !text.is_empty() => {
                let index = self.ensure(OpenBlock::Thinking { signed: false }, out);
                self.delta(
                    index,
                    json!({"type": "thinking_delta", "thinking": text}),
                    out,
                );
            }
            ChatEvent::ReasoningSignature { signature } => {
                let index = self.ensure(OpenBlock::Thinking { signed: false }, out);
                self.delta(
                    index,
                    json!({"type": "signature_delta", "signature": signature}),
                    out,
                );
                self.open = Some((index, OpenBlock::Thinking { signed: true }));
            }
            ChatEvent::RedactedReasoning { data } => {
                self.start(out);
                self.close(out);
                let index = self.next_block;
                self.next_block += 1;
                out.push(block_start(
                    index,
                    json!({"type": "redacted_thinking", "data": data}),
                ));
                out.push(block_stop(index));
            }
            ChatEvent::ToolCallStart { index, id, name } => {
                self.start(out);
                self.close(out);
                let block = self.next_block;
                self.next_block += 1;
                out.push(block_start(
                    block,
                    json!({"type": "tool_use", "id": id, "name": name, "input": {}}),
                ));
                self.open = Some((block, OpenBlock::ToolUse { tool_index: *index }));
            }
            ChatEvent::ToolCallDelta { index, arguments } => match self.open {
                Some((block, OpenBlock::ToolUse { tool_index })) if tool_index == *index => {
                    self.delta(
                        block,
                        json!({"type": "input_json_delta", "partial_json": arguments}),
                        out,
                    );
                }
                _ => tracing::warn!(
                    index,
                    "dropping arguments for a tool call block already closed"
                ),
            },
            ChatEvent::Finish { reason } => {
                self.start(out);
                self.close(out);
                self.finish = Some(reason.clone());
            }
            ChatEvent::TextDelta { .. }
            | ChatEvent::ReasoningDelta { .. }
            | ChatEvent::Usage(_) => {}
        }
    }

    fn start(&mut self, out: &mut Vec<Bytes>) {
        if self.started {
            return;
        }
        self.started = true;
        let id = message_id(self.id.clone());
        self.id = Some(id.clone());
        out.push(encode_json(
            Some("message_start"),
            &json!({
                "type": "message_start",
                "message": {
                    "id": id,
                    "type": "message",
                    "role": "assistant",
                    "model": self.model,
                    "content": [],
                    "stop_reason": null,
                    "stop_sequence": null,
                    "usage": usage_json(&self.usage),
                },
            }),
        ));
    }

    /// Opens a block of `kind` unless one is open already; returns its index.
    /// A signed thinking block is complete, so new reasoning opens another.
    fn ensure(&mut self, kind: OpenBlock, out: &mut Vec<Bytes>) -> u32 {
        self.start(out);
        if let Some((index, open)) = self.open
            && open == kind
        {
            return index;
        }
        self.close(out);
        let index = self.next_block;
        self.next_block += 1;
        let block = match kind {
            OpenBlock::Text => json!({"type": "text", "text": ""}),
            _ => json!({"type": "thinking", "thinking": "", "signature": ""}),
        };
        out.push(block_start(index, block));
        self.open = Some((index, kind));
        index
    }

    fn close(&mut self, out: &mut Vec<Bytes>) {
        if let Some((index, _)) = self.open.take() {
            out.push(block_stop(index));
        }
    }

    fn delta(&self, index: u32, delta: Value, out: &mut Vec<Bytes>) {
        out.push(encode_json(
            Some("content_block_delta"),
            &json!({"type": "content_block_delta", "index": index, "delta": delta}),
        ));
    }
}

fn block_start(index: u32, block: Value) -> Bytes {
    encode_json(
        Some("content_block_start"),
        &json!({"type": "content_block_start", "index": index, "content_block": block}),
    )
}

fn block_stop(index: u32) -> Bytes {
    encode_json(
        Some("content_block_stop"),
        &json!({"type": "content_block_stop", "index": index}),
    )
}

/// One block of an aggregated message.
#[derive(Debug)]
enum Built {
    Text(String),
    Thinking {
        text: String,
        signature: Option<String>,
    },
    Redacted(String),
    ToolUse {
        id: String,
        name: String,
        arguments: String,
    },
}

/// Collects [`ChatEvent`]s into a non-streaming Anthropic `Message`.
#[derive(Debug, Default)]
pub struct MessageBuilder {
    id: Option<String>,
    blocks: Vec<Built>,
    tools: HashMap<u32, usize>,
    usage: Usage,
    finish: Option<FinishReason>,
}

impl MessageBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, event: &ChatEvent) {
        match event {
            ChatEvent::Start { id, .. } => {
                if self.id.is_none() {
                    self.id = Some(id.clone());
                }
            }
            ChatEvent::TextDelta { text } => match self.blocks.last_mut() {
                Some(Built::Text(current)) => current.push_str(text),
                _ => self.blocks.push(Built::Text(text.clone())),
            },
            ChatEvent::ReasoningDelta { text } => match self.blocks.last_mut() {
                Some(Built::Thinking {
                    text: current,
                    signature: None,
                }) => current.push_str(text),
                _ => self.blocks.push(Built::Thinking {
                    text: text.clone(),
                    signature: None,
                }),
            },
            ChatEvent::ReasoningSignature { signature } => match self.blocks.last_mut() {
                Some(Built::Thinking {
                    signature: current @ None,
                    ..
                }) => *current = Some(signature.clone()),
                _ => self.blocks.push(Built::Thinking {
                    text: String::new(),
                    signature: Some(signature.clone()),
                }),
            },
            ChatEvent::RedactedReasoning { data } => {
                self.blocks.push(Built::Redacted(data.clone()))
            }
            ChatEvent::ToolCallStart { index, id, name } => {
                self.tools.insert(*index, self.blocks.len());
                self.blocks.push(Built::ToolUse {
                    id: id.clone(),
                    name: name.clone(),
                    arguments: String::new(),
                });
            }
            ChatEvent::ToolCallDelta { index, arguments } => {
                if let Some(Built::ToolUse {
                    arguments: current, ..
                }) = self
                    .tools
                    .get(index)
                    .and_then(|position| self.blocks.get_mut(*position))
                {
                    current.push_str(arguments);
                }
            }
            ChatEvent::Usage(usage) => self.usage.merge_cumulative(usage),
            ChatEvent::Finish { reason } => self.finish = Some(reason.clone()),
        }
    }

    /// The Anthropic `Message` JSON; `model` is the client-visible name.
    pub fn build(self, model: &str) -> Value {
        let content: Vec<Value> = self
            .blocks
            .into_iter()
            .filter_map(|block| match block {
                Built::Text(text) if text.is_empty() => None,
                Built::Text(text) => Some(json!({"type": "text", "text": text})),
                Built::Thinking { text, signature } => Some(json!({
                    "type": "thinking",
                    "thinking": text,
                    "signature": signature.unwrap_or_default(),
                })),
                Built::Redacted(data) => Some(json!({"type": "redacted_thinking", "data": data})),
                Built::ToolUse {
                    id,
                    name,
                    arguments,
                } => {
                    let input = serde_json::from_str::<Value>(&arguments)
                        .ok()
                        .filter(Value::is_object)
                        .unwrap_or_else(|| json!({}));
                    Some(json!({"type": "tool_use", "id": id, "name": name, "input": input}))
                }
            })
            .collect();
        json!({
            "id": message_id(self.id),
            "type": "message",
            "role": "assistant",
            "model": model,
            "content": content,
            "stop_reason": self.finish.as_ref().map_or("end_turn", stop_reason),
            "stop_sequence": null,
            "usage": usage_json(&self.usage),
        })
    }
}

/// Drains `stream` into one Anthropic `Message` JSON payload.
pub async fn aggregate_anthropic_message(
    mut stream: ChatStream,
    model: &str,
) -> Result<Value, ProviderError> {
    let mut builder = MessageBuilder::new();
    while let Some(frame) = stream.next().await {
        for event in &frame?.events {
            builder.push(event);
        }
    }
    Ok(builder.build(model))
}

#[cfg(test)]
mod tests {
    use bytes::BytesMut;
    use futures::stream;
    use tokio_util::codec::Decoder;

    use super::*;
    use crate::dialect::sse::SseDecoder;

    const FIXTURE: &str = include_str!("../../../tests/fixtures/anthropic/stream_tool_use.sse");

    fn sse_events(text: &[u8]) -> Vec<SseEvent> {
        let mut decoder = SseDecoder::new(1 << 20);
        let mut buffer = BytesMut::from(text);
        let mut out = Vec::new();
        while let Some(event) = decoder.decode_eof(&mut buffer).expect("sse") {
            out.push(event);
        }
        out
    }

    fn frames(text: &[u8], passthrough: bool) -> Vec<StreamFrame> {
        let mut decoder = StreamDecoder::new();
        let frames = sse_events(text)
            .iter()
            .filter_map(|event| decoder.frame(event, passthrough).expect("decode"))
            .collect();
        assert!(decoder.finished() && decoder.stopped());
        frames
    }

    fn flatten(frames: &[StreamFrame]) -> Vec<ChatEvent> {
        frames.iter().flat_map(|f| f.events.clone()).collect()
    }

    fn final_usage() -> Usage {
        Usage {
            input_tokens: 12,
            output_tokens: 87,
            cache_read_input_tokens: 2048,
            cache_creation_input_tokens: 100,
            reasoning_tokens: 0,
        }
    }

    #[test]
    fn decodes_full_stream_into_ir_events() {
        let events = flatten(&frames(FIXTURE.as_bytes(), false));
        let expected = vec![
            ChatEvent::Start {
                id: "msg_01Fixture".into(),
                model: "claude-opus-5-5".into(),
                created: None,
            },
            ChatEvent::Usage(Usage {
                output_tokens: 1,
                ..final_usage()
            }),
            ChatEvent::ReasoningDelta {
                text: "Need the weather ".into(),
            },
            ChatEvent::ReasoningDelta {
                text: "tool.".into(),
            },
            ChatEvent::ReasoningSignature {
                signature: "EqQBCkYIARgCKkCsig".into(),
            },
            ChatEvent::RedactedReasoning {
                data: "EmwKAhgBEgy3opaque".into(),
            },
            ChatEvent::TextDelta {
                text: "Checking ".into(),
            },
            ChatEvent::TextDelta {
                text: "Paris.".into(),
            },
            ChatEvent::ToolCallStart {
                index: 0,
                id: "toolu_01A".into(),
                name: "get_weather".into(),
            },
            ChatEvent::ToolCallDelta {
                index: 0,
                arguments: "{\"city\": \"Pa".into(),
            },
            ChatEvent::ToolCallDelta {
                index: 0,
                arguments: "ris\"}".into(),
            },
            ChatEvent::Usage(final_usage()),
            ChatEvent::Finish {
                reason: FinishReason::ToolCalls,
            },
        ];
        assert_eq!(events, expected);
        // Cached tokens are counted once, next to the uncached input.
        assert_eq!(final_usage().total_input_tokens(), 2160);
    }

    #[test]
    fn passthrough_keeps_every_raw_event() {
        let raw = frames(FIXTURE.as_bytes(), true);
        assert_eq!(raw.len(), sse_events(FIXTURE.as_bytes()).len());
        let first = raw[0].raw.as_ref().expect("raw");
        assert_eq!(first.dialect, Dialect::Anthropic);
        assert_eq!(first.event.as_deref(), Some("message_start"));
        let mut encoder = StreamEncoder::new("alias");
        let bytes: Vec<u8> = raw
            .iter()
            .flat_map(|f| encoder.encode(f))
            .flatten()
            .collect();
        assert!(encoder.finish().is_empty());
        assert_eq!(String::from_utf8(bytes).expect("utf8"), FIXTURE);
    }

    #[test]
    fn error_events_become_provider_errors() {
        let mut decoder = StreamDecoder::new();
        let event = SseEvent::named(
            "error",
            r#"{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}"#,
        );
        assert!(matches!(
            decoder.decode(&event),
            Err(ProviderError::Overloaded(_))
        ));
        let garbage = SseEvent::named("message_start", "{not json");
        assert!(matches!(
            decoder.decode(&garbage),
            Err(ProviderError::Decode(_))
        ));
    }

    #[test]
    fn encoder_output_decodes_back_to_the_same_events() {
        let original = frames(FIXTURE.as_bytes(), false);
        let mut encoder = StreamEncoder::new("claude-opus-5-5");
        let mut bytes = Vec::new();
        for frame in &original {
            bytes.extend(encoder.encode(frame).into_iter().flatten());
        }
        bytes.extend(encoder.finish().into_iter().flatten());
        let names: Vec<String> = sse_events(&bytes)
            .into_iter()
            .filter_map(|event| event.event)
            .collect();
        assert_eq!(names.first().map(String::as_str), Some("message_start"));
        assert_eq!(names.last().map(String::as_str), Some("message_stop"));
        assert_eq!(flatten(&frames(&bytes, false)), flatten(&original));
    }

    #[test]
    fn encoder_opens_and_closes_blocks_across_transitions() {
        let mut encoder = StreamEncoder::new("alias");
        let frame = StreamFrame::events(vec![
            ChatEvent::ReasoningDelta { text: "a".into() },
            ChatEvent::ReasoningSignature {
                signature: "s".into(),
            },
            ChatEvent::ReasoningDelta { text: "b".into() },
            ChatEvent::TextDelta { text: "c".into() },
            ChatEvent::ToolCallStart {
                index: 0,
                id: "t0".into(),
                name: "n".into(),
            },
            ChatEvent::ToolCallStart {
                index: 1,
                id: "t1".into(),
                name: "n".into(),
            },
            ChatEvent::ToolCallDelta {
                index: 0,
                arguments: "{}".into(),
            },
            ChatEvent::Finish {
                reason: FinishReason::Length,
            },
        ]);
        let mut bytes: Vec<u8> = encoder.encode(&frame).into_iter().flatten().collect();
        bytes.extend(encoder.finish().into_iter().flatten());
        let events = sse_events(&bytes);
        let summary: Vec<String> = events
            .iter()
            .map(|event| {
                let data: Value = serde_json::from_str(&event.data).expect("json");
                let detail = data["content_block"]["type"]
                    .as_str()
                    .or(data["delta"]["type"].as_str())
                    .unwrap_or_default();
                format!("{} {}", data["type"].as_str().unwrap_or_default(), detail)
            })
            .collect();
        assert_eq!(
            summary,
            [
                "message_start ",
                "content_block_start thinking",
                "content_block_delta thinking_delta",
                "content_block_delta signature_delta",
                "content_block_stop ",
                "content_block_start thinking",
                "content_block_delta thinking_delta",
                "content_block_stop ",
                "content_block_start text",
                "content_block_delta text_delta",
                "content_block_stop ",
                "content_block_start tool_use",
                "content_block_stop ",
                "content_block_start tool_use",
                "content_block_stop ",
                "message_delta ",
                "message_stop ",
            ]
        );
        let delta: Value = serde_json::from_str(&events[15].data).expect("json");
        assert_eq!(delta["delta"]["stop_reason"], "max_tokens");
        let start: Value = serde_json::from_str(&events[0].data).expect("json");
        assert!(
            start["message"]["id"]
                .as_str()
                .expect("id")
                .starts_with("msg_")
        );
        assert_eq!(start["message"]["model"], "alias");
    }

    #[tokio::test]
    async fn aggregates_a_complete_message() {
        let stream: ChatStream = Box::pin(stream::iter(
            frames(FIXTURE.as_bytes(), true).into_iter().map(Ok),
        ));
        let message = aggregate_anthropic_message(stream, "alias")
            .await
            .expect("message");
        assert_eq!(
            message["content"],
            json!([
                {"type": "thinking", "thinking": "Need the weather tool.", "signature": "EqQBCkYIARgCKkCsig"},
                {"type": "redacted_thinking", "data": "EmwKAhgBEgy3opaque"},
                {"type": "text", "text": "Checking Paris."},
                {"type": "tool_use", "id": "toolu_01A", "name": "get_weather", "input": {"city": "Paris"}}
            ])
        );
        assert_eq!(message["id"], "msg_01Fixture");
        assert_eq!(message["model"], "alias");
        assert_eq!(message["stop_reason"], "tool_use");
        assert_eq!(message["usage"], usage_json(&final_usage()));
    }

    #[tokio::test]
    async fn aggregation_stops_on_stream_errors() {
        let stream: ChatStream = Box::pin(stream::iter(vec![
            Ok(StreamFrame::event(ChatEvent::TextDelta {
                text: "x".into(),
            })),
            Err(ProviderError::Timeout("idle".into())),
        ]));
        let err = aggregate_anthropic_message(stream, "m")
            .await
            .expect_err("error");
        assert!(matches!(err, ProviderError::Timeout(_)));
    }
}
