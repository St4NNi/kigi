//! Anthropic SSE: upstream stream decoding, client stream encoding and
//! non-streaming message aggregation.

use std::collections::HashMap;

use bytes::Bytes;
use futures::StreamExt;
use serde_json::{Value, json};

use super::{finish_reason, stop_reason, upstream_error};
use crate::dialect::sse::{SseEvent, encode_event, encode_json};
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
                return Err(upstream_error(
                    error["type"].as_str().unwrap_or("api_error"),
                    error["message"].as_str().unwrap_or("upstream stream error"),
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
