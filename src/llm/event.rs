//! Streaming events.

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use super::request::Dialect;
use super::usage::Usage;

/// Why generation stopped, normalized across dialects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinishReason {
    /// Natural end (OpenAI `stop`, Anthropic `end_turn`, Ollama `stop`).
    Stop,
    /// Output token limit (`length`, `max_tokens`).
    Length,
    /// The model requested tool calls (`tool_calls`, `tool_use`).
    ToolCalls,
    /// A client stop sequence matched (Anthropic `stop_sequence`).
    StopSequence,
    ContentFilter,
    /// Anthropic `refusal`.
    Refusal,
    /// Anthropic `pause_turn` (server tool loop paused).
    PauseTurn,
    /// Anything else, verbatim.
    Other(String),
}

/// One normalized event. Providers emit them in this order: `Start`, then
/// deltas, then `Usage` (possibly several, cumulative) and `Finish`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ChatEvent {
    /// Response metadata. `model` is the upstream model name.
    Start {
        id: String,
        model: String,
        #[serde(default)]
        created: Option<i64>,
    },
    TextDelta {
        text: String,
    },
    ReasoningDelta {
        text: String,
    },
    /// Signature of the current reasoning block (Anthropic `signature_delta`).
    ReasoningSignature {
        signature: String,
    },
    RedactedReasoning {
        data: String,
    },
    /// A new tool call at `index` (0-based, in call order).
    ToolCallStart {
        index: u32,
        id: String,
        name: String,
    },
    /// A fragment of the JSON arguments of the call at `index`.
    ToolCallDelta {
        index: u32,
        arguments: String,
    },
    /// Cumulative usage so far. Later events supersede earlier ones.
    Usage(Usage),
    Finish {
        reason: FinishReason,
    },
}

/// An upstream frame exactly as received, for same-dialect passthrough.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFrame {
    pub dialect: Dialect,
    /// SSE `event:` name (`None` for OpenAI data-only frames and NDJSON).
    pub event: Option<String>,
    /// SSE `data:` payload or one NDJSON line, without the trailing newline.
    pub data: Bytes,
}

/// One unit of a provider stream: parsed events plus, when the provider was
/// called in passthrough mode, the raw frame they came from. Consumers whose
/// client dialect equals `raw.dialect` forward `raw` unchanged; everyone else
/// encodes `events`. Accounting always uses `events`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct StreamFrame {
    pub events: Vec<ChatEvent>,
    pub raw: Option<RawFrame>,
}

impl StreamFrame {
    pub fn event(event: ChatEvent) -> Self {
        Self {
            events: vec![event],
            raw: None,
        }
    }

    pub fn events(events: Vec<ChatEvent>) -> Self {
        Self { events, raw: None }
    }

    pub fn with_raw(mut self, raw: RawFrame) -> Self {
        self.raw = Some(raw);
        self
    }

    /// The last usage event in this frame, if any.
    pub fn usage(&self) -> Option<&Usage> {
        self.events.iter().rev().find_map(|event| match event {
            ChatEvent::Usage(usage) => Some(usage),
            _ => None,
        })
    }

    pub fn finish_reason(&self) -> Option<&FinishReason> {
        self.events.iter().find_map(|event| match event {
            ChatEvent::Finish { reason } => Some(reason),
            _ => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_helpers() {
        let frame = StreamFrame::events(vec![
            ChatEvent::TextDelta { text: "a".into() },
            ChatEvent::Usage(Usage {
                input_tokens: 3,
                ..Usage::default()
            }),
            ChatEvent::Finish {
                reason: FinishReason::Stop,
            },
        ]);
        assert_eq!(frame.usage().map(|u| u.input_tokens), Some(3));
        assert_eq!(frame.finish_reason(), Some(&FinishReason::Stop));
        let json = serde_json::to_value(&frame.events[0]).expect("serialize");
        assert_eq!(json["type"], "text_delta");
    }
}
