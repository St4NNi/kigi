//! Lite Chat SSE event frames (`event: <name>\ndata: <json>\n\n`), as
//! specified in `API_CONTRACTS.md`.

use bytes::Bytes;
use serde::Serialize;
use serde_json::Value;

use crate::dialect::sse::encode_json;
use crate::ids::{ConversationId, MessageId};
use crate::llm::{ToolCall, Usage};

/// A tool call waiting for the user's approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PendingToolCall {
    pub id: String,
    pub name: String,
    pub arguments: String,
}

impl From<&ToolCall> for PendingToolCall {
    fn from(call: &ToolCall) -> Self {
        Self {
            id: call.id.clone(),
            name: call.name.clone(),
            arguments: call.arguments.clone(),
        }
    }
}

/// How a turn ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DoneStatus {
    Complete,
    PendingApproval,
    Error,
}

/// Token usage, estimated cost and speed of one assistant message.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct UsageReport {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub reasoning_tokens: u64,
    pub cost_nusd: i64,
    pub tokens_per_sec: Option<f64>,
    pub ttft_ms: Option<u64>,
    pub duration_ms: Option<u64>,
    pub estimated: bool,
}

impl UsageReport {
    /// Speed counts output tokens over the time after the first token.
    pub fn new(
        usage: &Usage,
        cost_nusd: i64,
        ttft_ms: Option<u64>,
        duration_ms: u64,
        estimated: bool,
    ) -> Self {
        let generating_ms = duration_ms.saturating_sub(ttft_ms.unwrap_or(0));
        let window_ms = if generating_ms > 0 {
            generating_ms
        } else {
            duration_ms
        };
        let tokens_per_sec = (usage.output_tokens > 0 && window_ms > 0)
            .then(|| usage.output_tokens as f64 * 1000.0 / window_ms as f64);
        Self {
            input_tokens: usage.input_tokens,
            output_tokens: usage.output_tokens,
            cache_read_tokens: usage.cache_read_input_tokens,
            cache_write_tokens: usage.cache_creation_input_tokens,
            reasoning_tokens: usage.reasoning_tokens,
            cost_nusd,
            tokens_per_sec,
            ttft_ms,
            duration_ms: Some(duration_ms),
            estimated,
        }
    }
}

/// One Lite Chat stream event. The variant name is the SSE event name.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum ChatStreamEvent {
    MessageStart {
        message_id: MessageId,
        conversation_id: ConversationId,
        model: String,
    },
    TextDelta {
        text: String,
    },
    ReasoningDelta {
        text: String,
    },
    ToolCall {
        call_id: String,
        name: String,
        arguments: String,
        auto_run: bool,
    },
    ToolApprovalRequired {
        message_id: MessageId,
        tool_calls: Vec<PendingToolCall>,
    },
    ToolResult {
        call_id: String,
        name: String,
        content: String,
        is_error: bool,
    },
    Usage(UsageReport),
    Done {
        message_id: MessageId,
        status: DoneStatus,
    },
    Error {
        code: String,
        message: String,
    },
}

impl ChatStreamEvent {
    /// The SSE event name and its JSON payload.
    pub fn parts(&self) -> (String, Value) {
        let mut value = serde_json::to_value(self).unwrap_or(Value::Null);
        let name = value
            .get("event")
            .and_then(Value::as_str)
            .unwrap_or("error")
            .to_owned();
        let data = value
            .get_mut("data")
            .map(Value::take)
            .unwrap_or(Value::Null);
        (name, data)
    }

    pub fn encode(&self) -> Bytes {
        let (name, data) = self.parts();
        encode_json(Some(&name), &data)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn events_match_the_contract() {
        let start = ChatStreamEvent::MessageStart {
            message_id: MessageId::from("m1"),
            conversation_id: ConversationId::from("c1"),
            model: "llama".into(),
        };
        assert_eq!(
            start.parts(),
            (
                "message_start".to_owned(),
                json!({"message_id": "m1", "conversation_id": "c1", "model": "llama"})
            )
        );
        let approval = ChatStreamEvent::ToolApprovalRequired {
            message_id: MessageId::from("m1"),
            tool_calls: vec![PendingToolCall {
                id: "c".into(),
                name: "t".into(),
                arguments: "{}".into(),
            }],
        };
        assert_eq!(approval.parts().0, "tool_approval_required");
        assert_eq!(approval.parts().1["tool_calls"][0]["arguments"], "{}");
        let done = ChatStreamEvent::Done {
            message_id: MessageId::from("m1"),
            status: DoneStatus::PendingApproval,
        };
        assert_eq!(
            done.encode(),
            Bytes::from(
                "event: done\ndata: {\"message_id\":\"m1\",\"status\":\"pending_approval\"}\n\n"
            )
        );
    }

    #[test]
    fn usage_report_measures_speed_after_the_first_token() {
        let usage = Usage {
            input_tokens: 10,
            output_tokens: 50,
            cache_read_input_tokens: 2,
            ..Usage::default()
        };
        let report = UsageReport::new(&usage, 7, Some(500), 1500, false);
        assert_eq!(report.tokens_per_sec, Some(50.0));
        assert_eq!(report.cache_read_tokens, 2);
        let (name, data) = ChatStreamEvent::Usage(report).parts();
        assert_eq!(name, "usage");
        assert_eq!(data["cost_nusd"], 7);
        assert_eq!(data["duration_ms"], 1500);
        let idle = UsageReport::new(&Usage::default(), 0, None, 0, true);
        assert_eq!(idle.tokens_per_sec, None);
    }
}
