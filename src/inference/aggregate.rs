//! Turns a chat event stream into one complete response.
//!
//! [`Aggregator`] is incremental so streaming consumers (Lite Chat, the tool
//! loop, metering) can feed it while they forward events; non-streaming
//! endpoints use [`aggregate_chat_stream`].

use std::collections::BTreeMap;
use std::time::Instant;

use futures::StreamExt;

use crate::error::AppError;
use crate::llm::{
    ChatEvent, ChatStream, ContentPart, FinishReason, Message, Role, ToolCall, Usage,
};

/// A complete assistant response.
#[derive(Debug, Clone, PartialEq)]
pub struct AggregatedChat {
    /// Upstream response ID (empty when the upstream sent none).
    pub id: String,
    /// The model name passed to the aggregator (client-visible).
    pub model: String,
    /// Unix seconds from the upstream `Start` event.
    pub created: Option<i64>,
    pub text: String,
    /// All reasoning text, concatenated.
    pub reasoning: String,
    /// Reasoning blocks in order, with signatures and redacted blocks kept.
    pub reasoning_parts: Vec<ContentPart>,
    pub tool_calls: Vec<ToolCall>,
    pub finish_reason: FinishReason,
    /// The latest cumulative usage reported by the upstream.
    pub usage: Usage,
    /// Milliseconds until the first generated token.
    pub ttft_ms: Option<u64>,
    pub duration_ms: u64,
}

impl AggregatedChat {
    /// Reasoning blocks first, then the text, as stored and replayed.
    pub fn content_parts(&self) -> Vec<ContentPart> {
        let mut parts = self.reasoning_parts.clone();
        if !self.text.is_empty() {
            parts.push(ContentPart::text(self.text.clone()));
        }
        parts
    }

    /// The assistant message to append to the conversation history.
    pub fn to_message(&self) -> Message {
        Message {
            tool_calls: self.tool_calls.clone(),
            ..Message::new(Role::Assistant, self.content_parts())
        }
    }

    /// Bytes of generated output, for estimating tokens when the upstream
    /// reports no usage.
    pub fn output_bytes(&self) -> usize {
        let tool_bytes: usize = self
            .tool_calls
            .iter()
            .map(|call| call.name.len() + call.arguments.len())
            .sum();
        self.text.len() + self.reasoning.len() + tool_bytes
    }
}

/// Incremental event accumulator.
#[derive(Debug)]
pub struct Aggregator {
    model: String,
    started: Instant,
    id: String,
    created: Option<i64>,
    text: String,
    reasoning: String,
    reasoning_parts: Vec<ContentPart>,
    /// The last reasoning part still receives deltas.
    thinking_open: bool,
    tool_calls: BTreeMap<u32, ToolCall>,
    finish_reason: Option<FinishReason>,
    usage: Usage,
    ttft_ms: Option<u64>,
}

impl Aggregator {
    pub fn new(model: &str) -> Self {
        Self::started_at(model, Instant::now())
    }

    /// Measures TTFT and duration from `started` (for example the moment the
    /// upstream call was made).
    pub fn started_at(model: &str, started: Instant) -> Self {
        Self {
            model: model.to_owned(),
            started,
            id: String::new(),
            created: None,
            text: String::new(),
            reasoning: String::new(),
            reasoning_parts: Vec::new(),
            thinking_open: false,
            tool_calls: BTreeMap::new(),
            finish_reason: None,
            usage: Usage::default(),
            ttft_ms: None,
        }
    }

    pub fn usage(&self) -> &Usage {
        &self.usage
    }

    pub fn ttft_ms(&self) -> Option<u64> {
        self.ttft_ms
    }

    pub fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn mark_first_token(&mut self) {
        if self.ttft_ms.is_none() {
            self.ttft_ms = Some(self.elapsed_ms());
        }
    }

    pub fn push(&mut self, event: &ChatEvent) {
        match event {
            ChatEvent::Start { id, created, .. } => {
                if self.id.is_empty() {
                    self.id.clone_from(id);
                }
                if self.created.is_none() {
                    self.created = *created;
                }
            }
            ChatEvent::TextDelta { text } => {
                self.mark_first_token();
                self.thinking_open = false;
                self.text.push_str(text);
            }
            ChatEvent::ReasoningDelta { text } => {
                self.mark_first_token();
                self.reasoning.push_str(text);
                match self.reasoning_parts.last_mut() {
                    Some(ContentPart::Thinking { text: open, .. }) if self.thinking_open => {
                        open.push_str(text);
                    }
                    _ => {
                        self.reasoning_parts.push(ContentPart::Thinking {
                            text: text.clone(),
                            signature: None,
                        });
                        self.thinking_open = true;
                    }
                }
            }
            ChatEvent::ReasoningSignature { signature } => {
                match self.reasoning_parts.last_mut() {
                    Some(ContentPart::Thinking {
                        signature: slot, ..
                    }) if self.thinking_open => *slot = Some(signature.clone()),
                    _ => self.reasoning_parts.push(ContentPart::Thinking {
                        text: String::new(),
                        signature: Some(signature.clone()),
                    }),
                }
                self.thinking_open = false;
            }
            ChatEvent::RedactedReasoning { data } => {
                self.mark_first_token();
                self.reasoning_parts
                    .push(ContentPart::RedactedThinking { data: data.clone() });
                self.thinking_open = false;
            }
            ChatEvent::ToolCallStart { index, id, name } => {
                self.mark_first_token();
                self.thinking_open = false;
                let call = self.tool_calls.entry(*index).or_insert_with(|| ToolCall {
                    id: String::new(),
                    name: String::new(),
                    arguments: String::new(),
                });
                call.id.clone_from(id);
                call.name.clone_from(name);
            }
            ChatEvent::ToolCallDelta { index, arguments } => {
                self.tool_calls
                    .entry(*index)
                    .or_insert_with(|| ToolCall {
                        id: String::new(),
                        name: String::new(),
                        arguments: String::new(),
                    })
                    .arguments
                    .push_str(arguments);
            }
            ChatEvent::Usage(usage) => self.usage.merge_cumulative(usage),
            ChatEvent::Finish { reason } => self.finish_reason = Some(reason.clone()),
        }
    }

    pub fn finish(self) -> AggregatedChat {
        let duration_ms = self.elapsed_ms();
        let tool_calls: Vec<ToolCall> = self
            .tool_calls
            .into_iter()
            .map(|(index, mut call)| {
                if call.id.is_empty() {
                    call.id = format!("call_{index}");
                }
                if call.arguments.trim().is_empty() {
                    call.arguments = "{}".to_owned();
                }
                call
            })
            .collect();
        let finish_reason = self.finish_reason.unwrap_or(if tool_calls.is_empty() {
            FinishReason::Stop
        } else {
            FinishReason::ToolCalls
        });
        AggregatedChat {
            id: self.id,
            model: self.model,
            created: self.created,
            text: self.text,
            reasoning: self.reasoning,
            reasoning_parts: self.reasoning_parts,
            tool_calls,
            finish_reason,
            usage: self.usage,
            ttft_ms: self.ttft_ms,
            duration_ms,
        }
    }
}

/// Consumes `stream` into one response. An upstream error fails the call.
pub async fn aggregate_chat_stream(
    mut stream: ChatStream,
    model: &str,
) -> Result<AggregatedChat, AppError> {
    let mut aggregator = Aggregator::new(model);
    while let Some(frame) = stream.next().await {
        for event in &frame?.events {
            aggregator.push(event);
        }
    }
    Ok(aggregator.finish())
}

#[cfg(test)]
mod tests {
    use futures::stream;

    use super::*;
    use crate::llm::{ProviderError, StreamFrame};

    fn stream_of(frames: Vec<Result<StreamFrame, ProviderError>>) -> ChatStream {
        Box::pin(stream::iter(frames))
    }

    #[tokio::test]
    async fn collects_text_reasoning_tools_and_usage() {
        let frames = vec![
            Ok(StreamFrame::event(ChatEvent::Start {
                id: "msg_1".into(),
                model: "upstream".into(),
                created: Some(7),
            })),
            Ok(StreamFrame::events(vec![
                ChatEvent::ReasoningDelta {
                    text: "think".into(),
                },
                ChatEvent::ReasoningDelta { text: "ing".into() },
                ChatEvent::ReasoningSignature {
                    signature: "sig-1".into(),
                },
                ChatEvent::RedactedReasoning {
                    data: "opaque".into(),
                },
                ChatEvent::ReasoningDelta {
                    text: "more".into(),
                },
            ])),
            Ok(StreamFrame::events(vec![
                ChatEvent::TextDelta { text: "Hel".into() },
                ChatEvent::TextDelta { text: "lo".into() },
                ChatEvent::ToolCallStart {
                    index: 1,
                    id: "call_b".into(),
                    name: "b".into(),
                },
                ChatEvent::ToolCallStart {
                    index: 0,
                    id: "call_a".into(),
                    name: "a".into(),
                },
                ChatEvent::ToolCallDelta {
                    index: 0,
                    arguments: "{\"x\":".into(),
                },
                ChatEvent::ToolCallDelta {
                    index: 0,
                    arguments: "1}".into(),
                },
            ])),
            Ok(StreamFrame::events(vec![
                ChatEvent::Usage(Usage {
                    input_tokens: 10,
                    ..Usage::default()
                }),
                ChatEvent::Usage(Usage {
                    output_tokens: 4,
                    ..Usage::default()
                }),
                ChatEvent::Finish {
                    reason: FinishReason::ToolCalls,
                },
            ])),
        ];
        let chat = aggregate_chat_stream(stream_of(frames), "client-model")
            .await
            .expect("aggregate");
        assert_eq!(chat.id, "msg_1");
        assert_eq!(chat.model, "client-model");
        assert_eq!(chat.created, Some(7));
        assert_eq!(chat.text, "Hello");
        assert_eq!(chat.reasoning, "thinkingmore");
        assert_eq!(
            chat.reasoning_parts,
            vec![
                ContentPart::Thinking {
                    text: "thinking".into(),
                    signature: Some("sig-1".into()),
                },
                ContentPart::RedactedThinking {
                    data: "opaque".into()
                },
                ContentPart::Thinking {
                    text: "more".into(),
                    signature: None,
                },
            ]
        );
        assert_eq!(chat.tool_calls.len(), 2);
        assert_eq!(chat.tool_calls[0].name, "a");
        assert_eq!(chat.tool_calls[0].arguments, "{\"x\":1}");
        assert_eq!(chat.tool_calls[1].arguments, "{}");
        assert_eq!(chat.finish_reason, FinishReason::ToolCalls);
        assert_eq!((chat.usage.input_tokens, chat.usage.output_tokens), (10, 4));
        assert!(chat.ttft_ms.is_some());
        let message = chat.to_message();
        assert_eq!(message.role, Role::Assistant);
        assert_eq!(message.content.len(), 4);
        assert_eq!(message.text_content(), "Hello");
        assert_eq!(message.tool_calls.len(), 2);
    }

    #[tokio::test]
    async fn missing_finish_defaults_by_tool_calls() {
        let plain = aggregate_chat_stream(
            stream_of(vec![Ok(StreamFrame::event(ChatEvent::TextDelta {
                text: "x".into(),
            }))]),
            "m",
        )
        .await
        .expect("aggregate");
        assert_eq!(plain.finish_reason, FinishReason::Stop);
        assert!(plain.reasoning_parts.is_empty());
        let tools = aggregate_chat_stream(
            stream_of(vec![Ok(StreamFrame::event(ChatEvent::ToolCallDelta {
                index: 3,
                arguments: "{}".into(),
            }))]),
            "m",
        )
        .await
        .expect("aggregate");
        assert_eq!(tools.finish_reason, FinishReason::ToolCalls);
        assert_eq!(tools.tool_calls[0].id, "call_3");
    }

    #[tokio::test]
    async fn upstream_error_fails_the_aggregate() {
        let err = aggregate_chat_stream(
            stream_of(vec![
                Ok(StreamFrame::event(ChatEvent::TextDelta {
                    text: "x".into(),
                })),
                Err(ProviderError::Timeout("idle".into())),
            ]),
            "m",
        )
        .await
        .expect_err("error");
        assert_eq!(err.code(), "upstream_timeout");
    }
}
