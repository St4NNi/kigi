//! Input token estimation (optional `tiktoken` feature).
//! Owned by the quota, pricing and usage workstream.
//!
//! Estimates feed budget reservations, so they lean high: the fallback
//! counts one token per two ASCII bytes and half the UTF-8 bytes (rounded
//! up) of every other character, which covers dense text such as digits,
//! base64 and CJK, and every estimate carries a 10% margin.

use crate::llm::{
    ChatRequest, CompleteRequest, ContentPart, EmbedInput, EmbedRequest, Message, ResponseFormat,
};

/// Framing tokens per chat message (role markers, separators).
const MESSAGE_OVERHEAD: u64 = 4;
/// Tokens that prime the assistant reply.
const REPLY_PRIMING: u64 = 3;
/// Flat charge per image; covers a high-detail image of about one megapixel.
const IMAGE_TOKENS: u64 = 1_600;
/// Flat charge per tool definition on top of its JSON text.
const TOOL_OVERHEAD: u64 = 10;

fn with_margin(tokens: u64) -> u64 {
    tokens.saturating_add(tokens.div_ceil(10))
}

#[cfg(not(feature = "tiktoken"))]
fn raw_text_tokens(text: &str) -> u64 {
    let (ascii, other) = text.chars().fold((0u64, 0u64), |(ascii, other), c| {
        if c.is_ascii() {
            (ascii + 1, other)
        } else {
            (ascii, other + len_tokens(c.len_utf8()).div_ceil(2))
        }
    });
    ascii.div_ceil(2).saturating_add(other)
}

#[cfg(feature = "tiktoken")]
fn raw_text_tokens(text: &str) -> u64 {
    // cl100k splits most text into more tokens than o200k, so it is the
    // safer choice for reservations.
    let tokens = tiktoken_rs::cl100k_base_singleton().encode_ordinary(text);
    u64::try_from(tokens.len()).unwrap_or(u64::MAX)
}

fn len_tokens(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

/// Estimated tokens of plain text, with margin.
pub fn estimate_text_tokens(text: &str) -> u64 {
    if text.is_empty() {
        return 0;
    }
    with_margin(raw_text_tokens(text))
}

fn json_tokens(value: &impl serde::Serialize) -> u64 {
    serde_json::to_string(value)
        .map(|json| estimate_text_tokens(&json))
        .unwrap_or(0)
}

fn part_tokens(part: &ContentPart) -> u64 {
    match part {
        ContentPart::Text { text, .. } | ContentPart::Thinking { text, .. } => {
            estimate_text_tokens(text)
        }
        ContentPart::Image { .. } => IMAGE_TOKENS,
        // Opaque encrypted reasoning: assume one token per four bytes.
        ContentPart::RedactedThinking { data } => len_tokens(data.len()).div_ceil(4),
    }
}

fn message_tokens(message: &Message) -> u64 {
    let content: u64 = message.content.iter().map(part_tokens).sum();
    let calls: u64 = message
        .tool_calls
        .iter()
        .map(|call| {
            estimate_text_tokens(&call.name)
                .saturating_add(estimate_text_tokens(&call.arguments))
                .saturating_add(MESSAGE_OVERHEAD)
        })
        .sum();
    let name = message.name.as_deref().map_or(0, estimate_text_tokens);
    content
        .saturating_add(calls)
        .saturating_add(name)
        .saturating_add(MESSAGE_OVERHEAD)
}

/// Estimated prompt tokens of a chat request: messages, tool definitions and
/// structured-output schemas.
pub fn estimate_chat_request_tokens(request: &ChatRequest) -> u64 {
    let messages: u64 = request.messages.iter().map(message_tokens).sum();
    let tools: u64 = request
        .tools
        .iter()
        .map(|tool| json_tokens(tool).saturating_add(TOOL_OVERHEAD))
        .sum();
    let schema = match &request.response_format {
        Some(ResponseFormat::JsonSchema { schema, .. }) => json_tokens(schema),
        Some(ResponseFormat::JsonObject) => TOOL_OVERHEAD,
        Some(ResponseFormat::Text) | None => 0,
    };
    messages
        .saturating_add(tools)
        .saturating_add(schema)
        .saturating_add(REPLY_PRIMING)
}

/// Estimated prompt tokens of a legacy text completion.
pub fn estimate_complete_request_tokens(request: &CompleteRequest) -> u64 {
    let suffix = request.suffix.as_deref().map_or(0, estimate_text_tokens);
    estimate_text_tokens(&request.prompt)
        .saturating_add(suffix)
        .saturating_add(REPLY_PRIMING)
}

/// Estimated input tokens of an embedding request. Pre-tokenized inputs
/// count exactly.
pub fn estimate_embed_request_tokens(request: &EmbedRequest) -> u64 {
    request
        .input
        .iter()
        .map(|input| match input {
            EmbedInput::Text(text) => estimate_text_tokens(text),
            EmbedInput::Tokens(tokens) => len_tokens(tokens.len()),
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::llm::{ImageSource, Role, ToolCall, ToolDefinition};

    #[test]
    fn text_estimate_is_deterministic_and_generous() {
        assert_eq!(estimate_text_tokens(""), 0);
        let english = "The quick brown fox jumps over the lazy dog.";
        let first = estimate_text_tokens(english);
        assert_eq!(first, estimate_text_tokens(english));
        // Real tokenizers give about 10 tokens for this sentence.
        assert!(first >= 10, "{first}");
        // CJK text needs about one token per character.
        assert!(estimate_text_tokens("你好世界你好世界") >= 8);
    }

    #[cfg(not(feature = "tiktoken"))]
    #[test]
    fn dense_text_is_not_underestimated() {
        // Digits and base64 often take a token per two or three characters.
        let digits = "8".repeat(1_000);
        assert!(estimate_text_tokens(&digits) >= 500);
        let base64 = "QUJDRA==".repeat(125);
        assert!(estimate_text_tokens(&base64) >= 500);
        // Rare CJK characters can split into two tokens each.
        assert!(estimate_text_tokens(&"龘".repeat(100)) >= 200);
    }

    #[test]
    fn chat_estimate_counts_images_tools_and_schemas() {
        let text_only = ChatRequest {
            model: "m".into(),
            messages: vec![Message::text(Role::User, "hello there")],
            ..ChatRequest::default()
        };
        let base = estimate_chat_request_tokens(&text_only);
        assert!(base > MESSAGE_OVERHEAD + REPLY_PRIMING);

        let mut rich = text_only.clone();
        rich.messages[0].content.push(ContentPart::Image {
            source: ImageSource::Url {
                url: "https://example.invalid/a.png".into(),
            },
            detail: None,
        });
        rich.messages.push(Message {
            tool_calls: vec![ToolCall {
                id: "c1".into(),
                name: "lookup".into(),
                arguments: "{\"q\":\"weather in Berlin\"}".into(),
            }],
            ..Message::new(Role::Assistant, Vec::new())
        });
        rich.tools.push(ToolDefinition {
            name: "lookup".into(),
            description: Some("Looks things up".into()),
            parameters: json!({"type": "object", "properties": {"q": {"type": "string"}}}),
            strict: None,
        });
        rich.response_format = Some(ResponseFormat::JsonSchema {
            name: "out".into(),
            schema: json!({"type": "object", "properties": {"answer": {"type": "string"}}}),
            strict: Some(true),
        });
        let estimate = estimate_chat_request_tokens(&rich);
        assert!(
            estimate >= base + IMAGE_TOKENS + 2 * TOOL_OVERHEAD,
            "{estimate}"
        );
    }

    #[test]
    fn completion_and_embedding_estimates() {
        let complete = CompleteRequest {
            model: "m".into(),
            prompt: "def add(a, b):".into(),
            suffix: Some("return a + b".into()),
            ..CompleteRequest::default()
        };
        assert!(estimate_complete_request_tokens(&complete) > REPLY_PRIMING);
        let embed = EmbedRequest {
            model: "m".into(),
            input: vec![
                EmbedInput::Tokens(vec![1, 2, 3, 4, 5]),
                EmbedInput::Text(String::new()),
            ],
            ..EmbedRequest::default()
        };
        assert_eq!(estimate_embed_request_tokens(&embed), 5);
    }
}
