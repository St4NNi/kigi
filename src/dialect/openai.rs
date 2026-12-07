//! OpenAI Chat Completions / Completions / Embeddings codec (IR <-> wire).
//! Owned by the OpenAI-compatible and Ollama providers workstream.
//!
//! Upstream direction: requests are encoded from the IR or forwarded from the
//! client body through an allowlist; streamed chunks decode into [`ChatEvent`]s.

use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::llm::{
    ChatEvent, ChatRequest, CompleteRequest, ContentPart, DiscoveredModel, EmbedRequest,
    EmbedResponse, Embedding, FinishReason, ImageSource, Message, ModelCapability, ModelKind,
    ProviderError, ResponseFormat, Role, ToolChoice, Usage,
};

/// Chat Completions fields forwarded in passthrough mode.
pub const ALLOWED_CHAT_FIELDS: &[&str] = &[
    "messages",
    "max_tokens",
    "max_completion_tokens",
    "temperature",
    "top_p",
    "stop",
    "seed",
    "presence_penalty",
    "frequency_penalty",
    "tools",
    "tool_choice",
    "parallel_tool_calls",
    "response_format",
    "reasoning_effort",
    "user",
    "stream_options",
    "logprobs",
    "top_logprobs",
];

/// Legacy Completions fields forwarded in passthrough mode.
pub const ALLOWED_COMPLETION_FIELDS: &[&str] = &[
    "prompt",
    "suffix",
    "max_tokens",
    "temperature",
    "top_p",
    "stop",
    "seed",
    "presence_penalty",
    "frequency_penalty",
    "echo",
    "logprobs",
    "user",
    "stream_options",
];

/// Longest error message kept from an upstream response.
const MAX_MESSAGE_CHARS: usize = 300;

/// Per-backend encoding choices, taken from the preset and the backend row.
#[derive(Debug, Clone, Copy)]
pub struct EncodeOptions<'a> {
    /// Add `stream_options.include_usage = true`.
    pub include_usage: bool,
    /// `max_tokens` or `max_completion_tokens`.
    pub max_tokens_field: &'a str,
    /// Backend `extra_params`: body fields admitted beyond the allowlist.
    pub extra_params: &'a [String],
}

/// Rejects model names that could change an upstream URL path.
pub fn validate_model_name(name: &str) -> Result<(), ProviderError> {
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b"._:/@-".contains(&b);
    if (1..=128).contains(&name.len()) && name.bytes().all(allowed) {
        Ok(())
    } else {
        Err(ProviderError::InvalidRequest(
            "invalid upstream model name".into(),
        ))
    }
}

/// The client's Chat Completions body reduced to the allowlist plus `extra_params`.
pub fn passthrough_chat_body(
    origin: &Value,
    upstream_model: &str,
    options: &EncodeOptions<'_>,
) -> Result<Value, ProviderError> {
    passthrough_body(origin, ALLOWED_CHAT_FIELDS, upstream_model, options)
}

/// The client's Completions body reduced to the allowlist plus `extra_params`.
pub fn passthrough_complete_body(
    origin: &Value,
    upstream_model: &str,
    options: &EncodeOptions<'_>,
) -> Result<Value, ProviderError> {
    passthrough_body(origin, ALLOWED_COMPLETION_FIELDS, upstream_model, options)
}

fn passthrough_body(
    origin: &Value,
    allowed: &[&str],
    upstream_model: &str,
    options: &EncodeOptions<'_>,
) -> Result<Value, ProviderError> {
    let Value::Object(source) = origin else {
        return Err(ProviderError::InvalidRequest(
            "request body must be a JSON object".into(),
        ));
    };
    let mut body = Map::new();
    for (key, value) in source {
        let admitted =
            allowed.contains(&key.as_str()) || options.extra_params.iter().any(|p| p == key);
        if admitted && key != "model" && key != "stream" {
            body.insert(key.clone(), value.clone());
        }
    }
    finish_body(&mut body, upstream_model, options);
    Ok(Value::Object(body))
}

/// Forces the upstream model, streaming and usage reporting.
fn finish_body(body: &mut Map<String, Value>, upstream_model: &str, options: &EncodeOptions<'_>) {
    body.insert("model".into(), upstream_model.into());
    body.insert("stream".into(), true.into());
    let stream_options = body.remove("stream_options");
    if options.include_usage {
        let mut stream_options = match stream_options {
            Some(Value::Object(map)) => map,
            _ => Map::new(),
        };
        stream_options.insert("include_usage".into(), true.into());
        body.insert("stream_options".into(), Value::Object(stream_options));
    }
}

/// Adds admitted extra fields that the codec did not set itself.
fn add_extras(body: &mut Map<String, Value>, extra: &Map<String, Value>, allowed: &[String]) {
    for (key, value) in extra {
        let reserved = matches!(key.as_str(), "model" | "stream" | "stream_options");
        if !reserved && allowed.iter().any(|p| p == key) && !body.contains_key(key) {
            body.insert(key.clone(), value.clone());
        }
    }
}

fn insert_opt<T: Into<Value>>(body: &mut Map<String, Value>, key: &str, value: Option<T>) {
    if let Some(value) = value {
        body.insert(key.to_owned(), value.into());
    }
}

/// IR -> Chat Completions request body (always streaming).
pub fn encode_chat_request(
    request: &ChatRequest,
    upstream_model: &str,
    options: &EncodeOptions<'_>,
) -> Value {
    let mut body = Map::new();
    let messages = request.messages.iter().map(encode_message).collect();
    body.insert("messages".into(), Value::Array(messages));
    insert_opt(&mut body, options.max_tokens_field, request.max_tokens);
    insert_opt(&mut body, "temperature", request.temperature);
    insert_opt(&mut body, "top_p", request.top_p);
    if !request.stop.is_empty() {
        body.insert("stop".into(), json!(request.stop));
    }
    insert_opt(&mut body, "seed", request.seed);
    insert_opt(&mut body, "presence_penalty", request.presence_penalty);
    insert_opt(&mut body, "frequency_penalty", request.frequency_penalty);
    if !request.tools.is_empty() {
        let tools = request.tools.iter().map(|tool| {
            let mut function = json!({ "name": tool.name, "parameters": tool.parameters });
            if let Some(description) = &tool.description {
                function["description"] = description.as_str().into();
            }
            if let Some(strict) = tool.strict {
                function["strict"] = strict.into();
            }
            json!({ "type": "function", "function": function })
        });
        body.insert("tools".into(), Value::Array(tools.collect()));
        insert_opt(
            &mut body,
            "parallel_tool_calls",
            request.parallel_tool_calls,
        );
        if let Some(choice) = &request.tool_choice {
            body.insert("tool_choice".into(), encode_tool_choice(choice));
        }
    }
    if let Some(format) = &request.response_format {
        body.insert("response_format".into(), encode_response_format(format));
    }
    let effort = request.reasoning.as_ref().and_then(|r| r.effort.as_deref());
    insert_opt(&mut body, "reasoning_effort", effort);
    insert_opt(&mut body, "user", request.user.as_deref());
    add_extras(&mut body, &request.extra, options.extra_params);
    finish_body(&mut body, upstream_model, options);
    Value::Object(body)
}

fn encode_message(message: &Message) -> Value {
    let role = match message.role {
        Role::System | Role::Developer => "system",
        Role::User => "user",
        Role::Assistant => "assistant",
        Role::Tool => "tool",
    };
    let mut out = json!({ "role": role });
    match message.role {
        Role::User => out["content"] = encode_user_content(&message.content),
        Role::Assistant if !message.tool_calls.is_empty() => {
            let text = message.text_content();
            out["content"] = if text.is_empty() {
                Value::Null
            } else {
                text.into()
            };
            let calls = message.tool_calls.iter().map(|call| {
                json!({
                    "id": call.id,
                    "type": "function",
                    "function": { "name": call.name, "arguments": call.arguments },
                })
            });
            out["tool_calls"] = Value::Array(calls.collect());
        }
        _ => out["content"] = message.text_content().into(),
    }
    if let Some(id) = &message.tool_call_id {
        out["tool_call_id"] = id.as_str().into();
    }
    if let Some(name) = message.name.as_deref().filter(|_| role != "tool") {
        out["name"] = name.into();
    }
    out
}

/// One text part becomes a string; anything else an array of text and image parts.
fn encode_user_content(parts: &[ContentPart]) -> Value {
    let mut out = Vec::new();
    for part in parts {
        match part {
            ContentPart::Text { text, .. } => out.push(json!({ "type": "text", "text": text })),
            ContentPart::Image { source, detail } => {
                let url = match source {
                    ImageSource::Url { url } => url.clone(),
                    ImageSource::Base64 { media_type, data } => {
                        format!("data:{media_type};base64,{data}")
                    }
                };
                let mut image = json!({ "url": url });
                if let Some(detail) = detail {
                    image["detail"] = detail.as_str().into();
                }
                out.push(json!({ "type": "image_url", "image_url": image }));
            }
            ContentPart::Thinking { .. } | ContentPart::RedactedThinking { .. } => {}
        }
    }
    match out.as_slice() {
        [] => Value::String(String::new()),
        [single] if single["type"] == "text" => single["text"].clone(),
        _ => Value::Array(out),
    }
}

fn encode_tool_choice(choice: &ToolChoice) -> Value {
    match choice {
        ToolChoice::Auto => "auto".into(),
        ToolChoice::None => "none".into(),
        ToolChoice::Required => "required".into(),
        ToolChoice::Tool { name } => json!({ "type": "function", "function": { "name": name } }),
    }
}

fn encode_response_format(format: &ResponseFormat) -> Value {
    match format {
        ResponseFormat::Text => json!({ "type": "text" }),
        ResponseFormat::JsonObject => json!({ "type": "json_object" }),
        ResponseFormat::JsonSchema {
            name,
            schema,
            strict,
        } => {
            let mut spec = json!({ "name": name, "schema": schema });
            if let Some(strict) = strict {
                spec["strict"] = (*strict).into();
            }
            json!({ "type": "json_schema", "json_schema": spec })
        }
    }
}

/// IR -> legacy Completions request body (always streaming).
pub fn encode_complete_request(
    request: &CompleteRequest,
    upstream_model: &str,
    options: &EncodeOptions<'_>,
) -> Value {
    let mut body = Map::new();
    body.insert("prompt".into(), request.prompt.as_str().into());
    insert_opt(&mut body, "suffix", request.suffix.as_deref());
    insert_opt(&mut body, "max_tokens", request.max_tokens);
    insert_opt(&mut body, "temperature", request.temperature);
    insert_opt(&mut body, "top_p", request.top_p);
    if !request.stop.is_empty() {
        body.insert("stop".into(), json!(request.stop));
    }
    insert_opt(&mut body, "seed", request.seed);
    insert_opt(&mut body, "presence_penalty", request.presence_penalty);
    insert_opt(&mut body, "frequency_penalty", request.frequency_penalty);
    if request.echo {
        body.insert("echo".into(), true.into());
    }
    insert_opt(&mut body, "user", request.user.as_deref());
    add_extras(&mut body, &request.extra, options.extra_params);
    finish_body(&mut body, upstream_model, options);
    Value::Object(body)
}

/// IR -> Embeddings request body. Vectors are always requested as floats.
pub fn encode_embed_request(request: &EmbedRequest, upstream_model: &str) -> Value {
    let mut body = json!({
        "model": upstream_model,
        "input": request.input,
        "encoding_format": "float",
    });
    if let Some(dimensions) = request.dimensions {
        body["dimensions"] = dimensions.into();
    }
    if let Some(user) = &request.user {
        body["user"] = user.as_str().into();
    }
    body
}
