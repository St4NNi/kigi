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

/// Usage from an OpenAI `usage` object. Cached prompt tokens are part of
/// `prompt_tokens` upstream; they move to `cache_read_input_tokens` here.
pub fn decode_usage(usage: &Value) -> Usage {
    let count = |v: Option<&Value>| v.and_then(Value::as_u64).unwrap_or(0);
    let prompt = count(usage.get("prompt_tokens"));
    let cached = count(usage.pointer("/prompt_tokens_details/cached_tokens"));
    Usage {
        input_tokens: prompt.saturating_sub(cached),
        output_tokens: count(usage.get("completion_tokens")),
        cache_read_input_tokens: cached.min(prompt),
        cache_creation_input_tokens: 0,
        reasoning_tokens: count(usage.pointer("/completion_tokens_details/reasoning_tokens")),
    }
}

pub fn decode_finish_reason(reason: &str) -> FinishReason {
    match reason {
        "stop" => FinishReason::Stop,
        "length" => FinishReason::Length,
        "tool_calls" | "function_call" => FinishReason::ToolCalls,
        "content_filter" => FinishReason::ContentFilter,
        other => FinishReason::Other(other.to_owned()),
    }
}

fn truncate(message: &str) -> String {
    message.chars().take(MAX_MESSAGE_CHARS).collect()
}

/// Maps an upstream error status and body (OpenAI `{"error": {...}}`, Ollama
/// `{"error": "..."}`) to a [`ProviderError`]. 401/403 never keep the body.
pub fn decode_error(status: u16, body: &str, retry_after_secs: Option<u64>) -> ProviderError {
    let parsed: Option<Value> = serde_json::from_str(body).ok();
    let error = parsed.as_ref().map(|v| v.get("error").unwrap_or(v));
    classify_error(status, error, retry_after_secs)
}

fn classify_error(
    status: u16,
    error: Option<&Value>,
    retry_after_secs: Option<u64>,
) -> ProviderError {
    let field = |key: &str| error.and_then(|e| e.get(key)).and_then(Value::as_str);
    let message = field("message")
        .or_else(|| error.and_then(Value::as_str))
        .map_or_else(|| format!("HTTP {status}"), truncate);
    let code = field("code").or_else(|| field("type")).unwrap_or("");
    let text = format!("{code} {message}").to_ascii_lowercase();
    let context = [
        "context_length",
        "context length",
        "context window",
        "maximum context",
    ]
    .iter()
    .any(|needle| text.contains(needle));
    match status {
        401 | 403 => ProviderError::Auth(format!("HTTP {status}")),
        429 => ProviderError::RateLimited {
            retry_after_secs,
            message,
        },
        404 if text.contains("model") => ProviderError::ModelNotFound(message),
        529 => ProviderError::Overloaded(message),
        503 if text.contains("overload") => ProviderError::Overloaded(message),
        400 | 413 | 422 if context => ProviderError::ContextLength(message),
        400 | 422 if text.contains("content_filter") || text.contains("content_policy") => {
            ProviderError::ContentFilter(message)
        }
        400 | 413 | 422 => ProviderError::InvalidRequest(message),
        _ => ProviderError::Http { status, message },
    }
}

/// An `{"error": ...}` object sent inside a stream.
fn stream_error(error: &Value) -> ProviderError {
    let status = error
        .get("code")
        .and_then(Value::as_u64)
        .and_then(|code| u16::try_from(code).ok())
        .filter(|code| (400..600).contains(code))
        .unwrap_or(502);
    classify_error(status, Some(error), None)
}

#[derive(Debug)]
struct ToolSlot {
    upstream_index: u64,
    id: String,
}

/// Decodes one streamed response, chunk by chunk. The finish reason is held
/// back until [`StreamDecoder::finish`] so that it follows the final usage.
#[derive(Debug)]
pub struct StreamDecoder {
    reasoning_fields: &'static [&'static str],
    fallback_id: String,
    fallback_model: String,
    started: bool,
    tools: Vec<ToolSlot>,
    finish: Option<FinishReason>,
}

impl StreamDecoder {
    /// `fallback_id` / `fallback_model` fill `Start` when chunks omit them.
    pub fn new(
        reasoning_fields: &'static [&'static str],
        fallback_id: impl Into<String>,
        fallback_model: impl Into<String>,
    ) -> Self {
        Self {
            reasoning_fields,
            fallback_id: fallback_id.into(),
            fallback_model: fallback_model.into(),
            started: false,
            tools: Vec::new(),
            finish: None,
        }
    }

    /// One Chat Completions chunk (an SSE `data:` payload other than `[DONE]`).
    pub fn decode_chat_sse_chunk(&mut self, data: &str) -> Result<Vec<ChatEvent>, ProviderError> {
        let (chunk, mut events) = self.open_chunk(data)?;
        for choice in first_choices(&chunk) {
            let delta = &choice["delta"];
            let reasoning = self
                .reasoning_fields
                .iter()
                .find_map(|field| delta[*field].as_str().filter(|s| !s.is_empty()));
            if let Some(text) = reasoning {
                events.push(ChatEvent::ReasoningDelta { text: text.into() });
            }
            if let Some(text) = delta["content"].as_str().filter(|s| !s.is_empty()) {
                events.push(ChatEvent::TextDelta { text: text.into() });
            }
            if let Some(calls) = delta["tool_calls"].as_array() {
                for (position, call) in calls.iter().enumerate() {
                    self.tool_call(position, call, &mut events);
                }
            }
            self.note_finish(choice);
        }
        push_usage(&chunk, &mut events);
        Ok(events)
    }

    /// One legacy Completions chunk.
    pub fn decode_completion_sse_chunk(
        &mut self,
        data: &str,
    ) -> Result<Vec<ChatEvent>, ProviderError> {
        let (chunk, mut events) = self.open_chunk(data)?;
        for choice in first_choices(&chunk) {
            if let Some(text) = choice["text"].as_str().filter(|s| !s.is_empty()) {
                events.push(ChatEvent::TextDelta { text: text.into() });
            }
            self.note_finish(choice);
        }
        push_usage(&chunk, &mut events);
        Ok(events)
    }

    /// The held-back `Finish`, once the stream ended. `stop` becomes
    /// `tool_calls` when the response made tool calls.
    pub fn finish(&mut self) -> Option<ChatEvent> {
        let reason = match self.finish.take()? {
            FinishReason::Stop if !self.tools.is_empty() => FinishReason::ToolCalls,
            reason => reason,
        };
        Some(ChatEvent::Finish { reason })
    }

    pub fn saw_finish(&self) -> bool {
        self.finish.is_some()
    }

    fn open_chunk(&mut self, data: &str) -> Result<(Value, Vec<ChatEvent>), ProviderError> {
        let chunk: Value = serde_json::from_str(data)
            .map_err(|_| ProviderError::Decode("invalid JSON in stream chunk".into()))?;
        if let Some(error) = chunk.get("error").filter(|e| !e.is_null()) {
            return Err(stream_error(error));
        }
        let mut events = Vec::new();
        if !self.started {
            self.started = true;
            let text =
                |key: &str, fallback: &str| chunk[key].as_str().unwrap_or(fallback).to_owned();
            events.push(ChatEvent::Start {
                id: text("id", &self.fallback_id),
                model: text("model", &self.fallback_model),
                created: chunk["created"].as_i64(),
            });
        }
        Ok((chunk, events))
    }

    fn note_finish(&mut self, choice: &Value) {
        if let Some(reason) = choice["finish_reason"].as_str() {
            self.finish = Some(decode_finish_reason(reason));
        }
    }

    /// Maps upstream tool call indices to call order. A new `id` always opens a
    /// new call, which also copes with servers that reuse index 0 for every call.
    fn tool_call(&mut self, position: usize, call: &Value, events: &mut Vec<ChatEvent>) {
        let upstream_index = call["index"].as_u64().unwrap_or(position as u64);
        let id = call["id"].as_str().filter(|s| !s.is_empty());
        let name = call["function"]["name"].as_str().unwrap_or("");
        let existing = match id {
            Some(id) => self.tools.iter().position(|slot| slot.id == id),
            None => self
                .tools
                .iter()
                .rposition(|s| s.upstream_index == upstream_index),
        };
        let index = match existing {
            Some(index) => index,
            None => {
                let id = id.map_or_else(|| format!("call_{}", self.tools.len()), str::to_owned);
                self.tools.push(ToolSlot {
                    upstream_index,
                    id: id.clone(),
                });
                let index = self.tools.len() - 1;
                events.push(ChatEvent::ToolCallStart {
                    index: u32::try_from(index).unwrap_or(u32::MAX),
                    id,
                    name: name.to_owned(),
                });
                index
            }
        };
        let arguments = match &call["function"]["arguments"] {
            Value::String(text) => text.clone(),
            Value::Null => String::new(),
            other => other.to_string(),
        };
        if !arguments.is_empty() {
            events.push(ChatEvent::ToolCallDelta {
                index: u32::try_from(index).unwrap_or(u32::MAX),
                arguments,
            });
        }
    }
}

/// Choices with index 0 (only `n = 1` is supported).
fn first_choices(chunk: &Value) -> impl Iterator<Item = &Value> {
    chunk["choices"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|choice| choice["index"].as_u64().unwrap_or(0) == 0)
}

fn push_usage(chunk: &Value, events: &mut Vec<ChatEvent>) {
    if let Some(usage) = chunk.get("usage").filter(|u| u.is_object()) {
        events.push(ChatEvent::Usage(decode_usage(usage)));
    }
}

#[derive(Deserialize)]
struct EmbedWire {
    #[serde(default)]
    model: Option<String>,
    data: Vec<EmbedItem>,
    #[serde(default)]
    usage: Option<Value>,
}

#[derive(Deserialize)]
struct EmbedItem {
    #[serde(default)]
    index: Option<u32>,
    embedding: Vec<f32>,
}

/// Embeddings response body -> [`EmbedResponse`], sorted by input index.
pub fn decode_embed_response(
    body: &[u8],
    fallback_model: &str,
) -> Result<EmbedResponse, ProviderError> {
    let wire: EmbedWire = serde_json::from_slice(body)
        .map_err(|_| ProviderError::Decode("invalid embeddings response".into()))?;
    let mut data: Vec<Embedding> = wire
        .data
        .into_iter()
        .enumerate()
        .map(|(position, item)| Embedding {
            index: item
                .index
                .unwrap_or_else(|| u32::try_from(position).unwrap_or(u32::MAX)),
            vector: item.embedding,
        })
        .collect();
    data.sort_by_key(|embedding| embedding.index);
    Ok(EmbedResponse {
        model: wire.model.unwrap_or_else(|| fallback_model.to_owned()),
        data,
        usage: wire.usage.as_ref().map(decode_usage).unwrap_or_default(),
    })
}

/// `GET /models` body -> discovered models. Reads the context window and
/// capabilities that vLLM, llama.cpp, Groq, Together and OpenRouter report.
pub fn decode_models_list(body: &[u8]) -> Result<Vec<DiscoveredModel>, ProviderError> {
    let list: Value = serde_json::from_slice(body)
        .map_err(|_| ProviderError::Decode("invalid model list".into()))?;
    let data = list["data"]
        .as_array()
        .ok_or_else(|| ProviderError::Decode("model list has no data array".into()))?;
    Ok(data.iter().filter_map(decode_model).collect())
}

fn decode_model(entry: &Value) -> Option<DiscoveredModel> {
    let id = entry["id"].as_str()?.to_owned();
    let number = |pointer: &str| {
        let value = entry.pointer(pointer).and_then(Value::as_u64)?;
        u32::try_from(value).ok()
    };
    let context_window = ["/context_length", "/max_model_len", "/context_window"]
        .into_iter()
        .chain(["/meta/n_ctx_train"])
        .find_map(number);
    let listed = |pointer: &str, item: &str| {
        let values = entry.pointer(pointer).and_then(Value::as_array);
        values.is_some_and(|values| values.iter().any(|v| v == item))
    };
    let mut capabilities = Vec::new();
    for (pointer, item, capability) in [
        ("/supported_parameters", "tools", ModelCapability::Tools),
        (
            "/supported_parameters",
            "reasoning",
            ModelCapability::Reasoning,
        ),
        (
            "/supported_parameters",
            "response_format",
            ModelCapability::JsonMode,
        ),
        (
            "/supported_parameters",
            "structured_outputs",
            ModelCapability::JsonSchema,
        ),
        (
            "/architecture/input_modalities",
            "image",
            ModelCapability::Vision,
        ),
    ] {
        if listed(pointer, item) {
            capabilities.push(capability);
        }
    }
    let embedding = matches!(entry["type"].as_str(), Some("embedding" | "embeddings"))
        || id.to_ascii_lowercase().contains("embed");
    Some(DiscoveredModel {
        display_name: entry["name"].as_str().map(str::to_owned),
        kind: if embedding {
            ModelKind::Embedding
        } else {
            ModelKind::Chat
        },
        capabilities,
        context_window,
        max_output_tokens: number("/top_provider/max_completion_tokens"),
        owned_by: entry["owned_by"].as_str().map(str::to_owned),
        id,
    })
}

