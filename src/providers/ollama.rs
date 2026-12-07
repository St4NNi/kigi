//! Ollama native adapter (`/api/chat`, `/api/generate`, `/api/embed`, `/api/tags`, `/api/ps`).
//! Owned by the OpenAI-compatible and Ollama providers workstream.
//!
//! `keep_alive`, `think` and model options such as `num_ctx` reach Ollama only
//! when the backend's `extra_params` admits them. Remote image URLs are never
//! fetched: only inline base64 images are accepted.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use futures::{Stream, StreamExt};
use reqwest::RequestBuilder;
use reqwest::header::{ACCEPT, HeaderMap};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::time::Instant;
use url::Url;

use super::openai_compat::{
    MAX_JSON_BYTES, base_headers, endpoint, error_from, fetch, frame_error, guard_body, net_error,
    send, strip_suffix,
};
use super::presets::AuthStyle;
use super::{
    BackendSnapshot, CallLimits, ChatCall, CompleteCall, EmbedCall, LlmProvider, ProviderConfig,
    ProviderKind,
};
use crate::dialect::openai::{decode_error, validate_model_name};
use crate::dialect::sse::ndjson_stream;
use crate::llm::{
    ChatEvent, ChatRequest, ChatStream, CompleteRequest, ContentPart, Dialect, DiscoveredModel,
    EmbedInput, EmbedResponse, Embedding, FinishReason, ImageSource, LoadedModelInfo, Message,
    ModelCapability, ModelKind, ProviderError, ReasoningMode, ResponseFormat, Role, StreamFrame,
    ToolChoice, Usage,
};
use crate::net::GuardedHttpClient;

/// Concurrent `/api/show` requests while listing models.
const SHOW_CONCURRENCY: usize = 4;

fn insert_opt<T: Into<Value>>(map: &mut Map<String, Value>, key: &str, value: Option<T>) {
    if let Some(value) = value {
        map.insert(key.to_owned(), value.into());
    }
}

/// Admitted extras: `keep_alive` and `think` go to the top level, the rest to `options`.
fn add_extras(body: &mut Value, extra: &Map<String, Value>, allowed: &[String]) {
    for (key, value) in extra {
        if !allowed.iter().any(|p| p == key) {
            continue;
        }
        match key.as_str() {
            "keep_alive" | "think" if body.get(key).is_none() => body[key] = value.clone(),
            "keep_alive" | "think" | "model" | "messages" | "prompt" | "stream" | "tools"
            | "format" | "options" | "images" => {}
            _ => {
                let options = body["options"].as_object_mut();
                if let Some(options) = options.filter(|o| !o.contains_key(key)) {
                    options.insert(key.clone(), value.clone());
                }
            }
        }
    }
    if body["options"].as_object().is_some_and(Map::is_empty)
        && let Some(body) = body.as_object_mut()
    {
        body.remove("options");
    }
}

fn sampling_options(
    max_tokens: Option<u32>,
    temperature: Option<f64>,
    top_p: Option<f64>,
    stop: &[String],
    seed: Option<i64>,
) -> Map<String, Value> {
    let mut options = Map::new();
    insert_opt(&mut options, "num_predict", max_tokens);
    insert_opt(&mut options, "temperature", temperature);
    insert_opt(&mut options, "top_p", top_p);
    if !stop.is_empty() {
        options.insert("stop".into(), json!(stop));
    }
    insert_opt(&mut options, "seed", seed);
    options
}

/// IR -> `/api/chat` body (always streaming).
fn encode_chat(
    request: &ChatRequest,
    model: &str,
    allowed: &[String],
) -> Result<Value, ProviderError> {
    let mut names = HashMap::new();
    let mut messages = Vec::with_capacity(request.messages.len());
    for message in &request.messages {
        messages.push(encode_message(message, &mut names)?);
    }
    let mut options = sampling_options(
        request.max_tokens,
        request.temperature,
        request.top_p,
        &request.stop,
        request.seed,
    );
    insert_opt(&mut options, "top_k", request.top_k);
    insert_opt(&mut options, "presence_penalty", request.presence_penalty);
    insert_opt(&mut options, "frequency_penalty", request.frequency_penalty);
    let mut body =
        json!({ "model": model, "messages": messages, "stream": true, "options": options });
    if !request.tools.is_empty() && request.tool_choice != Some(ToolChoice::None) {
        let tools = request.tools.iter().map(|tool| {
            let description = tool.description.as_deref().unwrap_or("");
            json!({ "type": "function", "function": {
                "name": tool.name, "description": description, "parameters": tool.parameters,
            }})
        });
        body["tools"] = Value::Array(tools.collect());
    }
    match &request.response_format {
        Some(ResponseFormat::JsonObject) => body["format"] = "json".into(),
        Some(ResponseFormat::JsonSchema { schema, .. }) => body["format"] = schema.clone(),
        Some(ResponseFormat::Text) | None => {}
    }
    if let Some(reasoning) = &request.reasoning {
        body["think"] = match (reasoning.mode, reasoning.effort.as_deref()) {
            (ReasoningMode::Disabled, _) => false.into(),
            (_, Some(effort @ ("low" | "medium" | "high"))) => effort.into(),
            _ => true.into(),
        };
    }
    add_extras(&mut body, &request.extra, allowed);
    Ok(body)
}

fn encode_message<'a>(
    message: &'a Message,
    names: &mut HashMap<&'a str, &'a str>,
) -> Result<Value, ProviderError> {
    let role = match message.role {
        Role::System | Role::Developer => "system",
        Role::User => "user",
        Role::Assistant => "assistant",
        Role::Tool => "tool",
    };
    let mut out = json!({ "role": role, "content": message.text_content() });
    let mut images = Vec::new();
    let mut thinking = String::new();
    for part in &message.content {
        match part {
            ContentPart::Image {
                source: ImageSource::Base64 { data, .. },
                ..
            } => images.push(data.as_str()),
            ContentPart::Image { .. } => {
                return Err(ProviderError::InvalidRequest(
                    "Ollama backends accept only inline base64 images".into(),
                ));
            }
            ContentPart::Thinking { text, .. } => thinking.push_str(text),
            ContentPart::Text { .. } | ContentPart::RedactedThinking { .. } => {}
        }
    }
    if !images.is_empty() {
        out["images"] = json!(images);
    }
    if message.role == Role::Assistant && !thinking.is_empty() {
        out["thinking"] = thinking.into();
    }
    if !message.tool_calls.is_empty() {
        let mut calls = Vec::with_capacity(message.tool_calls.len());
        for call in &message.tool_calls {
            names.insert(call.id.as_str(), call.name.as_str());
            let arguments: Value = match call.arguments.trim() {
                "" => json!({}),
                text => serde_json::from_str(text).map_err(|_| {
                    ProviderError::InvalidRequest("tool call arguments are not valid JSON".into())
                })?,
            };
            calls.push(json!({ "function": { "name": call.name, "arguments": arguments } }));
        }
        out["tool_calls"] = Value::Array(calls);
    }
    let tool_name = message.tool_call_id.as_deref().and_then(|id| names.get(id));
    if let (Role::Tool, Some(name)) = (message.role, tool_name) {
        out["tool_name"] = (*name).into();
    }
    Ok(out)
}

/// IR -> `/api/generate` body (always streaming).
fn encode_generate(
    request: &CompleteRequest,
    model: &str,
    allowed: &[String],
) -> Result<Value, ProviderError> {
    if request.echo {
        return Err(ProviderError::Unsupported(
            "echo with Ollama backends".into(),
        ));
    }
    let mut options = sampling_options(
        request.max_tokens,
        request.temperature,
        request.top_p,
        &request.stop,
        request.seed,
    );
    insert_opt(&mut options, "presence_penalty", request.presence_penalty);
    insert_opt(&mut options, "frequency_penalty", request.frequency_penalty);
    let mut body =
        json!({ "model": model, "prompt": request.prompt, "stream": true, "options": options });
    if let Some(suffix) = &request.suffix {
        body["suffix"] = suffix.as_str().into();
    }
    add_extras(&mut body, &request.extra, allowed);
    Ok(body)
}

fn unix_time(value: &Value) -> Option<i64> {
    let text = value.as_str()?;
    chrono::DateTime::parse_from_rfc3339(text)
        .ok()
        .map(|t| t.timestamp())
}

/// Decodes NDJSON stream lines from `/api/chat` or `/api/generate`.
#[derive(Debug)]
struct LineDecoder {
    id: String,
    model: String,
    generate: bool,
    started: bool,
    tool_calls: u32,
}

impl LineDecoder {
    /// Events for one line, and whether it was the final `done` line.
    fn decode(&mut self, line: &str) -> Result<(Vec<ChatEvent>, bool), ProviderError> {
        let chunk: Value = serde_json::from_str(line)
            .map_err(|_| ProviderError::Decode("invalid JSON line in stream".into()))?;
        if chunk.get("error").is_some_and(|e| !e.is_null()) {
            return Err(decode_error(500, line, None));
        }
        let mut events = Vec::new();
        if !self.started {
            self.started = true;
            events.push(ChatEvent::Start {
                id: self.id.clone(),
                model: chunk["model"].as_str().unwrap_or(&self.model).to_owned(),
                created: unix_time(&chunk["created_at"]),
            });
        }
        let message = &chunk["message"];
        let (thinking, content) = if self.generate {
            (&chunk["thinking"], &chunk["response"])
        } else {
            (&message["thinking"], &message["content"])
        };
        if let Some(text) = thinking.as_str().filter(|text| !text.is_empty()) {
            events.push(ChatEvent::ReasoningDelta { text: text.into() });
        }
        if let Some(text) = content.as_str().filter(|text| !text.is_empty()) {
            events.push(ChatEvent::TextDelta { text: text.into() });
        }
        for call in message["tool_calls"].as_array().into_iter().flatten() {
            self.tool_call(call, &mut events);
        }
        let done = chunk["done"].as_bool().unwrap_or(false);
        if done {
            let (input, output) = (&chunk["prompt_eval_count"], &chunk["eval_count"]);
            if input.is_u64() || output.is_u64() {
                events.push(ChatEvent::Usage(Usage {
                    input_tokens: input.as_u64().unwrap_or(0),
                    output_tokens: output.as_u64().unwrap_or(0),
                    ..Usage::default()
                }));
            }
            let reason = match chunk["done_reason"].as_str() {
                _ if self.tool_calls > 0 => FinishReason::ToolCalls,
                None | Some("stop") => FinishReason::Stop,
                Some("length") => FinishReason::Length,
                Some(other) => FinishReason::Other(other.to_owned()),
            };
            events.push(ChatEvent::Finish { reason });
        }
        Ok((events, done))
    }

    /// Ollama sends whole tool calls with object arguments and often no id.
    fn tool_call(&mut self, call: &Value, events: &mut Vec<ChatEvent>) {
        let index = self.tool_calls;
        self.tool_calls += 1;
        let id = call["id"].as_str().filter(|id| !id.is_empty());
        let arguments = match &call["function"]["arguments"] {
            Value::String(text) => text.clone(),
            Value::Null => "{}".to_owned(),
            other => other.to_string(),
        };
        events.push(ChatEvent::ToolCallStart {
            index,
            id: id.map_or_else(|| format!("call_ollama_{index}"), str::to_owned),
            name: call["function"]["name"].as_str().unwrap_or("").to_owned(),
        });
        events.push(ChatEvent::ToolCallDelta { index, arguments });
    }
}

/// NDJSON body -> frames, ending at the `done` line.
fn line_stream<S, E>(
    body: S,
    limits: CallLimits,
    deadline: Instant,
    mut decoder: LineDecoder,
) -> ChatStream
where
    S: Stream<Item = Result<Bytes, E>> + Send + 'static,
    E: Send + 'static,
{
    let mut lines = ndjson_stream(guard_body(body, &limits, deadline), limits.max_frame_bytes);
    Box::pin(async_stream::stream! {
        while let Some(item) = lines.next().await {
            let decoded = item.map_err(frame_error).and_then(|line| decoder.decode(&line));
            match decoded {
                Ok((events, done)) => {
                    if !events.is_empty() {
                        yield Ok(StreamFrame::events(events));
                    }
                    if done {
                        return;
                    }
                }
                Err(err) => {
                    yield Err(err);
                    return;
                }
            }
        }
        yield Err(ProviderError::Decode("upstream stream ended early".into()));
    })
}
