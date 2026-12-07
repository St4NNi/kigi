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

#[derive(Deserialize)]
struct EmbedWire {
    #[serde(default)]
    model: Option<String>,
    embeddings: Vec<Vec<f32>>,
    #[serde(default)]
    prompt_eval_count: Option<u64>,
}

#[derive(Deserialize)]
struct LegacyEmbed {
    embedding: Vec<f32>,
}

fn invalid_embeddings() -> ProviderError {
    ProviderError::Decode("invalid embeddings response".into())
}

/// One `/api/tags` entry, with `/api/show` details when they were available.
fn discovered(entry: &Value, show: Option<&Value>) -> Option<DiscoveredModel> {
    let id = entry["model"].as_str().or_else(|| entry["name"].as_str())?;
    let listed: Vec<&str> = show
        .and_then(|show| show["capabilities"].as_array())
        .map(|caps| caps.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let family = entry["details"]["family"].as_str().unwrap_or("");
    let embedding = if listed.is_empty() {
        family.contains("bert") || id.contains("embed")
    } else {
        listed.contains(&"embedding") && !listed.contains(&"completion")
    };
    let mut capabilities = Vec::new();
    for (name, capability) in [
        ("tools", ModelCapability::Tools),
        ("vision", ModelCapability::Vision),
        ("thinking", ModelCapability::Reasoning),
    ] {
        if listed.contains(&name) {
            capabilities.push(capability);
        }
    }
    if listed.contains(&"completion") {
        capabilities.extend([ModelCapability::JsonMode, ModelCapability::JsonSchema]);
    }
    let info = show.and_then(|show| show["model_info"].as_object());
    let context = info.and_then(|info| {
        let (_, value) = info
            .iter()
            .find(|(key, _)| key.ends_with(".context_length"))?;
        u32::try_from(value.as_u64()?).ok()
    });
    Some(DiscoveredModel {
        id: id.to_owned(),
        display_name: None,
        kind: if embedding {
            ModelKind::Embedding
        } else {
            ModelKind::Chat
        },
        capabilities,
        context_window: context,
        max_output_tokens: None,
        owned_by: None,
    })
}

#[derive(Debug)]
struct OllamaProvider {
    backend: BackendSnapshot,
    http: GuardedHttpClient,
    headers: HeaderMap,
    root: Url,
}

/// Builds the adapter for one backend.
pub fn build(config: ProviderConfig) -> Result<Arc<dyn LlmProvider>, ProviderError> {
    let headers = base_headers(&config.backend, AuthStyle::Bearer)?;
    let root = strip_suffix(&config.backend.base_url, &["/v1", "/api"]);
    Ok(Arc::new(OllamaProvider {
        backend: config.backend,
        http: config.http,
        headers,
        root,
    }))
}

impl OllamaProvider {
    fn url(&self, name: &str) -> Result<Url, ProviderError> {
        endpoint(&self.root, &["api", name])
    }

    fn post(
        &self,
        name: &str,
        body: &Value,
        accept: &str,
    ) -> Result<RequestBuilder, ProviderError> {
        let request = self.http.post(self.url(name)?).map_err(net_error)?;
        Ok(request
            .headers(self.headers.clone())
            .header(ACCEPT, accept)
            .json(body))
    }

    async fn get(&self, name: &str) -> Result<Value, ProviderError> {
        let request = self.http.get(self.url(name)?).map_err(net_error)?;
        let request = request
            .headers(self.headers.clone())
            .header(ACCEPT, "application/json");
        let timeouts = &self.backend.timeouts;
        let body = fetch(
            request,
            &self.backend,
            timeouts.first_byte,
            timeouts.total,
            MAX_JSON_BYTES,
        );
        serde_json::from_slice(&body.await?)
            .map_err(|_| ProviderError::Decode(format!("invalid /api/{name} response")))
    }

    async fn post_json(
        &self,
        name: &str,
        body: &Value,
        limits: &CallLimits,
    ) -> Result<Vec<u8>, ProviderError> {
        let request = self.post(name, body, "application/json")?;
        let wait = limits.first_byte_timeout;
        fetch(
            request,
            &self.backend,
            wait,
            limits.total_timeout,
            limits.max_response_bytes,
        )
        .await
    }

    async fn open_stream(
        &self,
        name: &str,
        body: &Value,
        limits: CallLimits,
        decoder: LineDecoder,
    ) -> Result<ChatStream, ProviderError> {
        let deadline = Instant::now() + limits.total_timeout;
        let request = self.post(name, body, "application/x-ndjson")?;
        let response = send(request, limits.first_byte_timeout.min(limits.total_timeout)).await?;
        if !response.status().is_success() {
            return Err(error_from(response, &self.backend, limits.idle_timeout).await);
        }
        Ok(line_stream(
            response.bytes_stream(),
            limits,
            deadline,
            decoder,
        ))
    }

    /// `/api/show` for one model; failures leave the model with tag details only.
    async fn show(&self, model: &str) -> Option<Value> {
        validate_model_name(model).ok()?;
        let limits = CallLimits {
            max_response_bytes: MAX_JSON_BYTES,
            ..CallLimits::from_backend(&self.backend.timeouts, &Default::default())
        };
        let body = self
            .post_json("show", &json!({ "model": model }), &limits)
            .await;
        serde_json::from_slice(&body.ok()?).ok()
    }

    /// Pre-`/api/embed` servers: one `/api/embeddings` call per input.
    async fn legacy_embed(
        &self,
        texts: &[&str],
        model: &str,
        limits: &CallLimits,
    ) -> Result<EmbedResponse, ProviderError> {
        let mut data = Vec::with_capacity(texts.len());
        for (index, text) in texts.iter().enumerate() {
            let body = json!({ "model": model, "prompt": text });
            let bytes = self.post_json("embeddings", &body, limits).await?;
            let wire: LegacyEmbed =
                serde_json::from_slice(&bytes).map_err(|_| invalid_embeddings())?;
            data.push(Embedding {
                index: u32::try_from(index).unwrap_or(u32::MAX),
                vector: wire.embedding,
            });
        }
        Ok(EmbedResponse {
            model: model.to_owned(),
            data,
            usage: Usage::default(),
        })
    }
}

#[async_trait]
impl LlmProvider for OllamaProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Ollama
    }

    fn dialect(&self) -> Dialect {
        Dialect::Ollama
    }

    fn backend(&self) -> &BackendSnapshot {
        &self.backend
    }

    async fn chat(&self, call: ChatCall) -> Result<ChatStream, ProviderError> {
        validate_model_name(&call.upstream_model)?;
        let body = encode_chat(
            &call.request,
            &call.upstream_model,
            &self.backend.extra_params,
        )?;
        let decoder = LineDecoder {
            id: format!("chatcmpl-{}", call.request_id),
            model: call.upstream_model,
            generate: false,
            started: false,
            tool_calls: 0,
        };
        self.open_stream("chat", &body, call.limits, decoder).await
    }

    async fn complete(&self, call: CompleteCall) -> Result<ChatStream, ProviderError> {
        validate_model_name(&call.upstream_model)?;
        let body = encode_generate(
            &call.request,
            &call.upstream_model,
            &self.backend.extra_params,
        )?;
        let decoder = LineDecoder {
            id: format!("cmpl-{}", call.request_id),
            model: call.upstream_model,
            generate: true,
            started: false,
            tool_calls: 0,
        };
        self.open_stream("generate", &body, call.limits, decoder)
            .await
    }

    async fn embed(&self, call: EmbedCall) -> Result<EmbedResponse, ProviderError> {
        let model = call.upstream_model.as_str();
        validate_model_name(model)?;
        let mut texts = Vec::with_capacity(call.request.input.len());
        for input in &call.request.input {
            match input {
                EmbedInput::Text(text) => texts.push(text.as_str()),
                EmbedInput::Tokens(_) => {
                    return Err(ProviderError::Unsupported(
                        "token inputs with Ollama".into(),
                    ));
                }
            }
        }
        let mut body = json!({ "model": model, "input": texts });
        if let Some(dimensions) = call.request.dimensions {
            body["dimensions"] = dimensions.into();
        }
        let bytes = match self.post_json("embed", &body, &call.limits).await {
            Err(ProviderError::Http { status: 404, .. }) => {
                return self.legacy_embed(&texts, model, &call.limits).await;
            }
            other => other?,
        };
        let wire: EmbedWire = serde_json::from_slice(&bytes).map_err(|_| invalid_embeddings())?;
        let data = wire
            .embeddings
            .into_iter()
            .enumerate()
            .map(|(index, vector)| Embedding {
                index: u32::try_from(index).unwrap_or(u32::MAX),
                vector,
            });
        Ok(EmbedResponse {
            model: wire.model.unwrap_or_else(|| model.to_owned()),
            data: data.collect(),
            usage: Usage {
                input_tokens: wire.prompt_eval_count.unwrap_or(0),
                ..Usage::default()
            },
        })
    }

    /// `/api/tags`, enriched with `/api/show` capabilities and context length.
    async fn list_models(&self) -> Result<Vec<DiscoveredModel>, ProviderError> {
        let tags = self.get("tags").await?;
        let entries: Vec<&Value> = tags["models"].as_array().into_iter().flatten().collect();
        let names: Vec<Option<String>> = entries
            .iter()
            .map(|e| e["model"].as_str().or_else(|| e["name"].as_str()))
            .map(|name| name.map(str::to_owned))
            .collect();
        let shows: Vec<Option<Value>> = futures::stream::iter(names)
            .map(|name: Option<String>| async move { self.show(&name?).await })
            .buffered(SHOW_CONCURRENCY)
            .collect()
            .await;
        let models = entries.iter().zip(&shows);
        Ok(models
            .filter_map(|(entry, show)| discovered(entry, show.as_ref()))
            .collect())
    }

    /// `/api/ps`: loaded models with VRAM use, context length and unload time.
    async fn loaded_models(&self) -> Result<Vec<LoadedModelInfo>, ProviderError> {
        let running = self.get("ps").await?;
        let entries = running["models"].as_array().into_iter().flatten();
        let loaded = entries.filter_map(|entry| {
            let id = entry["model"].as_str().or_else(|| entry["name"].as_str())?;
            Some(LoadedModelInfo {
                id: id.to_owned(),
                size_vram_bytes: entry["size_vram"].as_u64(),
                context_length: entry["context_length"]
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok()),
                expires_at: unix_time(&entry["expires_at"]),
            })
        });
        Ok(loaded.collect())
    }

    async fn health(&self) -> Result<(), ProviderError> {
        self.get("version").await.map(drop)
    }
}
