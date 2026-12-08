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
    redact_errors, send, strip_suffix,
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
        let request = self
            .post(name, body, "application/x-ndjson")?
            .header(reqwest::header::ACCEPT_ENCODING, "identity");
        let response = send(request, limits.first_byte_timeout.min(limits.total_timeout)).await?;
        if !response.status().is_success() {
            return Err(error_from(response, &self.backend, limits.idle_timeout).await);
        }
        let stream = line_stream(response.bytes_stream(), limits, deadline, decoder);
        Ok(redact_errors(stream, &self.backend))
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

#[cfg(test)]
mod tests {
    use wiremock::matchers::{body_partial_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::ids::RequestId;
    use crate::llm::{EmbedRequest, ToolCall, ToolDefinition};
    use crate::providers::openai_compat::tests::{
        KEY, backend, chat_call, collect, events, last_body, provider, text,
    };

    const CHAT: &str = include_str!("../../tests/fixtures/ollama/chat_stream.ndjson");
    const TOOLS: &str = include_str!("../../tests/fixtures/ollama/tool_stream.ndjson");
    const GENERATE: &str = include_str!("../../tests/fixtures/ollama/generate_stream.ndjson");
    const TAGS: &str = include_str!("../../tests/fixtures/ollama/tags.json");
    const SHOW: &str = include_str!("../../tests/fixtures/ollama/show_qwen3.json");
    const PS: &str = include_str!("../../tests/fixtures/ollama/ps.json");
    const EMBED: &str = include_str!("../../tests/fixtures/ollama/embed.json");

    fn ndjson(body: &str) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_raw(body.as_bytes().to_vec(), "application/x-ndjson")
    }

    fn json_body(body: &str) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_raw(body.as_bytes().to_vec(), "application/json")
    }

    fn ollama(server: &MockServer, extra_params: &[&str]) -> Arc<dyn LlmProvider> {
        let mut backend = backend(server, ProviderKind::Ollama, "ollama", "");
        backend.extra_params = extra_params.iter().map(|p| (*p).to_owned()).collect();
        provider(backend)
    }

    fn image_request(source: ImageSource) -> ChatRequest {
        let parts = vec![
            ContentPart::text("what is this"),
            ContentPart::Image {
                source,
                detail: None,
            },
        ];
        ChatRequest {
            messages: vec![
                Message::text(Role::System, "be brief"),
                Message::new(Role::User, parts),
            ],
            max_tokens: Some(32),
            extra: Map::from_iter([
                ("keep_alive".to_owned(), json!("10m")),
                ("num_ctx".to_owned(), json!(8192)),
                ("evil".to_owned(), json!(1)),
            ]),
            ..ChatRequest::default()
        }
    }

    #[tokio::test]
    async fn chat_streams_thinking_text_and_usage() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .and(header("authorization", format!("Bearer {KEY}").as_str()))
            .respond_with(ndjson(CHAT))
            .mount(&server)
            .await;
        let base64 = ImageSource::Base64 {
            media_type: "image/png".into(),
            data: "AAAA".into(),
        };
        let llm = ollama(&server, &["keep_alive", "num_ctx"]);
        let stream = llm.chat(chat_call(image_request(base64.clone()), "qwen3:8b", false));
        let events = events(&collect(stream.await.expect("stream")).await);
        let start = ChatEvent::Start {
            id: "chatcmpl-req-1".into(),
            model: "qwen3:8b".into(),
            created: Some(1_767_225_600),
        };
        assert_eq!(events[0], start);
        let thinking = ChatEvent::ReasoningDelta {
            text: "User says hi.".into(),
        };
        assert_eq!(events[1], thinking);
        assert_eq!(text(&events), "Hello there!");
        let usage = Usage {
            input_tokens: 26,
            output_tokens: 12,
            ..Usage::default()
        };
        let finish = ChatEvent::Finish {
            reason: FinishReason::Stop,
        };
        assert_eq!(
            events[events.len() - 2..],
            [ChatEvent::Usage(usage), finish]
        );
        let body = last_body(&server).await;
        assert_eq!(
            (&body["model"], &body["stream"]),
            (&json!("qwen3:8b"), &json!(true))
        );
        assert_eq!(
            body["messages"][0],
            json!({"role": "system", "content": "be brief"})
        );
        assert_eq!(body["messages"][1]["images"], json!(["AAAA"]));
        assert_eq!(body["options"], json!({"num_predict": 32, "num_ctx": 8192}));
        assert_eq!(body["keep_alive"], "10m");
        assert!(body.get("evil").is_none());

        let llm = ollama(&server, &[]);
        let stream = llm.chat(chat_call(image_request(base64), "qwen3:8b", false));
        collect(stream.await.expect("stream")).await;
        let body = last_body(&server).await;
        assert!(body.get("keep_alive").is_none());
        assert_eq!(body["options"], json!({"num_predict": 32}));
    }

    #[tokio::test]
    async fn remote_image_urls_are_rejected() {
        let server = MockServer::start().await;
        let llm = ollama(&server, &[]);
        let url = ImageSource::Url {
            url: "http://169.254.169.254/latest".into(),
        };
        let err = llm
            .chat(chat_call(image_request(url), "qwen3:8b", false))
            .await;
        assert!(matches!(err.err(), Some(ProviderError::InvalidRequest(_))));
        assert!(
            server
                .received_requests()
                .await
                .expect("recording")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn tool_calls_get_synthesized_ids() {
        let server = MockServer::start().await;
        Mock::given(path("/api/chat"))
            .respond_with(ndjson(TOOLS))
            .mount(&server)
            .await;
        let mut assistant = Message::text(Role::Assistant, "");
        assistant.tool_calls = vec![ToolCall {
            id: "call_ollama_0".into(),
            name: "get_weather".into(),
            arguments: "{\"city\":\"Rome\"}".into(),
        }];
        let request = ChatRequest {
            messages: vec![
                Message::text(Role::User, "weather?"),
                assistant,
                Message::tool_result("call_ollama_0", "sunny", false),
            ],
            tools: vec![ToolDefinition {
                name: "get_weather".into(),
                description: None,
                parameters: json!({"type": "object"}),
                strict: None,
            }],
            ..ChatRequest::default()
        };
        let llm = ollama(&server, &[]);
        let stream = llm.chat(chat_call(request, "llama3.2", false)).await;
        let events = events(&collect(stream.expect("stream")).await);
        let calls: Vec<&ChatEvent> = events
            .iter()
            .filter(|e| {
                matches!(
                    e,
                    ChatEvent::ToolCallStart { .. } | ChatEvent::ToolCallDelta { .. }
                )
            })
            .collect();
        let start = |index, id: &str, name: &str| ChatEvent::ToolCallStart {
            index,
            id: id.into(),
            name: name.into(),
        };
        let delta = |index, arguments: &str| ChatEvent::ToolCallDelta {
            index,
            arguments: arguments.into(),
        };
        let expected = [
            start(0, "call_ollama_0", "get_weather"),
            delta(0, "{\"city\":\"Paris\"}"),
            start(1, "call_ollama_1", "get_time"),
            delta(1, "{\"tz\":\"CET\"}"),
        ];
        assert_eq!(calls, expected.iter().collect::<Vec<_>>());
        let finish = ChatEvent::Finish {
            reason: FinishReason::ToolCalls,
        };
        assert_eq!(events.last(), Some(&finish));
        let body = last_body(&server).await;
        let history = &body["messages"];
        assert_eq!(
            history[1]["tool_calls"][0]["function"]["arguments"],
            json!({"city": "Rome"})
        );
        assert_eq!(history[2]["tool_name"], "get_weather");
        assert_eq!(body["tools"][0]["function"]["name"], "get_weather");
    }

    #[tokio::test]
    async fn discovery_reads_tags_show_ps_and_version() {
        let server = MockServer::start().await;
        Mock::given(path("/api/tags"))
            .respond_with(json_body(TAGS))
            .mount(&server)
            .await;
        Mock::given(path("/api/show"))
            .and(body_partial_json(json!({"model": "qwen3:8b"})))
            .respond_with(json_body(SHOW))
            .mount(&server)
            .await;
        Mock::given(path("/api/ps"))
            .respond_with(json_body(PS))
            .mount(&server)
            .await;
        Mock::given(path("/api/version"))
            .respond_with(json_body(r#"{"version":"0.13.2"}"#))
            .mount(&server)
            .await;
        let llm = ollama(&server, &[]);
        let models = llm.list_models().await.expect("models");
        assert_eq!(models.len(), 2);
        assert_eq!(
            (models[0].id.as_str(), models[0].kind),
            ("qwen3:8b", ModelKind::Chat)
        );
        assert_eq!(models[0].context_window, Some(40960));
        let caps = [
            ModelCapability::Tools,
            ModelCapability::Reasoning,
            ModelCapability::JsonMode,
            ModelCapability::JsonSchema,
        ];
        assert_eq!(models[0].capabilities, caps);
        assert_eq!(models[1].kind, ModelKind::Embedding);
        let loaded = LoadedModelInfo {
            id: "qwen3:8b".into(),
            size_vram_bytes: Some(6_654_289_920),
            context_length: Some(8192),
            expires_at: Some(1_767_225_900),
        };
        assert_eq!(llm.loaded_models().await.expect("loaded"), vec![loaded]);
        llm.health().await.expect("health");
    }

    fn embed_call(model: &str) -> EmbedCall {
        EmbedCall {
            request_id: RequestId::from("req-4"),
            request: EmbedRequest {
                input: vec![EmbedInput::Text("a".into()), EmbedInput::Text("b".into())],
                ..EmbedRequest::default()
            },
            upstream_model: model.into(),
            limits: CallLimits::default(),
        }
    }

    #[tokio::test]
    async fn embeddings_fall_back_to_the_legacy_endpoint() {
        let server = MockServer::start().await;
        Mock::given(path("/api/embed"))
            .respond_with(json_body(EMBED))
            .mount(&server)
            .await;
        let response = ollama(&server, &[])
            .embed(embed_call("nomic-embed-text"))
            .await;
        let response = response.expect("embed");
        assert_eq!(response.data[1].vector, vec![0.04, 0.05, -0.06]);
        assert_eq!(response.usage.input_tokens, 8);
        assert_eq!(last_body(&server).await["input"], json!(["a", "b"]));

        let server = MockServer::start().await;
        Mock::given(path("/api/embed"))
            .respond_with(ResponseTemplate::new(404).set_body_string("404 page not found"))
            .mount(&server)
            .await;
        Mock::given(path("/api/embeddings"))
            .respond_with(json_body(r#"{"embedding":[0.5,0.25]}"#))
            .expect(2)
            .mount(&server)
            .await;
        let response = ollama(&server, &[])
            .embed(embed_call("nomic-embed-text"))
            .await;
        let response = response.expect("legacy embed");
        assert_eq!((response.data.len(), response.data[1].index), (2, 1));
        assert_eq!(last_body(&server).await["prompt"], "b");

        let server = MockServer::start().await;
        let missing = json!({"error": "model \"x\" not found, try pulling it first"});
        Mock::given(path("/api/embed"))
            .respond_with(ResponseTemplate::new(404).set_body_json(missing))
            .mount(&server)
            .await;
        let err = ollama(&server, &[]).embed(embed_call("x")).await.err();
        assert!(
            matches!(err, Some(ProviderError::ModelNotFound(_))),
            "{err:?}"
        );
    }

    fn generate_call() -> CompleteCall {
        CompleteCall {
            request_id: RequestId::from("req-5"),
            request: CompleteRequest {
                prompt: "Once".into(),
                suffix: Some("The end".into()),
                ..CompleteRequest::default()
            },
            upstream_model: "llama3.2".into(),
            passthrough: false,
            limits: CallLimits::default(),
        }
    }

    #[tokio::test]
    async fn generate_streams_completions() {
        let server = MockServer::start().await;
        Mock::given(path("/api/generate"))
            .respond_with(ndjson(GENERATE))
            .mount(&server)
            .await;
        let llm = ollama(&server, &[]);
        let events = events(&collect(llm.complete(generate_call()).await.expect("stream")).await);
        assert_eq!(text(&events), "Once upon a time");
        let usage = Usage {
            input_tokens: 3,
            output_tokens: 4,
            ..Usage::default()
        };
        assert!(events.contains(&ChatEvent::Usage(usage)));
        let finish = ChatEvent::Finish {
            reason: FinishReason::Length,
        };
        assert_eq!(events.last(), Some(&finish));
        let body = last_body(&server).await;
        assert_eq!(
            (&body["prompt"], &body["suffix"]),
            (&json!("Once"), &json!("The end"))
        );
    }

    #[tokio::test]
    async fn stream_errors_never_carry_the_key() {
        const PLAIN: &str = "plain-secret-0123456789";
        let server = MockServer::start().await;
        let line = json!({"error": format!("upstream proxy rejected key {PLAIN}")});
        Mock::given(path("/api/chat"))
            .respond_with(ndjson(&format!("{line}\n")))
            .mount(&server)
            .await;
        let mut snapshot = backend(&server, ProviderKind::Ollama, "ollama", "");
        snapshot.api_key = Some(secrecy::SecretString::from(PLAIN.to_owned()));
        let stream = provider(snapshot)
            .chat(chat_call(ChatRequest::default(), "qwen3:8b", false))
            .await
            .expect("stream");
        let frames = collect(stream).await;
        let Some(Err(err)) = frames.last() else {
            panic!("expected a stream error: {frames:?}");
        };
        let json = serde_json::to_string(err).expect("json");
        for text in [
            err.to_string(),
            format!("{err:?}"),
            err.public_message(),
            json,
        ] {
            assert!(!text.contains(PLAIN), "{text}");
        }
    }

    #[tokio::test]
    async fn oversized_lines_are_rejected() {
        let server = MockServer::start().await;
        let long = format!("{{\"response\":\"{}\",\"done\":false}}\n", "x".repeat(512));
        Mock::given(path("/api/generate"))
            .respond_with(ndjson(&long))
            .mount(&server)
            .await;
        let mut call = generate_call();
        call.limits.max_frame_bytes = 128;
        let frames = collect(ollama(&server, &[]).complete(call).await.expect("stream")).await;
        assert!(matches!(
            frames.last(),
            Some(Err(ProviderError::TooLarge(_)))
        ));
    }
}
