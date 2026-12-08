//! OpenAI-compatible adapter (llama.cpp, vLLM, LM Studio, LocalAI and cloud presets).
//! Owned by the OpenAI-compatible and Ollama providers workstream.
//!
//! Also holds the HTTP helpers the Ollama adapter shares: headers built from
//! scratch, first-byte / idle / total timeouts, bounded bodies and error
//! mapping that never carries the upstream URL or API key.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use futures::{Stream, StreamExt};
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderName, HeaderValue, RETRY_AFTER};
use reqwest::{RequestBuilder, Response};
use secrecy::ExposeSecret;
use serde_json::Value;
use tokio::time::Instant;
use url::Url;

use super::presets::{AuthStyle, PresetSpec, lookup_preset};
use super::{
    BackendSnapshot, CallLimits, ChatCall, CompleteCall, EmbedCall, LlmProvider, ProviderConfig,
    ProviderKind,
};
use crate::dialect::openai::{self as codec, EncodeOptions, StreamDecoder, validate_model_name};
use crate::dialect::sse::{FrameError, sse_stream};
use crate::llm::error::redact_secret;
use crate::llm::{
    ChatEvent, ChatRequest, ChatStream, ContentPart, Dialect, DiscoveredModel, EmbedResponse,
    FinishReason, ImageSource, LoadedModelInfo, ProviderError, RawFrame, StreamFrame,
};
use crate::net::client::read_limited;
use crate::net::{GuardedHttpClient, NetError};

/// Largest JSON body read for model lists, health checks and probes.
pub(super) const MAX_JSON_BYTES: usize = 16 * 1024 * 1024;
/// Largest error body read to build an error message.
const MAX_ERROR_BYTES: usize = 64 * 1024;
/// Azure `api-version` used when the backend sets none.
const AZURE_API_VERSION: &str = "2024-10-21";
/// Backend `extra_params` entry that lets a local backend fetch image URLs.
const ALLOW_REMOTE_IMAGES: &str = "allow_remote_image_urls";

/// Local backends must not fetch caller URLs, unless the admin allows it.
fn inline_images_only(backend: &BackendSnapshot) -> bool {
    backend.is_local
        && !backend
            .extra_params
            .iter()
            .any(|p| p == ALLOW_REMOTE_IMAGES)
}

fn inline(url: &str) -> bool {
    url.get(..5)
        .is_some_and(|s| s.eq_ignore_ascii_case("data:"))
}

fn remote_images() -> ProviderError {
    ProviderError::InvalidRequest("this backend accepts only inline base64 images".into())
}

/// A local backend would fetch caller-supplied image URLs from inside the
/// trusted network, so it takes inline images only unless the admin allows
/// URLs with [`ALLOW_REMOTE_IMAGES`].
pub(super) fn check_image_urls(
    backend: &BackendSnapshot,
    request: &ChatRequest,
) -> Result<(), ProviderError> {
    if !inline_images_only(backend) {
        return Ok(());
    }
    let remote = request.messages.iter().flat_map(|m| &m.content).any(|part| {
        matches!(part, ContentPart::Image { source: ImageSource::Url { url }, .. } if !inline(url))
    });
    if remote {
        return Err(remote_images());
    }
    Ok(())
}

/// An OpenAI `image_url` or an Anthropic `{"type": "url"}` source, at any
/// depth, that is not a `data:` URL.
fn has_remote_url(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.iter().any(has_remote_url),
        Value::Object(map) => {
            let url =
                |value: Option<&Value>| value.and_then(Value::as_str).is_some_and(|u| !inline(u));
            let image_url = match map.get("image_url") {
                Some(Value::Object(image)) => url(image.get("url")),
                other => url(other),
            };
            let source =
                map.get("type").and_then(Value::as_str) == Some("url") && url(map.get("url"));
            image_url || source || map.values().any(has_remote_url)
        }
        _ => false,
    }
}

/// [`check_image_urls`] on the final request body, which in passthrough also
/// holds blocks without an IR form (for example server tool results).
pub(super) fn check_body_image_urls(
    backend: &BackendSnapshot,
    body: &Value,
) -> Result<(), ProviderError> {
    if inline_images_only(backend) && has_remote_url(body) {
        return Err(remote_images());
    }
    Ok(())
}

/// Admin headers plus the auth header. Client headers are never forwarded.
pub(super) fn base_headers(
    backend: &BackendSnapshot,
    auth: AuthStyle,
) -> Result<HeaderMap, ProviderError> {
    let invalid = |what: &str| ProviderError::Internal(format!("invalid backend header {what}"));
    let mut headers = HeaderMap::new();
    for (name, value) in &backend.headers {
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| invalid("name"))?;
        let framing = ["host", "content-length", "transfer-encoding", "connection"];
        if framing.contains(&name.as_str()) || name == "content-type" || name == ACCEPT {
            continue;
        }
        headers.insert(
            name,
            HeaderValue::from_str(value).map_err(|_| invalid("value"))?,
        );
    }
    let Some(key) = &backend.api_key else {
        return Ok(headers);
    };
    let (name, value) = match auth {
        AuthStyle::Bearer => (AUTHORIZATION, format!("Bearer {}", key.expose_secret())),
        AuthStyle::ApiKeyHeader(name) => (
            HeaderName::from_bytes(name.as_bytes()).map_err(|_| invalid("name"))?,
            key.expose_secret().to_owned(),
        ),
        AuthStyle::None => return Ok(headers),
    };
    let mut value = HeaderValue::from_str(&value)
        .map_err(|_| ProviderError::Internal("backend API key is not a valid header".into()))?;
    value.set_sensitive(true);
    headers.insert(name, value);
    Ok(headers)
}

/// `base` with `segments` appended; query and fragment dropped.
pub(super) fn endpoint(base: &Url, segments: &[&str]) -> Result<Url, ProviderError> {
    let mut url = base.clone();
    url.set_query(None);
    url.set_fragment(None);
    url.path_segments_mut()
        .map_err(|()| ProviderError::Internal("backend URL cannot take a path".into()))?
        .pop_if_empty()
        .extend(segments);
    Ok(url)
}

/// `base` without the first matching path suffix (for example `/v1`).
pub(super) fn strip_suffix(base: &Url, suffixes: &[&str]) -> Url {
    let mut url = base.clone();
    let path = url.path().trim_end_matches('/').to_owned();
    if let Some(rest) = suffixes.iter().find_map(|s| path.strip_suffix(s)) {
        url.set_path(rest);
    }
    url
}

pub(super) fn net_error(err: NetError) -> ProviderError {
    match err {
        NetError::Blocked(_) => {
            ProviderError::Blocked("destination not allowed by network scope".into())
        }
        _ => ProviderError::Internal("invalid backend URL".into()),
    }
}

/// A send error without the URL. Guard refusals at DNS time become `Blocked`.
fn send_error(err: &reqwest::Error) -> ProviderError {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(current) = source {
        if let Some(NetError::Blocked(_)) = current.downcast_ref::<NetError>() {
            return net_error(NetError::Blocked(String::new()));
        }
        source = current.source();
    }
    if err.is_timeout() {
        ProviderError::Timeout("connect timed out".into())
    } else {
        ProviderError::Connect("connection to upstream failed".into())
    }
}

/// Sends `request`, waiting at most `wait` for the response headers.
pub(super) async fn send(
    request: RequestBuilder,
    wait: Duration,
) -> Result<Response, ProviderError> {
    match tokio::time::timeout(wait, request.send()).await {
        Err(_) => Err(ProviderError::Timeout("no response headers in time".into())),
        Ok(Err(err)) => Err(send_error(&err)),
        Ok(Ok(response)) => Ok(response),
    }
}

/// Maps a non-2xx response. 401/403 bodies are never read (they may echo
/// masked keys); other bodies have the backend key redacted.
pub(super) async fn error_from(
    response: Response,
    backend: &BackendSnapshot,
    wait: Duration,
) -> ProviderError {
    let status = response.status().as_u16();
    if matches!(status, 401 | 403) {
        return codec::decode_error(status, "", None);
    }
    let retry_after = response
        .headers()
        .get(RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse().ok());
    let body = match tokio::time::timeout(wait, read_limited(response, MAX_ERROR_BYTES)).await {
        Ok(Ok(body)) => String::from_utf8_lossy(&body).into_owned(),
        _ => String::new(),
    };
    let key = backend.api_key.as_ref().map(|key| key.expose_secret());
    codec::decode_error(status, &redact_secret(&body, key), retry_after)
}

/// Removes the backend key and credential shapes from every stream error,
/// including errors an upstream sends inside the stream.
pub(super) fn redact_errors(stream: ChatStream, backend: &BackendSnapshot) -> ChatStream {
    let key = backend.api_key.clone();
    Box::pin(stream.map(move |item| {
        item.map_err(|err| err.redacted(key.as_ref().map(|key| key.expose_secret())))
    }))
}

/// Sends `request` and reads a bounded 2xx body within `wait` (headers) and `total`.
pub(super) async fn fetch(
    request: RequestBuilder,
    backend: &BackendSnapshot,
    wait: Duration,
    total: Duration,
    limit: usize,
) -> Result<Vec<u8>, ProviderError> {
    let deadline = Instant::now() + total;
    let response = send(request, wait.min(total)).await?;
    if !response.status().is_success() {
        return Err(error_from(response, backend, wait).await);
    }
    match tokio::time::timeout_at(deadline, read_limited(response, limit)).await {
        Err(_) => Err(ProviderError::Timeout(
            "upstream response exceeded total timeout".into(),
        )),
        Ok(Err(NetError::TooLarge(limit))) => Err(ProviderError::TooLarge(format!(
            "response exceeds {limit} bytes"
        ))),
        Ok(Err(_)) => Err(ProviderError::Connect(
            "upstream response read failed".into(),
        )),
        Ok(Ok(body)) => Ok(body),
    }
}

/// Why a guarded body stopped.
#[derive(Debug, thiserror::Error)]
pub(super) enum BodyError {
    #[error("upstream stream idle timeout")]
    Idle,
    #[error("upstream call exceeded total timeout")]
    Total,
    #[error("response exceeds {0} bytes")]
    TooLarge(usize),
    #[error("upstream stream read failed")]
    Read,
}

/// Applies the idle timeout (any bytes count, keepalive comments too), the
/// total deadline and the response size limit to a body stream.
pub(super) fn guard_body<S, E>(
    body: S,
    limits: &CallLimits,
    deadline: Instant,
) -> impl Stream<Item = Result<Bytes, BodyError>> + Send + 'static
where
    S: Stream<Item = Result<Bytes, E>> + Send + 'static,
    E: Send + 'static,
{
    let idle = limits.idle_timeout;
    let max = limits.max_response_bytes;
    futures::stream::unfold(Some((Box::pin(body), 0usize)), move |state| async move {
        let (mut body, seen) = state?;
        let until = (Instant::now() + idle).min(deadline);
        let item = match tokio::time::timeout_at(until, body.next()).await {
            Err(_) if until >= deadline => Err(BodyError::Total),
            Err(_) => Err(BodyError::Idle),
            Ok(None) => return None,
            Ok(Some(Err(_))) => Err(BodyError::Read),
            Ok(Some(Ok(chunk))) if seen + chunk.len() <= max => {
                let seen = seen + chunk.len();
                return Some((Ok(chunk), Some((body, seen))));
            }
            Ok(Some(Ok(_))) => Err(BodyError::TooLarge(max)),
        };
        Some((item, None))
    })
}

pub(super) fn frame_error(err: FrameError) -> ProviderError {
    if let FrameError::Io(io) = &err
        && let Some(body) = io.get_ref().and_then(|e| e.downcast_ref::<BodyError>())
    {
        return match body {
            BodyError::Idle | BodyError::Total => ProviderError::Timeout(body.to_string()),
            BodyError::TooLarge(_) => ProviderError::TooLarge(body.to_string()),
            BodyError::Read => ProviderError::Connect(body.to_string()),
        };
    }
    ProviderError::from(err)
}

/// One streaming call in flight.
struct StreamContext {
    limits: CallLimits,
    deadline: Instant,
    decoder: StreamDecoder,
    passthrough: bool,
    completion: bool,
}

/// SSE body -> frames. The finish event is emitted at `[DONE]`, after usage.
/// In passthrough mode every frame carries its raw chunk, `[DONE]` included.
fn event_stream<S, E>(body: S, mut ctx: StreamContext) -> ChatStream
where
    S: Stream<Item = Result<Bytes, E>> + Send + 'static,
    E: Send + 'static,
{
    let guarded = guard_body(body, &ctx.limits, ctx.deadline);
    let mut frames = sse_stream(guarded, ctx.limits.max_frame_bytes);
    Box::pin(async_stream::stream! {
        while let Some(item) = frames.next().await {
            let event = match item {
                Ok(event) if event.data.trim().is_empty() => continue,
                Ok(event) => event,
                Err(err) => {
                    yield Err(frame_error(err));
                    return;
                }
            };
            let done = event.is_done();
            let events = if done {
                let stop = ChatEvent::Finish { reason: FinishReason::Stop };
                vec![ctx.decoder.finish().unwrap_or(stop)]
            } else {
                let decoded = if ctx.completion {
                    ctx.decoder.decode_completion_sse_chunk(&event.data)
                } else {
                    ctx.decoder.decode_chat_sse_chunk(&event.data)
                };
                match decoded {
                    Ok(events) => events,
                    Err(err) => {
                        yield Err(err);
                        return;
                    }
                }
            };
            let raw = ctx.passthrough.then(|| RawFrame {
                dialect: Dialect::OpenAi,
                event: event.event,
                data: Bytes::from(event.data),
            });
            if !events.is_empty() || raw.is_some() {
                yield Ok(StreamFrame { events, raw });
            }
            if done {
                return;
            }
        }
        match ctx.decoder.finish() {
            Some(finish) => yield Ok(StreamFrame::event(finish)),
            None => yield Err(ProviderError::Decode("upstream stream ended early".into())),
        }
    })
}

#[derive(Debug)]
struct OpenAiCompat {
    backend: BackendSnapshot,
    http: GuardedHttpClient,
    preset: PresetSpec,
    headers: HeaderMap,
}

/// Builds the adapter for one backend.
pub fn build(config: ProviderConfig) -> Result<Arc<dyn LlmProvider>, ProviderError> {
    let preset = lookup_preset(config.backend.preset.as_deref());
    let headers = base_headers(&config.backend, preset.flags.auth_style)?;
    Ok(Arc::new(OpenAiCompat {
        backend: config.backend,
        http: config.http,
        preset,
        headers,
    }))
}

impl OpenAiCompat {
    fn options(&self) -> EncodeOptions<'_> {
        EncodeOptions {
            include_usage: self.preset.flags.supports_include_usage,
            max_tokens_field: self.preset.flags.max_tokens_field,
            extra_params: &self.backend.extra_params,
        }
    }

    fn azure_url(&self, segments: &[&str]) -> Result<Url, ProviderError> {
        let root = strip_suffix(&self.backend.base_url, &["/openai/v1", "/openai"]);
        let mut url = endpoint(&root, segments)?;
        let version = self.backend.api_version.as_deref();
        url.query_pairs_mut()
            .append_pair("api-version", version.unwrap_or(AZURE_API_VERSION));
        Ok(url)
    }

    /// URL of an inference operation; Azure puts the model in the path.
    fn operation_url(&self, model: &str, operation: &[&str]) -> Result<Url, ProviderError> {
        validate_model_name(model)?;
        if !self.preset.flags.azure_deployment_urls {
            return endpoint(&self.backend.base_url, operation);
        }
        if model.contains('/') || model.chars().all(|c| c == '.') {
            return Err(ProviderError::InvalidRequest(
                "invalid Azure deployment name".into(),
            ));
        }
        let mut segments = vec!["openai", "deployments", model];
        segments.extend_from_slice(operation);
        self.azure_url(&segments)
    }

    fn models_url(&self) -> Result<Url, ProviderError> {
        if self.preset.flags.azure_deployment_urls {
            self.azure_url(&["openai", "models"])
        } else {
            endpoint(&self.backend.base_url, &["models"])
        }
    }

    async fn get(&self, url: Url) -> Result<Vec<u8>, ProviderError> {
        let request = self.http.get(url).map_err(net_error)?;
        let request = request
            .headers(self.headers.clone())
            .header(ACCEPT, "application/json");
        let timeouts = &self.backend.timeouts;
        fetch(
            request,
            &self.backend,
            timeouts.first_byte,
            timeouts.total,
            MAX_JSON_BYTES,
        )
        .await
    }

    fn post(
        &self,
        url: Url,
        body: &Value,
        accept: &'static str,
    ) -> Result<RequestBuilder, ProviderError> {
        let request = self.http.post(url).map_err(net_error)?;
        Ok(request
            .headers(self.headers.clone())
            .header(ACCEPT, accept)
            .json(body))
    }

    async fn open_stream(
        &self,
        url: Url,
        body: &Value,
        limits: CallLimits,
        decoder: StreamDecoder,
        passthrough: bool,
        completion: bool,
    ) -> Result<ChatStream, ProviderError> {
        let deadline = Instant::now() + limits.total_timeout;
        let request = self
            .post(url, body, "text/event-stream")?
            .header(reqwest::header::ACCEPT_ENCODING, "identity");
        let wait = limits.first_byte_timeout.min(limits.total_timeout);
        let response = send(request, wait).await?;
        if !response.status().is_success() {
            return Err(error_from(response, &self.backend, limits.idle_timeout).await);
        }
        let ctx = StreamContext {
            limits,
            deadline,
            decoder,
            passthrough,
            completion,
        };
        let stream = event_stream(response.bytes_stream(), ctx);
        Ok(redact_errors(stream, &self.backend))
    }

    /// A llama.cpp probe (`/props`, `/slots`); disabled or failing probes give `None`.
    async fn probe(&self, name: &str) -> Option<Value> {
        let root = strip_suffix(&self.backend.base_url, &["/v1"]);
        let body = self.get(endpoint(&root, &[name]).ok()?).await.ok()?;
        serde_json::from_slice(&body).ok()
    }
}

#[async_trait]
impl LlmProvider for OpenAiCompat {
    fn kind(&self) -> ProviderKind {
        ProviderKind::OpenaiCompat
    }

    fn dialect(&self) -> Dialect {
        Dialect::OpenAi
    }

    fn backend(&self) -> &BackendSnapshot {
        &self.backend
    }

    async fn chat(&self, call: ChatCall) -> Result<ChatStream, ProviderError> {
        check_image_urls(&self.backend, &call.request)?;
        let url = self.operation_url(&call.upstream_model, &["chat", "completions"])?;
        let options = self.options();
        let body = match &call.request.origin {
            Some(origin) if call.passthrough && origin.dialect == Dialect::OpenAi => {
                codec::passthrough_chat_body(&origin.body, &call.upstream_model, &options)?
            }
            _ => codec::encode_chat_request(&call.request, &call.upstream_model, &options),
        };
        check_body_image_urls(&self.backend, &body)?;
        let fields = self.preset.flags.reasoning_fields;
        let id = format!("chatcmpl-{}", call.request_id);
        let decoder = StreamDecoder::new(fields, id, call.upstream_model);
        self.open_stream(url, &body, call.limits, decoder, call.passthrough, false)
            .await
    }

    async fn complete(&self, call: CompleteCall) -> Result<ChatStream, ProviderError> {
        let url = self.operation_url(&call.upstream_model, &["completions"])?;
        let options = self.options();
        let body = match &call.request.origin {
            Some(origin) if call.passthrough && origin.dialect == Dialect::OpenAi => {
                codec::passthrough_complete_body(&origin.body, &call.upstream_model, &options)?
            }
            _ => codec::encode_complete_request(&call.request, &call.upstream_model, &options),
        };
        let fields = self.preset.flags.reasoning_fields;
        let id = format!("cmpl-{}", call.request_id);
        let decoder = StreamDecoder::new(fields, id, call.upstream_model);
        self.open_stream(url, &body, call.limits, decoder, call.passthrough, true)
            .await
    }

    async fn embed(&self, call: EmbedCall) -> Result<EmbedResponse, ProviderError> {
        let url = self.operation_url(&call.upstream_model, &["embeddings"])?;
        let body = codec::encode_embed_request(&call.request, &call.upstream_model);
        let request = self.post(url, &body, "application/json")?;
        let limits = &call.limits;
        let wait = limits.first_byte_timeout;
        let bytes = fetch(
            request,
            &self.backend,
            wait,
            limits.total_timeout,
            limits.max_response_bytes,
        );
        codec::decode_embed_response(&bytes.await?, &call.upstream_model)
    }

    /// Azure deployments cannot be listed with the data-plane key; they are configured by hand.
    async fn list_models(&self) -> Result<Vec<DiscoveredModel>, ProviderError> {
        if self.preset.flags.azure_deployment_urls {
            return Ok(Vec::new());
        }
        codec::decode_models_list(&self.get(self.models_url()?).await?)
    }

    /// llama.cpp: the served model with the runtime context from `/props` or `/slots`.
    async fn loaded_models(&self) -> Result<Vec<LoadedModelInfo>, ProviderError> {
        let flags = self.preset.flags;
        if !flags.supports_props && !flags.supports_slots {
            return Ok(Vec::new());
        }
        let models = self.list_models().await?;
        let props = if flags.supports_props {
            self.probe("props").await
        } else {
            None
        };
        let slots = if flags.supports_slots {
            self.probe("slots").await
        } else {
            None
        };
        let n_ctx = props
            .as_ref()
            .and_then(|props| props.pointer("/default_generation_settings/n_ctx"))
            .or_else(|| slots.as_ref().and_then(|slots| slots.pointer("/0/n_ctx")))
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok());
        let loaded = models.into_iter().map(|model| LoadedModelInfo {
            context_length: n_ctx.or(model.context_window),
            id: model.id,
            size_vram_bytes: None,
            expires_at: None,
        });
        Ok(loaded.collect())
    }

    /// `/health` where the preset has one (503 means a model is loading),
    /// otherwise or when it is missing the model list.
    async fn health(&self) -> Result<(), ProviderError> {
        let path = self.preset.flags.health_path.trim_start_matches('/');
        if !path.is_empty() {
            let root = strip_suffix(&self.backend.base_url, &["/v1"]);
            let segments: Vec<&str> = path.split('/').collect();
            match self.get(endpoint(&root, &segments)?).await {
                Ok(_) => return Ok(()),
                Err(ProviderError::Http { status: 503, .. } | ProviderError::Overloaded(_)) => {
                    return Err(ProviderError::Overloaded(
                        "backend is loading a model".into(),
                    ));
                }
                Err(ProviderError::Http {
                    status: 404 | 405 | 501,
                    ..
                }) => {}
                Err(err) => return Err(err),
            }
        }
        self.get(self.models_url()?).await.map(drop)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;

    use futures::stream;
    use secrecy::SecretString;
    use serde_json::json;
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::config::TlsConfig;
    use crate::crypto::pq::build_pq_client_tls_config_with_roots;
    use crate::ids::{BackendId, RequestId};
    use crate::llm::{
        ChatRequest, CompleteRequest, EmbedInput, EmbedRequest, Message, OriginBody, Role, Usage,
    };
    use crate::net::{HttpClientFactory, NetGuard, NetworkScope};
    use crate::providers::{BackendTimeouts, ProviderFactory};

    pub(crate) const KEY: &str = "sk-test-secret-key";
    const CHAT_SSE: &str = include_str!("../../tests/fixtures/openai/chat_stream.sse");
    const TOOL_SSE: &str = include_str!("../../tests/fixtures/openai/tool_stream.sse");
    const COMPLETION_SSE: &str = include_str!("../../tests/fixtures/openai/completion_stream.sse");
    const MODELS: &str = include_str!("../../tests/fixtures/openai/llamacpp_models.json");
    const PROPS: &str = include_str!("../../tests/fixtures/openai/llamacpp_props.json");
    const SLOTS: &str = include_str!("../../tests/fixtures/openai/llamacpp_slots.json");
    const EMBEDDINGS: &str = include_str!("../../tests/fixtures/openai/embeddings.json");

    pub(crate) fn backend(
        server: &MockServer,
        kind: ProviderKind,
        preset: &str,
        base_path: &str,
    ) -> BackendSnapshot {
        BackendSnapshot {
            id: BackendId::from("backend-1"),
            name: "test".into(),
            kind,
            preset: Some(preset.into()),
            base_url: Url::parse(&format!("{}{base_path}", server.uri())).expect("url"),
            network_scope: NetworkScope::Loopback,
            api_key: Some(SecretString::from(KEY.to_owned())),
            headers: BTreeMap::new(),
            extra_params: Vec::new(),
            api_version: None,
            enabled: true,
            is_local: true,
            priority: 0,
            weight: 1,
            max_concurrency: None,
            timeouts: BackendTimeouts::default(),
        }
    }

    pub(crate) fn provider(backend: BackendSnapshot) -> Arc<dyn LlmProvider> {
        let roots = rustls::RootCertStore::empty();
        let tls = build_pq_client_tls_config_with_roots(&TlsConfig::default(), roots).expect("tls");
        let http = HttpClientFactory::new(Arc::new(NetGuard::new(Vec::new())), Arc::new(tls));
        ProviderFactory::new(http).build(backend).expect("provider")
    }

    pub(crate) async fn collect(stream: ChatStream) -> Vec<Result<StreamFrame, ProviderError>> {
        stream.collect().await
    }

    pub(crate) fn events(frames: &[Result<StreamFrame, ProviderError>]) -> Vec<ChatEvent> {
        let frames = frames.iter().map(|frame| frame.as_ref().expect("frame"));
        frames.flat_map(|frame| frame.events.clone()).collect()
    }

    pub(crate) fn text(events: &[ChatEvent]) -> String {
        let deltas = events.iter().filter_map(|event| match event {
            ChatEvent::TextDelta { text } => Some(text.as_str()),
            _ => None,
        });
        deltas.collect()
    }

    pub(crate) async fn last_body(server: &MockServer) -> Value {
        let requests = server.received_requests().await.expect("recording");
        serde_json::from_slice(&requests.last().expect("request").body).expect("json")
    }

    pub(crate) fn chat_call(request: ChatRequest, model: &str, passthrough: bool) -> ChatCall {
        ChatCall {
            request_id: RequestId::from("req-1"),
            request,
            upstream_model: model.into(),
            passthrough,
            limits: CallLimits::default(),
        }
    }

    fn sse(body: &str) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_raw(body.as_bytes().to_vec(), "text/event-stream")
    }

    fn json_body(body: &str) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_raw(body.as_bytes().to_vec(), "application/json")
    }

    fn hello() -> ChatRequest {
        ChatRequest {
            model: "local".into(),
            messages: vec![Message::text(Role::User, "hi")],
            max_tokens: Some(16),
            ..ChatRequest::default()
        }
    }

    #[tokio::test]
    async fn chat_streams_text_reasoning_and_usage() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .and(header("authorization", format!("Bearer {KEY}").as_str()))
            .respond_with(sse(CHAT_SSE))
            .expect(1)
            .mount(&server)
            .await;
        let llm = provider(backend(&server, ProviderKind::OpenaiCompat, "vllm", "/v1"));
        let stream = llm.chat(chat_call(hello(), "qwen3-8b", false)).await;
        let frames = collect(stream.expect("stream")).await;
        assert!(
            frames
                .iter()
                .all(|f| f.as_ref().is_ok_and(|f| f.raw.is_none()))
        );
        let events = events(&frames);
        let start = ChatEvent::Start {
            id: "chatcmpl-1".into(),
            model: "qwen3-8b".into(),
            created: Some(1_767_225_600),
        };
        assert_eq!(events[0], start);
        assert_eq!(text(&events), "Hello there!");
        let reasoning = "The user greets.".into();
        assert!(events.contains(&ChatEvent::ReasoningDelta { text: reasoning }));
        let usage = Usage {
            input_tokens: 176,
            output_tokens: 42,
            cache_read_input_tokens: 1024,
            cache_creation_input_tokens: 0,
            reasoning_tokens: 12,
        };
        let finish = ChatEvent::Finish {
            reason: FinishReason::Stop,
        };
        assert_eq!(
            events[events.len() - 2..],
            [ChatEvent::Usage(usage), finish]
        );
        assert_eq!(usage.total_input_tokens(), 1200);
        let body = last_body(&server).await;
        assert_eq!(
            (&body["model"], &body["stream"]),
            (&json!("qwen3-8b"), &json!(true))
        );
        assert_eq!(body["max_tokens"], 16);
        assert_eq!(body["stream_options"]["include_usage"], true);
    }

    #[tokio::test]
    async fn passthrough_strips_fields_and_attaches_raw_frames() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(sse(CHAT_SSE))
            .mount(&server)
            .await;
        let llm = provider(backend(
            &server,
            ProviderKind::OpenaiCompat,
            "openai",
            "/v1",
        ));
        let mut request = hello();
        request.origin = Some(OriginBody {
            dialect: Dialect::OpenAi,
            body: json!({
                "model": "alias", "messages": [{"role": "user", "content": "hi"}],
                "stream": false, "service_tier": "priority", "store": true, "n": 2,
                "temperature": 0.1,
            }),
        });
        let stream = llm.chat(chat_call(request, "gpt-4o", true)).await;
        let frames: Vec<StreamFrame> = collect(stream.expect("stream"))
            .await
            .into_iter()
            .map(|frame| frame.expect("frame"))
            .collect();
        assert_eq!(frames.len(), 7);
        for frame in &frames {
            let raw = frame.raw.as_ref().expect("raw frame");
            assert_eq!((raw.dialect, raw.event.as_deref()), (Dialect::OpenAi, None));
        }
        let last = frames.last().expect("last");
        assert_eq!(
            last.raw.as_ref().map(|raw| &raw.data[..]),
            Some(&b"[DONE]"[..])
        );
        assert_eq!(last.finish_reason(), Some(&FinishReason::Stop));
        let body = last_body(&server).await;
        for dropped in ["service_tier", "store", "n"] {
            assert!(body.get(dropped).is_none(), "{dropped}");
        }
        assert_eq!(
            (&body["model"], &body["stream"]),
            (&json!("gpt-4o"), &json!(true))
        );
        assert_eq!(body["temperature"], 0.1);
    }

    #[tokio::test]
    async fn tool_call_streams_finish_with_tool_calls() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(sse(TOOL_SSE))
            .mount(&server)
            .await;
        let llm = provider(backend(
            &server,
            ProviderKind::OpenaiCompat,
            "openai",
            "/v1",
        ));
        let stream = llm.chat(chat_call(hello(), "gpt-4o", false)).await;
        let events = events(&collect(stream.expect("stream")).await);
        let start = |index, id: &str, name: &str| ChatEvent::ToolCallStart {
            index,
            id: id.into(),
            name: name.into(),
        };
        assert!(events.contains(&start(0, "call_abc", "get_weather")));
        assert!(events.contains(&start(1, "call_def", "get_time")));
        let arguments: String = events
            .iter()
            .filter_map(|event| match event {
                ChatEvent::ToolCallDelta {
                    index: 0,
                    arguments,
                } => Some(arguments.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(arguments, "{\"city\":\"Paris\"}");
        let finish = ChatEvent::Finish {
            reason: FinishReason::ToolCalls,
        };
        assert_eq!(events.last(), Some(&finish));
        assert_eq!(last_body(&server).await["max_completion_tokens"], 16);
    }

    #[tokio::test]
    async fn upstream_errors_never_carry_the_key_or_url() {
        let echo = json!({"error": {"message": format!("Incorrect API key provided: {KEY}")}});
        for status in [401, 403, 400] {
            let server = MockServer::start().await;
            let reply = ResponseTemplate::new(status).set_body_json(&echo);
            Mock::given(method("POST"))
                .respond_with(reply)
                .mount(&server)
                .await;
            let llm = provider(backend(&server, ProviderKind::OpenaiCompat, "groq", "/v1"));
            let err = llm
                .chat(chat_call(hello(), "llama-3.3-70b", false))
                .await
                .err()
                .expect("error");
            if status == 400 {
                assert!(
                    matches!(&err, ProviderError::InvalidRequest(m) if m.contains("[redacted]"))
                );
            } else {
                assert!(matches!(err, ProviderError::Auth(_)), "{err:?}");
            }
            let json = serde_json::to_string(&err).expect("json");
            for text in [
                err.to_string(),
                format!("{err:?}"),
                err.public_message(),
                json,
            ] {
                assert!(!text.contains(KEY) && !text.contains("127.0.0.1"), "{text}");
            }
        }
    }

    #[tokio::test]
    async fn stream_errors_never_carry_the_key() {
        // A key without a well-known prefix, so only the backend key matches it.
        const PLAIN: &str = "plain-secret-0123456789";
        let frames = [
            json!({"error": {"message": format!("Incorrect API key provided: {PLAIN}"), "code": "invalid_api_key"}}),
            json!({"error": {"message": format!("proxy sent Authorization: Bearer {PLAIN}"), "code": "server_error"}}),
            json!({"error": {"message": format!("echo {PLAIN}"), "code": 400}}),
        ];
        for frame in frames {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(sse(&format!("data: {frame}\n\n")))
                .mount(&server)
                .await;
            let mut snapshot = backend(&server, ProviderKind::OpenaiCompat, "vllm", "/v1");
            snapshot.api_key = Some(SecretString::from(PLAIN.to_owned()));
            let llm = provider(snapshot);
            let stream = llm
                .chat(chat_call(hello(), "qwen3-8b", false))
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
    }

    #[tokio::test]
    async fn local_backends_take_only_inline_images() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(sse(CHAT_SSE))
            .mount(&server)
            .await;
        let image = |url: &str| {
            let mut request = hello();
            request.messages[0].content.push(ContentPart::Image {
                source: ImageSource::Url { url: url.into() },
                detail: None,
            });
            request
        };
        let local = backend(&server, ProviderKind::OpenaiCompat, "llamacpp", "/v1");
        let llm = provider(local.clone());
        let remote = image("http://169.254.169.254/latest/meta-data");
        let err = llm
            .chat(chat_call(remote.clone(), "local", false))
            .await
            .err()
            .expect("rejected");
        assert!(matches!(err, ProviderError::InvalidRequest(_)), "{err:?}");
        let requests = server.received_requests().await.expect("recording");
        assert!(requests.is_empty(), "nothing reached the backend");

        let inline = image("data:image/png;base64,iVBORw0KGgo=");
        let mut allowed = local.clone();
        allowed.extra_params = vec![ALLOW_REMOTE_IMAGES.to_owned()];
        let mut cloud = local;
        cloud.is_local = false;
        for (llm, request) in [
            (llm, inline),
            (provider(allowed), remote.clone()),
            (provider(cloud), remote),
        ] {
            let stream = llm.chat(chat_call(request, "local", false)).await;
            assert!(stream.is_ok(), "inline, allowed and cloud requests pass");
        }
    }

    #[test]
    fn body_scan_finds_nested_remote_images() {
        for body in [
            json!({"messages": [{"content": [{"type": "image_url", "image_url": {"url": "https://x.invalid/a.png"}}]}]}),
            json!({"a": [{"b": {"image_url": "http://x.invalid/b.png"}}]}),
            json!({"content": [{"type": "tool_result", "content": [
                {"type": "image", "source": {"type": "url", "url": "http://10.0.0.1/c"}}
            ]}]}),
        ] {
            assert!(has_remote_url(&body), "{body}");
        }
        let inline = json!({
            "image_url": {"url": "data:image/png;base64,AA=="},
            "source": {"type": "url", "url": "DATA:image/png;base64,AA=="},
            "text": "see https://example.com",
        });
        assert!(!has_remote_url(&inline));
    }

    #[tokio::test]
    async fn azure_uses_deployment_urls_and_api_key_header() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/openai/deployments/gpt-4o-prod/chat/completions"))
            .and(query_param("api-version", "2025-04-01-preview"))
            .and(header("api-key", KEY))
            .respond_with(sse(CHAT_SSE))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/openai/models"))
            .and(header("api-key", KEY))
            .respond_with(json_body(r#"{"data":[]}"#))
            .mount(&server)
            .await;
        let mut azure = backend(&server, ProviderKind::OpenaiCompat, "azure", "/openai/v1");
        azure.api_version = Some("2025-04-01-preview".into());
        let llm = provider(azure);
        let stream = llm.chat(chat_call(hello(), "gpt-4o-prod", false)).await;
        assert_eq!(
            text(&events(&collect(stream.expect("stream")).await)),
            "Hello there!"
        );
        for bad in ["../../admin", "..", "a b", "x?api-version=1"] {
            let err = llm.chat(chat_call(hello(), bad, false)).await.err();
            assert!(
                matches!(err, Some(ProviderError::InvalidRequest(_))),
                "{bad}"
            );
        }
        llm.health().await.expect("health");
        let requests = server.received_requests().await.expect("recording");
        assert_eq!(requests.len(), 2);
        assert!(
            requests
                .iter()
                .all(|r| r.headers.get("authorization").is_none())
        );
        assert!(llm.list_models().await.expect("models").is_empty());
    }

    #[tokio::test]
    async fn llamacpp_health_props_and_slots() {
        let server = MockServer::start().await;
        let loading = json!({"error": {"code": 503, "message": "Loading model"}});
        Mock::given(path("/health"))
            .respond_with(ResponseTemplate::new(503).set_body_json(loading))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(path("/health"))
            .respond_with(json_body(r#"{"status":"ok"}"#))
            .mount(&server)
            .await;
        Mock::given(path("/v1/models"))
            .respond_with(json_body(MODELS))
            .mount(&server)
            .await;
        Mock::given(path("/props"))
            .respond_with(json_body(PROPS))
            .mount(&server)
            .await;
        Mock::given(path("/slots"))
            .respond_with(ResponseTemplate::new(501))
            .mount(&server)
            .await;
        let llm = provider(backend(
            &server,
            ProviderKind::OpenaiCompat,
            "llamacpp",
            "/v1",
        ));
        let err = llm.health().await.expect_err("loading");
        assert!(matches!(err, ProviderError::Overloaded(_)), "{err:?}");
        llm.health().await.expect("healthy");
        let loaded = llm.loaded_models().await.expect("loaded");
        let expected = LoadedModelInfo {
            id: "qwen3-8b-q4_k_m.gguf".into(),
            size_vram_bytes: None,
            context_length: Some(16384),
            expires_at: None,
        };
        assert_eq!(loaded, vec![expected]);

        let server = MockServer::start().await;
        Mock::given(path("/v1/models"))
            .respond_with(json_body(MODELS))
            .mount(&server)
            .await;
        Mock::given(path("/slots"))
            .respond_with(json_body(SLOTS))
            .mount(&server)
            .await;
        let llm = provider(backend(
            &server,
            ProviderKind::OpenaiCompat,
            "llamacpp",
            "/v1",
        ));
        let loaded = llm.loaded_models().await.expect("loaded");
        assert_eq!(loaded[0].context_length, Some(8192));
    }

    #[tokio::test]
    async fn health_falls_back_to_the_model_list() {
        let server = MockServer::start().await;
        Mock::given(path("/health"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(path("/v1/models"))
            .respond_with(json_body(MODELS))
            .expect(1)
            .mount(&server)
            .await;
        let llm = provider(backend(&server, ProviderKind::OpenaiCompat, "vllm", "/v1"));
        llm.health().await.expect("healthy");
    }

    #[tokio::test]
    async fn completions_embeddings_and_models() {
        let server = MockServer::start().await;
        Mock::given(path("/v1/completions"))
            .respond_with(sse(COMPLETION_SSE))
            .mount(&server)
            .await;
        Mock::given(path("/v1/embeddings"))
            .respond_with(json_body(EMBEDDINGS))
            .mount(&server)
            .await;
        Mock::given(path("/v1/models"))
            .respond_with(json_body(MODELS))
            .mount(&server)
            .await;
        let llm = provider(backend(
            &server,
            ProviderKind::OpenaiCompat,
            "lmstudio",
            "/v1",
        ));
        let call = CompleteCall {
            request_id: RequestId::from("req-2"),
            request: CompleteRequest {
                prompt: "Once".into(),
                ..CompleteRequest::default()
            },
            upstream_model: "llama-3.2-3b".into(),
            passthrough: false,
            limits: CallLimits::default(),
        };
        let events = events(&collect(llm.complete(call).await.expect("stream")).await);
        assert_eq!(text(&events), "Once upon a time");
        let finish = ChatEvent::Finish {
            reason: FinishReason::Length,
        };
        assert_eq!(events.last(), Some(&finish));
        assert_eq!(last_body(&server).await["prompt"], "Once");

        let call = EmbedCall {
            request_id: RequestId::from("req-3"),
            request: EmbedRequest {
                input: vec![EmbedInput::Text("a".into()), EmbedInput::Text("b".into())],
                ..EmbedRequest::default()
            },
            upstream_model: "nomic-embed-text-v1.5".into(),
            limits: CallLimits::default(),
        };
        let response = llm.embed(call).await.expect("embed");
        assert_eq!(response.data.len(), 2);
        assert_eq!(response.data[1].vector, vec![0.4, 0.5, -0.6]);
        assert_eq!(response.usage.input_tokens, 6);

        let models = llm.list_models().await.expect("models");
        assert_eq!(models[0].context_window, Some(40960));
    }

    #[tokio::test]
    async fn oversized_frames_are_rejected() {
        let server = MockServer::start().await;
        let long = format!(
            "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{}\"}}}}]}}\n\n",
            "x".repeat(512)
        );
        Mock::given(method("POST"))
            .respond_with(sse(&long))
            .mount(&server)
            .await;
        let llm = provider(backend(&server, ProviderKind::OpenaiCompat, "vllm", "/v1"));
        let mut call = chat_call(hello(), "qwen3-8b", false);
        call.limits.max_frame_bytes = 128;
        let frames = collect(llm.chat(call).await.expect("stream")).await;
        assert!(matches!(
            frames.last(),
            Some(Err(ProviderError::TooLarge(_)))
        ));
    }

    fn context(limits: CallLimits, deadline: Instant) -> StreamContext {
        StreamContext {
            limits,
            deadline,
            decoder: StreamDecoder::new(&[], "id", "m"),
            passthrough: false,
            completion: false,
        }
    }

    #[tokio::test]
    async fn silent_streams_hit_idle_and_total_timeouts() {
        let chunk =
            Bytes::from_static(b"data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n\n");
        let short = Duration::from_millis(20);
        let long = Instant::now() + Duration::from_secs(600);
        for (limits, deadline, expected) in [
            (
                CallLimits {
                    idle_timeout: short,
                    ..CallLimits::default()
                },
                long,
                "idle",
            ),
            (CallLimits::default(), Instant::now() + short, "total"),
        ] {
            let body =
                stream::iter([Ok::<_, std::io::Error>(chunk.clone())]).chain(stream::pending());
            let frames = collect(event_stream(body, context(limits, deadline))).await;
            assert!(frames[0].is_ok());
            let last = frames.last().expect("frames");
            assert!(
                matches!(last, Err(ProviderError::Timeout(m)) if m.contains(expected)),
                "{last:?}"
            );
        }
    }

    #[tokio::test]
    async fn truncated_streams_are_errors() {
        let chunk =
            Bytes::from_static(b"data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n\n");
        let body = stream::iter([Ok::<_, std::io::Error>(chunk)]);
        let deadline = Instant::now() + Duration::from_secs(600);
        let frames = collect(event_stream(body, context(CallLimits::default(), deadline))).await;
        assert!(matches!(frames.last(), Some(Err(ProviderError::Decode(_)))));
    }
}
