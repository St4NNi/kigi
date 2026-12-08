//! Anthropic Messages adapter (`/v1/messages`, `/v1/messages/count_tokens`,
//! `/v1/models`).

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures::StreamExt;
use reqwest::header::{ACCEPT, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Method, RequestBuilder, Response};
use secrecy::ExposeSecret;
use serde_json::Value;
use tokio::time::{Instant, timeout, timeout_at};
use url::Url;

use super::openai_compat::{
    check_body_image_urls, check_image_urls, frame_error, guard_body, redact_errors,
};
use super::{BackendSnapshot, CallLimits, ChatCall, LlmProvider, ProviderConfig, ProviderKind};
use crate::dialect::anthropic::{
    self, DEFAULT_API_VERSION, EncodeOptions, StreamDecoder, short_message, upstream_error,
};
use crate::dialect::sse::sse_stream;
use crate::llm::error::redact_secret;
use crate::llm::{ChatStream, Dialect, DiscoveredModel, ModelCapability, ModelKind, ProviderError};
use crate::net::client::read_limited;
use crate::net::{GuardedHttpClient, NetError};

/// Largest upstream error body read for a message.
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
/// Largest `count_tokens` or `/v1/models` response accepted.
const MAX_JSON_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Page size for `/v1/models` (the API maximum).
const MODELS_PAGE_SIZE: &str = "1000";
/// Model discovery limits: one deadline across all pages, at most this many
/// pages and models.
const MODELS_DEADLINE: Duration = Duration::from_secs(30);
const MAX_MODEL_PAGES: usize = 20;
const MAX_MODELS: usize = 500;

/// Client `anthropic-beta` values forwarded without an `extra_params` entry.
/// Each only changes token-priced behavior of allowlisted fields.
const ALLOWED_BETAS: &[&str] = &[
    "interleaved-thinking-2025-05-14",
    "fine-grained-tool-streaming-2025-05-14",
    "token-efficient-tools-2025-02-19",
    "output-128k-2025-02-19",
    "context-1m-2025-08-07",
    "effort-2025-11-24",
    "structured-outputs-2025-11-13",
    "task-budgets-2026-03-13",
    "thinking-display-updates-2026-08-18",
];

/// Backend headers that never override what the adapter sets.
const RESERVED_HEADERS: &[&str] = &[
    "x-api-key",
    "authorization",
    "anthropic-version",
    "anthropic-beta",
    "content-type",
    "content-length",
    "host",
    "accept",
];

struct AnthropicProvider {
    backend: BackendSnapshot,
    http: GuardedHttpClient,
}

/// Builds the adapter for one backend.
pub fn build(config: ProviderConfig) -> Result<Arc<dyn LlmProvider>, ProviderError> {
    let provider = AnthropicProvider {
        backend: config.backend,
        http: config.http,
    };
    // Fail at build time on header values that can never be sent.
    provider.headers(&[])?;
    Ok(Arc::new(provider))
}

impl AnthropicProvider {
    fn api_version(&self) -> &str {
        self.backend
            .api_version
            .as_deref()
            .map(str::trim)
            .filter(|version| !version.is_empty())
            .unwrap_or(DEFAULT_API_VERSION)
    }

    /// `{base_url}/v1/{path}`; a base URL that already ends in `/v1` is kept.
    fn endpoint(&self, path: &str) -> Url {
        let mut url = self.backend.base_url.clone();
        let base = url.path().trim_end_matches('/').to_owned();
        let prefix = if base.ends_with("/v1") {
            base
        } else {
            format!("{base}/v1")
        };
        url.set_path(&format!("{prefix}/{path}"));
        url
    }

    fn betas(&self, client: &[String]) -> Vec<String> {
        let configured = self
            .backend
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("anthropic-beta"))
            .flat_map(|(_, value)| value.split(','));
        let allowed = client.iter().map(String::as_str).filter(|beta| {
            ALLOWED_BETAS.contains(beta) || self.backend.extra_params.iter().any(|p| p == beta)
        });
        let mut betas: Vec<String> = Vec::new();
        for beta in configured.chain(allowed).map(str::trim) {
            if !beta.is_empty() && !betas.iter().any(|known| known == beta) {
                betas.push(beta.to_owned());
            }
        }
        betas
    }

    fn headers(&self, client_betas: &[String]) -> Result<HeaderMap, ProviderError> {
        let config_error =
            || ProviderError::Internal("invalid header in backend configuration".into());
        let mut headers = HeaderMap::new();
        for (name, value) in &self.backend.headers {
            let name = name.to_ascii_lowercase();
            if RESERVED_HEADERS.contains(&name.as_str()) {
                continue;
            }
            headers.insert(
                HeaderName::from_bytes(name.as_bytes()).map_err(|_| config_error())?,
                HeaderValue::from_str(value).map_err(|_| config_error())?,
            );
        }
        headers.insert(
            "anthropic-version",
            HeaderValue::from_str(self.api_version()).map_err(|_| config_error())?,
        );
        if let Some(key) = &self.backend.api_key {
            let mut value =
                HeaderValue::from_str(key.expose_secret()).map_err(|_| config_error())?;
            value.set_sensitive(true);
            headers.insert("x-api-key", value);
        }
        let betas = self.betas(client_betas);
        if !betas.is_empty() {
            headers.insert(
                "anthropic-beta",
                HeaderValue::from_str(&betas.join(",")).map_err(|_| config_error())?,
            );
        }
        Ok(headers)
    }

    fn request(
        &self,
        method: Method,
        url: Url,
        client_betas: &[String],
    ) -> Result<RequestBuilder, ProviderError> {
        let builder = self.http.request(method, url).map_err(|err| match err {
            NetError::Blocked(reason) => ProviderError::Blocked(reason),
            _ => ProviderError::Internal("invalid backend URL".into()),
        })?;
        Ok(builder.headers(self.headers(client_betas)?))
    }

    /// The upstream body for a chat call: the client's own body in
    /// same-dialect passthrough, otherwise an encoding of the IR.
    fn chat_body(&self, call: &ChatCall) -> Result<(Value, bool), ProviderError> {
        check_image_urls(&self.backend, &call.request)?;
        let options = EncodeOptions {
            upstream_model: &call.upstream_model,
            api_version: self.api_version(),
            extra_params: &self.backend.extra_params,
        };
        let (body, passthrough) = match &call.request.origin {
            Some(origin) if call.passthrough && origin.dialect == Dialect::Anthropic => {
                (anthropic::encode_passthrough(&origin.body, &options)?, true)
            }
            _ => (anthropic::encode_request(&call.request, &options)?, false),
        };
        check_body_image_urls(&self.backend, &body)?;
        Ok((body, passthrough))
    }

    /// Sends `request`, waiting at most `wait` for the response headers. An
    /// error body is read until `deadline` at the latest.
    async fn send(
        &self,
        request: RequestBuilder,
        wait: Duration,
        deadline: Instant,
    ) -> Result<Response, ProviderError> {
        let response = match timeout(wait, request.send()).await {
            Err(_) => {
                return Err(ProviderError::Timeout(
                    "no response from upstream within the first byte timeout".into(),
                ));
            }
            Ok(Err(err)) => return Err(request_error(&err)),
            Ok(Ok(response)) => response,
        };
        if response.status().is_success() {
            Ok(response)
        } else {
            Err(self.status_error(response, deadline).await)
        }
    }

    /// A JSON request/response call bounded by `wait` as a whole.
    async fn json_call(
        &self,
        request: RequestBuilder,
        wait: Duration,
    ) -> Result<Value, ProviderError> {
        let deadline = Instant::now() + wait;
        let call = async {
            let response = self.send(request, wait, deadline).await?;
            let body =
                read_limited(response, MAX_JSON_BODY_BYTES)
                    .await
                    .map_err(|err| match err {
                        NetError::TooLarge(_) => {
                            ProviderError::TooLarge("upstream JSON response too large".into())
                        }
                        _ => ProviderError::Connect("reading the upstream response failed".into()),
                    })?;
            serde_json::from_slice(&body)
                .map_err(|_| ProviderError::Decode("upstream returned invalid JSON".into()))
        };
        timeout(wait, call)
            .await
            .map_err(|_| ProviderError::Timeout("upstream call exceeded its timeout".into()))?
    }

    async fn status_error(&self, response: Response, deadline: Instant) -> ProviderError {
        let status = response.status().as_u16();
        let retry_after_secs = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<u64>().ok());
        let body = timeout_at(deadline, read_limited(response, MAX_ERROR_BODY_BYTES))
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default();
        let parsed: Option<Value> = serde_json::from_slice(&body).ok();
        let error = parsed.as_ref().map(|value| &value["error"]);
        let kind = error
            .and_then(|error| error["type"].as_str())
            .unwrap_or_default();
        let key = self.backend.api_key.as_ref().map(|key| key.expose_secret());
        let message = error
            .and_then(|error| error["message"].as_str())
            .map(|message| redact_secret(message, key))
            .unwrap_or_else(|| format!("HTTP {status}"));
        match status {
            401 | 403 => ProviderError::Auth(format!("HTTP {status}")),
            429 => ProviderError::RateLimited {
                retry_after_secs,
                message: short_message(&message),
            },
            529 => ProviderError::Overloaded(short_message(&message)),
            400 | 404 | 503 if !kind.is_empty() => match upstream_error(kind, &message) {
                ProviderError::Http { .. } => ProviderError::Http {
                    status,
                    message: short_message(&message),
                },
                mapped => mapped,
            },
            _ => ProviderError::Http {
                status,
                message: short_message(&message),
            },
        }
    }
}

/// A send error without the URL (reqwest includes it in `Display`).
fn request_error(err: &reqwest::Error) -> ProviderError {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(current) = source {
        if let Some(NetError::Blocked(reason)) = current.downcast_ref::<NetError>() {
            return ProviderError::Blocked(reason.clone());
        }
        source = current.source();
    }
    if err.is_timeout() {
        ProviderError::Timeout("upstream request timed out".into())
    } else if err.is_connect() {
        ProviderError::Connect("could not connect to upstream".into())
    } else {
        ProviderError::Connect("upstream request failed".into())
    }
}

/// Bounded SSE decoding with idle, total and size limits. The size limit
/// counts raw response bytes, so comments and padding count too.
fn event_stream(
    response: Response,
    limits: CallLimits,
    started: Instant,
    passthrough: bool,
) -> ChatStream {
    let deadline = started + limits.total_timeout;
    let bytes = guard_body(response.bytes_stream(), &limits, deadline);
    let mut events = sse_stream(bytes, limits.max_frame_bytes);
    Box::pin(async_stream::stream! {
        let mut decoder = StreamDecoder::new();
        loop {
            let wait = limits.idle_timeout.min(deadline.saturating_duration_since(Instant::now()));
            let next = match timeout(wait, events.next()).await {
                Ok(next) => next,
                Err(_) => {
                    let which = if Instant::now() >= deadline { "total" } else { "idle" };
                    yield Err(ProviderError::Timeout(format!("upstream stream exceeded the {which} timeout")));
                    break;
                }
            };
            let event = match next {
                Some(Ok(event)) => event,
                Some(Err(err)) => {
                    yield Err(frame_error(err));
                    break;
                }
                None => {
                    if !decoder.finished() {
                        yield Err(ProviderError::Decode("upstream stream ended before the message finished".into()));
                    }
                    break;
                }
            };
            match decoder.frame(&event, passthrough) {
                Ok(Some(frame)) => yield Ok(frame),
                Ok(None) => {}
                Err(err) => {
                    yield Err(err);
                    break;
                }
            }
            if decoder.stopped() {
                break;
            }
        }
    })
}

fn discovered(model: &Value) -> Option<DiscoveredModel> {
    let count = |field: &str| {
        model
            .get(field)
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
    };
    Some(DiscoveredModel {
        id: model.get("id")?.as_str()?.to_owned(),
        display_name: model
            .get("display_name")
            .and_then(Value::as_str)
            .map(str::to_owned),
        kind: ModelKind::Chat,
        capabilities: vec![
            ModelCapability::Tools,
            ModelCapability::Vision,
            ModelCapability::PromptCaching,
        ],
        context_window: count("max_input_tokens"),
        max_output_tokens: count("max_tokens"),
        owned_by: Some("anthropic".to_owned()),
    })
}

/// Errors that mean the backend has no `/v1/models` (some compatible proxies).
fn missing_endpoint(err: &ProviderError) -> bool {
    matches!(
        err,
        ProviderError::Http {
            status: 404 | 405,
            ..
        } | ProviderError::ModelNotFound(_)
    )
}

#[async_trait]
impl LlmProvider for AnthropicProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Anthropic
    }

    fn dialect(&self) -> Dialect {
        Dialect::Anthropic
    }

    fn backend(&self) -> &BackendSnapshot {
        &self.backend
    }

    async fn chat(&self, call: ChatCall) -> Result<ChatStream, ProviderError> {
        let started = Instant::now();
        let (body, passthrough) = self.chat_body(&call)?;
        let betas = anthropic::client_betas(&call.request);
        let request = self
            .request(Method::POST, self.endpoint("messages"), &betas)?
            .header(ACCEPT, "text/event-stream")
            .header(reqwest::header::ACCEPT_ENCODING, "identity")
            .json(&body);
        let wait = call
            .limits
            .first_byte_timeout
            .min(call.limits.total_timeout);
        let deadline = started + call.limits.total_timeout;
        let response = self.send(request, wait, deadline).await?;
        let stream = event_stream(response, call.limits, started, passthrough);
        Ok(redact_errors(stream, &self.backend))
    }

    async fn count_tokens(&self, call: ChatCall) -> Result<Option<u64>, ProviderError> {
        let (body, _) = self.chat_body(&call)?;
        let betas = anthropic::client_betas(&call.request);
        let request = self
            .request(Method::POST, self.endpoint("messages/count_tokens"), &betas)?
            .json(&anthropic::count_tokens_body(body));
        let value = self.json_call(request, call.limits.total_timeout).await?;
        value
            .get("input_tokens")
            .and_then(Value::as_u64)
            .map(Some)
            .ok_or_else(|| ProviderError::Decode("count_tokens response lacks input_tokens".into()))
    }

    /// Pages through `/v1/models` within one deadline. Reaching the page or
    /// model cap, or a repeated cursor, fails: the list would be incomplete.
    async fn list_models(&self) -> Result<Vec<DiscoveredModel>, ProviderError> {
        let deadline = Instant::now() + MODELS_DEADLINE.min(self.backend.timeouts.total);
        let mut models = Vec::new();
        let mut cursors = HashSet::new();
        let mut after: Option<String> = None;
        for _ in 0..MAX_MODEL_PAGES {
            let mut url = self.endpoint("models");
            url.query_pairs_mut().append_pair("limit", MODELS_PAGE_SIZE);
            if let Some(after) = &after {
                url.query_pairs_mut().append_pair("after_id", after);
            }
            let request = self.request(Method::GET, url, &[])?;
            let wait = deadline.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                return Err(ProviderError::Timeout(
                    "model discovery exceeded its deadline".into(),
                ));
            }
            let page = match self.json_call(request, wait).await {
                Ok(page) => page,
                Err(err) if after.is_none() && missing_endpoint(&err) => return Ok(Vec::new()),
                Err(err) => return Err(err),
            };
            let data = page.get("data").and_then(Value::as_array);
            models.extend(data.into_iter().flatten().filter_map(discovered));
            let last = page
                .get("last_id")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let has_more = page.get("has_more").and_then(Value::as_bool) == Some(true);
            if models.len() > MAX_MODELS || (models.len() == MAX_MODELS && has_more) {
                return Err(ProviderError::TooLarge(format!(
                    "model discovery incomplete: more than {MAX_MODELS} models"
                )));
            }
            match last {
                Some(last) if has_more && cursors.insert(last.clone()) => after = Some(last),
                Some(_) if has_more => {
                    return Err(ProviderError::Decode(
                        "model discovery incomplete: the page cursor repeated".into(),
                    ));
                }
                _ => return Ok(models),
            }
        }
        Err(ProviderError::TooLarge(format!(
            "model discovery incomplete: more than {MAX_MODEL_PAGES} pages"
        )))
    }

    async fn health(&self) -> Result<(), ProviderError> {
        let mut url = self.endpoint("models");
        url.query_pairs_mut().append_pair("limit", "1");
        let request = self.request(Method::GET, url, &[])?;
        match self
            .json_call(request, self.backend.timeouts.first_byte)
            .await
        {
            Ok(_) => Ok(()),
            Err(err) if missing_endpoint(&err) => Ok(()),
            Err(err) => Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use secrecy::SecretString;
    use serde_json::json;
    use wiremock::matchers::{body_partial_json, header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::config::TlsConfig;
    use crate::crypto::pq::build_pq_client_tls_config_with_roots;
    use crate::ids::{BackendId, RequestId};
    use crate::llm::{
        ChatEvent, ChatRequest, FinishReason, Message, OriginBody, Role, StreamFrame, Usage,
    };
    use crate::net::{HttpClientFactory, NetGuard, NetworkScope};
    use crate::providers::{BackendTimeouts, ProviderFactory};

    const SECRET: &str = "sk-ant-test-secret-0123456789";
    const FIXTURE: &str = include_str!("../../tests/fixtures/anthropic/stream_tool_use.sse");

    fn backend(base_url: &str) -> BackendSnapshot {
        BackendSnapshot {
            id: BackendId::from("backend-anthropic"),
            name: "anthropic".into(),
            kind: ProviderKind::Anthropic,
            preset: None,
            base_url: Url::parse(base_url).expect("url"),
            network_scope: NetworkScope::Loopback,
            api_key: Some(SecretString::from(SECRET)),
            headers: BTreeMap::new(),
            extra_params: Vec::new(),
            api_version: None,
            enabled: true,
            is_local: false,
            priority: 0,
            weight: 1,
            max_concurrency: None,
            timeouts: BackendTimeouts::default(),
        }
    }

    fn provider(backend: BackendSnapshot) -> Arc<dyn LlmProvider> {
        let tls = build_pq_client_tls_config_with_roots(
            &TlsConfig::default(),
            rustls::RootCertStore::empty(),
        )
        .expect("tls");
        let http = HttpClientFactory::new(Arc::new(NetGuard::new(Vec::new())), Arc::new(tls));
        ProviderFactory::new(http).build(backend).expect("provider")
    }

    fn call(request: ChatRequest, passthrough: bool) -> ChatCall {
        ChatCall {
            request_id: RequestId::new_v7(),
            request,
            upstream_model: "claude-upstream".into(),
            passthrough,
            limits: CallLimits::default(),
        }
    }

    fn simple_request() -> ChatRequest {
        ChatRequest {
            model: "alias".into(),
            messages: vec![Message::text(Role::User, "weather?")],
            temperature: Some(0.3),
            ..ChatRequest::default()
        }
    }

    fn sse(body: &str) -> ResponseTemplate {
        ResponseTemplate::new(200)
            .insert_header("content-type", "text/event-stream")
            .set_body_string(body)
    }

    async fn collect(stream: ChatStream) -> Vec<Result<StreamFrame, ProviderError>> {
        stream.collect().await
    }

    async fn sent_body(server: &MockServer) -> Value {
        let requests = server.received_requests().await.expect("recording");
        serde_json::from_slice(&requests.last().expect("request").body).expect("json body")
    }

    #[tokio::test]
    async fn streams_reasoning_text_tool_calls_and_usage() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/messages"))
            .and(header("x-api-key", SECRET))
            .and(header("anthropic-version", DEFAULT_API_VERSION))
            .and(header("accept", "text/event-stream"))
            .and(body_partial_json(
                json!({"model": "claude-upstream", "stream": true}),
            ))
            .respond_with(sse(FIXTURE))
            .expect(1)
            .mount(&server)
            .await;
        let stream = provider(backend(&server.uri()))
            .chat(call(simple_request(), false))
            .await
            .expect("stream");
        let frames: Vec<StreamFrame> = collect(stream)
            .await
            .into_iter()
            .map(|frame| frame.expect("frame"))
            .collect();
        assert!(frames.iter().all(|frame| frame.raw.is_none()));
        let events: Vec<ChatEvent> = frames.into_iter().flat_map(|f| f.events).collect();
        assert!(events.contains(&ChatEvent::ReasoningSignature {
            signature: "EqQBCkYIARgCKkCsig".into()
        }));
        assert!(events.contains(&ChatEvent::ToolCallStart {
            index: 0,
            id: "toolu_01A".into(),
            name: "get_weather".into()
        }));
        let usage = events.iter().rev().find_map(|event| match event {
            ChatEvent::Usage(usage) => Some(*usage),
            _ => None,
        });
        assert_eq!(
            usage,
            Some(Usage {
                input_tokens: 12,
                output_tokens: 87,
                cache_read_input_tokens: 2048,
                cache_creation_input_tokens: 100,
                reasoning_tokens: 0,
            })
        );
        assert_eq!(
            events.last(),
            Some(&ChatEvent::Finish {
                reason: FinishReason::ToolCalls
            })
        );
        let body = sent_body(&server).await;
        assert_eq!(body["temperature"], 0.3);
        assert_eq!(body["messages"][0]["content"][0]["text"], "weather?");
    }

    #[tokio::test]
    async fn passthrough_forwards_allowlisted_body_and_raw_frames() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/messages"))
            .and(header("anthropic-version", "2026-10-21"))
            .respond_with(sse(FIXTURE))
            .mount(&server)
            .await;
        let mut snapshot = backend(&format!("{}/v1/", server.uri()));
        snapshot.api_version = Some("2026-10-21".into());
        snapshot
            .headers
            .insert("Anthropic-Beta".into(), "admin-beta".into());
        let mut origin = json!({
            "model": "alias",
            "max_tokens": 100,
            "temperature": 0.5,
            "messages": [{"role": "user", "content": "hi"}],
            "mystery": true,
        });
        anthropic::set_client_betas(
            &mut origin,
            ["interleaved-thinking-2025-05-14,files-api-2025-04-14"],
        );
        let request = ChatRequest {
            origin: Some(OriginBody {
                dialect: Dialect::Anthropic,
                body: origin,
            }),
            ..simple_request()
        };
        let stream = provider(snapshot)
            .chat(call(request, true))
            .await
            .expect("stream");
        let frames = collect(stream).await;
        assert_eq!(frames.len(), 20);
        assert!(
            frames
                .iter()
                .all(|f| f.as_ref().is_ok_and(|f| f.raw.is_some()))
        );
        let requests = server.received_requests().await.expect("recording");
        let betas = requests[0].headers.get("anthropic-beta").expect("betas");
        assert_eq!(betas, "admin-beta,interleaved-thinking-2025-05-14");
        let body = sent_body(&server).await;
        assert_eq!(
            body,
            json!({
                "model": "claude-upstream",
                "max_tokens": 100,
                "messages": [{"role": "user", "content": "hi"}],
                "stream": true,
            })
        );
    }

    #[tokio::test]
    async fn maps_overloaded_and_rate_limited_responses() {
        let server = MockServer::start().await;
        Mock::given(path("/v1/messages"))
            .respond_with(ResponseTemplate::new(529).set_body_json(json!({
                "type": "error",
                "error": {"type": "overloaded_error", "message": "Overloaded"}
            })))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(path("/v1/messages"))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("retry-after", "7")
                    .set_body_json(json!({
                        "type": "error",
                        "error": {"type": "rate_limit_error", "message": "slow down"}
                    })),
            )
            .mount(&server)
            .await;
        let provider = provider(backend(&server.uri()));
        let err = provider
            .chat(call(simple_request(), false))
            .await
            .err()
            .expect("overloaded");
        assert_eq!(err, ProviderError::Overloaded("Overloaded".into()));
        assert!(err.retryable());
        let err = provider
            .chat(call(simple_request(), false))
            .await
            .err()
            .expect("rate limited");
        assert_eq!(err.retry_after_secs(), Some(7));
        assert!(matches!(err, ProviderError::RateLimited { .. }));
    }

    #[tokio::test]
    async fn auth_failures_never_carry_the_key_or_url() {
        let server = MockServer::start().await;
        Mock::given(path("/v1/messages"))
            .respond_with(ResponseTemplate::new(401).set_body_json(json!({
                "type": "error",
                "error": {"type": "authentication_error", "message": format!("invalid x-api-key {SECRET}")}
            })))
            .mount(&server)
            .await;
        Mock::given(path("/v1/models"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "type": "error",
                "error": {"type": "invalid_request_error", "message": format!("bad key {SECRET}")}
            })))
            .mount(&server)
            .await;
        let provider = provider(backend(&server.uri()));
        let err = provider
            .chat(call(simple_request(), false))
            .await
            .err()
            .expect("auth error");
        assert!(matches!(err, ProviderError::Auth(_)));
        let err = provider.list_models().await.expect_err("invalid request");
        for text in [format!("{err:?}"), err.to_string()] {
            assert!(!text.contains(SECRET), "{text}");
            assert!(text.contains("[redacted]"), "{text}");
        }

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let closed = listener.local_addr().expect("addr");
        drop(listener);
        let err = super::tests::provider(backend(&format!("http://{closed}")))
            .chat(call(simple_request(), false))
            .await
            .err()
            .expect("connect error");
        let text = format!("{err:?}");
        assert!(matches!(err, ProviderError::Connect(_)), "{text}");
        assert!(!text.contains(&closed.port().to_string()), "{text}");
    }

    #[tokio::test]
    async fn stream_errors_and_truncation_surface_as_errors() {
        let server = MockServer::start().await;
        let truncated = FIXTURE
            .split("event: message_delta")
            .next()
            .expect("prefix");
        Mock::given(path("/v1/messages"))
            .respond_with(sse(truncated))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(path("/v1/messages"))
            .respond_with(sse(
                "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"busy\"}}\n\n",
            ))
            .mount(&server)
            .await;
        let provider = provider(backend(&server.uri()));
        let frames = collect(
            provider
                .chat(call(simple_request(), false))
                .await
                .expect("stream"),
        )
        .await;
        assert!(matches!(frames.last(), Some(Err(ProviderError::Decode(_)))));
        let frames = collect(
            provider
                .chat(call(simple_request(), false))
                .await
                .expect("stream"),
        )
        .await;
        assert!(matches!(
            frames.as_slice(),
            [Err(ProviderError::Overloaded(_))]
        ));
    }

    #[tokio::test]
    async fn stream_errors_never_carry_the_key() {
        const PLAIN: &str = "plain-secret-0123456789";
        for kind in ["authentication_error", "api_error", "invalid_request_error"] {
            let server = MockServer::start().await;
            let error = json!({"type": "error", "error": {"type": kind,
                "message": format!("upstream saw x-api-key: {PLAIN} and {PLAIN}")}});
            Mock::given(path("/v1/messages"))
                .respond_with(sse(&format!("event: error\ndata: {error}\n\n")))
                .mount(&server)
                .await;
            let mut snapshot = backend(&server.uri());
            snapshot.api_key = Some(SecretString::from(PLAIN));
            let stream = provider(snapshot)
                .chat(call(simple_request(), false))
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
    async fn raw_stream_bytes_count_against_the_size_limit() {
        let server = MockServer::start().await;
        // Comments carry no event data but still cost bandwidth and memory.
        let flood = ": keepalive\n".repeat(2_000);
        Mock::given(path("/v1/messages"))
            .respond_with(sse(&flood))
            .mount(&server)
            .await;
        let mut capped = call(simple_request(), false);
        capped.limits.max_response_bytes = 4_096;
        let stream = provider(backend(&server.uri()))
            .chat(capped)
            .await
            .expect("stream");
        let frames = collect(stream).await;
        assert!(
            matches!(frames.as_slice(), [Err(ProviderError::TooLarge(_))]),
            "{frames:?}"
        );
    }

    #[tokio::test]
    async fn error_bodies_are_read_within_the_deadline() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("addr");
        // Sends error headers, then never finishes the body.
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut request = vec![0u8; 16 * 1024];
            let _ = socket.read(&mut request).await;
            let head = "HTTP/1.1 500 Internal Server Error\r\n\
                        content-type: application/json\r\ncontent-length: 1000\r\n\r\n{";
            socket.write_all(head.as_bytes()).await.expect("write");
            std::future::pending::<()>().await;
        });
        let mut slow = call(simple_request(), false);
        slow.limits.total_timeout = Duration::from_millis(500);
        let llm = provider(backend(&format!("http://{address}")));
        let result = timeout(Duration::from_secs(30), llm.chat(slow))
            .await
            .expect("the call ends at its deadline");
        let err = result.err().expect("error");
        assert!(
            matches!(
                err,
                ProviderError::Http { status: 500, .. } | ProviderError::Timeout(_)
            ),
            "{err:?}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn model_discovery_fails_at_cycles_and_caps() {
        let server = MockServer::start().await;
        let page = |id: &str, last: &str| {
            ResponseTemplate::new(200).set_body_json(json!({
                "data": [{"id": id, "type": "model"}], "has_more": true, "last_id": last
            }))
        };
        // a -> b -> a: a cycle longer than one page.
        Mock::given(path("/v1/models"))
            .and(query_param("after_id", "a"))
            .respond_with(page("m2", "b"))
            .mount(&server)
            .await;
        Mock::given(path("/v1/models"))
            .and(query_param("after_id", "b"))
            .respond_with(page("m3", "a"))
            .mount(&server)
            .await;
        Mock::given(path("/v1/models"))
            .respond_with(page("m1", "a"))
            .mount(&server)
            .await;
        let err = provider(backend(&server.uri()))
            .list_models()
            .await
            .expect_err("a repeated cursor leaves the list incomplete");
        assert!(matches!(err, ProviderError::Decode(_)), "{err:?}");
        let requests = server.received_requests().await.expect("recording");
        assert_eq!(requests.len(), 3);

        // An upstream with endless fresh cursors hits the page or model cap.
        for (per_page, pages) in [(1, MAX_MODEL_PAGES), (100, 5)] {
            let endless = MockServer::start().await;
            let responder = move |request: &wiremock::Request| {
                let after = request
                    .url
                    .query_pairs()
                    .find(|(key, _)| key == "after_id")
                    .map_or_else(String::new, |(_, value)| value.into_owned());
                let data: Vec<Value> = (0..per_page)
                    .map(|n| json!({"id": format!("{after}-{n}"), "type": "model"}))
                    .collect();
                ResponseTemplate::new(200).set_body_json(json!({
                    "data": data, "has_more": true, "last_id": format!("{after}x")
                }))
            };
            Mock::given(path("/v1/models"))
                .respond_with(responder)
                .mount(&endless)
                .await;
            let err = provider(backend(&endless.uri()))
                .list_models()
                .await
                .expect_err("a capped list is incomplete");
            assert!(matches!(err, ProviderError::TooLarge(_)), "{err:?}");
            let requests = endless.received_requests().await.expect("recording");
            assert_eq!(requests.len(), pages);
        }
    }

    #[tokio::test]
    async fn local_backends_reject_remote_image_urls() {
        let server = MockServer::start().await;
        Mock::given(path("/v1/messages"))
            .respond_with(sse(FIXTURE))
            .mount(&server)
            .await;
        let mut request = simple_request();
        request.messages[0]
            .content
            .push(crate::llm::ContentPart::Image {
                source: crate::llm::ImageSource::Url {
                    url: "http://10.0.0.5/admin.png".into(),
                },
                detail: None,
            });
        let mut local = backend(&server.uri());
        local.is_local = true;
        let err = provider(local.clone())
            .chat(call(request.clone(), false))
            .await
            .err()
            .expect("rejected");
        assert!(matches!(err, ProviderError::InvalidRequest(_)), "{err:?}");
        let err = provider(local.clone())
            .count_tokens(call(request.clone(), false))
            .await
            .expect_err("rejected");
        assert!(matches!(err, ProviderError::InvalidRequest(_)), "{err:?}");
        assert!(
            server
                .received_requests()
                .await
                .expect("recording")
                .is_empty()
        );
        local.extra_params = vec!["allow_remote_image_urls".into()];
        let stream = provider(local).chat(call(request, false)).await;
        assert!(stream.is_ok(), "allowed by the admin");
    }

    #[tokio::test]
    async fn local_passthrough_rejects_nested_remote_image_urls() {
        let server = MockServer::start().await;
        Mock::given(path("/v1/messages"))
            .respond_with(sse(FIXTURE))
            .mount(&server)
            .await;
        // The image hides in a server tool result, which has no IR form.
        let body = json!({
            "model": "alias", "max_tokens": 64,
            "messages": [
                {"role": "user", "content": "look"},
                {"role": "assistant", "content": [{
                    "type": "web_fetch_tool_result", "tool_use_id": "s1",
                    "content": {"type": "web_fetch_result", "content": {
                        "type": "image",
                        "source": {"type": "url", "url": "http://10.0.0.5/admin.png"}
                    }}
                }]},
                {"role": "user", "content": "and now?"}
            ]
        });
        let mut request = simple_request();
        request.origin = Some(OriginBody {
            dialect: Dialect::Anthropic,
            body,
        });
        let mut local = backend(&server.uri());
        local.is_local = true;
        for passthrough in [true, false] {
            let err = provider(local.clone())
                .chat(call(request.clone(), passthrough))
                .await
                .err();
            if passthrough {
                assert!(
                    matches!(err, Some(ProviderError::InvalidRequest(_))),
                    "{err:?}"
                );
            } else {
                assert!(err.is_none(), "the IR encoding carries no URL: {err:?}");
            }
        }
        let sent = server.received_requests().await.expect("recording");
        assert_eq!(sent.len(), 1, "only the IR request went out");
        assert!(!String::from_utf8_lossy(&sent[0].body).contains("10.0.0.5"));
    }

    #[tokio::test]
    async fn first_byte_timeout_applies() {
        let server = MockServer::start().await;
        Mock::given(path("/v1/messages"))
            .respond_with(sse(FIXTURE).set_delay(Duration::from_secs(60)))
            .mount(&server)
            .await;
        let mut slow = call(simple_request(), false);
        slow.limits.first_byte_timeout = Duration::from_millis(100);
        let err = provider(backend(&server.uri()))
            .chat(slow)
            .await
            .err()
            .expect("timeout");
        assert!(matches!(err, ProviderError::Timeout(_)));
    }

    #[tokio::test]
    async fn counts_tokens_upstream() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/messages/count_tokens"))
            .and(header("x-api-key", SECRET))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"input_tokens": 42})))
            .mount(&server)
            .await;
        let count = provider(backend(&server.uri()))
            .count_tokens(call(simple_request(), false))
            .await
            .expect("count");
        assert_eq!(count, Some(42));
        let body = sent_body(&server).await;
        assert_eq!(body["model"], "claude-upstream");
        for field in ["max_tokens", "stream", "temperature"] {
            assert!(body.get(field).is_none(), "{field} sent");
        }
    }

    #[tokio::test]
    async fn lists_models_across_pages_and_tolerates_missing_endpoint() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/models"))
            .and(query_param("after_id", "m1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": [{"id": "m2", "type": "model"}],
                "has_more": false,
                "last_id": "m2"
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/models"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": [{"id": "m1", "type": "model", "display_name": "Model One",
                          "max_input_tokens": 1000000, "max_tokens": 128000}],
                "has_more": true,
                "last_id": "m1"
            })))
            .mount(&server)
            .await;
        let provider = provider(backend(&server.uri()));
        let models = provider.list_models().await.expect("models");
        let ids: Vec<&str> = models.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(ids, ["m1", "m2"]);
        assert_eq!(models[0].display_name.as_deref(), Some("Model One"));
        assert_eq!(models[0].context_window, Some(1_000_000));
        assert_eq!(models[0].max_output_tokens, Some(128_000));
        provider.health().await.expect("healthy");

        let empty = MockServer::start().await;
        let provider = super::tests::provider(backend(&empty.uri()));
        assert!(provider.list_models().await.expect("fallback").is_empty());
        provider
            .health()
            .await
            .expect("reachable without /v1/models");
    }
}
