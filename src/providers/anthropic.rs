//! Anthropic Messages adapter (`/v1/messages`, `/v1/messages/count_tokens`,
//! `/v1/models`).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures::StreamExt;
use reqwest::header::{ACCEPT, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Method, RequestBuilder, Response};
use secrecy::ExposeSecret;
use serde_json::Value;
use tokio::time::{Instant, timeout};
use url::Url;

use super::{BackendSnapshot, CallLimits, ChatCall, LlmProvider, ProviderConfig, ProviderKind};
use crate::dialect::anthropic::{
    self, DEFAULT_API_VERSION, EncodeOptions, StreamDecoder, short_message, upstream_error,
};
use crate::dialect::sse::sse_stream;
use crate::llm::{ChatStream, Dialect, DiscoveredModel, ModelCapability, ModelKind, ProviderError};
use crate::net::client::read_limited;
use crate::net::{GuardedHttpClient, NetError};

/// Largest upstream error body read for a message.
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
/// Largest `count_tokens` or `/v1/models` response accepted.
const MAX_JSON_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Page size for `/v1/models` (the API maximum).
const MODELS_PAGE_SIZE: &str = "1000";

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
        let options = EncodeOptions {
            upstream_model: &call.upstream_model,
            api_version: self.api_version(),
            extra_params: &self.backend.extra_params,
        };
        match &call.request.origin {
            Some(origin) if call.passthrough && origin.dialect == Dialect::Anthropic => {
                Ok((anthropic::encode_passthrough(&origin.body, &options)?, true))
            }
            _ => Ok((anthropic::encode_request(&call.request, &options)?, false)),
        }
    }

    /// Sends `request`, waiting at most `wait` for the response headers.
    async fn send(
        &self,
        request: RequestBuilder,
        wait: Duration,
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
            Err(self.status_error(response).await)
        }
    }

    /// A JSON request/response call bounded by `wait` as a whole.
    async fn json_call(
        &self,
        request: RequestBuilder,
        wait: Duration,
    ) -> Result<Value, ProviderError> {
        let call = async {
            let response = self.send(request, wait).await?;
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

    async fn status_error(&self, response: Response) -> ProviderError {
        let status = response.status().as_u16();
        let retry_after_secs = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<u64>().ok());
        let body = read_limited(response, MAX_ERROR_BODY_BYTES)
            .await
            .unwrap_or_default();
        let parsed: Option<Value> = serde_json::from_slice(&body).ok();
        let error = parsed.as_ref().map(|value| &value["error"]);
        let kind = error
            .and_then(|error| error["type"].as_str())
            .unwrap_or_default();
        let message = error
            .and_then(|error| error["message"].as_str())
            .map(|message| self.redact(message))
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

    /// Removes the backend's API key should an upstream message echo it.
    fn redact(&self, message: &str) -> String {
        match &self.backend.api_key {
            Some(key) if !key.expose_secret().is_empty() => {
                message.replace(key.expose_secret(), "[redacted]")
            }
            _ => message.to_owned(),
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

fn body_error(err: &reqwest::Error) -> std::io::Error {
    let kind = if err.is_timeout() {
        "timeout"
    } else {
        "read error"
    };
    std::io::Error::other(format!("upstream body {kind}"))
}

/// Bounded SSE decoding with idle, total and size limits.
fn event_stream(
    response: Response,
    limits: CallLimits,
    started: Instant,
    passthrough: bool,
) -> ChatStream {
    let deadline = started + limits.total_timeout;
    let bytes = response
        .bytes_stream()
        .map(|chunk| chunk.map_err(|err| body_error(&err)));
    let mut events = sse_stream(bytes, limits.max_frame_bytes);
    Box::pin(async_stream::stream! {
        let mut decoder = StreamDecoder::new();
        let mut received = 0usize;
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
                    yield Err(err.into());
                    break;
                }
                None => {
                    if !decoder.finished() {
                        yield Err(ProviderError::Decode("upstream stream ended before the message finished".into()));
                    }
                    break;
                }
            };
            received = received.saturating_add(event.data.len());
            if received > limits.max_response_bytes {
                yield Err(ProviderError::TooLarge(format!(
                    "upstream response exceeds {} bytes",
                    limits.max_response_bytes
                )));
                break;
            }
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
            .json(&body);
        let wait = call
            .limits
            .first_byte_timeout
            .min(call.limits.total_timeout);
        let response = self.send(request, wait).await?;
        Ok(event_stream(response, call.limits, started, passthrough))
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

    async fn list_models(&self) -> Result<Vec<DiscoveredModel>, ProviderError> {
        let mut models = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let mut url = self.endpoint("models");
            url.query_pairs_mut().append_pair("limit", MODELS_PAGE_SIZE);
            if let Some(after) = &after {
                url.query_pairs_mut().append_pair("after_id", after);
            }
            let request = self.request(Method::GET, url, &[])?;
            let page = match self.json_call(request, self.backend.timeouts.total).await {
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
            match last {
                Some(last) if has_more && after.as_ref() != Some(&last) => after = Some(last),
                _ => break,
            }
        }
        Ok(models)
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
