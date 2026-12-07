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
use crate::llm::{
    ChatEvent, ChatStream, Dialect, DiscoveredModel, EmbedResponse, FinishReason, LoadedModelInfo,
    ProviderError, RawFrame, StreamFrame,
};
use crate::net::client::read_limited;
use crate::net::{GuardedHttpClient, NetError};

/// Largest JSON body read for model lists, health checks and probes.
pub(super) const MAX_JSON_BYTES: usize = 16 * 1024 * 1024;
/// Largest error body read to build an error message.
const MAX_ERROR_BYTES: usize = 64 * 1024;
/// Azure `api-version` used when the backend sets none.
const AZURE_API_VERSION: &str = "2024-10-21";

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
    let body = match backend.api_key.as_ref().map(|key| key.expose_secret()) {
        Some(key) if !key.is_empty() => body.replace(key, "[redacted]"),
        _ => body,
    };
    codec::decode_error(status, &body, retry_after)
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
