//! `POST /v1/chat/completions`, plus the OpenAI wire helpers the other
//! `/v1/*` handlers share (field readers, usage, SSE responses).
//! Owned by the inference pipeline and Lite Chat workstream.

use std::collections::BTreeMap;

use axum::Json;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::extract::rejection::BytesRejection;
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use futures::{Stream, StreamExt};
use serde_json::{Map, Value, json};

use crate::api::errors::{ApiError, openai_error_body};
use crate::api::extract::{RequestContext, RequireInferenceScope};
use crate::auth::principal::{KeyScope, Principal};
use crate::dialect::sse::{SseEvent, done_frame, encode_event, encode_json};
use crate::error::AppError;
use crate::inference::aggregate::aggregate_chat_stream;
use crate::llm::{
    ChatEvent, ChatRequest, ContentPart, Dialect, FinishReason, ImageSource, Message, OriginBody,
    RawFrame, ReasoningConfig, ReasoningMode, ResponseFormat, Role, ToolCall, ToolChoice,
    ToolDefinition, Usage,
};
use crate::state::{AppState, InferenceContext, InferenceStream, McpMode, UsageEndpoint};

/// Opts a request into server-side MCP tools (`auto`) when no client tools are sent.
pub const MCP_HEADER: &str = "x-kigi-mcp";

/// Chat fields forwarded in a same-dialect passthrough body. Unknown fields
/// go to `ChatRequest::extra`, where only the backend's `extra_params` pass.
const CHAT_ORIGIN_FIELDS: &[&str] = &[
    "model",
    "messages",
    "max_tokens",
    "max_completion_tokens",
    "temperature",
    "top_p",
    "top_k",
    "n",
    "stop",
    "seed",
    "presence_penalty",
    "frequency_penalty",
    "logit_bias",
    "logprobs",
    "top_logprobs",
    "tools",
    "tool_choice",
    "parallel_tool_calls",
    "response_format",
    "reasoning_effort",
    "verbosity",
    "stream",
    "stream_options",
    "user",
];

/// Fields decoded into the IR but never forwarded verbatim.
const CHAT_IR_FIELDS: &[&str] = &["metadata"];

pub fn routes() -> Router<AppState> {
    Router::new().route("/v1/chat/completions", post(chat_completions))
}

pub(crate) fn bad(message: impl Into<String>) -> AppError {
    AppError::bad_request(message)
}

/// The request body as a JSON object.
pub(crate) fn read_object(
    body: Result<Bytes, BytesRejection>,
) -> Result<Map<String, Value>, AppError> {
    let body = body.map_err(|rejection| bad(rejection.body_text()))?;
    match serde_json::from_slice::<Value>(&body) {
        Ok(Value::Object(object)) => Ok(object),
        Ok(_) => Err(bad("the request body must be a JSON object")),
        Err(err) => Err(bad(format!("invalid JSON body: {err}"))),
    }
}

pub(crate) fn required_str(object: &Map<String, Value>, key: &str) -> Result<String, AppError> {
    match object.get(key) {
        Some(Value::String(value)) if !value.is_empty() => Ok(value.clone()),
        _ => Err(bad(format!(
            "`{key}` is required and must be a non-empty string"
        ))),
    }
}

pub(crate) fn opt_str(object: &Map<String, Value>, key: &str) -> Result<Option<String>, AppError> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(bad(format!("`{key}` must be a string"))),
    }
}

pub(crate) fn opt_f64(object: &Map<String, Value>, key: &str) -> Result<Option<f64>, AppError> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_f64()
            .map(Some)
            .ok_or_else(|| bad(format!("`{key}` must be a number"))),
    }
}

pub(crate) fn opt_u32(object: &Map<String, Value>, key: &str) -> Result<Option<u32>, AppError> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .map(Some)
            .ok_or_else(|| bad(format!("`{key}` must be a non-negative integer"))),
    }
}

pub(crate) fn opt_i64(object: &Map<String, Value>, key: &str) -> Result<Option<i64>, AppError> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_i64()
            .map(Some)
            .ok_or_else(|| bad(format!("`{key}` must be an integer"))),
    }
}

pub(crate) fn opt_bool(object: &Map<String, Value>, key: &str) -> Result<bool, AppError> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(bad(format!("`{key}` must be a boolean"))),
    }
}

/// `n` (and `best_of`) may only be 1.
pub(crate) fn single_choice(object: &Map<String, Value>, key: &str) -> Result<(), AppError> {
    match opt_u32(object, key)? {
        None | Some(1) => Ok(()),
        Some(_) => Err(bad(format!("only `{key}` = 1 is supported"))),
    }
}

/// `max_completion_tokens` wins over the older `max_tokens`.
pub(crate) fn max_tokens(object: &Map<String, Value>) -> Result<Option<u32>, AppError> {
    let value = match opt_u32(object, "max_completion_tokens")? {
        Some(value) => Some(value),
        None => opt_u32(object, "max_tokens")?,
    };
    if value == Some(0) {
        return Err(bad("the output token limit must be at least 1"));
    }
    Ok(value)
}

pub(crate) fn stop_sequences(object: &Map<String, Value>) -> Result<Vec<String>, AppError> {
    match object.get("stop") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(stop)) => Ok(vec![stop.clone()]),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| bad("`stop` entries must be strings"))
            })
            .collect(),
        Some(_) => Err(bad("`stop` must be a string or an array of strings")),
    }
}

pub(crate) fn include_usage(object: &Map<String, Value>) -> Result<bool, AppError> {
    match object.get("stream_options") {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Object(options)) => opt_bool(options, "include_usage"),
        Some(_) => Err(bad("`stream_options` must be an object")),
    }
}

/// Splits a body into the passthrough origin (allowlisted fields) and the
/// unknown fields.
pub(crate) fn split_fields(
    object: &Map<String, Value>,
    dialect: Dialect,
    allowed: &[&str],
    decoded_only: &[&str],
) -> (OriginBody, Map<String, Value>) {
    let mut origin = Map::new();
    let mut extra = Map::new();
    for (key, value) in object {
        if allowed.contains(&key.as_str()) {
            origin.insert(key.clone(), value.clone());
        } else if !decoded_only.contains(&key.as_str()) {
            extra.insert(key.clone(), value.clone());
        }
    }
    let origin = OriginBody {
        dialect,
        body: Value::Object(origin),
    };
    (origin, extra)
}

