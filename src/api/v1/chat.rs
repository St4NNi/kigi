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

fn image_source(url: &str) -> ImageSource {
    if let Some(rest) = url.strip_prefix("data:")
        && let Some((meta, data)) = rest.split_once(',')
        && let Some(media_type) = meta.strip_suffix(";base64")
    {
        return ImageSource::Base64 {
            media_type: media_type.to_owned(),
            data: data.to_owned(),
        };
    }
    ImageSource::Url {
        url: url.to_owned(),
    }
}

fn decode_part(value: &Value) -> Result<ContentPart, AppError> {
    let part = value
        .as_object()
        .ok_or_else(|| bad("content parts must be objects"))?;
    match part.get("type").and_then(Value::as_str) {
        Some("text") => Ok(ContentPart::text(required_text(part, "text")?)),
        Some("refusal") => Ok(ContentPart::text(required_text(part, "refusal")?)),
        Some("image_url") => {
            let (url, detail) = match part.get("image_url") {
                Some(Value::String(url)) => (url.clone(), None),
                Some(Value::Object(image)) => {
                    (required_str(image, "url")?, opt_str(image, "detail")?)
                }
                _ => return Err(bad("`image_url` must be a string or an object with `url`")),
            };
            Ok(ContentPart::Image {
                source: image_source(&url),
                detail,
            })
        }
        Some(other) => Err(bad(format!("unsupported content part type `{other}`"))),
        None => Err(bad("content parts need a `type`")),
    }
}

/// Like [`required_str`], but an empty string is allowed.
fn required_text(object: &Map<String, Value>, key: &str) -> Result<String, AppError> {
    object
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| bad(format!("`{key}` must be a string")))
}

fn decode_content(value: Option<&Value>) -> Result<Vec<ContentPart>, AppError> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(text)) => Ok(vec![ContentPart::text(text.clone())]),
        Some(Value::Array(parts)) => parts.iter().map(decode_part).collect(),
        Some(_) => Err(bad("message content must be a string or an array")),
    }
}

fn decode_tool_calls(value: Option<&Value>) -> Result<Vec<ToolCall>, AppError> {
    let items = match value {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(items)) => items,
        Some(_) => return Err(bad("`tool_calls` must be an array")),
    };
    items
        .iter()
        .map(|item| {
            let call = item
                .as_object()
                .ok_or_else(|| bad("tool calls must be objects"))?;
            let function = call
                .get("function")
                .and_then(Value::as_object)
                .ok_or_else(|| bad("tool calls need a `function` object"))?;
            let arguments = match function.get("arguments") {
                None | Some(Value::Null) => "{}".to_owned(),
                Some(Value::String(arguments)) => arguments.clone(),
                Some(other) => other.to_string(),
            };
            Ok(ToolCall {
                id: required_str(call, "id")?,
                name: required_str(function, "name")?,
                arguments,
            })
        })
        .collect()
}

fn decode_message(value: &Value) -> Result<Message, AppError> {
    let object = value
        .as_object()
        .ok_or_else(|| bad("messages must be objects"))?;
    let role = match object.get("role").and_then(Value::as_str) {
        Some("system") => Role::System,
        Some("developer") => Role::Developer,
        Some("user") => Role::User,
        Some("assistant") => Role::Assistant,
        Some("tool") => Role::Tool,
        Some(other) => return Err(bad(format!("unsupported message role `{other}`"))),
        None => return Err(bad("messages need a `role`")),
    };
    let mut content = decode_content(object.get("content"))?;
    if role == Role::Assistant
        && let Some(reasoning) = opt_str(object, "reasoning_content")?.filter(|r| !r.is_empty())
    {
        content.insert(
            0,
            ContentPart::Thinking {
                text: reasoning,
                signature: None,
            },
        );
    }
    let tool_call_id = opt_str(object, "tool_call_id")?;
    if role == Role::Tool && tool_call_id.is_none() {
        return Err(bad("tool messages need a `tool_call_id`"));
    }
    Ok(Message {
        role,
        content,
        name: opt_str(object, "name")?,
        tool_calls: decode_tool_calls(object.get("tool_calls"))?,
        tool_call_id,
        is_error: false,
    })
}

fn decode_tools(value: Option<&Value>) -> Result<Vec<ToolDefinition>, AppError> {
    let items = match value {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(items)) => items,
        Some(_) => return Err(bad("`tools` must be an array")),
    };
    items
        .iter()
        .map(|item| {
            let tool = item
                .as_object()
                .ok_or_else(|| bad("tools must be objects"))?;
            if let Some(kind) = tool.get("type").and_then(Value::as_str)
                && kind != "function"
            {
                return Err(bad(format!("unsupported tool type `{kind}`")));
            }
            let function = tool
                .get("function")
                .and_then(Value::as_object)
                .ok_or_else(|| bad("tools need a `function` object"))?;
            Ok(ToolDefinition {
                name: required_str(function, "name")?,
                description: opt_str(function, "description")?,
                parameters: function
                    .get("parameters")
                    .cloned()
                    .unwrap_or_else(|| json!({"type": "object", "properties": {}})),
                strict: function.get("strict").and_then(Value::as_bool),
            })
        })
        .collect()
}

fn decode_tool_choice(value: Option<&Value>) -> Result<Option<ToolChoice>, AppError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(choice)) => match choice.as_str() {
            "auto" => Ok(Some(ToolChoice::Auto)),
            "none" => Ok(Some(ToolChoice::None)),
            "required" => Ok(Some(ToolChoice::Required)),
            other => Err(bad(format!("unsupported `tool_choice` `{other}`"))),
        },
        Some(Value::Object(choice)) => {
            let name = choice
                .get("function")
                .and_then(Value::as_object)
                .map(|function| required_str(function, "name"))
                .transpose()?
                .ok_or_else(|| bad("`tool_choice` objects need `function.name`"))?;
            Ok(Some(ToolChoice::Tool { name }))
        }
        Some(_) => Err(bad("`tool_choice` must be a string or an object")),
    }
}

fn decode_response_format(value: Option<&Value>) -> Result<Option<ResponseFormat>, AppError> {
    let format = match value {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Object(format)) => format,
        Some(_) => return Err(bad("`response_format` must be an object")),
    };
    match format.get("type").and_then(Value::as_str) {
        Some("text") => Ok(Some(ResponseFormat::Text)),
        Some("json_object") => Ok(Some(ResponseFormat::JsonObject)),
        Some("json_schema") => {
            let schema = format
                .get("json_schema")
                .and_then(Value::as_object)
                .ok_or_else(|| bad("`response_format.json_schema` must be an object"))?;
            Ok(Some(ResponseFormat::JsonSchema {
                name: required_str(schema, "name")?,
                schema: schema
                    .get("schema")
                    .cloned()
                    .unwrap_or_else(|| json!({"type": "object"})),
                strict: schema.get("strict").and_then(Value::as_bool),
            }))
        }
        _ => Err(bad("unsupported `response_format.type`")),
    }
}

fn decode_reasoning(object: &Map<String, Value>) -> Result<Option<ReasoningConfig>, AppError> {
    Ok(
        opt_str(object, "reasoning_effort")?.map(|effort| ReasoningConfig {
            mode: if effort == "none" {
                ReasoningMode::Disabled
            } else {
                ReasoningMode::Adaptive
            },
            budget_tokens: None,
            effort: Some(effort),
        }),
    )
}

/// Decodes an OpenAI Chat Completions body. Only `n = 1` is supported.
pub fn decode_chat_request(object: &Map<String, Value>) -> Result<ChatRequest, AppError> {
    single_choice(object, "n")?;
    let messages = match object.get("messages") {
        Some(Value::Array(items)) if !items.is_empty() => items
            .iter()
            .map(decode_message)
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err(bad("`messages` must be a non-empty array")),
    };
    let metadata = match object.get("metadata") {
        None | Some(Value::Null) => BTreeMap::new(),
        Some(Value::Object(map)) => map.clone().into_iter().collect(),
        Some(_) => return Err(bad("`metadata` must be an object")),
    };
    let (origin, extra) = split_fields(object, Dialect::OpenAi, CHAT_ORIGIN_FIELDS, CHAT_IR_FIELDS);
    Ok(ChatRequest {
        model: required_str(object, "model")?,
        messages,
        max_tokens: max_tokens(object)?,
        temperature: opt_f64(object, "temperature")?,
        top_p: opt_f64(object, "top_p")?,
        top_k: opt_u32(object, "top_k")?,
        stop: stop_sequences(object)?,
        seed: opt_i64(object, "seed")?,
        presence_penalty: opt_f64(object, "presence_penalty")?,
        frequency_penalty: opt_f64(object, "frequency_penalty")?,
        tools: decode_tools(object.get("tools"))?,
        tool_choice: decode_tool_choice(object.get("tool_choice"))?,
        parallel_tool_calls: object.get("parallel_tool_calls").and_then(Value::as_bool),
        response_format: decode_response_format(object.get("response_format"))?,
        reasoning: decode_reasoning(object)?,
        stream: opt_bool(object, "stream")?,
        include_usage: include_usage(object)?,
        user: opt_str(object, "user")?,
        metadata,
        extra,
        origin: Some(origin),
    })
}

/// `X-Kigi-MCP`: `auto` enables server-side tools for permitted principals.
pub fn mcp_mode(headers: &HeaderMap, principal: &Principal) -> Result<McpMode, AppError> {
    let Some(value) = headers.get(MCP_HEADER) else {
        return Ok(McpMode::Off);
    };
    let value = value
        .to_str()
        .map_err(|_| bad("invalid X-Kigi-MCP header"))?
        .trim();
    if value.is_empty() || value.eq_ignore_ascii_case("off") {
        return Ok(McpMode::Off);
    }
    if !value.eq_ignore_ascii_case("auto") {
        return Err(bad("X-Kigi-MCP must be `auto` or `off`"));
    }
    if !principal.policy.mcp_enabled || !principal.has_scope(KeyScope::Mcp) {
        return Err(AppError::forbidden(
            "server-side MCP tools need the mcp scope and an MCP-enabled policy",
        ));
    }
    Ok(McpMode::Auto)
}

