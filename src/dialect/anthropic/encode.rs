//! Chat IR -> Anthropic Messages request JSON.

use serde_json::{Map, Value, json};

use super::{CLIENT_BETAS_KEY, DEFAULT_MAX_TOKENS, invalid, sampling_removed};
use crate::llm::{
    CacheControl, ChatRequest, ContentPart, ImageSource, Message, ProviderError, ReasoningMode,
    ResponseFormat, Role, ToolChoice,
};

/// Smallest `budget_tokens` Anthropic accepts.
const MIN_THINKING_BUDGET: u32 = 1024;

/// Fields of a client body forwarded in same-dialect passthrough. Everything
/// else needs the backend's `extra_params`.
const PASSTHROUGH_FIELDS: &[&str] = &[
    "messages",
    "system",
    "max_tokens",
    "metadata",
    "stop_sequences",
    "temperature",
    "top_p",
    "top_k",
    "tools",
    "tool_choice",
    "thinking",
    "output_config",
];

const SAMPLING_FIELDS: &[&str] = &["temperature", "top_p", "top_k"];

/// Fields `POST /v1/messages/count_tokens` accepts.
const COUNT_TOKENS_FIELDS: &[&str] = &[
    "model",
    "messages",
    "system",
    "tools",
    "tool_choice",
    "thinking",
];

/// Backend settings that shape an upstream request body.
#[derive(Debug, Clone, Copy)]
pub struct EncodeOptions<'a> {
    pub upstream_model: &'a str,
    /// Effective `anthropic-version`.
    pub api_version: &'a str,
    /// Extra body fields (and server tool types) the admin allows.
    pub extra_params: &'a [String],
}

impl EncodeOptions<'_> {
    fn allows(&self, name: &str) -> bool {
        self.extra_params.iter().any(|param| param == name)
    }
}

/// Encodes an IR request as a streaming Anthropic Messages body.
pub fn encode_request(
    request: &ChatRequest,
    options: &EncodeOptions<'_>,
) -> Result<Value, ProviderError> {
    let mut body = Map::new();
    body.insert("model".into(), options.upstream_model.into());
    let (system, messages) = encode_messages(&request.messages)?;
    if !system.is_empty() {
        body.insert("system".into(), Value::Array(system));
    }
    body.insert("messages".into(), Value::Array(messages));
    body.insert("max_tokens".into(), max_tokens(request).into());
    if !sampling_removed(options.api_version) {
        if let Some(value) = request.temperature {
            body.insert("temperature".into(), value.into());
        }
        if let Some(value) = request.top_p {
            body.insert("top_p".into(), value.into());
        }
        if let Some(value) = request.top_k {
            body.insert("top_k".into(), value.into());
        }
    }
    if !request.stop.is_empty() {
        body.insert("stop_sequences".into(), request.stop.clone().into());
    }
    if let Some(user) = &request.user {
        body.insert("metadata".into(), json!({"user_id": user}));
    }
    encode_tools(request, &mut body);
    encode_reasoning(request, &mut body);
    for name in options.extra_params {
        if let Some(value) = request.extra.get(name)
            && !body.contains_key(name)
            && name != CLIENT_BETAS_KEY
        {
            body.insert(name.clone(), value.clone());
        }
    }
    body.insert("stream".into(), true.into());
    Ok(Value::Object(body))
}

/// Same-dialect passthrough: the client's body restricted to the allowlist
/// plus `extra_params`, with the upstream model and `stream: true`.
pub fn encode_passthrough(
    body: &Value,
    options: &EncodeOptions<'_>,
) -> Result<Value, ProviderError> {
    let source = body
        .as_object()
        .ok_or_else(|| invalid("request body must be a JSON object"))?;
    let strip_sampling = sampling_removed(options.api_version);
    let mut out = Map::new();
    for (name, value) in source {
        let allowed = PASSTHROUGH_FIELDS.contains(&name.as_str()) || options.allows(name);
        let reserved = matches!(name.as_str(), "model" | "stream" | CLIENT_BETAS_KEY);
        let stripped = strip_sampling && SAMPLING_FIELDS.contains(&name.as_str());
        if allowed && !reserved && !stripped {
            out.insert(name.clone(), value.clone());
        }
    }
    if let Some(tools) = out.get("tools") {
        check_server_tools(tools, options)?;
    }
    if out.get("max_tokens").is_none_or(Value::is_null) {
        out.insert("max_tokens".into(), DEFAULT_MAX_TOKENS.into());
    }
    out.insert("model".into(), options.upstream_model.into());
    out.insert("stream".into(), true.into());
    Ok(Value::Object(out))
}

/// Restricts an encoded Messages body to what `count_tokens` accepts.
pub fn count_tokens_body(body: Value) -> Value {
    match body {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .filter(|(name, _)| COUNT_TOKENS_FIELDS.contains(&name.as_str()))
                .collect(),
        ),
        other => other,
    }
}

/// Server tools bill outside token pricing, so each type needs an explicit
/// `extra_params` entry.
fn check_server_tools(tools: &Value, options: &EncodeOptions<'_>) -> Result<(), ProviderError> {
    let tools = tools
        .as_array()
        .ok_or_else(|| invalid("tools must be an array"))?;
    for tool in tools {
        match tool.get("type").and_then(Value::as_str) {
            None | Some("custom") => {}
            Some(kind) if options.allows(kind) => {}
            Some(kind) => {
                return Err(invalid(format!(
                    "tool type {kind} is not enabled on this backend"
                )));
            }
        }
    }
    Ok(())
}

fn max_tokens(request: &ChatRequest) -> u32 {
    if let Some(value) = request.max_tokens {
        return value;
    }
    let budget = request
        .reasoning
        .as_ref()
        .filter(|reasoning| reasoning.mode == ReasoningMode::Enabled)
        .and_then(|reasoning| reasoning.budget_tokens);
    match budget {
        Some(budget) if budget >= DEFAULT_MAX_TOKENS => budget.saturating_add(DEFAULT_MAX_TOKENS),
        _ => DEFAULT_MAX_TOKENS,
    }
}

fn cache_control(control: &CacheControl) -> Value {
    let mut value = json!({"type": control.kind});
    if let Some(ttl) = &control.ttl {
        value["ttl"] = ttl.clone().into();
    }
    value
}

fn text_block(text: &str, control: Option<&CacheControl>) -> Value {
    let mut block = json!({"type": "text", "text": text});
    if let Some(control) = control {
        block["cache_control"] = cache_control(control);
    }
    block
}

fn image_block(source: &ImageSource) -> Value {
    let source = match source {
        ImageSource::Base64 { media_type, data } => {
            json!({"type": "base64", "media_type": media_type, "data": data})
        }
        ImageSource::Url { url } => match data_url(url) {
            Some((media_type, data)) => {
                json!({"type": "base64", "media_type": media_type, "data": data})
            }
            None => json!({"type": "url", "url": url}),
        },
    };
    json!({"type": "image", "source": source})
}

/// Splits `data:<media type>;base64,<data>` URLs (common from OpenAI clients).
fn data_url(url: &str) -> Option<(&str, &str)> {
    let rest = url.strip_prefix("data:")?;
    let (meta, data) = rest.split_once(',')?;
    let media_type = meta.strip_suffix(";base64")?;
    Some((media_type, data))
}

/// Text and image parts; empty text is skipped (Anthropic rejects it).
fn content_blocks(parts: &[ContentPart]) -> Vec<Value> {
    parts
        .iter()
        .filter_map(|part| match part {
            ContentPart::Text {
                text,
                cache_control,
            } if !text.is_empty() => Some(text_block(text, cache_control.as_ref())),
            ContentPart::Image { source, .. } => Some(image_block(source)),
            _ => None,
        })
        .collect()
}

/// One alternating turn. Tool results always lead a user turn.
struct Turn {
    role: &'static str,
    results: Vec<Value>,
    blocks: Vec<Value>,
}

fn turn<'a>(turns: &'a mut Vec<Turn>, role: &'static str) -> &'a mut Turn {
    if turns.last().is_none_or(|last| last.role != role) {
        turns.push(Turn {
            role,
            results: Vec::new(),
            blocks: Vec::new(),
        });
    }
    let index = turns.len() - 1;
    &mut turns[index]
}

/// Hoists system and developer text into `system`; merges consecutive
/// tool results and user content into one user turn.
fn encode_messages(messages: &[Message]) -> Result<(Vec<Value>, Vec<Value>), ProviderError> {
    let mut system = Vec::new();
    let mut turns = Vec::new();
    for message in messages {
        match message.role {
            Role::System | Role::Developer => system.extend(
                content_blocks(&message.content)
                    .into_iter()
                    .filter(|block| block["type"] == "text"),
            ),
            Role::User => turn(&mut turns, "user")
                .blocks
                .extend(content_blocks(&message.content)),
            Role::Tool => {
                let result = tool_result(message)?;
                turn(&mut turns, "user").results.push(result);
            }
            Role::Assistant => {
                let blocks = assistant_blocks(message)?;
                turn(&mut turns, "assistant").blocks.extend(blocks);
            }
        }
    }
    let messages = turns
        .into_iter()
        .filter(|turn| !turn.results.is_empty() || !turn.blocks.is_empty())
        .map(|turn| {
            let mut content = turn.results;
            content.extend(turn.blocks);
            json!({"role": turn.role, "content": content})
        })
        .collect();
    Ok((system, messages))
}

fn tool_result(message: &Message) -> Result<Value, ProviderError> {
    let id = message
        .tool_call_id
        .as_deref()
        .ok_or_else(|| invalid("tool message without tool_call_id"))?;
    let mut block = json!({"type": "tool_result", "tool_use_id": id});
    let content = content_blocks(&message.content);
    if !content.is_empty() {
        block["content"] = Value::Array(content);
    }
    if message.is_error {
        block["is_error"] = true.into();
    }
    Ok(block)
}

/// Signed thinking and redacted thinking first, then text, then tool calls.
/// Unsigned thinking (from other dialects) cannot be verified upstream and is
/// dropped.
fn assistant_blocks(message: &Message) -> Result<Vec<Value>, ProviderError> {
    let mut reasoning = Vec::new();
    let mut rest = Vec::new();
    for part in &message.content {
        match part {
            ContentPart::Thinking {
                text,
                signature: Some(signature),
            } => reasoning.push(json!({
                "type": "thinking",
                "thinking": text,
                "signature": signature,
            })),
            ContentPart::RedactedThinking { data } => {
                reasoning.push(json!({"type": "redacted_thinking", "data": data}));
            }
            ContentPart::Text {
                text,
                cache_control,
            } if !text.is_empty() => rest.push(text_block(text, cache_control.as_ref())),
            _ => {}
        }
    }
    for call in &message.tool_calls {
        let input: Value = if call.arguments.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str(&call.arguments)
                .map_err(|_| invalid(format!("tool call {} has invalid JSON arguments", call.id)))?
        };
        if !input.is_object() {
            return Err(invalid(format!(
                "tool call {} arguments must be a JSON object",
                call.id
            )));
        }
        rest.push(json!({
            "type": "tool_use",
            "id": call.id,
            "name": call.name,
            "input": input,
        }));
    }
    reasoning.extend(rest);
    Ok(reasoning)
}

fn encode_tools(request: &ChatRequest, body: &mut Map<String, Value>) {
    if request.tools.is_empty() {
        return;
    }
    let tools: Vec<Value> = request
        .tools
        .iter()
        .map(|tool| {
            let schema = if tool.parameters.is_object() {
                tool.parameters.clone()
            } else {
                json!({"type": "object", "properties": {}})
            };
            let mut value = json!({"name": tool.name, "input_schema": schema});
            if let Some(description) = &tool.description {
                value["description"] = description.clone().into();
            }
            if let Some(strict) = tool.strict {
                value["strict"] = strict.into();
            }
            value
        })
        .collect();
    body.insert("tools".into(), Value::Array(tools));

    let disable_parallel = request.parallel_tool_calls == Some(false);
    let choice = match &request.tool_choice {
        Some(ToolChoice::Auto) => json!({"type": "auto"}),
        Some(ToolChoice::None) => json!({"type": "none"}),
        Some(ToolChoice::Required) => json!({"type": "any"}),
        Some(ToolChoice::Tool { name }) => json!({"type": "tool", "name": name}),
        None if disable_parallel => json!({"type": "auto"}),
        None => return,
    };
    let mut choice = choice;
    if disable_parallel && choice["type"] != "none" {
        choice["disable_parallel_tool_use"] = true.into();
    }
    body.insert("tool_choice".into(), choice);
}

/// Anthropic effort levels; OpenAI's lower levels map to `low`.
fn effort(value: &str) -> Option<&'static str> {
    match value {
        "low" | "minimal" | "none" => Some("low"),
        "medium" => Some("medium"),
        "high" => Some("high"),
        "xhigh" => Some("xhigh"),
        "max" => Some("max"),
        _ => None,
    }
}

fn encode_reasoning(request: &ChatRequest, body: &mut Map<String, Value>) {
    let mut output = Map::new();
    if let Some(reasoning) = &request.reasoning {
        match reasoning.mode {
            ReasoningMode::Adaptive => {
                body.insert(
                    "thinking".into(),
                    json!({"type": "adaptive", "display": "summarized"}),
                );
            }
            ReasoningMode::Enabled => {
                let budget = reasoning
                    .budget_tokens
                    .unwrap_or(MIN_THINKING_BUDGET)
                    .max(MIN_THINKING_BUDGET);
                body.insert(
                    "thinking".into(),
                    json!({"type": "enabled", "budget_tokens": budget}),
                );
            }
            // Current models reject `{"type": "disabled"}`; omit it instead.
            ReasoningMode::Disabled => {}
        }
        if let Some(level) = reasoning.effort.as_deref().and_then(effort) {
            output.insert("effort".into(), level.into());
        }
    }
    if let Some(ResponseFormat::JsonSchema { schema, .. }) = &request.response_format {
        output.insert(
            "format".into(),
            json!({"type": "json_schema", "schema": schema}),
        );
    }
    if !output.is_empty() {
        body.insert("output_config".into(), Value::Object(output));
    }
}
