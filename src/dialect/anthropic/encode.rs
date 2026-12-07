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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialect::anthropic::{DEFAULT_API_VERSION, decode_request};
    use crate::llm::{ReasoningConfig, ToolCall, ToolDefinition};

    const FULL_REQUEST: &str = include_str!("../../../tests/fixtures/anthropic/request_full.json");

    fn options<'a>(api_version: &'a str, extra: &'a [String]) -> EncodeOptions<'a> {
        EncodeOptions {
            upstream_model: "claude-upstream",
            api_version,
            extra_params: extra,
        }
    }

    fn fixture() -> Value {
        serde_json::from_str(FULL_REQUEST).expect("fixture")
    }

    #[test]
    fn roundtrip_preserves_conversation_shape() {
        let request = decode_request(fixture()).expect("decode");
        let body = encode_request(&request, &options(DEFAULT_API_VERSION, &[])).expect("encode");
        let original = fixture();
        assert_eq!(body["system"], original["system"]);
        assert_eq!(body["messages"][0], original["messages"][0]);
        assert_eq!(body["messages"][1], original["messages"][1]);
        let user = body["messages"][2]["content"].as_array().expect("content");
        assert_eq!(user.len(), 3);
        assert_eq!(user[0]["tool_use_id"], "toolu_1");
        assert_eq!(
            user[0]["content"],
            json!([{"type": "text", "text": "18 C and sunny"}])
        );
        assert_eq!(user[1]["is_error"], true);
        assert_eq!(user[2], json!({"type": "text", "text": "Summarize both."}));
        assert_eq!(body["thinking"], original["thinking"]);
        assert_eq!(body["output_config"], original["output_config"]);
        assert_eq!(body["tool_choice"], original["tool_choice"]);
        assert_eq!(body["tools"], json!([original["tools"][0]]));
        assert_eq!(body["metadata"], original["metadata"]);
        assert_eq!(body["model"], "claude-upstream");
        assert_eq!(body["stream"], true);
        assert!(body.get("service_tier").is_none());
    }

    #[test]
    fn hoists_system_and_developer_and_merges_tool_results() {
        let mut assistant = Message::new(
            Role::Assistant,
            vec![
                ContentPart::text("calling"),
                ContentPart::Thinking {
                    text: "unsigned".into(),
                    signature: None,
                },
                ContentPart::Thinking {
                    text: "signed".into(),
                    signature: Some("s".into()),
                },
            ],
        );
        assistant.tool_calls = vec![ToolCall {
            id: "call_1".into(),
            name: "lookup".into(),
            arguments: String::new(),
        }];
        let request = ChatRequest {
            messages: vec![
                Message::text(Role::System, "sys"),
                Message::text(Role::User, "hi"),
                Message::text(Role::Developer, "dev"),
                assistant,
                Message::tool_result("call_1", "one", false),
                Message::tool_result("call_2", "two", true),
                Message::text(Role::User, "next"),
            ],
            ..ChatRequest::default()
        };
        let body = encode_request(&request, &options(DEFAULT_API_VERSION, &[])).expect("encode");
        assert_eq!(
            body["system"],
            json!([{"type": "text", "text": "sys"}, {"type": "text", "text": "dev"}])
        );
        let messages = body["messages"].as_array().expect("messages");
        assert_eq!(messages.len(), 3);
        let assistant = &messages[1]["content"];
        assert_eq!(assistant[0]["type"], "thinking");
        assert_eq!(assistant[0]["thinking"], "signed");
        assert_eq!(assistant[1]["type"], "text");
        assert_eq!(
            assistant[2],
            json!({"type": "tool_use", "id": "call_1", "name": "lookup", "input": {}})
        );
        let user = &messages[2]["content"];
        assert_eq!(user[0]["tool_use_id"], "call_1");
        assert_eq!(user[1]["tool_use_id"], "call_2");
        assert_eq!(user[2]["text"], "next");
        assert_eq!(body["max_tokens"], DEFAULT_MAX_TOKENS);
    }

    #[test]
    fn invalid_tool_arguments_are_bad_requests() {
        let mut assistant = Message::text(Role::Assistant, "x");
        assistant.tool_calls = vec![ToolCall {
            id: "c".into(),
            name: "n".into(),
            arguments: "{not json".into(),
        }];
        let request = ChatRequest {
            messages: vec![assistant],
            ..ChatRequest::default()
        };
        let err = encode_request(&request, &options(DEFAULT_API_VERSION, &[]))
            .expect_err("invalid arguments");
        assert!(matches!(err, ProviderError::InvalidRequest(_)));
    }

    #[test]
    fn new_api_version_strips_sampling_and_maps_choices() {
        let request = ChatRequest {
            messages: vec![Message::text(Role::User, "hi")],
            temperature: Some(0.2),
            top_p: Some(0.9),
            top_k: Some(5),
            tools: vec![ToolDefinition {
                name: "t".into(),
                description: None,
                parameters: Value::Null,
                strict: Some(true),
            }],
            tool_choice: Some(ToolChoice::Required),
            reasoning: Some(ReasoningConfig {
                mode: ReasoningMode::Enabled,
                budget_tokens: Some(8000),
                effort: Some("minimal".into()),
            }),
            ..ChatRequest::default()
        };
        let old = encode_request(&request, &options(DEFAULT_API_VERSION, &[])).expect("encode");
        assert_eq!(old["temperature"], 0.2);
        assert_eq!(old["top_k"], 5);
        let new = encode_request(&request, &options("2026-10-21", &[])).expect("encode");
        for field in SAMPLING_FIELDS {
            assert!(new.get(field).is_none(), "{field} kept");
        }
        assert_eq!(new["tool_choice"], json!({"type": "any"}));
        assert_eq!(new["tools"][0]["input_schema"]["type"], "object");
        assert_eq!(
            new["thinking"],
            json!({"type": "enabled", "budget_tokens": 8000})
        );
        assert_eq!(new["output_config"], json!({"effort": "low"}));
        assert_eq!(new["max_tokens"], 8000 + DEFAULT_MAX_TOKENS);
    }

    #[test]
    fn passthrough_allowlists_fields_and_forces_model_and_stream() {
        let mut body = fixture();
        body["unknown_field"] = json!(1);
        body["temperature"] = json!(0.5);
        body["stream"] = json!(false);
        body[CLIENT_BETAS_KEY] = json!(["b"]);
        body.as_object_mut().expect("object").remove("max_tokens");
        let allowed = vec!["web_search_20250305".to_owned(), "service_tier".to_owned()];
        let out = encode_passthrough(&body, &options(DEFAULT_API_VERSION, &allowed))
            .expect("passthrough");
        assert_eq!(out["model"], "claude-upstream");
        assert_eq!(out["stream"], true);
        assert_eq!(out["service_tier"], "auto");
        assert_eq!(out["temperature"], 0.5);
        assert_eq!(out["max_tokens"], DEFAULT_MAX_TOKENS);
        assert_eq!(out["messages"], body["messages"]);
        assert!(out.get("unknown_field").is_none());
        assert!(out.get(CLIENT_BETAS_KEY).is_none());

        let stripped = encode_passthrough(&body, &options("2026-10-21", &allowed)).expect("ok");
        assert!(stripped.get("temperature").is_none());
        let no_extras = encode_passthrough(
            &json!({"messages": [], "service_tier": "auto"}),
            &options(DEFAULT_API_VERSION, &[]),
        )
        .expect("ok");
        assert!(no_extras.get("service_tier").is_none());
    }

    #[test]
    fn passthrough_rejects_server_tools_unless_allowed() {
        let err = encode_passthrough(&fixture(), &options(DEFAULT_API_VERSION, &[]))
            .expect_err("server tool");
        assert!(err.to_string().contains("web_search_20250305"));
        let computer =
            json!({"messages": [], "tools": [{"type": "computer_20251124", "name": "computer"}]});
        assert!(encode_passthrough(&computer, &options(DEFAULT_API_VERSION, &[])).is_err());
    }

    #[test]
    fn count_tokens_body_keeps_accepted_fields() {
        let request = decode_request(fixture()).expect("decode");
        let body = encode_request(&request, &options(DEFAULT_API_VERSION, &[])).expect("encode");
        let counted = count_tokens_body(body);
        let mut keys: Vec<&String> = counted.as_object().expect("object").keys().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "messages",
                "model",
                "system",
                "thinking",
                "tool_choice",
                "tools"
            ]
        );
    }

    #[test]
    fn data_urls_become_base64_images() {
        let request = ChatRequest {
            messages: vec![Message::new(
                Role::User,
                vec![ContentPart::Image {
                    source: ImageSource::Url {
                        url: "data:image/jpeg;base64,AAAA".into(),
                    },
                    detail: None,
                }],
            )],
            ..ChatRequest::default()
        };
        let body = encode_request(&request, &options(DEFAULT_API_VERSION, &[])).expect("encode");
        assert_eq!(
            body["messages"][0]["content"][0]["source"],
            json!({"type": "base64", "media_type": "image/jpeg", "data": "AAAA"})
        );
    }
}
