//! Anthropic Messages request JSON -> chat IR.

use serde::Deserialize;
use serde_json::{Map, Value};

use super::{CLIENT_BETAS_KEY, invalid, short_message};
use crate::llm::{
    CacheControl, ChatRequest, ContentPart, Dialect, ImageSource, Message, OriginBody,
    ProviderError, ReasoningConfig, ReasoningMode, ResponseFormat, Role, ToolCall, ToolChoice,
    ToolDefinition,
};

#[derive(Deserialize)]
struct WireRequest {
    model: String,
    messages: Vec<WireMessage>,
    #[serde(default)]
    system: Option<WireContent>,
    #[serde(default)]
    max_tokens: Option<u32>,
    #[serde(default)]
    metadata: Option<WireMetadata>,
    #[serde(default)]
    stop_sequences: Option<Vec<String>>,
    #[serde(default)]
    stream: Option<bool>,
    #[serde(default)]
    temperature: Option<f64>,
    #[serde(default)]
    top_p: Option<f64>,
    #[serde(default)]
    top_k: Option<u32>,
    #[serde(default)]
    tools: Option<Vec<Value>>,
    #[serde(default)]
    tool_choice: Option<WireToolChoice>,
    #[serde(default)]
    thinking: Option<WireThinking>,
    #[serde(default)]
    output_config: Option<WireOutputConfig>,
    #[serde(flatten)]
    extra: Map<String, Value>,
}

#[derive(Deserialize)]
struct WireMessage {
    role: String,
    content: WireContent,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum WireContent {
    Text(String),
    Blocks(Vec<Value>),
}

#[derive(Deserialize)]
struct WireMetadata {
    #[serde(default)]
    user_id: Option<String>,
}

#[derive(Deserialize)]
struct WireToolChoice {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    disable_parallel_tool_use: Option<bool>,
}

#[derive(Deserialize)]
struct WireThinking {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    budget_tokens: Option<u32>,
}

#[derive(Deserialize)]
struct WireOutputConfig {
    #[serde(default)]
    effort: Option<String>,
    #[serde(default)]
    format: Option<WireFormat>,
}

#[derive(Deserialize)]
struct WireFormat {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    schema: Option<Value>,
}

/// Decodes a `POST /v1/messages` (or `count_tokens`) body. The original body
/// is kept as [`OriginBody`] for same-dialect passthrough.
pub fn decode_request(body: Value) -> Result<ChatRequest, ProviderError> {
    let wire: WireRequest = serde_json::from_value(body.clone()).map_err(|err| {
        invalid(format!(
            "invalid request body: {}",
            short_message(&err.to_string())
        ))
    })?;
    if wire.model.trim().is_empty() {
        return Err(invalid("model must not be empty"));
    }

    let mut messages = Vec::new();
    if let Some(system) = wire.system {
        let parts = text_parts(system, "system")?;
        if !parts.is_empty() {
            messages.push(Message::new(Role::System, parts));
        }
    }
    for message in wire.messages {
        decode_message(message, &mut messages)?;
    }

    let mut extra = wire.extra;
    extra.remove(CLIENT_BETAS_KEY);
    let (tool_choice, parallel_tool_calls) = match wire.tool_choice {
        Some(choice) => decode_tool_choice(choice)?,
        None => (None, None),
    };
    let (reasoning, response_format) = decode_reasoning(wire.thinking, wire.output_config)?;

    Ok(ChatRequest {
        model: wire.model,
        messages,
        max_tokens: wire.max_tokens,
        temperature: wire.temperature,
        top_p: wire.top_p,
        top_k: wire.top_k,
        stop: wire.stop_sequences.unwrap_or_default(),
        tools: decode_tools(wire.tools.unwrap_or_default())?,
        tool_choice,
        parallel_tool_calls,
        response_format,
        reasoning,
        stream: wire.stream.unwrap_or(false),
        include_usage: true,
        user: wire.metadata.and_then(|m| m.user_id),
        extra,
        origin: Some(OriginBody {
            dialect: Dialect::Anthropic,
            body,
        }),
        ..ChatRequest::default()
    })
}

/// Stores the client's `anthropic-beta` header values in the body, replacing
/// anything the client put under [`CLIENT_BETAS_KEY`] itself.
pub fn set_client_betas<'a>(body: &mut Value, values: impl IntoIterator<Item = &'a str>) {
    let Some(object) = body.as_object_mut() else {
        return;
    };
    object.remove(CLIENT_BETAS_KEY);
    let betas: Vec<Value> = values
        .into_iter()
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .filter(|beta| !beta.is_empty())
        .map(|beta| Value::String(beta.to_owned()))
        .collect();
    if !betas.is_empty() {
        object.insert(CLIENT_BETAS_KEY.to_owned(), Value::Array(betas));
    }
}

/// The client's `anthropic-beta` values, when the request came in as Anthropic.
pub fn client_betas(request: &ChatRequest) -> Vec<String> {
    request
        .origin
        .as_ref()
        .filter(|origin| origin.dialect == Dialect::Anthropic)
        .and_then(|origin| origin.body.get(CLIENT_BETAS_KEY))
        .and_then(Value::as_array)
        .map(|betas| {
            betas
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn blocks(content: WireContent) -> Vec<Value> {
    match content {
        WireContent::Text(text) => vec![serde_json::json!({"type": "text", "text": text})],
        WireContent::Blocks(blocks) => blocks,
    }
}

fn block_type(block: &Value) -> &str {
    block.get("type").and_then(Value::as_str).unwrap_or("")
}

fn str_field(block: &Value, field: &str, what: &str) -> Result<String, ProviderError> {
    block
        .get(field)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| invalid(format!("{what} block requires a string `{field}`")))
}

fn cache_control(block: &Value) -> Option<CacheControl> {
    block
        .get("cache_control")
        .and_then(|value| serde_json::from_value(value.clone()).ok())
}

fn text_part(block: &Value) -> Result<ContentPart, ProviderError> {
    Ok(ContentPart::Text {
        text: str_field(block, "text", "text")?,
        cache_control: cache_control(block),
    })
}

/// System prompts and mid-conversation system messages: text blocks only.
fn text_parts(content: WireContent, what: &str) -> Result<Vec<ContentPart>, ProviderError> {
    blocks(content)
        .iter()
        .map(|block| match block_type(block) {
            "text" => text_part(block),
            other => Err(invalid(format!("unsupported {what} block type: {other}"))),
        })
        .collect()
}

fn image_part(block: &Value) -> Result<ContentPart, ProviderError> {
    let source = block
        .get("source")
        .ok_or_else(|| invalid("image block requires a `source`"))?;
    let source = match block_type(source) {
        "base64" => ImageSource::Base64 {
            media_type: str_field(source, "media_type", "image source")?,
            data: str_field(source, "data", "image source")?,
        },
        "url" => ImageSource::Url {
            url: str_field(source, "url", "image source")?,
        },
        other => return Err(invalid(format!("unsupported image source type: {other}"))),
    };
    Ok(ContentPart::Image {
        source,
        detail: None,
    })
}

fn decode_message(message: WireMessage, out: &mut Vec<Message>) -> Result<(), ProviderError> {
    match message.role.as_str() {
        "user" => decode_user(message.content, out),
        "assistant" => decode_assistant(message.content, out),
        "system" => {
            out.push(Message::new(
                Role::System,
                text_parts(message.content, "system")?,
            ));
            Ok(())
        }
        other => Err(invalid(format!("unsupported message role: {other}"))),
    }
}

/// `tool_result` blocks become `Role::Tool` messages ahead of the user's text.
fn decode_user(content: WireContent, out: &mut Vec<Message>) -> Result<(), ProviderError> {
    let mut parts = Vec::new();
    for block in blocks(content) {
        match block_type(&block) {
            "text" => parts.push(text_part(&block)?),
            "image" => parts.push(image_part(&block)?),
            "tool_result" => out.push(tool_result(&block)?),
            other => {
                return Err(invalid(format!(
                    "unsupported user content block type: {other}"
                )));
            }
        }
    }
    if !parts.is_empty() {
        out.push(Message::new(Role::User, parts));
    }
    Ok(())
}

fn tool_result(block: &Value) -> Result<Message, ProviderError> {
    let tool_use_id = str_field(block, "tool_use_id", "tool_result")?;
    let content = match block.get("content") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(text)) => vec![ContentPart::text(text.clone())],
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| match block_type(item) {
                "text" => text_part(item),
                "image" => image_part(item),
                other => Err(invalid(format!(
                    "unsupported tool_result content type: {other}"
                ))),
            })
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(invalid("tool_result content must be a string or an array")),
    };
    Ok(Message {
        tool_call_id: Some(tool_use_id),
        is_error: block
            .get("is_error")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        ..Message::new(Role::Tool, content)
    })
}

/// Server tool blocks (`server_tool_use`, `*_tool_result`) have no IR form;
/// passthrough still forwards them from the origin body.
fn is_server_tool_block(kind: &str) -> bool {
    kind == "server_tool_use" || kind == "mcp_tool_use" || kind.ends_with("_tool_result")
}

fn decode_assistant(content: WireContent, out: &mut Vec<Message>) -> Result<(), ProviderError> {
    let mut message = Message::new(Role::Assistant, Vec::new());
    for block in blocks(content) {
        match block_type(&block) {
            "text" => message.content.push(text_part(&block)?),
            "thinking" => message.content.push(ContentPart::Thinking {
                text: str_field(&block, "thinking", "thinking")?,
                signature: block
                    .get("signature")
                    .and_then(Value::as_str)
                    .filter(|signature| !signature.is_empty())
                    .map(str::to_owned),
            }),
            "redacted_thinking" => message.content.push(ContentPart::RedactedThinking {
                data: str_field(&block, "data", "redacted_thinking")?,
            }),
            "tool_use" => {
                let input = block.get("input").cloned().unwrap_or(Value::Null);
                let arguments = match input {
                    Value::Null => "{}".to_owned(),
                    Value::Object(_) => input.to_string(),
                    _ => return Err(invalid("tool_use input must be a JSON object")),
                };
                message.tool_calls.push(ToolCall {
                    id: str_field(&block, "id", "tool_use")?,
                    name: str_field(&block, "name", "tool_use")?,
                    arguments,
                });
            }
            kind if is_server_tool_block(kind) => {}
            other => {
                return Err(invalid(format!(
                    "unsupported assistant content block type: {other}"
                )));
            }
        }
    }
    out.push(message);
    Ok(())
}

/// Custom tools only. Anthropic-defined and server tools (with a `type`) have
/// no IR form; passthrough decides about them from the origin body.
fn decode_tools(tools: Vec<Value>) -> Result<Vec<ToolDefinition>, ProviderError> {
    let mut out = Vec::new();
    for tool in tools {
        if !matches!(
            tool.get("type").and_then(Value::as_str),
            None | Some("custom")
        ) {
            continue;
        }
        out.push(ToolDefinition {
            name: str_field(&tool, "name", "tool")?,
            description: tool
                .get("description")
                .and_then(Value::as_str)
                .map(str::to_owned),
            parameters: tool
                .get("input_schema")
                .filter(|schema| schema.is_object())
                .cloned()
                .ok_or_else(|| invalid("tool requires an object `input_schema`"))?,
            strict: tool.get("strict").and_then(Value::as_bool),
        });
    }
    Ok(out)
}

fn decode_tool_choice(
    choice: WireToolChoice,
) -> Result<(Option<ToolChoice>, Option<bool>), ProviderError> {
    let parsed = match choice.kind.as_str() {
        "auto" => ToolChoice::Auto,
        "any" => ToolChoice::Required,
        "none" => ToolChoice::None,
        "tool" => ToolChoice::Tool {
            name: choice
                .name
                .ok_or_else(|| invalid("tool_choice of type tool requires a name"))?,
        },
        other => return Err(invalid(format!("unsupported tool_choice type: {other}"))),
    };
    let parallel = choice.disable_parallel_tool_use.map(|disable| !disable);
    Ok((Some(parsed), parallel))
}

fn decode_reasoning(
    thinking: Option<WireThinking>,
    output: Option<WireOutputConfig>,
) -> Result<(Option<ReasoningConfig>, Option<ResponseFormat>), ProviderError> {
    let mode = thinking.as_ref().and_then(|t| match t.kind.as_str() {
        "enabled" => Some(ReasoningMode::Enabled),
        "adaptive" => Some(ReasoningMode::Adaptive),
        "disabled" => Some(ReasoningMode::Disabled),
        _ => None,
    });
    let budget_tokens = thinking.and_then(|t| t.budget_tokens);
    let (effort, format) = match output {
        Some(config) => (config.effort, config.format),
        None => (None, None),
    };
    // Omitting `thinking` runs adaptive thinking on current models.
    let reasoning = match (mode, &effort) {
        (Some(mode), _) => Some(ReasoningConfig {
            mode,
            budget_tokens,
            effort,
        }),
        (None, Some(_)) => Some(ReasoningConfig {
            mode: ReasoningMode::Adaptive,
            budget_tokens: None,
            effort,
        }),
        (None, None) => None,
    };
    let response_format = match format {
        None => None,
        Some(format) if format.kind == "json_schema" => Some(ResponseFormat::JsonSchema {
            name: "response".to_owned(),
            schema: format
                .schema
                .ok_or_else(|| invalid("output_config.format requires a schema"))?,
            strict: None,
        }),
        Some(format) => {
            return Err(invalid(format!(
                "unsupported output_config.format type: {}",
                format.kind
            )));
        }
    };
    Ok((reasoning, response_format))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FULL_REQUEST: &str = include_str!("../../../tests/fixtures/anthropic/request_full.json");

    fn full() -> ChatRequest {
        decode_request(serde_json::from_str(FULL_REQUEST).expect("fixture")).expect("decode")
    }

    #[test]
    fn decodes_system_blocks_with_cache_control() {
        let request = full();
        let system = &request.messages[0];
        assert_eq!(system.role, Role::System);
        assert_eq!(system.content.len(), 2);
        let ContentPart::Text { cache_control, .. } = &system.content[1] else {
            panic!("text");
        };
        assert_eq!(
            cache_control.as_ref().map(|c| c.kind.as_str()),
            Some("ephemeral")
        );
        assert_eq!(
            cache_control.as_ref().and_then(|c| c.ttl.as_deref()),
            Some("1h")
        );
    }

    #[test]
    fn decodes_assistant_reasoning_and_tool_calls() {
        let request = full();
        let assistant = &request.messages[2];
        assert_eq!(assistant.role, Role::Assistant);
        assert_eq!(
            assistant.content[0],
            ContentPart::Thinking {
                text: "The user wants weather for two cities.".into(),
                signature: Some("sig-abc".into()),
            }
        );
        assert_eq!(
            assistant.content[1],
            ContentPart::RedactedThinking {
                data: "opaque-redacted".into()
            }
        );
        assert_eq!(assistant.tool_calls.len(), 2);
        assert_eq!(assistant.tool_calls[0].id, "toolu_1");
        assert_eq!(assistant.tool_calls[0].arguments, r#"{"city":"Paris"}"#);
    }

    #[test]
    fn tool_results_become_tool_messages_before_user_text() {
        let request = full();
        let roles: Vec<Role> = request.messages.iter().map(|m| m.role).collect();
        assert_eq!(
            roles,
            vec![
                Role::System,
                Role::User,
                Role::Assistant,
                Role::Tool,
                Role::Tool,
                Role::User
            ]
        );
        let failed = &request.messages[4];
        assert_eq!(failed.tool_call_id.as_deref(), Some("toolu_2"));
        assert!(failed.is_error);
        assert_eq!(failed.text_content(), "city not found");
        assert!(matches!(
            request.messages[1].content[1],
            ContentPart::Image {
                source: ImageSource::Base64 { .. },
                ..
            }
        ));
    }

    #[test]
    fn decodes_tools_choice_reasoning_and_format() {
        let request = full();
        assert_eq!(request.model, "claude-opus-5-5");
        assert_eq!(request.max_tokens, Some(2048));
        assert_eq!(request.stop, vec!["END".to_owned()]);
        assert_eq!(request.user.as_deref(), Some("user-42"));
        assert!(request.stream);
        // The server tool stays in the origin body only.
        assert_eq!(request.tools.len(), 1);
        assert_eq!(request.tools[0].name, "get_weather");
        assert_eq!(request.tool_choice, Some(ToolChoice::Auto));
        assert_eq!(request.parallel_tool_calls, Some(false));
        let reasoning = request.reasoning.expect("reasoning");
        assert_eq!(reasoning.mode, ReasoningMode::Adaptive);
        assert_eq!(reasoning.effort.as_deref(), Some("high"));
        assert!(matches!(
            request.response_format,
            Some(ResponseFormat::JsonSchema { .. })
        ));
        assert_eq!(
            request.extra.get("service_tier"),
            Some(&Value::from("auto"))
        );
        assert_eq!(request.origin.map(|o| o.dialect), Some(Dialect::Anthropic));
    }

    #[test]
    fn string_content_and_enabled_thinking() {
        let request = decode_request(serde_json::json!({
            "model": "m",
            "system": "be brief",
            "messages": [{"role": "user", "content": "hi"}],
            "thinking": {"type": "enabled", "budget_tokens": 2048}
        }))
        .expect("decode");
        assert_eq!(request.messages[0].text_content(), "be brief");
        assert_eq!(request.messages[1].text_content(), "hi");
        let reasoning = request.reasoning.expect("reasoning");
        assert_eq!(reasoning.mode, ReasoningMode::Enabled);
        assert_eq!(reasoning.budget_tokens, Some(2048));
        assert!(!request.stream);
    }

    #[test]
    fn rejects_unsupported_and_malformed_input() {
        for body in [
            serde_json::json!({"model": "m"}),
            serde_json::json!({"model": "", "messages": []}),
            serde_json::json!({"model": "m", "messages": [{"role": "robot", "content": "x"}]}),
            serde_json::json!({"model": "m", "messages": [{"role": "user", "content": [
                {"type": "document", "source": {"type": "text", "data": "x"}}]}]}),
            serde_json::json!({"model": "m", "messages": [{"role": "assistant", "content": [
                {"type": "tool_use", "id": "t", "name": "n", "input": [1]}]}]}),
            serde_json::json!({"model": "m", "messages": [], "tool_choice": {"type": "tool"}}),
        ] {
            let err = decode_request(body).expect_err("rejected");
            assert!(matches!(err, ProviderError::InvalidRequest(_)), "{err:?}");
        }
    }

    #[test]
    fn client_betas_are_replaced_and_read_back() {
        let mut body = serde_json::json!({
            "model": "m",
            "messages": [],
            CLIENT_BETAS_KEY: ["forged"]
        });
        set_client_betas(&mut body, ["a-1, b-2", "c-3"]);
        let request = decode_request(body).expect("decode");
        assert_eq!(client_betas(&request), vec!["a-1", "b-2", "c-3"]);
        assert!(!request.extra.contains_key(CLIENT_BETAS_KEY));

        let mut body = serde_json::json!({"model": "m", "messages": [], CLIENT_BETAS_KEY: ["x"]});
        set_client_betas(&mut body, []);
        assert!(client_betas(&decode_request(body).expect("decode")).is_empty());
    }
}
