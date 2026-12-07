use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::auth::principal::Principal;
use crate::error::AppError;
use crate::ids::{McpServerId, RequestId};
use crate::llm::ToolDefinition;

/// An approved, permitted MCP tool as exposed to models and the gateway.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolDescriptor {
    /// `{server_slug}__{tool_name}`, at most 64 characters.
    pub qualified_name: String,
    pub server_id: McpServerId,
    pub server_slug: String,
    /// Upstream tool name.
    pub tool_name: String,
    pub title: Option<String>,
    pub description: String,
    pub input_schema: Value,
    /// Runs without a chat approval card.
    pub auto_run: bool,
    /// Hex BLAKE3 hash of the approved definition bound to the server's
    /// endpoint configuration (`mcp::names::endpoint_bound_hash`), so it
    /// changes when the tool schema or the server endpoint changes.
    pub definition_hash: String,
}

impl ToolDescriptor {
    pub fn to_definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: self.qualified_name.clone(),
            description: Some(self.description.clone()),
            parameters: self.input_schema.clone(),
            strict: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolInvocation {
    pub qualified_name: String,
    /// Parsed JSON arguments object.
    pub arguments: Value,
    pub request_id: RequestId,
    /// The model's tool call ID, if any.
    pub call_id: Option<String>,
    /// The definition the caller authorized; the call fails when the stored
    /// definition or its approval differs.
    #[serde(default)]
    pub expected_definition_hash: Option<String>,
    /// The call runs without a chat approval, so the tool must still be
    /// `auto_run`.
    #[serde(default)]
    pub require_auto_run: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ToolContent {
    Text {
        text: String,
    },
    Image {
        media_type: String,
        data: String,
    },
    Resource {
        uri: String,
        #[serde(default)]
        mime_type: Option<String>,
        #[serde(default)]
        text: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolOutput {
    pub content: Vec<ToolContent>,
    pub is_error: bool,
    #[serde(default)]
    pub structured: Option<Value>,
}

impl ToolOutput {
    pub fn text(text: impl Into<String>, is_error: bool) -> Self {
        Self {
            content: vec![ToolContent::Text { text: text.into() }],
            is_error,
            structured: None,
        }
    }

    /// Flattens the output to text for models that only accept strings.
    pub fn to_text(&self) -> String {
        let mut parts: Vec<String> = self
            .content
            .iter()
            .map(|item| match item {
                ToolContent::Text { text } => text.clone(),
                ToolContent::Image { media_type, .. } => format!("[image {media_type}]"),
                ToolContent::Resource { uri, text, .. } => match text {
                    Some(text) => format!("[resource {uri}]\n{text}"),
                    None => format!("[resource {uri}]"),
                },
            })
            .collect();
        if parts.is_empty()
            && let Some(structured) = &self.structured
        {
            parts.push(structured.to_string());
        }
        parts.join("\n")
    }
}

/// MCP tool access with policy checks and definition hash pinning.
/// Implemented by the MCP workstream.
#[async_trait]
pub trait ToolHub: Send + Sync {
    /// Approved (`approved_hash == definition_hash`), enabled tools the
    /// principal may use through policy access and API key restrictions.
    async fn list_tools(&self, principal: &Principal) -> Result<Vec<ToolDescriptor>, AppError>;

    /// Calls a tool after re-checking access and the pinned hash.
    async fn call_tool(
        &self,
        principal: &Principal,
        invocation: ToolInvocation,
    ) -> Result<ToolOutput, AppError>;

    /// Closes the cached upstream session of a server (a stdio child stops).
    async fn evict_server(&self, _server_id: &McpServerId) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_flattens_to_text() {
        let output = ToolOutput {
            content: vec![
                ToolContent::Text { text: "a".into() },
                ToolContent::Resource {
                    uri: "file:///x".into(),
                    mime_type: None,
                    text: Some("body".into()),
                },
            ],
            is_error: false,
            structured: None,
        };
        assert_eq!(output.to_text(), "a\n[resource file:///x]\nbody");
        let structured = ToolOutput {
            content: Vec::new(),
            is_error: false,
            structured: Some(serde_json::json!({"k": 1})),
        };
        assert_eq!(structured.to_text(), "{\"k\":1}");
    }
}
