//! Lite Chat request and response bodies (`/api/portal/conversations/*`).

use serde::{Deserialize, Deserializer, Serialize};

use crate::chat::service::{CreateConversation, SendMessage, TurnOptions};
use crate::db::conversations::{Conversation, ConversationPatch, MessageStatus, StoredMessage};
use crate::ids::{ConversationId, MessageId};
use crate::llm::{ContentPart, Role, ToolCall};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConversationSummary {
    pub id: ConversationId,
    pub title: String,
    pub model_name: String,
    pub system_prompt: Option<String>,
    pub mcp_enabled: bool,
    pub local_only: bool,
    pub archived: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

impl From<Conversation> for ConversationSummary {
    fn from(conversation: Conversation) -> Self {
        Self {
            id: conversation.id,
            title: conversation.title,
            model_name: conversation.model_name,
            system_prompt: conversation.system_prompt,
            mcp_enabled: conversation.mcp_enabled,
            local_only: conversation.local_only,
            archived: conversation.archived,
            created_at: conversation.created_at,
            updated_at: conversation.updated_at,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ChatMessageDto {
    pub id: MessageId,
    pub conversation_id: ConversationId,
    pub seq: i64,
    pub role: Role,
    pub content: Vec<ContentPart>,
    pub tool_calls: Vec<ToolCall>,
    pub tool_call_id: Option<String>,
    pub status: MessageStatus,
    pub model_name: Option<String>,
    pub input_tokens: Option<i64>,
    pub output_tokens: Option<i64>,
    pub error: Option<String>,
    pub created_at: i64,
}

impl From<StoredMessage> for ChatMessageDto {
    fn from(message: StoredMessage) -> Self {
        Self {
            id: message.id,
            conversation_id: message.conversation_id,
            seq: message.seq,
            role: message.role,
            content: message.content,
            tool_calls: message.tool_calls,
            tool_call_id: message.tool_call_id,
            status: message.status,
            model_name: message.model_name,
            input_tokens: message.input_tokens,
            output_tokens: message.output_tokens,
            error: message.error,
            created_at: message.created_at,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ConversationList {
    pub conversations: Vec<ConversationSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConversationEnvelope {
    pub conversation: ConversationSummary,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConversationDetail {
    pub conversation: ConversationSummary,
    /// The newest messages before `before_seq`, oldest first.
    pub messages: Vec<ChatMessageDto>,
    pub has_more: bool,
    /// `before_seq` for the next older page (set when `has_more`).
    pub next_before_seq: Option<i64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ListConversationsQuery {
    #[serde(default)]
    pub archived: bool,
}

/// `GET /api/portal/conversations/{id}`: `limit` defaults to 100, at most 200.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ConversationQuery {
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub before_seq: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateConversationRequest {
    pub model_name: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub system_prompt: Option<String>,
    #[serde(default)]
    pub mcp_enabled: Option<bool>,
    #[serde(default)]
    pub local_only: Option<bool>,
}

impl From<CreateConversationRequest> for CreateConversation {
    fn from(request: CreateConversationRequest) -> Self {
        Self {
            model_name: request.model_name,
            title: request.title,
            system_prompt: request.system_prompt,
            mcp_enabled: request.mcp_enabled.unwrap_or(false),
            local_only: request.local_only.unwrap_or(false),
        }
    }
}

/// Absent keeps the value, `null` clears it.
fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct UpdateConversationRequest {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub model_name: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub system_prompt: Option<Option<String>>,
    #[serde(default)]
    pub mcp_enabled: Option<bool>,
    #[serde(default)]
    pub archived: Option<bool>,
}

impl From<UpdateConversationRequest> for ConversationPatch {
    fn from(request: UpdateConversationRequest) -> Self {
        Self {
            title: request.title,
            model_name: request.model_name,
            system_prompt: request.system_prompt,
            mcp_enabled: request.mcp_enabled,
            archived: request.archived,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SendMessageRequest {
    pub content: String,
    #[serde(default)]
    pub model_name: Option<String>,
    #[serde(default)]
    pub mcp_enabled: Option<bool>,
    #[serde(default)]
    pub local_only: Option<bool>,
    #[serde(default)]
    pub temperature: Option<f64>,
    #[serde(default)]
    pub max_tokens: Option<u32>,
    #[serde(default)]
    pub reasoning_effort: Option<String>,
}

impl From<SendMessageRequest> for SendMessage {
    fn from(request: SendMessageRequest) -> Self {
        Self {
            content: request.content,
            model_name: request.model_name,
            mcp_enabled: request.mcp_enabled,
            local_only: request.local_only,
            options: TurnOptions {
                temperature: request.temperature,
                max_tokens: request.max_tokens,
                reasoning_effort: request.reasoning_effort,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize)]
pub struct ApprovalRequest {
    pub approved: bool,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn patch_tells_null_from_absent() {
        let clear: UpdateConversationRequest =
            serde_json::from_value(json!({"system_prompt": null})).expect("clear");
        assert_eq!(ConversationPatch::from(clear).system_prompt, Some(None));
        let keep: UpdateConversationRequest =
            serde_json::from_value(json!({"title": "t"})).expect("keep");
        let patch = ConversationPatch::from(keep);
        assert_eq!(patch.system_prompt, None);
        assert_eq!(patch.title.as_deref(), Some("t"));
    }

    #[test]
    fn message_dto_uses_contract_names() {
        let dto = ChatMessageDto::from(StoredMessage {
            id: MessageId::from("m"),
            conversation_id: ConversationId::from("c"),
            seq: 1,
            role: Role::Assistant,
            content: vec![ContentPart::text("hi")],
            tool_calls: Vec::new(),
            tool_call_id: None,
            status: MessageStatus::PendingApproval,
            model_name: Some("llama".into()),
            input_tokens: Some(1),
            output_tokens: None,
            error: None,
            created_at: 5,
        });
        let json = serde_json::to_value(dto).expect("json");
        assert_eq!(json["role"], "assistant");
        assert_eq!(json["status"], "pending_approval");
        assert_eq!(json["content"][0]["type"], "text");
        assert_eq!(json["output_tokens"], serde_json::Value::Null);
    }
}
