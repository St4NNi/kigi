//! Lite Chat conversations and messages.
//!
//! Every query takes the owning [`UserId`] and filters on it, so no caller
//! (administrators included) can read or change another user's chats.
//! Missing and foreign conversations both return `NotFound`.

use serde::{Deserialize, Serialize};

use super::{Db, bool_to_int, int_to_bool};
use crate::error::AppError;
use crate::ids::{ConversationId, MessageId, UserId};
use crate::llm::{ContentPart, Message, Role, ToolCall};

/// `messages.status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageStatus {
    Complete,
    Streaming,
    PendingApproval,
    Denied,
    Error,
}

impl MessageStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Streaming => "streaming",
            Self::PendingApproval => "pending_approval",
            Self::Denied => "denied",
            Self::Error => "error",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "complete" => Some(Self::Complete),
            "streaming" => Some(Self::Streaming),
            "pending_approval" => Some(Self::PendingApproval),
            "denied" => Some(Self::Denied),
            "error" => Some(Self::Error),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conversation {
    pub id: ConversationId,
    pub user_id: UserId,
    pub title: String,
    pub model_name: String,
    pub system_prompt: Option<String>,
    pub mcp_enabled: bool,
    pub archived: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewConversation {
    pub model_name: String,
    pub title: String,
    pub system_prompt: Option<String>,
    pub mcp_enabled: bool,
}

/// Fields to change; `None` keeps the current value.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConversationPatch {
    pub title: Option<String>,
    pub model_name: Option<String>,
    /// `Some(None)` clears the system prompt.
    pub system_prompt: Option<Option<String>>,
    pub mcp_enabled: Option<bool>,
    pub archived: Option<bool>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct StoredMessage {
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

impl StoredMessage {
    /// The message as model history. A tool message with an `error` is a
    /// failed tool result.
    pub fn to_message(&self) -> Message {
        Message {
            tool_calls: self.tool_calls.clone(),
            tool_call_id: self.tool_call_id.clone(),
            is_error: self.role == Role::Tool && self.error.is_some(),
            ..Message::new(self.role, self.content.clone())
        }
    }
}

/// A message to append; `seq` and `id` are assigned on insert.
#[derive(Debug, Clone, PartialEq)]
pub struct NewMessage {
    pub role: Role,
    pub content: Vec<ContentPart>,
    pub tool_calls: Vec<ToolCall>,
    pub tool_call_id: Option<String>,
    pub status: MessageStatus,
    pub model_name: Option<String>,
    pub error: Option<String>,
}

impl NewMessage {
    pub fn user(text: impl Into<String>) -> Self {
        Self {
            role: Role::User,
            content: vec![ContentPart::text(text)],
            tool_calls: Vec::new(),
            tool_call_id: None,
            status: MessageStatus::Complete,
            model_name: None,
            error: None,
        }
    }

    /// An empty assistant message that is about to stream.
    pub fn assistant(model_name: impl Into<String>) -> Self {
        Self {
            role: Role::Assistant,
            content: Vec::new(),
            status: MessageStatus::Streaming,
            model_name: Some(model_name.into()),
            ..Self::user("")
        }
    }

    pub fn tool_result(call_id: &str, content: &str, is_error: bool) -> Self {
        Self {
            role: Role::Tool,
            content: vec![ContentPart::text(content)],
            tool_call_id: Some(call_id.to_owned()),
            error: is_error.then(|| content.to_owned()),
            ..Self::user("")
        }
    }
}

/// The final state of a streamed assistant message.
#[derive(Debug, Clone, PartialEq)]
pub struct MessageUpdate {
    pub content: Vec<ContentPart>,
    pub tool_calls: Vec<ToolCall>,
    pub status: MessageStatus,
    pub input_tokens: Option<i64>,
    pub output_tokens: Option<i64>,
    pub error: Option<String>,
}

#[derive(sqlx::FromRow)]
struct ConversationRow {
    id: String,
    user_id: String,
    title: String,
    model_name: String,
    system_prompt: Option<String>,
    mcp_enabled: i64,
    archived: i64,
    created_at: i64,
    updated_at: i64,
}

impl From<ConversationRow> for Conversation {
    fn from(row: ConversationRow) -> Self {
        Self {
            id: ConversationId::from(row.id),
            user_id: UserId::from(row.user_id),
            title: row.title,
            model_name: row.model_name,
            system_prompt: row.system_prompt,
            mcp_enabled: int_to_bool(row.mcp_enabled),
            archived: int_to_bool(row.archived),
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

#[derive(sqlx::FromRow)]
struct MessageRow {
    id: String,
    conversation_id: String,
    seq: i64,
    role: String,
    content: String,
    tool_calls: String,
    tool_call_id: Option<String>,
    status: String,
    model_name: Option<String>,
    input_tokens: Option<i64>,
    output_tokens: Option<i64>,
    error: Option<String>,
    created_at: i64,
}

fn parse_role(value: &str) -> Option<Role> {
    match value {
        "system" => Some(Role::System),
        "user" => Some(Role::User),
        "assistant" => Some(Role::Assistant),
        "tool" => Some(Role::Tool),
        _ => None,
    }
}

/// `developer` is stored as `system` (the column allows four roles).
fn role_column(role: Role) -> &'static str {
    match role {
        Role::Developer => Role::System.as_str(),
        other => other.as_str(),
    }
}

impl TryFrom<MessageRow> for StoredMessage {
    type Error = AppError;

    fn try_from(row: MessageRow) -> Result<Self, AppError> {
        let corrupt = |what: &str| AppError::internal(format!("message {}: bad {what}", row.id));
        Ok(Self {
            role: parse_role(&row.role).ok_or_else(|| corrupt("role"))?,
            status: MessageStatus::parse(&row.status).ok_or_else(|| corrupt("status"))?,
            content: serde_json::from_str(&row.content).map_err(|_| corrupt("content"))?,
            tool_calls: serde_json::from_str(&row.tool_calls).map_err(|_| corrupt("tool calls"))?,
            id: MessageId::from(row.id),
            conversation_id: ConversationId::from(row.conversation_id),
            seq: row.seq,
            tool_call_id: row.tool_call_id,
            model_name: row.model_name,
            input_tokens: row.input_tokens,
            output_tokens: row.output_tokens,
            error: row.error,
            created_at: row.created_at,
        })
    }
}

const CONVERSATION_COLUMNS: &str = "SELECT id, user_id, title, model_name, system_prompt, \
     mcp_enabled, archived, created_at, updated_at FROM conversations";

fn not_found() -> AppError {
    AppError::not_found("conversation")
}

/// Conversation and message storage, always scoped to one user.
#[derive(Debug, Clone)]
pub struct ConversationRepo {
    db: Db,
}

impl ConversationRepo {
    pub fn new(db: Db) -> Self {
        Self { db }
    }

    /// The user's conversations, most recently updated first.
    pub async fn list(&self, user: &UserId, archived: bool) -> Result<Vec<Conversation>, AppError> {
        let sql = format!(
            "{CONVERSATION_COLUMNS} WHERE user_id = ? AND archived = ? \
             ORDER BY updated_at DESC, id DESC"
        );
        let rows: Vec<ConversationRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(user.as_str())
            .bind(bool_to_int(archived))
            .fetch_all(&self.db.read)
            .await?;
        Ok(rows.into_iter().map(Conversation::from).collect())
    }

    pub async fn get(&self, user: &UserId, id: &ConversationId) -> Result<Conversation, AppError> {
        let sql = format!("{CONVERSATION_COLUMNS} WHERE id = ? AND user_id = ?");
        let row: Option<ConversationRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(id.as_str())
            .bind(user.as_str())
            .fetch_optional(&self.db.read)
            .await?;
        row.map(Conversation::from).ok_or_else(not_found)
    }

    pub async fn create(
        &self,
        user: &UserId,
        new: NewConversation,
        now: i64,
    ) -> Result<Conversation, AppError> {
        let conversation = Conversation {
            id: ConversationId::new_v7(),
            user_id: user.clone(),
            title: new.title,
            model_name: new.model_name,
            system_prompt: new.system_prompt,
            mcp_enabled: new.mcp_enabled,
            archived: false,
            created_at: now,
            updated_at: now,
        };
        sqlx::query(
            "INSERT INTO conversations (id, user_id, title, model_name, system_prompt, \
             mcp_enabled, archived, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)",
        )
        .bind(conversation.id.as_str())
        .bind(user.as_str())
        .bind(&conversation.title)
        .bind(&conversation.model_name)
        .bind(&conversation.system_prompt)
        .bind(bool_to_int(conversation.mcp_enabled))
        .bind(now)
        .bind(now)
        .execute(&self.db.write)
        .await?;
        Ok(conversation)
    }

    pub async fn update(
        &self,
        user: &UserId,
        id: &ConversationId,
        patch: ConversationPatch,
        now: i64,
    ) -> Result<Conversation, AppError> {
        let mut tx = self.db.begin_immediate().await?;
        let sql = format!("{CONVERSATION_COLUMNS} WHERE id = ? AND user_id = ?");
        let row: Option<ConversationRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(id.as_str())
            .bind(user.as_str())
            .fetch_optional(&mut *tx)
            .await?;
        let mut conversation = row.map(Conversation::from).ok_or_else(not_found)?;
        if let Some(title) = patch.title {
            conversation.title = title;
        }
        if let Some(model_name) = patch.model_name {
            conversation.model_name = model_name;
        }
        if let Some(system_prompt) = patch.system_prompt {
            conversation.system_prompt = system_prompt;
        }
        if let Some(mcp_enabled) = patch.mcp_enabled {
            conversation.mcp_enabled = mcp_enabled;
        }
        if let Some(archived) = patch.archived {
            conversation.archived = archived;
        }
        conversation.updated_at = now;
        sqlx::query(
            "UPDATE conversations SET title = ?, model_name = ?, system_prompt = ?, \
             mcp_enabled = ?, archived = ?, updated_at = ? WHERE id = ? AND user_id = ?",
        )
        .bind(&conversation.title)
        .bind(&conversation.model_name)
        .bind(&conversation.system_prompt)
        .bind(bool_to_int(conversation.mcp_enabled))
        .bind(bool_to_int(conversation.archived))
        .bind(now)
        .bind(id.as_str())
        .bind(user.as_str())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(conversation)
    }

    /// Deletes the conversation and (by cascade) its messages.
    pub async fn delete(&self, user: &UserId, id: &ConversationId) -> Result<(), AppError> {
        let result = sqlx::query("DELETE FROM conversations WHERE id = ? AND user_id = ?")
            .bind(id.as_str())
            .bind(user.as_str())
            .execute(&self.db.write)
            .await?;
        if result.rows_affected() == 0 {
            return Err(not_found());
        }
        Ok(())
    }

    /// Sets the title unless one is already set. True when it was set.
    pub async fn set_title_if_empty(
        &self,
        user: &UserId,
        id: &ConversationId,
        title: &str,
    ) -> Result<bool, AppError> {
        let result = sqlx::query(
            "UPDATE conversations SET title = ? WHERE id = ? AND user_id = ? AND title = ''",
        )
        .bind(title)
        .bind(id.as_str())
        .bind(user.as_str())
        .execute(&self.db.write)
        .await?;
        Ok(result.rows_affected() > 0)
    }
}

const MESSAGE_COLUMNS: &str = "SELECT m.id, m.conversation_id, m.seq, m.role, m.content, \
     m.tool_calls, m.tool_call_id, m.status, m.model_name, m.input_tokens, m.output_tokens, \
     m.error, m.created_at FROM messages m JOIN conversations c ON c.id = m.conversation_id";

/// Message storage. Ownership is checked through the parent conversation.
impl ConversationRepo {
    /// All messages of a conversation in `seq` order.
    pub async fn messages(
        &self,
        user: &UserId,
        conversation: &ConversationId,
    ) -> Result<Vec<StoredMessage>, AppError> {
        self.get(user, conversation).await?;
        let sql = format!(
            "{MESSAGE_COLUMNS} WHERE m.conversation_id = ? AND c.user_id = ? ORDER BY m.seq"
        );
        let rows: Vec<MessageRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(conversation.as_str())
            .bind(user.as_str())
            .fetch_all(&self.db.read)
            .await?;
        rows.into_iter().map(StoredMessage::try_from).collect()
    }

    pub async fn message(
        &self,
        user: &UserId,
        conversation: &ConversationId,
        id: &MessageId,
    ) -> Result<StoredMessage, AppError> {
        let sql =
            format!("{MESSAGE_COLUMNS} WHERE m.id = ? AND m.conversation_id = ? AND c.user_id = ?");
        let row: Option<MessageRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(id.as_str())
            .bind(conversation.as_str())
            .bind(user.as_str())
            .fetch_optional(&self.db.read)
            .await?;
        row.ok_or_else(|| AppError::not_found("message"))?
            .try_into()
    }

    /// Appends a message with the next `seq` and touches the conversation.
    pub async fn append(
        &self,
        user: &UserId,
        conversation: &ConversationId,
        new: NewMessage,
        now: i64,
    ) -> Result<StoredMessage, AppError> {
        let content = serde_json::to_string(&new.content)?;
        let tool_calls = serde_json::to_string(&new.tool_calls)?;
        let mut tx = self.db.begin_immediate().await?;
        let touched =
            sqlx::query("UPDATE conversations SET updated_at = ? WHERE id = ? AND user_id = ?")
                .bind(now)
                .bind(conversation.as_str())
                .bind(user.as_str())
                .execute(&mut *tx)
                .await?;
        if touched.rows_affected() == 0 {
            return Err(not_found());
        }
        let (seq,): (i64,) = sqlx::query_as(
            "SELECT coalesce(max(seq), 0) + 1 FROM messages WHERE conversation_id = ?",
        )
        .bind(conversation.as_str())
        .fetch_one(&mut *tx)
        .await?;
        let id = MessageId::new_v7();
        sqlx::query(
            "INSERT INTO messages (id, conversation_id, seq, role, content, tool_calls, \
             tool_call_id, status, model_name, error, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id.as_str())
        .bind(conversation.as_str())
        .bind(seq)
        .bind(role_column(new.role))
        .bind(content)
        .bind(tool_calls)
        .bind(&new.tool_call_id)
        .bind(new.status.as_str())
        .bind(&new.model_name)
        .bind(&new.error)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(StoredMessage {
            id,
            conversation_id: conversation.clone(),
            seq,
            role: new.role,
            content: new.content,
            tool_calls: new.tool_calls,
            tool_call_id: new.tool_call_id,
            status: new.status,
            model_name: new.model_name,
            input_tokens: None,
            output_tokens: None,
            error: new.error,
            created_at: now,
        })
    }

    /// Stores the final state of a streamed message.
    pub async fn finish_message(
        &self,
        user: &UserId,
        conversation: &ConversationId,
        id: &MessageId,
        update: MessageUpdate,
    ) -> Result<(), AppError> {
        let result = sqlx::query(
            "UPDATE messages SET content = ?, tool_calls = ?, status = ?, input_tokens = ?, \
             output_tokens = ?, error = ? WHERE id = ? AND conversation_id = ? AND EXISTS \
             (SELECT 1 FROM conversations c WHERE c.id = ? AND c.user_id = ?)",
        )
        .bind(serde_json::to_string(&update.content)?)
        .bind(serde_json::to_string(&update.tool_calls)?)
        .bind(update.status.as_str())
        .bind(update.input_tokens)
        .bind(update.output_tokens)
        .bind(&update.error)
        .bind(id.as_str())
        .bind(conversation.as_str())
        .bind(conversation.as_str())
        .bind(user.as_str())
        .execute(&self.db.write)
        .await?;
        if result.rows_affected() == 0 {
            return Err(AppError::not_found("message"));
        }
        Ok(())
    }

    /// Moves a message from `from` to `to` atomically. False when the
    /// message is missing, foreign or no longer in `from`.
    pub async fn transition(
        &self,
        user: &UserId,
        conversation: &ConversationId,
        id: &MessageId,
        from: MessageStatus,
        to: MessageStatus,
    ) -> Result<bool, AppError> {
        let result = sqlx::query(
            "UPDATE messages SET status = ? WHERE id = ? AND conversation_id = ? AND status = ? \
             AND EXISTS (SELECT 1 FROM conversations c WHERE c.id = ? AND c.user_id = ?)",
        )
        .bind(to.as_str())
        .bind(id.as_str())
        .bind(conversation.as_str())
        .bind(from.as_str())
        .bind(conversation.as_str())
        .bind(user.as_str())
        .execute(&self.db.write)
        .await?;
        Ok(result.rows_affected() > 0)
    }
}

