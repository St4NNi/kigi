//! Lite Chat conversations and messages.
//!
//! Every query takes the owning [`UserId`] and filters on it, so no caller
//! (administrators included) can read or change another user's chats.
//! Missing and foreign conversations both return `NotFound`.

use std::collections::BTreeMap;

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
    /// Every turn uses local backends only; set at creation.
    pub local_only: bool,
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
    pub local_only: bool,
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
    /// Definition hash of each tool call's tool, by call ID, as shown to the
    /// user for approval.
    pub tool_call_pins: BTreeMap<String, String>,
}

#[derive(sqlx::FromRow)]
struct ConversationRow {
    id: String,
    user_id: String,
    title: String,
    model_name: String,
    system_prompt: Option<String>,
    mcp_enabled: i64,
    local_only: i64,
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
            local_only: int_to_bool(row.local_only),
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
     mcp_enabled, local_only, archived, created_at, updated_at FROM conversations";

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
            local_only: new.local_only,
            archived: false,
            created_at: now,
            updated_at: now,
        };
        sqlx::query(
            "INSERT INTO conversations (id, user_id, title, model_name, system_prompt, \
             mcp_enabled, local_only, archived, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)",
        )
        .bind(conversation.id.as_str())
        .bind(user.as_str())
        .bind(&conversation.title)
        .bind(&conversation.model_name)
        .bind(&conversation.system_prompt)
        .bind(bool_to_int(conversation.mcp_enabled))
        .bind(bool_to_int(conversation.local_only))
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

/// Statuses of messages that go into model prompts.
const PROMPT_STATUSES: &str = "m.status IN ('complete', 'denied')";
/// Content and tool call bytes of the running turn (from its user message
/// on) that one model call may take.
pub const MAX_TURN_BYTES: usize = 512 * 1024;

/// Message storage. Ownership is checked through the parent conversation.
impl ConversationRepo {
    /// Up to `limit` messages before `seq` `before` (the newest without it),
    /// in `seq` order, and whether older messages exist.
    pub async fn messages_page(
        &self,
        user: &UserId,
        conversation: &ConversationId,
        before: Option<i64>,
        limit: usize,
    ) -> Result<(Vec<StoredMessage>, bool), AppError> {
        self.get(user, conversation).await?;
        let sql = format!(
            "{MESSAGE_COLUMNS} WHERE m.conversation_id = ? AND c.user_id = ? AND m.seq < ? \
             ORDER BY m.seq DESC LIMIT ?"
        );
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut rows: Vec<MessageRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(conversation.as_str())
            .bind(user.as_str())
            .bind(before.unwrap_or(i64::MAX))
            .bind(limit.saturating_add(1))
            .fetch_all(&self.db.read)
            .await?;
        let more = i64::try_from(rows.len()).unwrap_or(i64::MAX) > limit;
        rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        rows.reverse();
        let messages: Result<Vec<_>, _> = rows.into_iter().map(StoredMessage::try_from).collect();
        Ok((messages?, more))
    }

    /// Assistant messages waiting for a tool approval, in `seq` order.
    pub async fn list_pending_approval_messages(
        &self,
        user: &UserId,
        conversation: &ConversationId,
    ) -> Result<Vec<StoredMessage>, AppError> {
        let sql = format!(
            "{MESSAGE_COLUMNS} WHERE m.conversation_id = ? AND c.user_id = ? \
             AND m.status = 'pending_approval' ORDER BY m.seq"
        );
        let rows: Vec<MessageRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(conversation.as_str())
            .bind(user.as_str())
            .fetch_all(&self.db.read)
            .await?;
        rows.into_iter().map(StoredMessage::try_from).collect()
    }

    /// The newest prompt messages in `seq` order: at most `max_messages`,
    /// and older messages only while content and tool calls fit `max_bytes`.
    /// The running turn (from the newest user message on) is always kept, and
    /// fails with `BadRequest` when it alone exceeds [`MAX_TURN_BYTES`]. The
    /// result starts at a user message when one is in range, so no tool
    /// result loses its call.
    pub async fn load_recent_messages_for_prompt(
        &self,
        user: &UserId,
        conversation: &ConversationId,
        max_messages: usize,
        max_bytes: usize,
    ) -> Result<Vec<StoredMessage>, AppError> {
        self.get(user, conversation).await?;
        let sql = format!(
            "SELECT m.seq, m.role, octet_length(m.content) + octet_length(m.tool_calls) \
             FROM messages m JOIN conversations c ON c.id = m.conversation_id \
             WHERE m.conversation_id = ? AND c.user_id = ? AND {PROMPT_STATUSES} \
             ORDER BY m.seq DESC LIMIT ?"
        );
        let newest: Vec<(i64, String, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(conversation.as_str())
            .bind(user.as_str())
            .bind(i64::try_from(max_messages).unwrap_or(i64::MAX))
            .fetch_all(&self.db.read)
            .await?;
        let Some(&(last, ..)) = newest.first() else {
            return Ok(Vec::new());
        };
        let mut kept = 0;
        let mut bytes = 0usize;
        let mut in_turn = true;
        for (_, role, size) in &newest {
            bytes = bytes.saturating_add(usize::try_from(*size).unwrap_or(usize::MAX));
            if in_turn && bytes > MAX_TURN_BYTES {
                return Err(AppError::bad_request(
                    "current turn exceeds maximum prompt size",
                ));
            }
            if !in_turn && bytes > max_bytes {
                break;
            }
            in_turn &= role != Role::User.as_str();
            kept += 1;
        }
        let kept = &newest[..kept];
        let start = kept
            .iter()
            .rev()
            .find(|(_, role, _)| role == Role::User.as_str())
            .or_else(|| {
                kept.iter()
                    .rev()
                    .find(|(_, role, _)| role != Role::Tool.as_str())
            })
            .map_or(last.saturating_add(1), |(seq, ..)| *seq);
        let sql = format!(
            "{MESSAGE_COLUMNS} WHERE m.conversation_id = ? AND c.user_id = ? AND {PROMPT_STATUSES} \
             AND m.seq BETWEEN ? AND ? ORDER BY m.seq"
        );
        let rows: Vec<MessageRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(conversation.as_str())
            .bind(user.as_str())
            .bind(start)
            .bind(last)
            .fetch_all(&self.db.read)
            .await?;
        rows.into_iter().map(StoredMessage::try_from).collect()
    }

    /// Definition hashes pinned for a message's tool calls, by call ID.
    pub async fn tool_call_pins(
        &self,
        user: &UserId,
        conversation: &ConversationId,
        id: &MessageId,
    ) -> Result<BTreeMap<String, String>, AppError> {
        let row: Option<(String,)> = sqlx::query_as(
            "SELECT m.tool_call_pins FROM messages m JOIN conversations c \
             ON c.id = m.conversation_id WHERE m.id = ? AND m.conversation_id = ? AND c.user_id = ?",
        )
        .bind(id.as_str())
        .bind(conversation.as_str())
        .bind(user.as_str())
        .fetch_optional(&self.db.read)
        .await?;
        let (pins,) = row.ok_or_else(|| AppError::not_found("message"))?;
        serde_json::from_str(&pins)
            .map_err(|_| AppError::internal(format!("message {id}: bad tool call pins")))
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
            "UPDATE messages SET content = ?, tool_calls = ?, tool_call_pins = ?, status = ?, \
             input_tokens = ?, output_tokens = ?, error = ? WHERE id = ? AND conversation_id = ? \
             AND EXISTS (SELECT 1 FROM conversations c WHERE c.id = ? AND c.user_id = ?)",
        )
        .bind(serde_json::to_string(&update.content)?)
        .bind(serde_json::to_string(&update.tool_calls)?)
        .bind(serde_json::to_string(&update.tool_call_pins)?)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inference::service::testkit::{T0, insert_user};

    async fn repo() -> ConversationRepo {
        let db = Db::in_memory_for_tests().await.expect("db");
        insert_user(&db, "alice").await;
        insert_user(&db, "bob").await;
        ConversationRepo::new(db)
    }

    fn new_conversation() -> NewConversation {
        NewConversation {
            model_name: "m".into(),
            title: String::new(),
            system_prompt: Some("be brief".into()),
            mcp_enabled: true,
            local_only: false,
        }
    }

    #[tokio::test]
    async fn other_users_cannot_see_or_change_a_conversation() {
        let repo = repo().await;
        let (alice, bob) = (UserId::from("alice"), UserId::from("bob"));
        let chat = repo
            .create(&alice, new_conversation(), T0)
            .await
            .expect("create");
        let message = repo
            .append(&alice, &chat.id, NewMessage::user("secret"), T0)
            .await
            .expect("append");

        assert_eq!(repo.list(&alice, false).await.expect("list").len(), 1);
        assert!(repo.list(&bob, false).await.expect("list").is_empty());
        let not_found = |result: Result<(), AppError>| {
            assert_eq!(result.expect_err("foreign").status_code(), 404);
        };
        not_found(repo.get(&bob, &chat.id).await.map(drop));
        not_found(repo.messages_page(&bob, &chat.id, None, 10).await.map(drop));
        not_found(repo.message(&bob, &chat.id, &message.id).await.map(drop));
        not_found(
            repo.tool_call_pins(&bob, &chat.id, &message.id)
                .await
                .map(drop),
        );
        not_found(
            repo.load_recent_messages_for_prompt(&bob, &chat.id, 10, 1024)
                .await
                .map(drop),
        );
        assert!(
            repo.list_pending_approval_messages(&bob, &chat.id)
                .await
                .expect("pending")
                .is_empty()
        );
        not_found(
            repo.update(&bob, &chat.id, ConversationPatch::default(), T0)
                .await
                .map(drop),
        );
        not_found(
            repo.append(&bob, &chat.id, NewMessage::user("x"), T0)
                .await
                .map(drop),
        );
        let update = MessageUpdate {
            content: Vec::new(),
            tool_calls: Vec::new(),
            status: MessageStatus::Error,
            input_tokens: None,
            output_tokens: None,
            error: None,
            tool_call_pins: BTreeMap::new(),
        };
        not_found(
            repo.finish_message(&bob, &chat.id, &message.id, update)
                .await,
        );
        let moved = repo
            .transition(
                &bob,
                &chat.id,
                &message.id,
                MessageStatus::Complete,
                MessageStatus::Denied,
            )
            .await
            .expect("transition");
        assert!(!moved);
        assert!(
            !repo
                .set_title_if_empty(&bob, &chat.id, "x")
                .await
                .expect("title")
        );
        not_found(repo.delete(&bob, &chat.id).await);
        assert_eq!(
            repo.messages_page(&alice, &chat.id, None, 10)
                .await
                .expect("messages")
                .0
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn messages_keep_order_content_and_status() {
        let repo = repo().await;
        let alice = UserId::from("alice");
        let chat = repo
            .create(&alice, new_conversation(), T0)
            .await
            .expect("create");
        repo.append(&alice, &chat.id, NewMessage::user("hi"), T0)
            .await
            .expect("user");
        let assistant = repo
            .append(&alice, &chat.id, NewMessage::assistant("m"), T0 + 1)
            .await
            .expect("assistant");
        let content = vec![
            ContentPart::Thinking {
                text: "plan".into(),
                signature: Some("sig".into()),
            },
            ContentPart::RedactedThinking {
                data: "opaque".into(),
            },
            ContentPart::text("answer"),
        ];
        let calls = vec![ToolCall {
            id: "c1".into(),
            name: "srv__t".into(),
            arguments: "{}".into(),
        }];
        let pins = BTreeMap::from([("c1".to_owned(), "hash-1".to_owned())]);
        let update = MessageUpdate {
            content: content.clone(),
            tool_calls: calls.clone(),
            status: MessageStatus::PendingApproval,
            input_tokens: Some(12),
            output_tokens: Some(3),
            error: None,
            tool_call_pins: pins.clone(),
        };
        repo.finish_message(&alice, &chat.id, &assistant.id, update)
            .await
            .expect("finish");
        repo.append(
            &alice,
            &chat.id,
            NewMessage::tool_result("c1", "boom", true),
            T0 + 2,
        )
        .await
        .expect("tool");

        let (messages, more) = repo
            .messages_page(&alice, &chat.id, None, 10)
            .await
            .expect("messages");
        let seqs: Vec<i64> = messages.iter().map(|m| m.seq).collect();
        assert_eq!((seqs.as_slice(), more), ([1, 2, 3].as_slice(), false));
        let (older, more) = repo
            .messages_page(&alice, &chat.id, Some(3), 1)
            .await
            .expect("older page");
        assert_eq!((older[0].seq, more), (2, true));
        let (oldest, more) = repo
            .messages_page(&alice, &chat.id, Some(2), 5)
            .await
            .expect("oldest page");
        assert_eq!((oldest.len(), oldest[0].seq, more), (1, 1, false));
        assert_eq!(messages[1].content, content);
        assert_eq!(messages[1].tool_calls, calls);
        assert_eq!(messages[1].status, MessageStatus::PendingApproval);
        assert_eq!(messages[1].input_tokens, Some(12));
        let pending = repo
            .list_pending_approval_messages(&alice, &chat.id)
            .await
            .expect("pending");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, assistant.id);
        let stored = repo
            .tool_call_pins(&alice, &chat.id, &assistant.id)
            .await
            .expect("pins");
        assert_eq!(stored, pins);
        assert!(messages[2].to_message().is_error);
        assert_eq!(
            repo.get(&alice, &chat.id).await.expect("get").updated_at,
            T0 + 2
        );

        let approve = |from, to| repo.transition(&alice, &chat.id, &assistant.id, from, to);
        assert!(
            approve(MessageStatus::PendingApproval, MessageStatus::Complete)
                .await
                .expect("move")
        );
        assert!(
            !approve(MessageStatus::PendingApproval, MessageStatus::Denied)
                .await
                .expect("again")
        );
    }

    #[tokio::test]
    async fn titles_patches_and_deletes() {
        let repo = repo().await;
        let alice = UserId::from("alice");
        let chat = repo
            .create(&alice, new_conversation(), T0)
            .await
            .expect("create");
        assert!(
            repo.set_title_if_empty(&alice, &chat.id, "First")
                .await
                .expect("set")
        );
        assert!(
            !repo
                .set_title_if_empty(&alice, &chat.id, "Second")
                .await
                .expect("kept")
        );
        let patch = ConversationPatch {
            system_prompt: Some(None),
            archived: Some(true),
            ..ConversationPatch::default()
        };
        let updated = repo
            .update(&alice, &chat.id, patch, T0 + 5)
            .await
            .expect("update");
        assert_eq!(updated.title, "First");
        assert_eq!(updated.system_prompt, None);
        assert!(updated.archived && updated.mcp_enabled);
        assert!(repo.list(&alice, false).await.expect("active").is_empty());
        assert_eq!(repo.list(&alice, true).await.expect("archived").len(), 1);
        repo.append(&alice, &chat.id, NewMessage::user("x"), T0)
            .await
            .expect("append");
        repo.delete(&alice, &chat.id).await.expect("delete");
        assert_eq!(
            repo.get(&alice, &chat.id)
                .await
                .expect_err("gone")
                .status_code(),
            404
        );
    }

    #[tokio::test]
    async fn prompt_history_is_bounded_at_turn_boundaries() {
        let repo = repo().await;
        let alice = UserId::from("alice");
        let chat = repo
            .create(&alice, new_conversation(), T0)
            .await
            .expect("create");
        let text = "x".repeat(100);
        let append = async |message: NewMessage| {
            repo.append(&alice, &chat.id, message, T0)
                .await
                .expect("append")
        };
        // 150 messages: user, assistant calling a tool, tool result, answer.
        for turn in 0..37 {
            append(NewMessage::user(format!("question {turn}"))).await;
            let call = append(NewMessage::assistant("m")).await;
            let update = MessageUpdate {
                content: Vec::new(),
                tool_calls: vec![ToolCall {
                    id: format!("c{turn}"),
                    name: "srv__t".into(),
                    arguments: "{}".into(),
                }],
                status: MessageStatus::Complete,
                input_tokens: None,
                output_tokens: None,
                error: None,
                tool_call_pins: BTreeMap::new(),
            };
            repo.finish_message(&alice, &chat.id, &call.id, update)
                .await
                .expect("finish");
            append(NewMessage::tool_result(&format!("c{turn}"), &text, false)).await;
            let mut answer = NewMessage::assistant("m");
            answer.content = vec![ContentPart::text(text.clone())];
            answer.status = MessageStatus::Complete;
            append(answer).await;
        }
        append(NewMessage::user("older context")).await;
        let last = append(NewMessage::user("current question")).await;
        assert_eq!(last.seq, 150);

        let by_count = repo
            .load_recent_messages_for_prompt(&alice, &chat.id, 100, usize::MAX)
            .await
            .expect("history");
        assert!(by_count.len() <= 100, "{}", by_count.len());
        assert_eq!(by_count.last().map(|m| m.seq), Some(150));
        assert_eq!(by_count[0].role, Role::User, "starts at a turn boundary");
        let seqs: Vec<i64> = by_count.iter().map(|m| m.seq).collect();
        assert!(seqs.windows(2).all(|pair| pair[1] == pair[0] + 1));

        let by_bytes = repo
            .load_recent_messages_for_prompt(&alice, &chat.id, 100, 2_000)
            .await
            .expect("history");
        let size: usize = by_bytes
            .iter()
            .map(|m| {
                serde_json::to_string(&m.content).expect("json").len()
                    + serde_json::to_string(&m.tool_calls).expect("json").len()
            })
            .sum();
        assert!(size <= 2_000, "{size}");
        assert!(by_bytes.len() > 2 && by_bytes.len() < by_count.len());
        assert_eq!(by_bytes[0].role, Role::User);
        assert_eq!(by_bytes.last().map(|m| m.seq), Some(150));

        let tiny = repo
            .load_recent_messages_for_prompt(&alice, &chat.id, 100, 1)
            .await
            .expect("history");
        let texts: Vec<String> = tiny.iter().map(|m| m.to_message().text_content()).collect();
        assert_eq!(
            texts,
            ["current question"],
            "the running turn is always kept"
        );
    }

    #[tokio::test]
    async fn an_oversized_running_turn_is_refused() {
        let repo = repo().await;
        let alice = UserId::from("alice");
        let chat = repo
            .create(&alice, new_conversation(), T0)
            .await
            .expect("create");
        let append = async |message: NewMessage| {
            repo.append(&alice, &chat.id, message, T0)
                .await
                .expect("append")
        };
        append(NewMessage::user("fetch the page")).await;
        let call = append(NewMessage::assistant("m")).await;
        let update = MessageUpdate {
            content: Vec::new(),
            tool_calls: vec![ToolCall {
                id: "c1".into(),
                name: "srv__fetch".into(),
                arguments: "{}".into(),
            }],
            status: MessageStatus::Complete,
            input_tokens: None,
            output_tokens: None,
            error: None,
            tool_call_pins: BTreeMap::new(),
        };
        repo.finish_message(&alice, &chat.id, &call.id, update)
            .await
            .expect("finish");
        let page = "x".repeat(MAX_TURN_BYTES);
        append(NewMessage::tool_result("c1", &page, false)).await;
        let err = repo
            .load_recent_messages_for_prompt(&alice, &chat.id, 100, usize::MAX)
            .await
            .expect_err("too large");
        assert_eq!(err.status_code(), 400);

        // The next turn leaves the oversized one to the history budget.
        append(NewMessage::user("summarize instead")).await;
        let history = repo
            .load_recent_messages_for_prompt(&alice, &chat.id, 100, 1_000)
            .await
            .expect("history");
        let texts: Vec<String> = history
            .iter()
            .map(|m| m.to_message().text_content())
            .collect();
        assert_eq!(texts, ["summarize instead"]);
    }
}
