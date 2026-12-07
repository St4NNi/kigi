//! Lite Chat: conversation CRUD, message persistence, streaming turns with
//! MCP tools, and the pause for tool approval and its resumption.
//!
//! A turn runs in its own task and reports [`ChatStreamEvent`]s through a
//! channel. Each model call is a separate `Inference::chat` call (its own
//! quota reservation); tools needing approval end the turn with
//! `pending_approval`, and the approval endpoint resumes it.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use futures::StreamExt;
use tokio::sync::mpsc;

use super::events::{ChatStreamEvent, DoneStatus, PendingToolCall, UsageReport};
use crate::auth::principal::{KeyScope, Principal};
use crate::db::conversations::{
    Conversation, ConversationPatch, ConversationRepo, MessageStatus, MessageUpdate,
    NewConversation, NewMessage, StoredMessage,
};
use crate::error::AppError;
use crate::ids::{ConversationId, MessageId, RequestId, UserId};
use crate::inference::aggregate::{AggregatedChat, Aggregator};
use crate::inference::service::{estimate_input_tokens, estimate_text_tokens};
use crate::inference::toolloop::{self, LoopGuard, ToolResult};
use crate::llm::{
    ChatEvent, ChatRequest, Dialect, Message, ModelKind, ProviderError, ReasoningConfig,
    ReasoningMode, Role, ToolChoice, Usage,
};
use crate::state::{
    AppState, CatalogModel, InferenceContext, McpMode, ModelPricing, ToolDescriptor, UsageEndpoint,
};

/// Automatic titles are at most this many characters.
pub const TITLE_MAX_CHARS: usize = 80;
/// User-chosen titles are at most this many characters.
const USER_TITLE_MAX_CHARS: usize = 200;
/// Events buffered for a slow client before the turn waits.
const EVENT_BUFFER: usize = 64;
const DENIED: &str = "The user denied this tool call.";
const LIMIT_REACHED: &str = "Not run: the tool iteration limit was reached.";
const REPEATED: &str = "Not run: the same tool call was repeated too often.";

/// A title from the first user message: whitespace collapsed, cut at a word
/// boundary when possible, at most [`TITLE_MAX_CHARS`] characters.
pub fn title_from(text: &str) -> String {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() <= TITLE_MAX_CHARS {
        return line;
    }
    let cut: String = line.chars().take(TITLE_MAX_CHARS - 1).collect();
    let cut = match cut.rfind(' ') {
        Some(space) if space * 2 >= cut.len() => &cut[..space],
        _ => cut.as_str(),
    };
    format!("{}…", cut.trim_end())
}

/// Estimated cost in nano-USD: `ceil(tokens * price / 1000)` per token class.
pub fn cost_nusd(pricing: &ModelPricing, usage: &Usage) -> i64 {
    let Some(tier) = pricing.tier_for(usage.total_input_tokens()) else {
        return 0;
    };
    let part =
        |tokens: u64, price: i64| (i128::from(tokens) * i128::from(price.max(0)) + 999) / 1000;
    let total = part(usage.input_tokens, tier.input_micro_usd_per_mtok)
        + part(usage.output_tokens, tier.output_micro_usd_per_mtok)
        + part(
            usage.cache_read_input_tokens,
            tier.cache_read_micro_usd_per_mtok,
        )
        + part(
            usage.cache_creation_input_tokens,
            tier.cache_write_micro_usd_per_mtok,
        );
    i64::try_from(total).unwrap_or(i64::MAX)
}

fn to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn clean_title(title: Option<String>) -> Result<String, AppError> {
    let title = title.unwrap_or_default().trim().to_owned();
    if title.chars().count() > USER_TITLE_MAX_CHARS {
        return Err(AppError::bad_request(format!(
            "titles are at most {USER_TITLE_MAX_CHARS} characters"
        )));
    }
    Ok(title)
}

/// Who is chatting and from where.
#[derive(Debug, Clone)]
pub struct ChatCaller {
    pub principal: Arc<Principal>,
    pub request_id: RequestId,
    pub client_ip: Option<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateConversation {
    pub model_name: String,
    pub title: Option<String>,
    pub system_prompt: Option<String>,
    pub mcp_enabled: bool,
}

/// Per-turn sampling options (not stored).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TurnOptions {
    pub temperature: Option<f64>,
    pub max_tokens: Option<u32>,
    pub reasoning_effort: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SendMessage {
    pub content: String,
    /// Switches the conversation to this model.
    pub model_name: Option<String>,
    /// Switches MCP tools on or off for the conversation.
    pub mcp_enabled: Option<bool>,
    pub options: TurnOptions,
}

/// Events of one running turn; the turn stops when this is dropped.
pub type EventStream = mpsc::Receiver<ChatStreamEvent>;

#[derive(Clone)]
pub struct ChatService {
    state: AppState,
    repo: ConversationRepo,
}

impl std::fmt::Debug for ChatService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChatService")
    }
}

impl ChatService {
    pub fn new(state: AppState) -> Self {
        let repo = ConversationRepo::new(state.db.clone());
        Self { state, repo }
    }

    fn now(&self) -> i64 {
        self.state.clock.now_unix()
    }

    /// Resolves a chat model the principal may use (`NotFound` otherwise).
    async fn check_model(
        &self,
        principal: &Principal,
        name: &str,
    ) -> Result<CatalogModel, AppError> {
        if name.trim().is_empty() {
            return Err(AppError::bad_request("`model_name` is required"));
        }
        self.state
            .catalog
            .resolve(principal, name, ModelKind::Chat)
            .await
    }

    pub async fn list(
        &self,
        principal: &Principal,
        archived: bool,
    ) -> Result<Vec<Conversation>, AppError> {
        self.repo.list(&principal.user_id, archived).await
    }

    pub async fn create(
        &self,
        principal: &Principal,
        input: CreateConversation,
    ) -> Result<Conversation, AppError> {
        self.check_model(principal, &input.model_name).await?;
        let new = NewConversation {
            model_name: input.model_name,
            title: clean_title(input.title)?,
            system_prompt: input.system_prompt,
            mcp_enabled: input.mcp_enabled,
        };
        self.repo.create(&principal.user_id, new, self.now()).await
    }

    pub async fn get(
        &self,
        principal: &Principal,
        id: &ConversationId,
    ) -> Result<(Conversation, Vec<StoredMessage>), AppError> {
        let conversation = self.repo.get(&principal.user_id, id).await?;
        let messages = self.repo.messages(&principal.user_id, id).await?;
        Ok((conversation, messages))
    }

    pub async fn update(
        &self,
        principal: &Principal,
        id: &ConversationId,
        mut patch: ConversationPatch,
    ) -> Result<Conversation, AppError> {
        if let Some(model_name) = &patch.model_name {
            self.check_model(principal, model_name).await?;
        }
        if let Some(title) = patch.title.take() {
            patch.title = Some(clean_title(Some(title))?);
        }
        self.repo
            .update(&principal.user_id, id, patch, self.now())
            .await
    }

    pub async fn delete(&self, principal: &Principal, id: &ConversationId) -> Result<(), AppError> {
        self.repo.delete(&principal.user_id, id).await
    }

    /// The tools frozen for one turn: permitted tools when both the
    /// conversation and the policy enable MCP, otherwise none.
    async fn turn_tools(
        &self,
        principal: &Principal,
        conversation: &Conversation,
    ) -> Result<HashMap<String, ToolDescriptor>, AppError> {
        if !conversation.mcp_enabled
            || !principal.policy.mcp_enabled
            || !principal.has_scope(KeyScope::Mcp)
        {
            return Ok(HashMap::new());
        }
        toolloop::permitted_tools(self.state.tools.as_ref(), principal).await
    }

    /// Denies approvals left open when the user moves on, so every tool call
    /// in the history keeps a result.
    async fn deny_pending(&self, user: &UserId, id: &ConversationId) -> Result<(), AppError> {
        let pending: Vec<StoredMessage> = self
            .repo
            .messages(user, id)
            .await?
            .into_iter()
            .filter(|message| message.status == MessageStatus::PendingApproval)
            .collect();
        for message in pending {
            let moved = self
                .repo
                .transition(
                    user,
                    id,
                    &message.id,
                    MessageStatus::PendingApproval,
                    MessageStatus::Denied,
                )
                .await?;
            if !moved {
                continue;
            }
            for call in &message.tool_calls {
                let result = NewMessage::tool_result(&call.id, DENIED, true);
                self.repo.append(user, id, result, self.now()).await?;
            }
        }
        Ok(())
    }

    fn turn(
        &self,
        caller: ChatCaller,
        conversation: Conversation,
        model: Option<CatalogModel>,
        tools: HashMap<String, ToolDescriptor>,
        options: TurnOptions,
    ) -> (Turn, EventStream) {
        let (events, stream) = mpsc::channel(EVENT_BUFFER);
        let turn = Turn {
            state: self.state.clone(),
            repo: self.repo.clone(),
            caller,
            conversation,
            model,
            tools,
            options,
            events,
            connected: true,
        };
        (turn, stream)
    }

    /// Stores the user message and starts the assistant turn.
    pub async fn send_message(
        &self,
        caller: ChatCaller,
        id: &ConversationId,
        input: SendMessage,
    ) -> Result<EventStream, AppError> {
        if input.content.trim().is_empty() {
            return Err(AppError::bad_request("the message is empty"));
        }
        let principal = caller.principal.clone();
        let user = &principal.user_id;
        let mut conversation = self.repo.get(user, id).await?;
        let patch = ConversationPatch {
            model_name: input
                .model_name
                .filter(|name| *name != conversation.model_name),
            mcp_enabled: input
                .mcp_enabled
                .filter(|enabled| *enabled != conversation.mcp_enabled),
            ..ConversationPatch::default()
        };
        if patch != ConversationPatch::default() {
            conversation = self.update(&principal, id, patch).await?;
        }
        let model = self
            .check_model(&principal, &conversation.model_name)
            .await?;
        let tools = self.turn_tools(&principal, &conversation).await?;
        self.deny_pending(user, id).await?;
        let message = self
            .repo
            .append(
                user,
                id,
                NewMessage::user(input.content.clone()),
                self.now(),
            )
            .await?;
        if conversation.title.is_empty() {
            let title = title_from(&input.content);
            self.repo.set_title_if_empty(user, id, &title).await?;
            conversation.title = title;
        }
        let (turn, events) = self.turn(caller, conversation, Some(model), tools, input.options);
        tokio::spawn(turn.run(message.id));
        Ok(events)
    }

    /// Approves (runs the tools, then resumes) or denies a paused turn.
    pub async fn resolve_approval(
        &self,
        caller: ChatCaller,
        id: &ConversationId,
        message_id: &MessageId,
        approved: bool,
    ) -> Result<EventStream, AppError> {
        let principal = caller.principal.clone();
        let user = &principal.user_id;
        let conversation = self.repo.get(user, id).await?;
        let message = self.repo.message(user, id, message_id).await?;
        if message.role != Role::Assistant || message.status != MessageStatus::PendingApproval {
            return Err(AppError::conflict(
                "the message is not waiting for approval",
            ));
        }
        let (model, tools) = if approved {
            let model = self
                .check_model(&principal, &conversation.model_name)
                .await?;
            (
                Some(model),
                self.turn_tools(&principal, &conversation).await?,
            )
        } else {
            (None, HashMap::new())
        };
        let next = if approved {
            MessageStatus::Complete
        } else {
            MessageStatus::Denied
        };
        let moved = self
            .repo
            .transition(user, id, message_id, MessageStatus::PendingApproval, next)
            .await?;
        if !moved {
            return Err(AppError::conflict(
                "the message is not waiting for approval",
            ));
        }
        let (turn, events) = self.turn(caller, conversation, model, tools, TurnOptions::default());
        tokio::spawn(turn.resume(message, approved));
        Ok(events)
    }
}

/// Why a model step ended without finishing the turn normally.
struct StepFailure {
    message_id: Option<MessageId>,
    error: AppError,
}

impl StepFailure {
    fn before(error: AppError) -> Self {
        Self {
            message_id: None,
            error,
        }
    }

    fn at(message_id: &MessageId, error: AppError) -> Self {
        Self {
            message_id: Some(message_id.clone()),
            error,
        }
    }
}

enum Next {
    Continue,
    Stop(DoneStatus),
}

/// Usage as reported, with local estimates where the upstream sent none.
fn reported_usage(chat: &AggregatedChat, estimated_input: u64) -> (Usage, bool) {
    let mut usage = chat.usage;
    let mut estimated = false;
    if usage.total_input_tokens() == 0 {
        usage.input_tokens = estimated_input;
        estimated = true;
    }
    if usage.output_tokens == 0 && chat.output_bytes() > 0 {
        usage.output_tokens = estimate_text_tokens(chat.output_bytes());
        estimated = true;
    }
    (usage, estimated)
}

/// Stored messages that belong in the model history.
fn in_history(message: &StoredMessage) -> bool {
    match message.status {
        MessageStatus::Complete | MessageStatus::Denied => {
            message.role != Role::Assistant
                || !message.content.is_empty()
                || !message.tool_calls.is_empty()
        }
        _ => false,
    }
}

/// One running turn.
struct Turn {
    state: AppState,
    repo: ConversationRepo,
    caller: ChatCaller,
    conversation: Conversation,
    /// Set for turns that call the model (not for denials).
    model: Option<CatalogModel>,
    tools: HashMap<String, ToolDescriptor>,
    options: TurnOptions,
    events: mpsc::Sender<ChatStreamEvent>,
    /// False once the client went away.
    connected: bool,
}

