use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::AppError;
use crate::ids::{ApiKeyId, RequestId, UserId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditActorKind {
    User,
    ApiKey,
    System,
    Anonymous,
}

impl AuditActorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::ApiKey => "api_key",
            Self::System => "system",
            Self::Anonymous => "anonymous",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditActor {
    pub kind: AuditActorKind,
    pub user_id: Option<UserId>,
    pub api_key_id: Option<ApiKeyId>,
}

impl AuditActor {
    pub fn system() -> Self {
        Self {
            kind: AuditActorKind::System,
            user_id: None,
            api_key_id: None,
        }
    }

    pub fn anonymous() -> Self {
        Self {
            kind: AuditActorKind::Anonymous,
            user_id: None,
            api_key_id: None,
        }
    }

    pub fn user(user_id: UserId) -> Self {
        Self {
            kind: AuditActorKind::User,
            user_id: Some(user_id),
            api_key_id: None,
        }
    }

    pub fn api_key(user_id: UserId, api_key_id: ApiKeyId) -> Self {
        Self {
            kind: AuditActorKind::ApiKey,
            user_id: Some(user_id),
            api_key_id: Some(api_key_id),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Success,
    Failure,
    Denied,
}

impl AuditOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Denied => "denied",
        }
    }
}

/// An event to append. Sensitive keys in `details` (password, secret, token,
/// api_key, authorization, cookie) are redacted before storage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub actor: AuditActor,
    /// Dotted action name, for example `user.create` or `backend.update`.
    pub action: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub outcome: AuditOutcome,
    pub ip: Option<String>,
    pub request_id: Option<RequestId>,
    pub details: Value,
}

impl AuditEvent {
    pub fn new(actor: AuditActor, action: impl Into<String>, outcome: AuditOutcome) -> Self {
        Self {
            actor,
            action: action.into(),
            target_type: None,
            target_id: None,
            outcome,
            ip: None,
            request_id: None,
            details: Value::Object(serde_json::Map::new()),
        }
    }

    pub fn target(mut self, kind: impl Into<String>, id: impl Into<String>) -> Self {
        self.target_type = Some(kind.into());
        self.target_id = Some(id.into());
        self
    }

    pub fn details(mut self, details: Value) -> Self {
        self.details = details;
        self
    }

    pub fn ip(mut self, ip: impl Into<String>) -> Self {
        self.ip = Some(ip.into());
        self
    }

    pub fn request_id(mut self, request_id: RequestId) -> Self {
        self.request_id = Some(request_id);
        self
    }
}

/// A stored audit row as returned by `GET /api/admin/audit`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub id: i64,
    pub ts: i64,
    pub actor: AuditActor,
    pub action: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub outcome: AuditOutcome,
    pub ip: Option<String>,
    pub request_id: Option<RequestId>,
    pub details: Value,
    /// Hex BLAKE3 entry hash.
    pub entry_hash: Option<String>,
    pub signed: bool,
    pub pq_key_id: Option<String>,
}

/// Cursor-paged audit query, newest first.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditQuery {
    /// Return rows with `id < before_id`.
    pub before_id: Option<i64>,
    pub limit: u32,
    pub action_prefix: Option<String>,
    pub actor_user_id: Option<UserId>,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditPage {
    pub items: Vec<AuditRecord>,
    /// Pass as `before_id` for the next page; `None` at the end.
    pub next_before_id: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerificationReport {
    /// Chain linkage, hashes and every present signature are valid.
    pub valid: bool,
    pub entries_checked: u64,
    pub signatures_verified: u64,
    /// Rows written while signing was disabled.
    pub unsigned_entries: u64,
    pub first_invalid_id: Option<i64>,
    pub failure: Option<String>,
    /// Hex hash of the newest entry.
    pub head_hash: Option<String>,
    pub verified_at: i64,
}

/// Append-only, hash-chained, ML-DSA-65 signed audit log.
#[async_trait]
pub trait AuditSink: Send + Sync {
    /// Appends an event and returns its row ID.
    async fn record(&self, event: AuditEvent) -> Result<i64, AppError>;

    async fn list(&self, query: AuditQuery) -> Result<AuditPage, AppError>;

    /// Recomputes the whole chain and checks every signature.
    async fn verify_chain(&self) -> Result<AuditVerificationReport, AppError>;
}
