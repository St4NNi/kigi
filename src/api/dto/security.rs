//! Security DTOs. PQ status, rotation reports and audit pages are the
//! `crate::state` types themselves; only the audit query lives here.

use serde::Deserialize;

use crate::ids::UserId;

/// Default page size of `GET /api/admin/audit`.
pub const DEFAULT_AUDIT_LIMIT: u32 = 50;
/// Largest page size; use `before_id` to page further.
pub const MAX_AUDIT_LIMIT: u32 = 500;

/// Query of `GET /api/admin/audit`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuditListQuery {
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub before_id: Option<i64>,
    #[serde(default)]
    pub action_prefix: Option<String>,
    #[serde(default)]
    pub actor_user_id: Option<UserId>,
}

impl AuditListQuery {
    pub fn page_size(&self) -> u32 {
        self.limit
            .unwrap_or(DEFAULT_AUDIT_LIMIT)
            .clamp(1, MAX_AUDIT_LIMIT)
    }
}
