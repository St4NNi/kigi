//! Quota DTOs (policies, usage summaries, budget gauges).
//! Owned by the quota, pricing and usage workstream.

use serde::{Deserialize, Deserializer, Serialize};

pub use crate::db::budgets::BudgetWindow as BudgetGauge;
pub use crate::db::policies::Policy as PolicyDto;
use crate::db::policies::PolicyFields;
pub use crate::db::usage::{
    BackendUsageBreakdown, DailyUsage, EventPage as UsageEventsPage, ModelUsage,
    UsageEventRecord as UsageEventSummary, UsageTotals, UserUsage,
};
use crate::ids::{UsageEventId, UserId};
use crate::quota::budget::{DAY_SECS, day_label, day_start};
use crate::state::UsageStatus;

/// Default and largest `days` of a usage summary.
pub const DEFAULT_DAYS: u32 = 30;
pub const MAX_DAYS: u32 = 366;

/// `Some(value)` for a present field (including `null`), `None` when absent.
fn nullable<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, Serialize)]
pub struct PoliciesResponse {
    pub policies: Vec<PolicyDto>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyResponse {
    pub policy: PolicyDto,
}

/// `POST /api/admin/policies`. Omitted fields take the schema defaults.
#[derive(Debug, Clone, Deserialize)]
pub struct CreatePolicyRequest {
    pub name: String,
    pub description: Option<String>,
    pub is_default: Option<bool>,
    pub model_patterns: Option<Vec<String>>,
    pub max_api_keys: Option<u32>,
    pub api_key_max_ttl_secs: Option<i64>,
    pub rpm_limit: Option<u32>,
    pub tpm_limit: Option<u32>,
    pub max_concurrency: Option<u32>,
    pub max_output_tokens: Option<u32>,
    pub daily_budget_nusd: Option<i64>,
    pub monthly_budget_nusd: Option<i64>,
    pub mcp_enabled: Option<bool>,
}

impl CreatePolicyRequest {
    pub fn into_fields(self) -> PolicyFields {
        let defaults = PolicyFields::default();
        PolicyFields {
            name: self.name,
            description: self.description.unwrap_or(defaults.description),
            is_default: self.is_default.unwrap_or(defaults.is_default),
            model_patterns: self.model_patterns.unwrap_or(defaults.model_patterns),
            max_api_keys: self.max_api_keys.unwrap_or(defaults.max_api_keys),
            api_key_max_ttl_secs: self.api_key_max_ttl_secs,
            rpm_limit: self.rpm_limit,
            tpm_limit: self.tpm_limit,
            max_concurrency: self.max_concurrency,
            max_output_tokens: self.max_output_tokens,
            daily_budget_nusd: self.daily_budget_nusd,
            monthly_budget_nusd: self.monthly_budget_nusd,
            mcp_enabled: self.mcp_enabled.unwrap_or(defaults.mcp_enabled),
        }
    }
}

/// `PATCH /api/admin/policies/{id}`. Absent fields stay unchanged; `null`
/// clears a limit.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdatePolicyRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_default: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_patterns: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_api_keys: Option<u32>,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "Option::is_none"
    )]
    pub api_key_max_ttl_secs: Option<Option<i64>>,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "Option::is_none"
    )]
    pub rpm_limit: Option<Option<u32>>,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "Option::is_none"
    )]
    pub tpm_limit: Option<Option<u32>>,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_concurrency: Option<Option<u32>>,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_output_tokens: Option<Option<u32>>,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "Option::is_none"
    )]
    pub daily_budget_nusd: Option<Option<i64>>,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "Option::is_none"
    )]
    pub monthly_budget_nusd: Option<Option<i64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_enabled: Option<bool>,
}

fn set<T>(target: &mut T, value: Option<T>) {
    if let Some(value) = value {
        *target = value;
    }
}

impl UpdatePolicyRequest {
    pub fn apply(self, fields: &mut PolicyFields) {
        set(&mut fields.name, self.name);
        set(&mut fields.description, self.description);
        set(&mut fields.is_default, self.is_default);
        set(&mut fields.model_patterns, self.model_patterns);
        set(&mut fields.max_api_keys, self.max_api_keys);
        set(&mut fields.api_key_max_ttl_secs, self.api_key_max_ttl_secs);
        set(&mut fields.rpm_limit, self.rpm_limit);
        set(&mut fields.tpm_limit, self.tpm_limit);
        set(&mut fields.max_concurrency, self.max_concurrency);
        set(&mut fields.max_output_tokens, self.max_output_tokens);
        set(&mut fields.daily_budget_nusd, self.daily_budget_nusd);
        set(&mut fields.monthly_budget_nusd, self.monthly_budget_nusd);
        set(&mut fields.mcp_enabled, self.mcp_enabled);
    }
}

/// `?days=30` on usage summaries.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
pub struct UsageDaysQuery {
    pub days: Option<u32>,
}

impl UsageDaysQuery {
    /// First day (inclusive) of a `days`-long period ending today.
    pub fn since_day(&self, now: i64) -> String {
        day_label(self.since(now))
    }

    /// Start (Unix seconds) of the first day of the period.
    pub fn since(&self, now: i64) -> i64 {
        let days = self.days.unwrap_or(DEFAULT_DAYS).clamp(1, MAX_DAYS);
        day_start(now - (i64::from(days) - 1) * DAY_SECS)
    }
}

/// `?limit=50&before_id=...` on the personal event list.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct UsageEventsQuery {
    pub limit: Option<u32>,
    pub before_id: Option<UsageEventId>,
}

/// The admin event list adds filters.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AdminUsageEventsQuery {
    pub limit: Option<u32>,
    pub before_id: Option<UsageEventId>,
    pub user_id: Option<UserId>,
    pub model: Option<String>,
    pub status: Option<UsageStatus>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BudgetGauges {
    pub daily: BudgetGauge,
    pub monthly: BudgetGauge,
}

/// `GET /api/portal/usage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PortalUsageResponse {
    pub budgets: BudgetGauges,
    pub totals: UsageTotals,
    pub daily: Vec<DailyUsage>,
    pub by_model: Vec<ModelUsage>,
}

/// `GET /api/admin/usage/summary`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AdminUsageSummary {
    pub totals: UsageTotals,
    pub daily: Vec<DailyUsage>,
    pub by_model: Vec<ModelUsage>,
    pub by_user: Vec<UserUsage>,
    pub by_backend: Vec<BackendUsageBreakdown>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_distinguishes_absent_from_null() {
        let mut fields = PolicyFields {
            rpm_limit: Some(10),
            tpm_limit: Some(20),
            ..PolicyFields::default()
        };
        let patch: UpdatePolicyRequest =
            serde_json::from_str(r#"{"rpm_limit": null, "daily_budget_nusd": 5}"#).expect("json");
        patch.apply(&mut fields);
        assert_eq!(fields.rpm_limit, None);
        assert_eq!(fields.tpm_limit, Some(20));
        assert_eq!(fields.daily_budget_nusd, Some(5));
    }

    fn keys(value: &serde_json::Value) -> Vec<&str> {
        let mut keys: Vec<&str> = value
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        keys
    }

    #[test]
    fn json_shapes_match_the_api_contract() {
        let gauge = BudgetGauge::default();
        let response = PortalUsageResponse {
            budgets: BudgetGauges {
                daily: gauge,
                monthly: gauge,
            },
            totals: UsageTotals::default(),
            daily: Vec::new(),
            by_model: Vec::new(),
        };
        let json = serde_json::to_value(&response).expect("json");
        assert_eq!(keys(&json), ["budgets", "by_model", "daily", "totals"]);
        assert_eq!(
            keys(&json["budgets"]["daily"]),
            ["limit_nusd", "reserved_nusd", "spent_nusd", "window_start"]
        );
        assert_eq!(
            keys(&json["totals"]),
            [
                "cache_read_tokens",
                "cache_write_tokens",
                "cost_nusd",
                "failed_requests",
                "input_tokens",
                "output_tokens",
                "requests"
            ]
        );
        let policy = PolicyDto {
            id: "p".into(),
            fields: PolicyFields::default(),
            created_at: 1,
            updated_at: 2,
        };
        let json = serde_json::to_value(&policy).expect("json");
        assert_eq!(
            keys(&json),
            [
                "api_key_max_ttl_secs",
                "created_at",
                "daily_budget_nusd",
                "description",
                "id",
                "is_default",
                "max_api_keys",
                "max_concurrency",
                "max_output_tokens",
                "mcp_enabled",
                "model_patterns",
                "monthly_budget_nusd",
                "name",
                "rpm_limit",
                "tpm_limit",
                "updated_at"
            ]
        );
    }

    #[test]
    fn since_day_covers_today_and_is_clamped() {
        // 2026-01-31T12:00:00Z.
        let now = 1_767_225_600 + 30 * DAY_SECS + 43_200;
        assert_eq!(
            UsageDaysQuery { days: Some(1) }.since_day(now),
            "2026-01-31"
        );
        assert_eq!(UsageDaysQuery::default().since_day(now), "2026-01-02");
        assert_eq!(
            UsageDaysQuery { days: Some(0) }.since_day(now),
            "2026-01-31"
        );
    }
}
