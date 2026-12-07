//! `budget_windows` reservation and settlement.
//! Owned by the quota, pricing and usage workstream.
//!
//! Every write here runs inside the caller's `BEGIN IMMEDIATE` transaction.

use serde::Serialize;
use sqlx::{SqliteConnection, SqliteExecutor};

use crate::error::{AppError, QuotaPeriod, QuotaScope};
use crate::ids::ApiKeyId;

/// One budget window row: `(scope, scope_id, period, window_start)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowKey<'a> {
    /// `User` or `ApiKey`.
    pub scope: QuotaScope,
    pub scope_id: &'a str,
    /// `Day` or `Month`.
    pub period: QuotaPeriod,
    pub window_start: i64,
}

/// A budget gauge as shown to users.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, sqlx::FromRow)]
pub struct BudgetWindow {
    pub window_start: i64,
    pub limit_nusd: Option<i64>,
    pub spent_nusd: i64,
    pub reserved_nusd: i64,
}

/// Creates the window or refreshes its limit.
pub async fn upsert_limit(
    conn: &mut SqliteConnection,
    key: WindowKey<'_>,
    limit_nusd: Option<i64>,
    now: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO budget_windows \
         (scope, scope_id, period, window_start, limit_nusd, spent_nusd, reserved_nusd, updated_at) \
         VALUES (?, ?, ?, ?, ?, 0, 0, ?) \
         ON CONFLICT (scope, scope_id, period, window_start) DO UPDATE SET \
         limit_nusd = excluded.limit_nusd, updated_at = excluded.updated_at",
    )
    .bind(key.scope.as_str())
    .bind(key.scope_id)
    .bind(key.period.as_str())
    .bind(key.window_start)
    .bind(limit_nusd)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Adds `amount` to `reserved_nusd` only while `spent + reserved + amount`
/// stays within the limit. A zero amount always fits. Returns false when the
/// budget is exhausted.
pub async fn try_reserve(
    conn: &mut SqliteConnection,
    key: WindowKey<'_>,
    amount: i64,
    now: i64,
) -> Result<bool, AppError> {
    let result = sqlx::query(
        "UPDATE budget_windows SET reserved_nusd = reserved_nusd + ?1, updated_at = ?2 \
         WHERE scope = ?3 AND scope_id = ?4 AND period = ?5 AND window_start = ?6 \
         AND (limit_nusd IS NULL OR ?1 = 0 OR spent_nusd + reserved_nusd + ?1 <= limit_nusd)",
    )
    .bind(amount)
    .bind(now)
    .bind(key.scope.as_str())
    .bind(key.scope_id)
    .bind(key.period.as_str())
    .bind(key.window_start)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Releases a reservation (never below zero) and books the actual cost.
/// Recreates the window without a limit if it has gone missing.
pub async fn release_and_charge(
    conn: &mut SqliteConnection,
    key: WindowKey<'_>,
    reserved_nusd: i64,
    cost_nusd: i64,
    now: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO budget_windows \
         (scope, scope_id, period, window_start, limit_nusd, spent_nusd, reserved_nusd, updated_at) \
         VALUES (?1, ?2, ?3, ?4, NULL, ?6, 0, ?7) \
         ON CONFLICT (scope, scope_id, period, window_start) DO UPDATE SET \
         reserved_nusd = MAX(0, reserved_nusd - ?5), \
         spent_nusd = spent_nusd + ?6, updated_at = ?7",
    )
    .bind(key.scope.as_str())
    .bind(key.scope_id)
    .bind(key.period.as_str())
    .bind(key.window_start)
    .bind(reserved_nusd)
    .bind(cost_nusd)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn get_window<'e>(
    executor: impl SqliteExecutor<'e>,
    key: WindowKey<'_>,
) -> Result<Option<BudgetWindow>, AppError> {
    Ok(sqlx::query_as(
        "SELECT window_start, limit_nusd, spent_nusd, reserved_nusd FROM budget_windows \
         WHERE scope = ? AND scope_id = ? AND period = ? AND window_start = ?",
    )
    .bind(key.scope.as_str())
    .bind(key.scope_id)
    .bind(key.period.as_str())
    .bind(key.window_start)
    .fetch_optional(executor)
    .await?)
}

/// Limits stored on an API key row, with the owner's account status.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ApiKeyLimits {
    pub user_id: String,
    pub user_status: String,
    pub rpm_limit: Option<i64>,
    pub tpm_limit: Option<i64>,
    pub daily_budget_nusd: Option<i64>,
    pub monthly_budget_nusd: Option<i64>,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

impl ApiKeyLimits {
    /// Not revoked, not expired and owned by an active user at `now`.
    pub fn is_usable(&self, now: i64) -> bool {
        self.user_status == "active"
            && self.revoked_at.is_none_or(|at| at > now)
            && self.expires_at.is_none_or(|at| at > now)
    }
}

pub async fn api_key_limits<'e>(
    executor: impl SqliteExecutor<'e>,
    key_id: &ApiKeyId,
) -> Result<Option<ApiKeyLimits>, AppError> {
    Ok(sqlx::query_as(
        "SELECT k.user_id, u.status AS user_status, k.rpm_limit, k.tpm_limit, \
         k.daily_budget_nusd, k.monthly_budget_nusd, k.expires_at, k.revoked_at \
         FROM api_keys k JOIN users u ON u.id = k.user_id WHERE k.id = ?",
    )
    .bind(key_id)
    .fetch_optional(executor)
    .await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;

    fn key(id: &str) -> WindowKey<'_> {
        WindowKey {
            scope: QuotaScope::User,
            scope_id: id,
            period: QuotaPeriod::Day,
            window_start: 86_400,
        }
    }

    #[tokio::test]
    async fn reserve_respects_limit_and_release_clamps() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let mut tx = db.begin_immediate().await.expect("tx");
        upsert_limit(&mut tx, key("u"), Some(100), 1)
            .await
            .expect("upsert");
        assert!(try_reserve(&mut tx, key("u"), 60, 1).await.expect("first"));
        assert!(!try_reserve(&mut tx, key("u"), 41, 1).await.expect("over"));
        assert!(try_reserve(&mut tx, key("u"), 40, 1).await.expect("exact"));
        assert!(
            try_reserve(&mut tx, key("u"), 0, 1)
                .await
                .expect("zero fits")
        );
        release_and_charge(&mut tx, key("u"), 500, 30, 2)
            .await
            .expect("release");
        let window = get_window(&mut *tx, key("u"))
            .await
            .expect("get")
            .expect("row");
        assert_eq!(
            window,
            BudgetWindow {
                window_start: 86_400,
                limit_nusd: Some(100),
                spent_nusd: 30,
                reserved_nusd: 0,
            }
        );
        // Unlimited windows are still tracked.
        upsert_limit(&mut tx, key("v"), None, 1)
            .await
            .expect("upsert");
        assert!(
            try_reserve(&mut tx, key("v"), i64::MAX / 2, 1)
                .await
                .expect("unlimited")
        );
        // Settling into a missing window recreates it.
        release_and_charge(&mut tx, key("w"), 5, 7, 3)
            .await
            .expect("recreate");
        let window = get_window(&mut *tx, key("w"))
            .await
            .expect("get")
            .expect("row");
        assert_eq!((window.spent_nusd, window.reserved_nusd), (7, 0));
        tx.commit().await.expect("commit");
    }
}
