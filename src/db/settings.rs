//! JSON key/value settings (`settings` table).

use std::sync::Arc;

use serde::Serialize;
use serde::de::DeserializeOwned;
use sqlx::SqliteConnection;

use super::Db;
use crate::clock::Clock;
use crate::error::AppError;

/// Setting keys owned by stage 0. Other slices define their own keys with a
/// distinct prefix (`oidc.`, `search.`, `setup.`, ...).
pub mod keys {
    /// Sealed hybrid KEM keypair (KEK).
    pub const PQ_KEK: &str = "crypto.pq_kek";
    /// Hybrid-KEM-wrapped data encryption key.
    pub const DEK_ENVELOPE: &str = "crypto.dek_envelope";
    /// Sealed ML-DSA-65 audit signing seed.
    pub const PQ_AUDIT_KEY: &str = "crypto.pq_audit_key";
    /// Every audit verifying key ever used, by key ID.
    pub const PQ_AUDIT_VERIFYING_KEYS: &str = "crypto.pq_audit_verifying_keys";
}

/// Reads a setting inside an open connection or transaction.
pub async fn get_json_in<T: DeserializeOwned>(
    conn: &mut SqliteConnection,
    key: &str,
) -> Result<Option<T>, AppError> {
    let row: Option<(String,)> = sqlx::query_as("SELECT value FROM settings WHERE key = ?")
        .bind(key)
        .fetch_optional(&mut *conn)
        .await?;
    row.map(|(value,)| serde_json::from_str(&value).map_err(AppError::from))
        .transpose()
}

/// Upserts a setting inside an open transaction.
pub async fn set_json_in<T: Serialize + ?Sized>(
    conn: &mut SqliteConnection,
    key: &str,
    value: &T,
    now: i64,
) -> Result<(), AppError> {
    let text = serde_json::to_string(value)?;
    sqlx::query(
        "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) \
         ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(key)
    .bind(text)
    .bind(now)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

#[derive(Clone)]
pub struct SettingsRepo {
    db: Db,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for SettingsRepo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SettingsRepo")
    }
}

impl SettingsRepo {
    pub fn new(db: Db, clock: Arc<dyn Clock>) -> Self {
        Self { db, clock }
    }

    pub async fn get_json<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>, AppError> {
        let mut conn = self.db.read.acquire().await?;
        get_json_in(&mut conn, key).await
    }

    pub async fn set_json<T: Serialize + ?Sized>(
        &self,
        key: &str,
        value: &T,
    ) -> Result<(), AppError> {
        let mut conn = self.db.write.acquire().await?;
        set_json_in(&mut conn, key, value, self.clock.now_unix()).await
    }

    /// Returns whether a row was deleted.
    pub async fn delete(&self, key: &str) -> Result<bool, AppError> {
        let result = sqlx::query("DELETE FROM settings WHERE key = ?")
            .bind(key)
            .execute(&self.db.write)
            .await?;
        Ok(result.rows_affected() > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::FixedClock;

    #[tokio::test]
    async fn json_roundtrip_and_delete() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let repo = SettingsRepo::new(db, Arc::new(FixedClock::at_default()));
        assert_eq!(repo.get_json::<Vec<u32>>("x").await.expect("get"), None);
        repo.set_json("x", &vec![1u32, 2]).await.expect("set");
        repo.set_json("x", &vec![3u32]).await.expect("overwrite");
        assert_eq!(
            repo.get_json::<Vec<u32>>("x").await.expect("get"),
            Some(vec![3])
        );
        assert!(repo.delete("x").await.expect("delete"));
        assert!(!repo.delete("x").await.expect("delete again"));
    }
}
