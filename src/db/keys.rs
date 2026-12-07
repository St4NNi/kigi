//! `api_keys` repository. Only the HMAC-SHA-256 digest of a key is stored.
//! Portal operations are always scoped by `user_id` (tenant isolation).

use sqlx::{FromRow, SqliteConnection};

use super::Db;
use crate::auth::principal::KeyScope;
use crate::error::AppError;
use crate::ids::{ApiKeyId, McpServerId, UserId};

/// `last_used_at` is written at most this often per key.
pub const TOUCH_INTERVAL_SECS: i64 = 60;

#[derive(Clone, FromRow)]
pub struct ApiKeyRow {
    pub id: ApiKeyId,
    pub user_id: UserId,
    pub name: String,
    pub digest: Vec<u8>,
    pub display_hint: String,
    pub scopes: String,
    pub model_patterns: String,
    pub mcp_servers: String,
    pub rpm_limit: Option<i64>,
    pub tpm_limit: Option<i64>,
    pub daily_budget_nusd: Option<i64>,
    pub monthly_budget_nusd: Option<i64>,
    pub expires_at: Option<i64>,
    pub last_used_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl std::fmt::Debug for ApiKeyRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiKeyRow")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("display_hint", &self.display_hint)
            .finish_non_exhaustive()
    }
}

impl ApiKeyRow {
    /// Unknown scope values fail closed (no scopes).
    pub fn scopes(&self) -> Vec<KeyScope> {
        serde_json::from_str(&self.scopes).unwrap_or_default()
    }

    pub fn model_patterns(&self) -> Vec<String> {
        serde_json::from_str(&self.model_patterns).unwrap_or_default()
    }

    pub fn mcp_servers(&self) -> Vec<McpServerId> {
        serde_json::from_str(&self.mcp_servers).unwrap_or_default()
    }

    pub fn is_active(&self, now: i64) -> bool {
        self.revoked_at.is_none() && self.expires_at.is_none_or(|at| at > now)
    }

    pub fn digest_array(&self) -> Option<[u8; 32]> {
        self.digest.as_slice().try_into().ok()
    }
}

#[derive(Debug, Clone)]
pub struct NewApiKey {
    pub user_id: UserId,
    pub name: String,
    pub digest: [u8; 32],
    pub display_hint: String,
    pub scopes: Vec<KeyScope>,
    pub model_patterns: Vec<String>,
    pub mcp_servers: Vec<String>,
    pub rpm_limit: Option<i64>,
    pub tpm_limit: Option<i64>,
    pub daily_budget_nusd: Option<i64>,
    pub monthly_budget_nusd: Option<i64>,
    pub expires_at: Option<i64>,
}

/// What happens to the old key on rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OldKeyFate {
    RevokeNow,
    /// Keep the old key working until this time (never extends it).
    ExpireAt(i64),
}

macro_rules! select_keys {
    ($rest:literal) => {
        concat!(
            "SELECT id, user_id, name, digest, display_hint, scopes, model_patterns, mcp_servers, ",
            "rpm_limit, tpm_limit, daily_budget_nusd, monthly_budget_nusd, expires_at, ",
            "last_used_at, revoked_at, created_at, updated_at FROM api_keys ",
            $rest
        )
    };
}

async fn insert_in(
    conn: &mut SqliteConnection,
    new: &NewApiKey,
    now: i64,
) -> Result<ApiKeyRow, AppError> {
    Ok(sqlx::query_as::<_, ApiKeyRow>(concat!(
        "INSERT INTO api_keys (id, user_id, name, digest, display_hint, scopes, model_patterns, ",
        "mcp_servers, rpm_limit, tpm_limit, daily_budget_nusd, monthly_budget_nusd, expires_at, ",
        "created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ",
        "RETURNING id, user_id, name, digest, display_hint, scopes, model_patterns, mcp_servers, ",
        "rpm_limit, tpm_limit, daily_budget_nusd, monthly_budget_nusd, expires_at, ",
        "last_used_at, revoked_at, created_at, updated_at"
    ))
    .bind(ApiKeyId::new_v7().as_str())
    .bind(new.user_id.as_str())
    .bind(&new.name)
    .bind(&new.digest[..])
    .bind(&new.display_hint)
    .bind(serde_json::to_string(&new.scopes)?)
    .bind(serde_json::to_string(&new.model_patterns)?)
    .bind(serde_json::to_string(&new.mcp_servers)?)
    .bind(new.rpm_limit)
    .bind(new.tpm_limit)
    .bind(new.daily_budget_nusd)
    .bind(new.monthly_budget_nusd)
    .bind(new.expires_at)
    .bind(now)
    .bind(now)
    .fetch_one(&mut *conn)
    .await?)
}

/// Creates a key unless the user already has `max_active` active keys.
pub async fn create(
    db: &Db,
    new: &NewApiKey,
    max_active: u32,
    now: i64,
) -> Result<ApiKeyRow, AppError> {
    let mut tx = db.begin_immediate().await?;
    let active: (i64,) = sqlx::query_as(
        "SELECT count(*) FROM api_keys WHERE user_id = ? AND revoked_at IS NULL \
         AND (expires_at IS NULL OR expires_at > ?)",
    )
    .bind(new.user_id.as_str())
    .bind(now)
    .fetch_one(&mut *tx)
    .await?;
    if active.0 >= i64::from(max_active) {
        return Err(AppError::forbidden(format!(
            "the policy allows at most {max_active} active API keys"
        )));
    }
    let row = insert_in(&mut tx, new, now).await?;
    tx.commit().await?;
    Ok(row)
}

/// All keys of a user (including revoked and expired), newest first.
pub async fn list_for_user(db: &Db, user_id: &UserId) -> Result<Vec<ApiKeyRow>, AppError> {
    Ok(sqlx::query_as::<_, ApiKeyRow>(select_keys!(
        "WHERE user_id = ? ORDER BY created_at DESC, id DESC"
    ))
    .bind(user_id.as_str())
    .fetch_all(&db.read)
    .await?)
}

async fn get_for_user_in(
    conn: &mut SqliteConnection,
    user_id: &UserId,
    key_id: &ApiKeyId,
) -> Result<Option<ApiKeyRow>, AppError> {
    Ok(
        sqlx::query_as::<_, ApiKeyRow>(select_keys!("WHERE id = ? AND user_id = ?"))
            .bind(key_id.as_str())
            .bind(user_id.as_str())
            .fetch_optional(&mut *conn)
            .await?,
    )
}

pub async fn get_for_user(
    db: &Db,
    user_id: &UserId,
    key_id: &ApiKeyId,
) -> Result<Option<ApiKeyRow>, AppError> {
    let mut conn = db.read.acquire().await?;
    get_for_user_in(&mut conn, user_id, key_id).await
}

/// Revokes a user's key. Already revoked keys are returned unchanged;
/// `None` when the key does not belong to the user.
pub async fn revoke_for_user(
    db: &Db,
    user_id: &UserId,
    key_id: &ApiKeyId,
    now: i64,
) -> Result<Option<ApiKeyRow>, AppError> {
    let mut tx = db.begin_immediate().await?;
    sqlx::query(
        "UPDATE api_keys SET revoked_at = ?, updated_at = ? \
         WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
    )
    .bind(now)
    .bind(now)
    .bind(key_id.as_str())
    .bind(user_id.as_str())
    .execute(&mut *tx)
    .await?;
    let row = get_for_user_in(&mut tx, user_id, key_id).await?;
    tx.commit().await?;
    Ok(row)
}

/// `max_api_keys` of the user's policy, or of the default policy.
async fn max_keys_in(conn: &mut SqliteConnection, user_id: &UserId) -> Result<i64, AppError> {
    let row: Option<(i64,)> = sqlx::query_as(
        "SELECT p.max_api_keys FROM policies p, users u WHERE u.id = ? \
         AND (p.id = u.policy_id OR p.is_default = 1) ORDER BY (p.id IS u.policy_id) DESC LIMIT 1",
    )
    .bind(user_id.as_str())
    .fetch_optional(&mut *conn)
    .await?;
    row.map(|(max,)| max)
        .ok_or_else(|| AppError::internal("no default policy"))
}

/// Replaces an active key of the user with `new` in one transaction. A key
/// is replaced at most once. The user keeps at most `max_api_keys` current
/// keys, and at most twice that while replaced keys are in their grace time.
/// Returns `(new_key, old_key)`; `NotFound` for foreign or inactive keys.
pub async fn rotate_for_user(
    db: &Db,
    user_id: &UserId,
    key_id: &ApiKeyId,
    new: &NewApiKey,
    fate: OldKeyFate,
    now: i64,
) -> Result<(ApiKeyRow, ApiKeyRow), AppError> {
    let mut tx = db.begin_immediate().await?;
    let old = get_for_user_in(&mut tx, user_id, key_id)
        .await?
        .filter(|key| key.is_active(now))
        .ok_or_else(|| AppError::not_found("API key"))?;
    let (superseded,): (Option<String>,) =
        sqlx::query_as("SELECT superseded_by FROM api_keys WHERE id = ?")
            .bind(old.id.as_str())
            .fetch_one(&mut *tx)
            .await?;
    if superseded.is_some() {
        return Err(AppError::conflict("api key was already rotated"));
    }
    let (current, active): (i64, i64) = sqlx::query_as(
        "SELECT coalesce(sum(superseded_by IS NULL), 0), count(*) FROM api_keys \
         WHERE user_id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)",
    )
    .bind(user_id.as_str())
    .bind(now)
    .fetch_one(&mut *tx)
    .await?;
    let max = max_keys_in(&mut tx, user_id).await?;
    let active_after = active + i64::from(matches!(fate, OldKeyFate::ExpireAt(_)));
    if current > max || active_after > max.saturating_mul(2) {
        return Err(AppError::forbidden(format!(
            "the policy allows at most {max} active API keys"
        )));
    }
    let created = insert_in(&mut tx, new, now).await?;
    match fate {
        OldKeyFate::RevokeNow => {
            sqlx::query(
                "UPDATE api_keys SET revoked_at = ?, superseded_by = ?, updated_at = ? \
                 WHERE id = ?",
            )
            .bind(now)
            .bind(created.id.as_str())
            .bind(now)
            .bind(old.id.as_str())
            .execute(&mut *tx)
            .await?;
        }
        OldKeyFate::ExpireAt(at) => {
            let at = old.expires_at.map_or(at, |current| current.min(at));
            sqlx::query(
                "UPDATE api_keys SET expires_at = ?, superseded_by = ?, updated_at = ? \
                 WHERE id = ?",
            )
            .bind(at)
            .bind(created.id.as_str())
            .bind(now)
            .bind(old.id.as_str())
            .execute(&mut *tx)
            .await?;
        }
    }
    let old = get_for_user_in(&mut tx, user_id, key_id)
        .await?
        .ok_or_else(|| AppError::not_found("API key"))?;
    tx.commit().await?;
    Ok((created, old))
}

/// An active (not revoked, not expired) key by digest.
pub async fn find_active_by_digest(
    db: &Db,
    digest: &[u8; 32],
    now: i64,
) -> Result<Option<ApiKeyRow>, AppError> {
    Ok(sqlx::query_as::<_, ApiKeyRow>(select_keys!(
        "WHERE digest = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)"
    ))
    .bind(&digest[..])
    .bind(now)
    .fetch_optional(&db.read)
    .await?)
}

/// Records use at most once per [`TOUCH_INTERVAL_SECS`]. Returns whether a
/// row changed.
pub async fn touch_last_used(db: &Db, key_id: &ApiKeyId, now: i64) -> Result<bool, AppError> {
    let mut tx = db.begin_immediate().await?;
    let result = sqlx::query(
        "UPDATE api_keys SET last_used_at = ? \
         WHERE id = ? AND (last_used_at IS NULL OR last_used_at <= ?)",
    )
    .bind(now)
    .bind(key_id.as_str())
    .bind(now - TOUCH_INTERVAL_SECS)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(result.rows_affected() > 0)
}

/// Digests of every key a user owns (for cache invalidation).
pub async fn digests_for_user(db: &Db, user_id: &UserId) -> Result<Vec<Vec<u8>>, AppError> {
    let rows: Vec<(Vec<u8>,)> = sqlx::query_as("SELECT digest FROM api_keys WHERE user_id = ?")
        .bind(user_id.as_str())
        .fetch_all(&db.read)
        .await?;
    Ok(rows.into_iter().map(|(digest,)| digest).collect())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::auth::principal::UserRole;
    use crate::db::users;

    pub(crate) fn new_key(user_id: &UserId, digest: u8) -> NewApiKey {
        NewApiKey {
            user_id: user_id.clone(),
            name: format!("key-{digest}"),
            digest: [digest; 32],
            display_hint: "kigi_abcd...wxyz".into(),
            scopes: vec![KeyScope::Inference],
            model_patterns: vec!["llama*".into()],
            mcp_servers: Vec::new(),
            rpm_limit: Some(10),
            tpm_limit: None,
            daily_budget_nusd: None,
            monthly_budget_nusd: None,
            expires_at: None,
        }
    }

    async fn setup() -> (Db, UserId, UserId) {
        let db = Db::in_memory_for_tests().await.expect("db");
        let a = users::insert(&db, &users::tests::new_user("ann", UserRole::User), 0)
            .await
            .expect("a");
        let b = users::insert(&db, &users::tests::new_user("ben", UserRole::User), 0)
            .await
            .expect("b");
        (db, a.id, b.id)
    }

    #[tokio::test]
    async fn create_enforces_the_active_key_limit() {
        let (db, user, _) = setup().await;
        create(&db, &new_key(&user, 1), 2, 0).await.expect("first");
        let mut expiring = new_key(&user, 2);
        expiring.expires_at = Some(50);
        create(&db, &expiring, 2, 0).await.expect("second");
        assert!(matches!(
            create(&db, &new_key(&user, 3), 2, 10).await,
            Err(AppError::Forbidden(_))
        ));
        create(&db, &new_key(&user, 3), 2, 50)
            .await
            .expect("expired keys do not count");
        let keys = list_for_user(&db, &user).await.expect("list");
        assert_eq!(keys.len(), 3);
        assert_eq!(keys[0].scopes(), vec![KeyScope::Inference]);
        assert_eq!(keys[0].model_patterns(), vec!["llama*".to_owned()]);
    }

    #[tokio::test]
    async fn portal_operations_are_scoped_by_user() {
        let (db, alice, bob) = setup().await;
        let key = create(&db, &new_key(&alice, 7), 10, 0).await.expect("key");
        assert!(
            get_for_user(&db, &bob, &key.id)
                .await
                .expect("get")
                .is_none()
        );
        assert!(
            revoke_for_user(&db, &bob, &key.id, 1)
                .await
                .expect("revoke")
                .is_none()
        );
        let rotate = rotate_for_user(
            &db,
            &bob,
            &key.id,
            &new_key(&bob, 8),
            OldKeyFate::RevokeNow,
            1,
        )
        .await;
        assert!(matches!(rotate, Err(AppError::NotFound(_))));
        assert!(list_for_user(&db, &bob).await.expect("list").is_empty());
        assert!(
            find_active_by_digest(&db, &[7u8; 32], 2)
                .await
                .expect("find")
                .is_some()
        );
        let revoked = revoke_for_user(&db, &alice, &key.id, 3)
            .await
            .expect("revoke")
            .expect("own key");
        assert_eq!(revoked.revoked_at, Some(3));
        assert!(
            find_active_by_digest(&db, &[7u8; 32], 4)
                .await
                .expect("find")
                .is_none()
        );
    }

    #[tokio::test]
    async fn rotation_with_grace_and_expiry_lookups() {
        let (db, user, _) = setup().await;
        let old = create(&db, &new_key(&user, 1), 10, 0).await.expect("old");
        let (new, old_after) = rotate_for_user(
            &db,
            &user,
            &old.id,
            &new_key(&user, 2),
            OldKeyFate::ExpireAt(100),
            10,
        )
        .await
        .expect("rotate");
        assert_ne!(new.id, old.id);
        assert_eq!(old_after.expires_at, Some(100));
        assert!(old_after.revoked_at.is_none());
        assert!(
            find_active_by_digest(&db, &[1u8; 32], 99)
                .await
                .expect("find")
                .is_some()
        );
        assert!(
            find_active_by_digest(&db, &[1u8; 32], 100)
                .await
                .expect("find")
                .is_none()
        );
        let (_, revoked) = rotate_for_user(
            &db,
            &user,
            &new.id,
            &new_key(&user, 3),
            OldKeyFate::RevokeNow,
            20,
        )
        .await
        .expect("rotate again");
        assert_eq!(revoked.revoked_at, Some(20));
        assert_eq!(
            digests_for_user(&db, &user).await.expect("digests").len(),
            3
        );
    }

    #[tokio::test]
    async fn grace_rotation_keeps_one_successor_and_the_limit() {
        let (db, user, _) = setup().await;
        sqlx::query(
            "INSERT INTO policies (id, name, max_api_keys, created_at, updated_at) \
             VALUES ('p-one', 'one', 1, 0, 0)",
        )
        .execute(&db.write)
        .await
        .expect("policy");
        sqlx::query("UPDATE users SET policy_id = 'p-one' WHERE id = ?")
            .bind(user.as_str())
            .execute(&db.write)
            .await
            .expect("assign");
        let first = create(&db, &new_key(&user, 1), 1, 0).await.expect("key");
        let grace = OldKeyFate::ExpireAt(1000);
        let (second, _) = rotate_for_user(&db, &user, &first.id, &new_key(&user, 2), grace, 10)
            .await
            .expect("first rotation");
        let again = rotate_for_user(&db, &user, &first.id, &new_key(&user, 3), grace, 11).await;
        assert!(matches!(again, Err(AppError::Conflict(_))), "{again:?}");
        let chained = rotate_for_user(&db, &user, &second.id, &new_key(&user, 4), grace, 12).await;
        assert!(
            matches!(chained, Err(AppError::Forbidden(_))),
            "a third active key exceeds twice the limit"
        );
        rotate_for_user(
            &db,
            &user,
            &second.id,
            &new_key(&user, 5),
            OldKeyFate::RevokeNow,
            13,
        )
        .await
        .expect("rotation without grace");
        let keys = list_for_user(&db, &user).await.expect("list");
        assert_eq!(keys.iter().filter(|key| key.is_active(14)).count(), 2);
    }

    #[tokio::test]
    async fn legacy_grace_keys_cannot_be_rotated_again() {
        let (db, user, _) = setup().await;
        let exec = |sql: String| {
            let db = db.clone();
            async move {
                sqlx::query(sqlx::AssertSqlSafe(sql))
                    .execute(&db.write)
                    .await
                    .expect("sql");
            }
        };
        // Grace rotations as written before successor links existed.
        let audited = create(&db, &new_key(&user, 1), 10, 0).await.expect("key");
        let successor = create(&db, &new_key(&user, 2), 10, 10).await.expect("key");
        let unaudited = create(&db, &new_key(&user, 3), 10, 0).await.expect("key");
        let mut twin = new_key(&user, 4);
        twin.name = unaudited.name.clone();
        let twin = create(&db, &twin, 10, 20).await.expect("key");
        for (old, at) in [(&audited, 10), (&unaudited, 20)] {
            exec(format!(
                "UPDATE api_keys SET expires_at = 1000, updated_at = {at} WHERE id = '{}'",
                old.id.as_str()
            ))
            .await;
        }
        exec(format!(
            "INSERT INTO audit_log (ts, actor_type, action, target_type, target_id, outcome, \
             details) VALUES (10, 'user', 'api_key.rotate', 'api_key', '{}', 'success', \
             '{{\"previous_key_id\":\"{}\",\"grace_secs\":990}}')",
            successor.id.as_str(),
            audited.id.as_str()
        ))
        .await;
        let scheduled = create(&db, &new_key(&user, 5), 10, 0).await.expect("key");
        exec(format!(
            "UPDATE api_keys SET revoked_at = 1000 WHERE id = '{}'",
            scheduled.id.as_str()
        ))
        .await;
        let untouched = create(&db, &new_key(&user, 6), 10, 0).await.expect("key");

        sqlx::raw_sql(include_str!(
            "../../migrations/0006_legacy_rotation_fence.sql"
        ))
        .execute(&db.write)
        .await
        .expect("fence");
        let links: Vec<(String, Option<String>)> =
            sqlx::query_as("SELECT id, superseded_by FROM api_keys")
                .fetch_all(&db.read)
                .await
                .expect("links");
        let link = |id: &ApiKeyId| {
            links
                .iter()
                .find(|(key, _)| key == id.as_str())
                .and_then(|(_, by)| by.clone())
        };
        assert_eq!(link(&audited.id).as_deref(), Some(successor.id.as_str()));
        assert_eq!(link(&unaudited.id).as_deref(), Some(twin.id.as_str()));
        assert_eq!(link(&untouched.id), None);

        let grace = OldKeyFate::ExpireAt(900);
        for (old, digest) in [(&audited, 7), (&unaudited, 8)] {
            let again =
                rotate_for_user(&db, &user, &old.id, &new_key(&user, digest), grace, 30).await;
            assert!(matches!(again, Err(AppError::Conflict(_))), "{again:?}");
        }
        let again = rotate_for_user(&db, &user, &scheduled.id, &new_key(&user, 9), grace, 30).await;
        assert!(matches!(again, Err(AppError::NotFound(_))), "{again:?}");
        rotate_for_user(&db, &user, &untouched.id, &new_key(&user, 10), grace, 30)
            .await
            .expect("a key without a successor rotates");
    }

    #[tokio::test]
    async fn last_used_is_throttled() {
        let (db, user, _) = setup().await;
        let key = create(&db, &new_key(&user, 1), 10, 0).await.expect("key");
        assert!(touch_last_used(&db, &key.id, 100).await.expect("touch"));
        assert!(!touch_last_used(&db, &key.id, 130).await.expect("touch"));
        assert!(touch_last_used(&db, &key.id, 160).await.expect("touch"));
    }
}
