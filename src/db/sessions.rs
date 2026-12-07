//! `sessions` repository. Only the SHA-256 hash of a session token is stored.

use sqlx::{FromRow, SqliteConnection};

use super::Db;
use crate::auth::session::AuthMethod;
use crate::error::AppError;
use crate::ids::{SessionId, UserId};

/// A session's `last_seen_at` is written at most this often.
pub const TOUCH_INTERVAL_SECS: i64 = 60;

/// Longest stored `User-Agent` value.
const MAX_USER_AGENT_CHARS: usize = 512;

#[derive(Clone, FromRow)]
pub struct SessionRow {
    pub id: SessionId,
    pub user_id: UserId,
    pub csrf_token: String,
    pub auth_method: String,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub idle_expires_at: i64,
    pub absolute_expires_at: i64,
    pub revoked_at: Option<i64>,
}

impl std::fmt::Debug for SessionRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionRow")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("auth_method", &self.auth_method)
            .field("idle_expires_at", &self.idle_expires_at)
            .field("absolute_expires_at", &self.absolute_expires_at)
            .finish_non_exhaustive()
    }
}

impl SessionRow {
    pub fn auth_method(&self) -> AuthMethod {
        AuthMethod::parse(&self.auth_method).unwrap_or(AuthMethod::Local)
    }
}

pub struct NewSession<'a> {
    pub user_id: &'a UserId,
    pub token_hash: &'a [u8; 32],
    pub csrf_token: &'a str,
    pub auth_method: AuthMethod,
    pub ip: Option<String>,
    pub user_agent: Option<&'a str>,
    pub idle_secs: i64,
    pub absolute_secs: i64,
}

macro_rules! select_sessions {
    ($rest:literal) => {
        concat!(
            "SELECT id, user_id, csrf_token, auth_method, ip, user_agent, created_at, ",
            "last_seen_at, idle_expires_at, absolute_expires_at, revoked_at FROM sessions ",
            $rest
        )
    };
}

async fn insert_in(
    conn: &mut SqliteConnection,
    new: &NewSession<'_>,
    now: i64,
) -> Result<SessionRow, AppError> {
    let absolute = now.saturating_add(new.absolute_secs);
    let idle = now.saturating_add(new.idle_secs).min(absolute);
    let user_agent = new
        .user_agent
        .map(|ua| ua.chars().take(MAX_USER_AGENT_CHARS).collect::<String>());
    Ok(sqlx::query_as::<_, SessionRow>(concat!(
        "INSERT INTO sessions (id, token_hash, user_id, csrf_token, auth_method, ip, user_agent, ",
        "created_at, last_seen_at, idle_expires_at, absolute_expires_at) ",
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ",
        "RETURNING id, user_id, csrf_token, auth_method, ip, user_agent, created_at, ",
        "last_seen_at, idle_expires_at, absolute_expires_at, revoked_at"
    ))
    .bind(SessionId::new_v7().as_str())
    .bind(&new.token_hash[..])
    .bind(new.user_id.as_str())
    .bind(new.csrf_token)
    .bind(new.auth_method.as_str())
    .bind(&new.ip)
    .bind(user_agent)
    .bind(now)
    .bind(now)
    .bind(idle)
    .bind(absolute)
    .fetch_one(&mut *conn)
    .await?)
}

pub async fn create(db: &Db, new: &NewSession<'_>, now: i64) -> Result<SessionRow, AppError> {
    let mut tx = db.begin_immediate().await?;
    let row = insert_in(&mut tx, new, now).await?;
    tx.commit().await?;
    Ok(row)
}

/// Creates a local login session only while the user is still active and
/// still has the verified password hash and change time; else `Unauthorized`.
pub async fn create_session_if_password_matches(
    db: &Db,
    new: &NewSession<'_>,
    expected_hash: &str,
    expected_changed_at: Option<i64>,
    now: i64,
) -> Result<SessionRow, AppError> {
    let mut tx = db.begin_immediate().await?;
    let current: Option<(String, Option<String>, Option<i64>)> =
        sqlx::query_as("SELECT status, password_hash, password_changed_at FROM users WHERE id = ?")
            .bind(new.user_id.as_str())
            .fetch_optional(&mut *tx)
            .await?;
    let unchanged = current.is_some_and(|(status, hash, changed_at)| {
        status == "active"
            && hash.as_deref() == Some(expected_hash)
            && changed_at == expected_changed_at
    });
    if !unchanged {
        tx.rollback().await?;
        return Err(AppError::Unauthorized);
    }
    let row = insert_in(&mut tx, new, now).await?;
    tx.commit().await?;
    Ok(row)
}

/// A session that is neither revoked nor past its idle or absolute expiry.
pub async fn find_active(
    db: &Db,
    token_hash: &[u8; 32],
    now: i64,
) -> Result<Option<SessionRow>, AppError> {
    Ok(sqlx::query_as::<_, SessionRow>(select_sessions!(
        "WHERE token_hash = ? AND revoked_at IS NULL AND idle_expires_at > ? \
         AND absolute_expires_at > ?"
    ))
    .bind(&token_hash[..])
    .bind(now)
    .bind(now)
    .fetch_optional(&db.read)
    .await?)
}

/// Slides the idle expiry (never past the absolute expiry). Writes at most
/// once per [`TOUCH_INTERVAL_SECS`]; returns whether a row changed.
pub async fn touch(db: &Db, id: &SessionId, now: i64, idle_secs: i64) -> Result<bool, AppError> {
    let mut tx = db.begin_immediate().await?;
    let result = sqlx::query(
        "UPDATE sessions SET last_seen_at = ?, idle_expires_at = min(?, absolute_expires_at) \
         WHERE id = ? AND revoked_at IS NULL AND last_seen_at <= ? AND idle_expires_at > ? \
         AND absolute_expires_at > ?",
    )
    .bind(now)
    .bind(now.saturating_add(idle_secs))
    .bind(id.as_str())
    .bind(now - TOUCH_INTERVAL_SECS)
    .bind(now)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(result.rows_affected() > 0)
}

pub async fn revoke_by_hash(db: &Db, token_hash: &[u8; 32], now: i64) -> Result<bool, AppError> {
    let mut tx = db.begin_immediate().await?;
    let result = sqlx::query(
        "UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
    )
    .bind(now)
    .bind(&token_hash[..])
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(result.rows_affected() > 0)
}

pub async fn revoke_all_for_user_in(
    conn: &mut SqliteConnection,
    user_id: &UserId,
    now: i64,
) -> Result<u64, AppError> {
    let result =
        sqlx::query("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
            .bind(now)
            .bind(user_id.as_str())
            .execute(&mut *conn)
            .await?;
    Ok(result.rows_affected())
}

/// Revokes every live session of a user (role, status or password change).
pub async fn revoke_all_for_user(db: &Db, user_id: &UserId, now: i64) -> Result<u64, AppError> {
    let mut tx = db.begin_immediate().await?;
    let revoked = revoke_all_for_user_in(&mut tx, user_id, now).await?;
    tx.commit().await?;
    Ok(revoked)
}

pub async fn revoke_others_in(
    conn: &mut SqliteConnection,
    user_id: &UserId,
    keep_hash: &[u8; 32],
    now: i64,
) -> Result<u64, AppError> {
    let result = sqlx::query(
        "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL \
         AND token_hash <> ?",
    )
    .bind(now)
    .bind(user_id.as_str())
    .bind(&keep_hash[..])
    .execute(&mut *conn)
    .await?;
    Ok(result.rows_affected())
}

/// Revokes every session of a user except the one with `keep_hash`.
pub async fn revoke_others(
    db: &Db,
    user_id: &UserId,
    keep_hash: &[u8; 32],
    now: i64,
) -> Result<u64, AppError> {
    let mut tx = db.begin_immediate().await?;
    let revoked = revoke_others_in(&mut tx, user_id, keep_hash, now).await?;
    tx.commit().await?;
    Ok(revoked)
}

/// Deletes revoked and expired sessions. Returns the number removed.
pub async fn purge_expired(db: &Db, now: i64) -> Result<u64, AppError> {
    let mut tx = db.begin_immediate().await?;
    let result = sqlx::query(
        "DELETE FROM sessions WHERE revoked_at IS NOT NULL OR idle_expires_at <= ? \
         OR absolute_expires_at <= ?",
    )
    .bind(now)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(result.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::principal::UserRole;
    use crate::db::users;

    async fn setup() -> (Db, UserId) {
        let db = Db::in_memory_for_tests().await.expect("db");
        let user = users::insert(&db, &users::tests::new_user("erin", UserRole::User), 0)
            .await
            .expect("user");
        (db, user.id)
    }

    fn new_session<'a>(user_id: &'a UserId, hash: &'a [u8; 32]) -> NewSession<'a> {
        NewSession {
            user_id,
            token_hash: hash,
            csrf_token: "csrf",
            auth_method: AuthMethod::Local,
            ip: Some("127.0.0.1".into()),
            user_agent: Some("test-agent"),
            idle_secs: 100,
            absolute_secs: 250,
        }
    }

    #[tokio::test]
    async fn idle_expiry_slides_but_never_past_absolute() {
        let (db, user) = setup().await;
        let hash = [1u8; 32];
        let session = create(&db, &new_session(&user, &hash), 1000)
            .await
            .expect("create");
        assert_eq!(
            (session.idle_expires_at, session.absolute_expires_at),
            (1100, 1250)
        );
        assert_eq!(session.auth_method(), AuthMethod::Local);
        assert!(find_active(&db, &hash, 1099).await.expect("find").is_some());
        assert!(find_active(&db, &hash, 1100).await.expect("find").is_none());
        assert!(
            !touch(&db, &session.id, 1030, 100).await.expect("touch"),
            "throttled"
        );
        assert!(touch(&db, &session.id, 1090, 100).await.expect("touch"));
        assert!(find_active(&db, &hash, 1150).await.expect("find").is_some());
        assert!(touch(&db, &session.id, 1150, 100).await.expect("touch"));
        let row = find_active(&db, &hash, 1200)
            .await
            .expect("find")
            .expect("active");
        assert_eq!(row.idle_expires_at, 1250, "capped at the absolute expiry");
        assert!(find_active(&db, &hash, 1250).await.expect("find").is_none());
        assert!(
            !touch(&db, &session.id, 1300, 100).await.expect("touch"),
            "expired sessions are not revived"
        );
    }

    #[tokio::test]
    async fn password_reset_before_insert_blocks_the_session() {
        let (db, user) = setup().await;
        let (old, new) = ([1u8; 32], [2u8; 32]);
        create_session_if_password_matches(
            &db,
            &new_session(&user, &old),
            "$argon2id$fake",
            Some(0),
            1,
        )
        .await
        .expect("unchanged password");
        let reset = users::UserPatch {
            password_hash: Some("$argon2id$reset".into()),
            ..users::UserPatch::default()
        };
        users::update(&db, &user, &reset, 2).await.expect("reset");
        let stale = create_session_if_password_matches(
            &db,
            &new_session(&user, &new),
            "$argon2id$fake",
            Some(0),
            3,
        )
        .await;
        assert!(matches!(stale, Err(AppError::Unauthorized)));
        assert!(find_active(&db, &new, 4).await.expect("find").is_none());
        assert!(find_active(&db, &old, 4).await.expect("find").is_none());
        let moved = create_session_if_password_matches(
            &db,
            &new_session(&user, &new),
            "$argon2id$reset",
            Some(0),
            3,
        )
        .await;
        assert!(
            matches!(moved, Err(AppError::Unauthorized)),
            "the change time must match too"
        );
        create_session_if_password_matches(
            &db,
            &new_session(&user, &new),
            "$argon2id$reset",
            Some(2),
            3,
        )
        .await
        .expect("current password");
        let disable = users::UserPatch {
            status: Some(crate::auth::principal::UserStatus::Disabled),
            ..users::UserPatch::default()
        };
        users::update(&db, &user, &disable, 5)
            .await
            .expect("disable");
        let disabled = create_session_if_password_matches(
            &db,
            &new_session(&user, &new),
            "$argon2id$reset",
            Some(2),
            6,
        )
        .await;
        assert!(matches!(disabled, Err(AppError::Unauthorized)));
    }

    #[tokio::test]
    async fn revocation_and_purge() {
        let (db, user) = setup().await;
        let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        for hash in [&a, &b, &c] {
            create(&db, &new_session(&user, hash), 0)
                .await
                .expect("create");
        }
        assert!(revoke_by_hash(&db, &a, 1).await.expect("revoke"));
        assert!(!revoke_by_hash(&db, &a, 1).await.expect("again"));
        assert!(find_active(&db, &a, 2).await.expect("find").is_none());
        assert_eq!(revoke_others(&db, &user, &b, 3).await.expect("others"), 1);
        assert!(find_active(&db, &b, 4).await.expect("find").is_some());
        assert_eq!(revoke_all_for_user(&db, &user, 5).await.expect("all"), 1);
        assert!(find_active(&db, &b, 6).await.expect("find").is_none());
        assert_eq!(purge_expired(&db, 6).await.expect("purge"), 3);
    }
}
