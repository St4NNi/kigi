//! `users` repository: accounts, lookups, the effective policy and the
//! failed-login lockout counter.

use sqlx::{FromRow, SqliteConnection};

use super::{Db, sessions};
use crate::auth::principal::{PolicySnapshot, UserRole, UserStatus};
use crate::error::AppError;
use crate::ids::{PolicyId, UserId};

/// `SELECT <user columns> FROM users <rest>` as one string literal.
macro_rules! select_users {
    ($rest:literal) => {
        concat!(
            "SELECT id, login, email, display_name, role, status, policy_id, password_hash, ",
            "oidc_issuer, oidc_subject, oidc_groups, failed_logins, locked_until, last_login_at, ",
            "password_changed_at, created_at, updated_at FROM users ",
            $rest
        )
    };
}

const RETURNING_USER: &str = " RETURNING id, login, email, display_name, role, status, policy_id, \
     password_hash, oidc_issuer, oidc_subject, oidc_groups, failed_logins, locked_until, \
     last_login_at, password_changed_at, created_at, updated_at";

#[derive(Clone, FromRow)]
pub struct UserRow {
    pub id: UserId,
    pub login: String,
    pub email: Option<String>,
    pub display_name: String,
    pub role: String,
    pub status: String,
    /// `None` means the default policy.
    pub policy_id: Option<PolicyId>,
    /// Argon2id PHC string; `None` for SSO-only accounts.
    pub password_hash: Option<String>,
    pub oidc_issuer: Option<String>,
    pub oidc_subject: Option<String>,
    pub oidc_groups: String,
    pub failed_logins: i64,
    pub locked_until: Option<i64>,
    pub last_login_at: Option<i64>,
    pub password_changed_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl std::fmt::Debug for UserRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserRow")
            .field("id", &self.id)
            .field("login", &self.login)
            .field("role", &self.role)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl UserRow {
    pub fn role(&self) -> UserRole {
        UserRole::parse(&self.role).unwrap_or(UserRole::User)
    }

    /// Unknown values fail closed as `Disabled`.
    pub fn status(&self) -> UserStatus {
        UserStatus::parse(&self.status).unwrap_or(UserStatus::Disabled)
    }

    pub fn is_active(&self) -> bool {
        self.status() == UserStatus::Active
    }

    pub fn is_active_admin(&self) -> bool {
        self.is_active() && self.role() == UserRole::Admin
    }

    pub fn is_oidc(&self) -> bool {
        self.oidc_issuer.is_some()
    }

    pub fn is_locked(&self, now: i64) -> bool {
        self.locked_until.is_some_and(|until| until > now)
    }

    pub fn groups(&self) -> Vec<String> {
        serde_json::from_str(&self.oidc_groups).unwrap_or_default()
    }
}

/// The `(issuer, subject)` pair that identifies an OIDC account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcLink {
    pub issuer: String,
    pub subject: String,
}

#[derive(Debug, Clone)]
pub struct NewUser {
    pub login: String,
    pub email: Option<String>,
    pub display_name: String,
    pub role: UserRole,
    pub policy_id: Option<PolicyId>,
    pub password_hash: Option<String>,
    pub oidc: Option<OidcLink>,
    pub oidc_groups: Vec<String>,
}

/// Admin changes to an account. `None` leaves a field unchanged.
#[derive(Debug, Clone, Default)]
pub struct UserPatch {
    pub display_name: Option<String>,
    pub email: Option<Option<String>>,
    pub role: Option<UserRole>,
    pub status: Option<UserStatus>,
    pub policy_id: Option<Option<PolicyId>>,
    pub password_hash: Option<String>,
}

/// Profile values refreshed from the identity provider on every login.
#[derive(Debug, Clone)]
pub struct OidcProfile {
    pub email: Option<String>,
    pub display_name: String,
    pub groups: Vec<String>,
    pub role: UserRole,
    pub policy_id: Option<PolicyId>,
}

/// A changed account plus the number of sessions revoked with the change.
#[derive(Debug, Clone)]
pub struct UpdatedUser {
    pub user: UserRow,
    pub sessions_revoked: u64,
}

/// A deleted account and the API key digests that died with it.
#[derive(Debug, Clone)]
pub struct DeletedUser {
    pub user: UserRow,
    pub key_digests: Vec<Vec<u8>>,
}

/// A user with its number of active API keys.
#[derive(Debug, Clone, FromRow)]
pub struct UserWithKeys {
    #[sqlx(flatten)]
    pub user: UserRow,
    pub api_key_count: i64,
}

fn map_unique(err: sqlx::Error) -> AppError {
    match &err {
        sqlx::Error::Database(db) if db.is_unique_violation() => {
            AppError::conflict("a user with this login or identity already exists")
        }
        _ => AppError::from(err),
    }
}

/// Inserts a user inside an open transaction.
pub async fn insert_in(
    conn: &mut SqliteConnection,
    new: &NewUser,
    now: i64,
) -> Result<UserRow, AppError> {
    let groups = serde_json::to_string(&new.oidc_groups)?;
    let changed_at = new.password_hash.as_ref().map(|_| now);
    let sql = concat!(
        "INSERT INTO users (id, login, email, display_name, role, status, policy_id, ",
        "password_hash, oidc_issuer, oidc_subject, oidc_groups, failed_logins, ",
        "password_changed_at, created_at, updated_at) ",
        "VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, 0, ?, ?, ?) ",
        "RETURNING id, login, email, display_name, role, status, policy_id, password_hash, ",
        "oidc_issuer, oidc_subject, oidc_groups, failed_logins, locked_until, last_login_at, ",
        "password_changed_at, created_at, updated_at"
    );
    sqlx::query_as::<_, UserRow>(sql)
        .bind(UserId::new_v7().as_str())
        .bind(&new.login)
        .bind(&new.email)
        .bind(&new.display_name)
        .bind(new.role.as_str())
        .bind(new.policy_id.as_ref().map(PolicyId::as_str))
        .bind(&new.password_hash)
        .bind(new.oidc.as_ref().map(|link| link.issuer.as_str()))
        .bind(new.oidc.as_ref().map(|link| link.subject.as_str()))
        .bind(groups)
        .bind(changed_at)
        .bind(now)
        .bind(now)
        .fetch_one(&mut *conn)
        .await
        .map_err(map_unique)
}

pub async fn insert(db: &Db, new: &NewUser, now: i64) -> Result<UserRow, AppError> {
    let mut tx = db.begin_immediate().await?;
    let user = insert_in(&mut tx, new, now).await?;
    tx.commit().await?;
    Ok(user)
}

async fn get_in(conn: &mut SqliteConnection, id: &UserId) -> Result<Option<UserRow>, AppError> {
    Ok(sqlx::query_as::<_, UserRow>(select_users!("WHERE id = ?"))
        .bind(id.as_str())
        .fetch_optional(&mut *conn)
        .await?)
}

pub async fn get(db: &Db, id: &UserId) -> Result<Option<UserRow>, AppError> {
    let mut conn = db.read.acquire().await?;
    get_in(&mut conn, id).await
}

/// Case-insensitive login lookup.
pub async fn by_login(db: &Db, login: &str) -> Result<Option<UserRow>, AppError> {
    Ok(
        sqlx::query_as::<_, UserRow>(select_users!("WHERE login = ?"))
            .bind(login)
            .fetch_optional(&db.read)
            .await?,
    )
}

/// The only way OIDC identities are matched: never by email.
pub async fn by_oidc(db: &Db, issuer: &str, subject: &str) -> Result<Option<UserRow>, AppError> {
    Ok(
        sqlx::query_as::<_, UserRow>(select_users!("WHERE oidc_issuer = ? AND oidc_subject = ?"))
            .bind(issuer)
            .bind(subject)
            .fetch_optional(&db.read)
            .await?,
    )
}

pub async fn count(db: &Db) -> Result<i64, AppError> {
    let row: (i64,) = sqlx::query_as("SELECT count(*) FROM users")
        .fetch_one(&db.read)
        .await?;
    Ok(row.0)
}

pub async fn count_in(conn: &mut SqliteConnection) -> Result<i64, AppError> {
    let row: (i64,) = sqlx::query_as("SELECT count(*) FROM users")
        .fetch_one(&mut *conn)
        .await?;
    Ok(row.0)
}

const WITH_KEYS: &str = "SELECT u.id, u.login, u.email, u.display_name, u.role, u.status, \
     u.policy_id, u.password_hash, u.oidc_issuer, u.oidc_subject, u.oidc_groups, \
     u.failed_logins, u.locked_until, u.last_login_at, u.password_changed_at, u.created_at, \
     u.updated_at, (SELECT count(*) FROM api_keys k WHERE k.user_id = u.id \
     AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > ?)) AS api_key_count \
     FROM users u";

/// Every user with active API key counts, ordered by login.
pub async fn list_with_keys(db: &Db, now: i64) -> Result<Vec<UserWithKeys>, AppError> {
    let sql = format!("{WITH_KEYS} ORDER BY u.login");
    Ok(sqlx::query_as::<_, UserWithKeys>(sqlx::AssertSqlSafe(sql))
        .bind(now)
        .fetch_all(&db.read)
        .await?)
}

pub async fn get_with_keys(
    db: &Db,
    id: &UserId,
    now: i64,
) -> Result<Option<UserWithKeys>, AppError> {
    let sql = format!("{WITH_KEYS} WHERE u.id = ?");
    Ok(sqlx::query_as::<_, UserWithKeys>(sqlx::AssertSqlSafe(sql))
        .bind(now)
        .bind(id.as_str())
        .fetch_optional(&db.read)
        .await?)
}

async fn other_active_admins(conn: &mut SqliteConnection, id: &UserId) -> Result<i64, AppError> {
    let row: (i64,) = sqlx::query_as(
        "SELECT count(*) FROM users WHERE role = 'admin' AND status = 'active' AND id <> ?",
    )
    .bind(id.as_str())
    .fetch_one(&mut *conn)
    .await?;
    Ok(row.0)
}

fn last_admin_error() -> AppError {
    AppError::conflict("at least one active administrator must remain")
}

/// Applies an admin patch atomically. Refuses to remove the last active
/// admin and revokes every session when role, status or password change.
/// A new password also clears the lockout.
pub async fn update(
    db: &Db,
    id: &UserId,
    patch: &UserPatch,
    now: i64,
) -> Result<UpdatedUser, AppError> {
    let mut tx = db.begin_immediate().await?;
    let current = get_in(&mut tx, id)
        .await?
        .ok_or_else(|| AppError::not_found("user"))?;
    let role = patch.role.unwrap_or(current.role());
    let status = patch.status.unwrap_or(current.status());
    let stays_admin = role == UserRole::Admin && status == UserStatus::Active;
    if current.is_active_admin() && !stays_admin && other_active_admins(&mut tx, id).await? == 0 {
        return Err(last_admin_error());
    }
    let email = patch.email.clone().unwrap_or(current.email.clone());
    let display_name = patch
        .display_name
        .clone()
        .unwrap_or(current.display_name.clone());
    let policy_id = patch.policy_id.clone().unwrap_or(current.policy_id.clone());
    let password_hash = patch
        .password_hash
        .clone()
        .or(current.password_hash.clone());
    let password_changed_at = match patch.password_hash {
        Some(_) => Some(now),
        None => current.password_changed_at,
    };
    let sql = format!(
        "UPDATE users SET display_name = ?, email = ?, role = ?, status = ?, policy_id = ?, \
         password_hash = ?, password_changed_at = ?, \
         failed_logins = CASE WHEN ? THEN 0 ELSE failed_logins END, \
         locked_until = CASE WHEN ? THEN NULL ELSE locked_until END, \
         updated_at = ? WHERE id = ?{RETURNING_USER}"
    );
    let user = sqlx::query_as::<_, UserRow>(sqlx::AssertSqlSafe(sql))
        .bind(display_name)
        .bind(email)
        .bind(role.as_str())
        .bind(status.as_str())
        .bind(policy_id.as_ref().map(PolicyId::as_str))
        .bind(password_hash)
        .bind(password_changed_at)
        .bind(patch.password_hash.is_some())
        .bind(patch.password_hash.is_some())
        .bind(now)
        .bind(id.as_str())
        .fetch_one(&mut *tx)
        .await?;
    let security_change =
        role != current.role() || status != current.status() || patch.password_hash.is_some();
    let sessions_revoked = if security_change {
        sessions::revoke_all_for_user_in(&mut tx, id, now).await?
    } else {
        0
    };
    tx.commit().await?;
    Ok(UpdatedUser {
        user,
        sessions_revoked,
    })
}

/// Deletes a user unless it is the last active admin.
pub async fn delete(db: &Db, id: &UserId) -> Result<DeletedUser, AppError> {
    let mut tx = db.begin_immediate().await?;
    let user = get_in(&mut tx, id)
        .await?
        .ok_or_else(|| AppError::not_found("user"))?;
    if user.is_active_admin() && other_active_admins(&mut tx, id).await? == 0 {
        return Err(last_admin_error());
    }
    let digests: Vec<(Vec<u8>,)> = sqlx::query_as("SELECT digest FROM api_keys WHERE user_id = ?")
        .bind(id.as_str())
        .fetch_all(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM users WHERE id = ?")
        .bind(id.as_str())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(DeletedUser {
        user,
        key_digests: digests.into_iter().map(|(d,)| d).collect(),
    })
}

/// Refreshes an OIDC account. Revokes its sessions when the role changes.
/// Refuses to demote the last active admin.
pub async fn sync_oidc(
    db: &Db,
    id: &UserId,
    profile: &OidcProfile,
    now: i64,
) -> Result<UpdatedUser, AppError> {
    let mut tx = db.begin_immediate().await?;
    let current = get_in(&mut tx, id)
        .await?
        .ok_or_else(|| AppError::not_found("user"))?;
    if current.is_active_admin()
        && profile.role != UserRole::Admin
        && other_active_admins(&mut tx, id).await? == 0
    {
        return Err(AppError::forbidden(
            "cannot demote the last active administrator; use CLI recovery",
        ));
    }
    let sql = format!(
        "UPDATE users SET email = ?, display_name = ?, oidc_groups = ?, role = ?, policy_id = ?, \
         updated_at = ? WHERE id = ?{RETURNING_USER}"
    );
    let user = sqlx::query_as::<_, UserRow>(sqlx::AssertSqlSafe(sql))
        .bind(&profile.email)
        .bind(&profile.display_name)
        .bind(serde_json::to_string(&profile.groups)?)
        .bind(profile.role.as_str())
        .bind(profile.policy_id.as_ref().map(PolicyId::as_str))
        .bind(now)
        .bind(id.as_str())
        .fetch_one(&mut *tx)
        .await?;
    let sessions_revoked = if profile.role != current.role() {
        sessions::revoke_all_for_user_in(&mut tx, id, now).await?
    } else {
        0
    };
    tx.commit().await?;
    Ok(UpdatedUser {
        user,
        sessions_revoked,
    })
}

/// Counts a failed login and locks the account for `lockout_secs` once
/// `max_failures` consecutive failures are reached. Returns `locked_until`.
pub async fn record_failed_login(
    db: &Db,
    id: &UserId,
    now: i64,
    max_failures: i64,
    lockout_secs: i64,
) -> Result<Option<i64>, AppError> {
    let mut tx = db.begin_immediate().await?;
    let row: Option<(Option<i64>,)> = sqlx::query_as(
        "UPDATE users SET failed_logins = failed_logins + 1, \
         locked_until = CASE WHEN failed_logins + 1 >= ? THEN ? ELSE locked_until END, \
         updated_at = ? WHERE id = ? RETURNING locked_until",
    )
    .bind(max_failures)
    .bind(now.saturating_add(lockout_secs))
    .bind(now)
    .bind(id.as_str())
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(row.and_then(|(until,)| until))
}

/// Clears the failure counter and records the login time.
pub async fn record_login(db: &Db, id: &UserId, now: i64) -> Result<(), AppError> {
    let mut tx = db.begin_immediate().await?;
    sqlx::query(
        "UPDATE users SET failed_logins = 0, locked_until = NULL, last_login_at = ?, \
         updated_at = ? WHERE id = ?",
    )
    .bind(now)
    .bind(now)
    .bind(id.as_str())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Transparent rehash with new Argon2 parameters. Writes only while the
/// stored hash is still `verified`, so it never undoes a password change.
pub async fn rehash_password(
    db: &Db,
    id: &UserId,
    verified: &str,
    fresh: &str,
    now: i64,
) -> Result<bool, AppError> {
    let mut tx = db.begin_immediate().await?;
    let result = sqlx::query(
        "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ? AND password_hash = ?",
    )
    .bind(fresh)
    .bind(now)
    .bind(id.as_str())
    .bind(verified)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(result.rows_affected() > 0)
}

/// Self-service password change. Stores `fresh` only while the hash is still
/// `verified` and revokes every other session in the same transaction.
/// Returns the number of revoked sessions.
pub async fn change_password(
    db: &Db,
    id: &UserId,
    verified: &str,
    fresh: &str,
    keep_session: &[u8; 32],
    now: i64,
) -> Result<u64, AppError> {
    let mut tx = db.begin_immediate().await?;
    let result = sqlx::query(
        "UPDATE users SET password_hash = ?, password_changed_at = ?, updated_at = ? \
         WHERE id = ? AND password_hash = ?",
    )
    .bind(fresh)
    .bind(now)
    .bind(now)
    .bind(id.as_str())
    .bind(verified)
    .execute(&mut *tx)
    .await?;
    if result.rows_affected() == 0 {
        tx.rollback().await?;
        return Err(AppError::conflict(
            "the password changed during this request, try again",
        ));
    }
    let revoked = sessions::revoke_others_in(&mut tx, id, keep_session, now).await?;
    tx.commit().await?;
    Ok(revoked)
}

pub async fn policy_exists(db: &Db, id: &PolicyId) -> Result<bool, AppError> {
    let row: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM policies WHERE id = ?")
        .bind(id.as_str())
        .fetch_optional(&db.read)
        .await?;
    Ok(row.is_some())
}

#[derive(FromRow)]
struct PolicyRow {
    id: PolicyId,
    name: String,
    model_patterns: String,
    max_api_keys: i64,
    api_key_max_ttl_secs: Option<i64>,
    rpm_limit: Option<i64>,
    tpm_limit: Option<i64>,
    max_concurrency: Option<i64>,
    max_output_tokens: Option<i64>,
    daily_budget_nusd: Option<i64>,
    monthly_budget_nusd: Option<i64>,
    mcp_enabled: i64,
}

fn to_u32(value: i64) -> u32 {
    u32::try_from(value.max(0)).unwrap_or(u32::MAX)
}

impl From<PolicyRow> for PolicySnapshot {
    fn from(row: PolicyRow) -> Self {
        Self {
            id: row.id,
            name: row.name,
            model_patterns: serde_json::from_str(&row.model_patterns).unwrap_or_default(),
            max_api_keys: to_u32(row.max_api_keys),
            api_key_max_ttl_secs: row.api_key_max_ttl_secs,
            rpm_limit: row.rpm_limit.map(to_u32),
            tpm_limit: row.tpm_limit.map(to_u32),
            max_concurrency: row.max_concurrency.map(to_u32),
            max_output_tokens: row.max_output_tokens.map(to_u32),
            daily_budget_nusd: row.daily_budget_nusd,
            monthly_budget_nusd: row.monthly_budget_nusd,
            mcp_enabled: row.mcp_enabled != 0,
        }
    }
}

/// The user's policy, or the default policy when `policy_id` is `None` or
/// no longer exists.
pub async fn load_policy(
    db: &Db,
    policy_id: Option<&PolicyId>,
) -> Result<PolicySnapshot, AppError> {
    let wanted = policy_id.map(PolicyId::as_str).unwrap_or("");
    let row = sqlx::query_as::<_, PolicyRow>(
        "SELECT id, name, model_patterns, max_api_keys, api_key_max_ttl_secs, rpm_limit, \
         tpm_limit, max_concurrency, max_output_tokens, daily_budget_nusd, \
         monthly_budget_nusd, mcp_enabled FROM policies WHERE id = ? OR is_default = 1 \
         ORDER BY (id = ?) DESC LIMIT 1",
    )
    .bind(wanted)
    .bind(wanted)
    .fetch_optional(&db.read)
    .await?
    .ok_or_else(|| AppError::internal("no default policy"))?;
    Ok(row.into())
}

/// ID of the policy with `is_default = 1`.
pub async fn default_policy_id(db: &Db) -> Result<PolicyId, AppError> {
    Ok(load_policy(db, None).await?.id)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::ids::DEFAULT_POLICY_ID;

    pub(crate) fn new_user(login: &str, role: UserRole) -> NewUser {
        NewUser {
            login: login.to_owned(),
            email: Some(format!("{login}@example.org")),
            display_name: login.to_owned(),
            role,
            policy_id: None,
            password_hash: Some("$argon2id$fake".to_owned()),
            oidc: None,
            oidc_groups: Vec::new(),
        }
    }

    #[tokio::test]
    async fn insert_and_lookups() {
        let db = Db::in_memory_for_tests().await.expect("db");
        assert_eq!(count(&db).await.expect("count"), 0);
        let user = insert(&db, &new_user("Alice", UserRole::User), 10)
            .await
            .expect("insert");
        assert_eq!(user.password_changed_at, Some(10));
        assert!(user.is_active() && !user.is_oidc());
        let found = by_login(&db, "alice").await.expect("login").expect("found");
        assert_eq!(found.id, user.id);
        assert!(get(&db, &user.id).await.expect("get").is_some());
        let duplicate = insert(&db, &new_user("ALICE", UserRole::User), 11).await;
        assert!(matches!(duplicate, Err(AppError::Conflict(_))));
        assert_eq!(count(&db).await.expect("count"), 1);
    }

    #[tokio::test]
    async fn oidc_lookup_uses_issuer_and_subject_only() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let mut new = new_user("bob", UserRole::User);
        new.password_hash = None;
        new.oidc = Some(OidcLink {
            issuer: "https://idp".into(),
            subject: "sub-1".into(),
        });
        let user = insert(&db, &new, 1).await.expect("insert");
        assert!(user.is_oidc());
        let found = by_oidc(&db, "https://idp", "sub-1").await.expect("lookup");
        assert_eq!(found.map(|u| u.id), Some(user.id));
        assert!(
            by_oidc(&db, "https://other", "sub-1")
                .await
                .expect("lookup")
                .is_none()
        );
    }

    #[tokio::test]
    async fn policy_falls_back_to_default() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let policy = load_policy(&db, None).await.expect("policy");
        assert_eq!(policy.id.as_str(), DEFAULT_POLICY_ID);
        assert_eq!(policy.model_patterns, vec!["*".to_owned()]);
        assert_eq!(policy.rpm_limit, Some(120));
        sqlx::query(
            "INSERT INTO policies (id, name, max_api_keys, mcp_enabled, created_at, updated_at) \
             VALUES ('p-small', 'small', 1, 0, 0, 0)",
        )
        .execute(&db.write)
        .await
        .expect("policy");
        let small = load_policy(&db, Some(&PolicyId::from("p-small")))
            .await
            .expect("small");
        assert_eq!(small.max_api_keys, 1);
        assert!(!small.mcp_enabled);
        let missing = load_policy(&db, Some(&PolicyId::from("gone")))
            .await
            .expect("fallback");
        assert_eq!(missing.id.as_str(), DEFAULT_POLICY_ID);
        assert!(
            policy_exists(&db, &PolicyId::from("p-small"))
                .await
                .expect("exists")
        );
        assert!(
            !policy_exists(&db, &PolicyId::from("gone"))
                .await
                .expect("exists")
        );
    }

    #[tokio::test]
    async fn failed_logins_lock_and_success_resets() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let user = insert(&db, &new_user("carol", UserRole::User), 0)
            .await
            .expect("insert");
        for _ in 0..2 {
            let until = record_failed_login(&db, &user.id, 100, 3, 60)
                .await
                .expect("fail");
            assert_eq!(until, None);
        }
        let until = record_failed_login(&db, &user.id, 100, 3, 60)
            .await
            .expect("fail");
        assert_eq!(until, Some(160));
        let locked = get(&db, &user.id).await.expect("get").expect("user");
        assert!(locked.is_locked(100) && !locked.is_locked(160));
        record_login(&db, &user.id, 200).await.expect("login");
        let reset = get(&db, &user.id).await.expect("get").expect("user");
        assert_eq!(
            (reset.failed_logins, reset.locked_until, reset.last_login_at),
            (0, None, Some(200))
        );
    }

    #[tokio::test]
    async fn last_active_admin_is_protected() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let admin = insert(&db, &new_user("root", UserRole::Admin), 0)
            .await
            .expect("admin");
        let demote = UserPatch {
            role: Some(UserRole::User),
            ..UserPatch::default()
        };
        assert!(matches!(
            update(&db, &admin.id, &demote, 1).await,
            Err(AppError::Conflict(_))
        ));
        let disable = UserPatch {
            status: Some(UserStatus::Disabled),
            ..UserPatch::default()
        };
        assert!(matches!(
            update(&db, &admin.id, &disable, 1).await,
            Err(AppError::Conflict(_))
        ));
        assert!(matches!(
            delete(&db, &admin.id).await,
            Err(AppError::Conflict(_))
        ));
        insert(&db, &new_user("second", UserRole::Admin), 0)
            .await
            .expect("second admin");
        let changed = update(&db, &admin.id, &disable, 2).await.expect("disable");
        assert_eq!(changed.user.status(), UserStatus::Disabled);
        delete(&db, &admin.id).await.expect("delete");
        assert!(get(&db, &admin.id).await.expect("get").is_none());
    }

    #[tokio::test]
    async fn patch_keeps_unset_fields_and_tracks_password_changes() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let user = insert(&db, &new_user("dave", UserRole::User), 0)
            .await
            .expect("insert");
        let patch = UserPatch {
            display_name: Some("Dave D".into()),
            email: Some(None),
            ..UserPatch::default()
        };
        let updated = update(&db, &user.id, &patch, 5).await.expect("update");
        assert_eq!(updated.user.display_name, "Dave D");
        assert_eq!(updated.user.email, None);
        assert_eq!(updated.user.password_changed_at, Some(0));
        let rehashed = rehash_password(&db, &user.id, "$argon2id$fake", "$argon2id$rehash", 9)
            .await
            .expect("rehash");
        assert!(rehashed);
        let row = get(&db, &user.id).await.expect("get").expect("user");
        assert_eq!(row.password_changed_at, Some(0));
        change_password(
            &db,
            &user.id,
            "$argon2id$rehash",
            "$argon2id$new",
            &[0; 32],
            9,
        )
        .await
        .expect("change");
        let row = get(&db, &user.id).await.expect("get").expect("user");
        assert_eq!(row.password_changed_at, Some(9));
        assert_eq!(row.password_hash.as_deref(), Some("$argon2id$new"));

        record_failed_login(&db, &user.id, 10, 1, 60)
            .await
            .expect("lock");
        let reset = UserPatch {
            password_hash: Some("$argon2id$reset".into()),
            ..UserPatch::default()
        };
        let unlocked = update(&db, &user.id, &reset, 11).await.expect("reset");
        assert_eq!(
            (unlocked.user.failed_logins, unlocked.user.locked_until),
            (0, None),
            "a new password clears the lockout"
        );
    }

    #[tokio::test]
    async fn rehash_never_overwrites_a_concurrent_change() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let user = insert(&db, &new_user("fay", UserRole::User), 0)
            .await
            .expect("insert");
        let reset = UserPatch {
            password_hash: Some("$argon2id$reset".into()),
            ..UserPatch::default()
        };
        update(&db, &user.id, &reset, 5).await.expect("reset");
        let rehashed = rehash_password(&db, &user.id, "$argon2id$fake", "$argon2id$stale", 6)
            .await
            .expect("rehash");
        assert!(!rehashed);
        let row = get(&db, &user.id).await.expect("get").expect("user");
        assert_eq!(row.password_hash.as_deref(), Some("$argon2id$reset"));
        assert_eq!(row.password_changed_at, Some(5));
    }

    #[tokio::test]
    async fn password_change_revokes_other_sessions_atomically() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let user = insert(&db, &new_user("gus", UserRole::User), 0)
            .await
            .expect("insert");
        let (current, other) = ([1u8; 32], [2u8; 32]);
        for hash in [&current, &other] {
            let new = sessions::NewSession {
                user_id: &user.id,
                token_hash: hash,
                csrf_token: "csrf",
                auth_method: crate::auth::session::AuthMethod::Local,
                ip: None,
                user_agent: None,
                idle_secs: 100,
                absolute_secs: 100,
            };
            sessions::create(&db, &new, 0).await.expect("session");
        }
        let stale = change_password(
            &db,
            &user.id,
            "$argon2id$moved",
            "$argon2id$new",
            &current,
            1,
        )
        .await;
        assert!(matches!(stale, Err(AppError::Conflict(_))));
        let row = get(&db, &user.id).await.expect("get").expect("user");
        assert_eq!(row.password_hash.as_deref(), Some("$argon2id$fake"));
        assert!(
            sessions::find_active(&db, &other, 2)
                .await
                .expect("find")
                .is_some(),
            "a refused change revokes nothing"
        );
        let revoked = change_password(
            &db,
            &user.id,
            "$argon2id$fake",
            "$argon2id$new",
            &current,
            1,
        )
        .await
        .expect("change");
        assert_eq!(revoked, 1);
        let row = get(&db, &user.id).await.expect("get").expect("user");
        assert_eq!(row.password_hash.as_deref(), Some("$argon2id$new"));
        assert_eq!(row.password_changed_at, Some(1));
        let kept = sessions::find_active(&db, &current, 2).await.expect("find");
        let gone = sessions::find_active(&db, &other, 2).await.expect("find");
        assert!(kept.is_some() && gone.is_none());
    }

    #[tokio::test]
    async fn oidc_sync_keeps_the_last_admin() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let mut new = new_user("sso-admin", UserRole::Admin);
        new.password_hash = None;
        new.oidc = Some(OidcLink {
            issuer: "https://idp".into(),
            subject: "sub-1".into(),
        });
        let admin = insert(&db, &new, 0).await.expect("admin");
        let profile = OidcProfile {
            email: None,
            display_name: "Sso Admin".into(),
            groups: Vec::new(),
            role: UserRole::User,
            policy_id: None,
        };
        let refused = sync_oidc(&db, &admin.id, &profile, 1).await;
        assert!(matches!(refused, Err(AppError::Forbidden(_))));
        let row = get(&db, &admin.id).await.expect("get").expect("user");
        assert!(row.is_active_admin(), "the refused sync changes nothing");
        insert(&db, &new_user("root", UserRole::Admin), 0)
            .await
            .expect("second admin");
        let demoted = sync_oidc(&db, &admin.id, &profile, 2)
            .await
            .expect("demote");
        assert_eq!(demoted.user.role(), UserRole::User);
    }
}
