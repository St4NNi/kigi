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

