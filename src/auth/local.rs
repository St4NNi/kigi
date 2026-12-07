//! Local (password) login: login mode, password rules, Argon2id with dummy
//! verification for unknown users, lockout and transparent rehashing.

use std::net::IpAddr;

use secrecy::{ExposeSecret, SecretString};
use serde_json::json;

use super::principal::UserRole;
use crate::config::{AuthConfig, LocalLoginMode};
use crate::crypto::password::MAX_PASSWORD_BYTES;
use crate::db::users::{self, UserRow};
use crate::error::AppError;
use crate::ids::UserId;
use crate::state::{AppState, AuditActor, AuditEvent, AuditOutcome};

/// Consecutive failures before the account locks.
pub const MAX_FAILED_LOGINS: i64 = 5;
/// How long a locked account stays locked.
pub const LOCKOUT_SECS: i64 = 15 * 60;
pub const MAX_LOGIN_CHARS: usize = 64;
pub const MAX_NAME_CHARS: usize = 128;
pub const MAX_EMAIL_CHARS: usize = 254;

/// Checks the configured minimum length and the hashing input limit.
pub fn validate_password(config: &AuthConfig, password: &SecretString) -> Result<(), AppError> {
    let text = password.expose_secret();
    let min = config.password_min_length;
    if text.chars().count() < min {
        return Err(AppError::bad_request(format!(
            "the password must have at least {min} characters"
        )));
    }
    if text.len() > MAX_PASSWORD_BYTES {
        return Err(AppError::bad_request("the password is too long"));
    }
    Ok(())
}

/// Trims and checks a login: 1 to 64 of `A-Z a-z 0-9 . _ - @`.
pub fn validate_login(login: &str) -> Result<String, AppError> {
    let login = login.trim();
    let valid_chars = login
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'));
    if login.is_empty() || login.chars().count() > MAX_LOGIN_CHARS || !valid_chars {
        return Err(AppError::bad_request(
            "the login must have 1 to 64 letters, digits or . _ - @",
        ));
    }
    Ok(login.to_owned())
}

/// Trims a display name; empty falls back to `fallback`.
pub fn validate_display_name(name: &str, fallback: &str) -> Result<String, AppError> {
    let name = name.trim();
    if name.chars().count() > MAX_NAME_CHARS || name.chars().any(char::is_control) {
        return Err(AppError::bad_request("invalid display name"));
    }
    Ok(if name.is_empty() { fallback } else { name }.to_owned())
}

/// Trims an optional email; empty means none.
pub fn validate_email(email: Option<&str>) -> Result<Option<String>, AppError> {
    let Some(email) = email.map(str::trim).filter(|e| !e.is_empty()) else {
        return Ok(None);
    };
    let plausible = email.len() <= MAX_EMAIL_CHARS
        && email
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && !domain.is_empty())
        && !email.chars().any(|c| c.is_whitespace() || c.is_control());
    if !plausible {
        return Err(AppError::bad_request("invalid email address"));
    }
    Ok(Some(email.to_owned()))
}

async fn audit_login(state: &AppState, user: Option<&UserRow>, ip: Option<IpAddr>, reason: &str) {
    let actor = user.map_or_else(AuditActor::anonymous, |u| AuditActor::user(u.id.clone()));
    let outcome = if reason == "ok" {
        AuditOutcome::Success
    } else {
        AuditOutcome::Failure
    };
    let mut event = AuditEvent::new(actor, "auth.login", outcome).details(json!({
        "method": "local",
        "reason": reason,
    }));
    if let Some(user) = user {
        event = event.target("user", user.id.as_str());
    }
    if let Some(ip) = ip {
        event = event.ip(ip.to_string());
    }
    if let Err(err) = state.audit.record(event).await {
        tracing::error!(error = ?err, "could not record a login audit event");
    }
}

/// A verified local login with the password state it was verified against.
/// The session is created only while the account still has this state.
pub struct VerifiedLogin {
    pub user: UserRow,
    pub password_hash: String,
    pub password_changed_at: Option<i64>,
}

/// Verifies a local login. Unknown accounts, wrong passwords, locked and
/// disabled accounts all fail with the same `Unauthorized` error.
pub async fn login(
    state: &AppState,
    login: &str,
    password: &SecretString,
    ip: Option<IpAddr>,
) -> Result<VerifiedLogin, AppError> {
    if let Some(ip) = ip {
        state.quota.check_ip(ip).await?;
    }
    let mode = state.config.auth.local_login;
    if mode == LocalLoginMode::Disabled {
        return Err(AppError::forbidden("local login is disabled"));
    }
    let now = state.clock.now_unix();
    let user = users::by_login(&state.db, login.trim()).await?;
    let Some((user, hash)) = user.and_then(|u| u.password_hash.clone().map(|h| (u, h))) else {
        state.passwords.verify_dummy(password).await?;
        audit_login(state, None, ip, "unknown_login").await;
        return Err(AppError::Unauthorized);
    };
    if user.is_locked(now) {
        state.passwords.verify_dummy(password).await?;
        audit_login(state, Some(&user), ip, "locked").await;
        return Err(AppError::Unauthorized);
    }
    if !state.passwords.verify(password, &hash).await? {
        users::record_failed_login(&state.db, &user.id, now, MAX_FAILED_LOGINS, LOCKOUT_SECS)
            .await?;
        audit_login(state, Some(&user), ip, "bad_password").await;
        return Err(AppError::Unauthorized);
    }
    if !user.is_active() {
        audit_login(state, Some(&user), ip, "disabled").await;
        return Err(AppError::Unauthorized);
    }
    if mode == LocalLoginMode::AdminOnly && user.role() != UserRole::Admin {
        audit_login(state, Some(&user), ip, "admin_only").await;
        return Err(AppError::forbidden(
            "local login is limited to administrators",
        ));
    }
    users::record_login(&state.db, &user.id, now).await?;
    let mut verified = hash;
    if state.passwords.needs_rehash(&verified) {
        let fresh = state.passwords.hash(password).await?;
        if !users::rehash_password(&state.db, &user.id, &verified, &fresh, now).await? {
            audit_login(state, Some(&user), ip, "password_changed").await;
            return Err(AppError::Unauthorized);
        }
        verified = fresh;
    }
    audit_login(state, Some(&user), ip, "ok").await;
    Ok(VerifiedLogin {
        password_changed_at: user.password_changed_at,
        password_hash: verified,
        user,
    })
}

/// Self-service password change. A wrong current password counts towards
/// the lockout. Every session except `keep_session` is revoked in the same
/// transaction; returns how many were revoked.
pub async fn change_password(
    state: &AppState,
    user_id: &UserId,
    current: &SecretString,
    new: &SecretString,
    keep_session: &[u8; 32],
) -> Result<u64, AppError> {
    validate_password(&state.config.auth, new)?;
    let now = state.clock.now_unix();
    let user = users::get(&state.db, user_id)
        .await?
        .ok_or(AppError::Unauthorized)?;
    let Some(hash) = user.password_hash.as_deref() else {
        return Err(AppError::bad_request(
            "this account signs in through single sign-on and has no password",
        ));
    };
    if user.is_locked(now) {
        state.passwords.verify_dummy(current).await?;
        return Err(AppError::forbidden(
            "too many failed attempts, try again later",
        ));
    }
    if !state.passwords.verify(current, hash).await? {
        users::record_failed_login(&state.db, &user.id, now, MAX_FAILED_LOGINS, LOCKOUT_SECS)
            .await?;
        return Err(AppError::forbidden("the current password is incorrect"));
    }
    let fresh = state.passwords.hash(new).await?;
    let revoked =
        users::change_password(&state.db, &user.id, hash, &fresh, keep_session, now).await?;
    users::record_login(&state.db, &user.id, now).await?;
    Ok(revoked)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::auth::session::testing::{self, PASSWORD, T0};
    use crate::config::Config;
    use crate::crypto::PasswordHasher;

    fn secret(text: &str) -> SecretString {
        SecretString::from(text)
    }

    #[test]
    fn validation_rules() {
        let auth = AuthConfig::default();
        assert!(validate_password(&auth, &secret("short")).is_err());
        assert!(validate_password(&auth, &secret("twelve chars")).is_ok());
        assert!(validate_password(&auth, &secret(&"x".repeat(MAX_PASSWORD_BYTES + 1))).is_err());
        assert_eq!(validate_login("  alice ").expect("login"), "alice");
        assert!(validate_login("").is_err());
        assert!(validate_login("a b").is_err());
        assert!(validate_login(&"a".repeat(65)).is_err());
        assert_eq!(validate_email(Some(" ")).expect("email"), None);
        assert!(validate_email(Some("nope")).is_err());
        assert_eq!(
            validate_display_name(" ", "fallback").expect("name"),
            "fallback"
        );
    }

    #[tokio::test]
    async fn login_succeeds_and_checks_the_ip_limit() {
        let ctx = testing::state().await;
        let user = testing::user(&ctx.state, "hal", UserRole::User).await;
        let ip: IpAddr = "192.0.2.7".parse().expect("ip");
        let found = login(&ctx.state, "HAL", &secret(PASSWORD), Some(ip))
            .await
            .expect("login");
        assert_eq!(found.user.id, user.id);
        assert_eq!(found.password_hash, user.password_hash.expect("hash"));
        assert_eq!(found.password_changed_at, Some(T0));
        assert_eq!(ctx.quota.ip_checks.load(Ordering::SeqCst), 1);
        let row = users::get(&ctx.state.db, &user.id)
            .await
            .expect("get")
            .expect("user");
        assert_eq!(row.last_login_at, Some(T0));
        ctx.quota.deny.store(true, Ordering::SeqCst);
        let limited = login(&ctx.state, "hal", &secret(PASSWORD), Some(ip)).await;
        assert!(matches!(limited, Err(AppError::RateLimited { .. })));
    }

    #[tokio::test]
    async fn unknown_users_and_wrong_passwords_look_the_same() {
        let ctx = testing::state().await;
        testing::user(&ctx.state, "ivy", UserRole::User).await;
        let unknown = login(&ctx.state, "nobody", &secret(PASSWORD), None).await;
        let wrong = login(&ctx.state, "ivy", &secret("wrong password!"), None).await;
        assert!(matches!(unknown, Err(AppError::Unauthorized)));
        assert!(matches!(wrong, Err(AppError::Unauthorized)));
        let page = ctx
            .state
            .audit
            .list(crate::state::AuditQuery {
                limit: 10,
                action_prefix: Some("auth.login".into()),
                ..Default::default()
            })
            .await
            .expect("audit");
        assert_eq!(page.items.len(), 2);
        assert!(
            page.items
                .iter()
                .all(|e| e.outcome == AuditOutcome::Failure)
        );
    }

    #[tokio::test]
    async fn repeated_failures_lock_the_account() {
        let ctx = testing::state().await;
        testing::user(&ctx.state, "jo", UserRole::User).await;
        for _ in 0..MAX_FAILED_LOGINS {
            let result = login(&ctx.state, "jo", &secret("bad password!!"), None).await;
            assert!(matches!(result, Err(AppError::Unauthorized)));
        }
        let locked = login(&ctx.state, "jo", &secret(PASSWORD), None).await;
        assert!(
            matches!(locked, Err(AppError::Unauthorized)),
            "correct password is refused while locked"
        );
        ctx.clock.advance(LOCKOUT_SECS);
        login(&ctx.state, "jo", &secret(PASSWORD), None)
            .await
            .expect("unlocked after the lockout");
    }

    #[tokio::test]
    async fn login_modes_are_enforced() {
        let mut config = Config::default();
        config.auth.local_login = LocalLoginMode::AdminOnly;
        let ctx = testing::state_with(config).await;
        testing::user(&ctx.state, "kim", UserRole::User).await;
        testing::user(&ctx.state, "root", UserRole::Admin).await;
        let user = login(&ctx.state, "kim", &secret(PASSWORD), None).await;
        assert!(matches!(user, Err(AppError::Forbidden(_))));
        login(&ctx.state, "root", &secret(PASSWORD), None)
            .await
            .expect("admins may log in");

        let mut config = Config::default();
        config.auth.local_login = LocalLoginMode::Disabled;
        let ctx = testing::state_with(config).await;
        testing::user(&ctx.state, "root", UserRole::Admin).await;
        let disabled = login(&ctx.state, "root", &secret(PASSWORD), None).await;
        assert!(matches!(disabled, Err(AppError::Forbidden(_))));
    }

    #[tokio::test]
    async fn disabled_accounts_cannot_log_in() {
        let ctx = testing::state().await;
        let user = testing::user(&ctx.state, "lee", UserRole::User).await;
        let patch = users::UserPatch {
            status: Some(crate::auth::principal::UserStatus::Disabled),
            ..Default::default()
        };
        users::update(&ctx.state.db, &user.id, &patch, T0)
            .await
            .expect("disable");
        let result = login(&ctx.state, "lee", &secret(PASSWORD), None).await;
        assert!(matches!(result, Err(AppError::Unauthorized)));
    }

    #[tokio::test]
    async fn outdated_hashes_are_upgraded_on_login() {
        let ctx = testing::state().await;
        let user = testing::user(&ctx.state, "max", UserRole::User).await;
        let weak = PasswordHasher::with_params(512, 1, 1).expect("weak");
        let old = weak.hash(&secret(PASSWORD)).await.expect("hash");
        let current = user.password_hash.as_deref().expect("hash");
        users::rehash_password(&ctx.state.db, &user.id, current, &old, T0)
            .await
            .expect("set");
        let verified = login(&ctx.state, "max", &secret(PASSWORD), None)
            .await
            .expect("login");
        let row = users::get(&ctx.state.db, &user.id)
            .await
            .expect("get")
            .expect("user");
        let hash = row.password_hash.expect("hash");
        assert_ne!(hash, old);
        assert!(!ctx.state.passwords.needs_rehash(&hash));
        assert_eq!(verified.password_hash, hash, "sessions expect the new hash");
    }

    #[tokio::test]
    async fn password_change_requires_the_current_password() {
        let ctx = testing::state().await;
        let user = testing::user(&ctx.state, "ned", UserRole::User).await;
        let new = secret("a brand new password");
        let keep = [0u8; 32];
        let (wrong, short) = (secret("not it at all"), secret("x"));
        let denied = change_password(&ctx.state, &user.id, &wrong, &new, &keep).await;
        assert!(matches!(denied, Err(AppError::Forbidden(_))));
        let weak = change_password(&ctx.state, &user.id, &secret(PASSWORD), &short, &keep).await;
        assert!(matches!(weak, Err(AppError::BadRequest(_))));
        change_password(&ctx.state, &user.id, &secret(PASSWORD), &new, &keep)
            .await
            .expect("change");
        login(&ctx.state, "ned", &new, None)
            .await
            .expect("new password works");
    }
}
