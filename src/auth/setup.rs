//! First-run setup. While no user exists, startup stores the SHA-256 hash of
//! a fresh setup token in `settings` and prints the token once on stderr.
//! `POST /auth/setup` checks it in constant time, creates the first admin
//! and deletes the token in the same transaction.

use std::net::IpAddr;

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::local::{validate_display_name, validate_email, validate_login, validate_password};
use super::principal::UserRole;
use crate::clock::Clock;
use crate::crypto::random_array;
use crate::crypto::token::constant_time_eq;
use crate::db::Db;
use crate::db::settings::{get_json_in, set_json_in};
use crate::db::users::{self, NewUser, UserRow};
use crate::error::AppError;
use crate::state::{AppState, AuditActor, AuditEvent, AuditOutcome};

/// `settings` key holding the hashed setup token.
pub const SETUP_TOKEN_KEY: &str = "setup.token";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredSetupToken {
    /// Hex SHA-256 of the token.
    sha256: String,
    created_at: i64,
}

fn token_hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// Called at startup. With no users, stores a new token hash and returns the
/// token for printing; otherwise deletes any stale token and returns `None`.
pub async fn init_setup_token(db: &Db, clock: &dyn Clock) -> Result<Option<String>, AppError> {
    let mut tx = db.begin_immediate().await?;
    let token = if users::count_in(&mut tx).await? == 0 {
        let token = hex::encode(random_array::<32>());
        let stored = StoredSetupToken {
            sha256: hex::encode(token_hash(&token)),
            created_at: clock.now_unix(),
        };
        set_json_in(&mut tx, SETUP_TOKEN_KEY, &stored, clock.now_unix()).await?;
        Some(token)
    } else {
        sqlx::query("DELETE FROM settings WHERE key = ?")
            .bind(SETUP_TOKEN_KEY)
            .execute(&mut *tx)
            .await?;
        None
    };
    tx.commit().await?;
    Ok(token)
}

/// True while no user exists.
pub async fn setup_required(db: &Db) -> Result<bool, AppError> {
    Ok(users::count(db).await? == 0)
}

/// Single sign-on waits for setup to create the first admin, so an identity
/// provider login can never take the operator's place.
pub async fn require_complete(db: &Db) -> Result<(), AppError> {
    if setup_required(db).await? {
        return Err(AppError::forbidden("first-run setup is not complete"));
    }
    Ok(())
}

/// Fields of `POST /auth/setup`.
pub struct SetupInput {
    pub setup_token: SecretString,
    pub login: String,
    pub display_name: String,
    pub email: Option<String>,
    pub password: SecretString,
}

/// Creates the first admin. Fails with `Conflict` once any user exists and
/// with `Unauthorized` for a wrong token.
pub async fn complete_setup(
    state: &AppState,
    input: &SetupInput,
    ip: Option<IpAddr>,
) -> Result<UserRow, AppError> {
    if let Some(ip) = ip {
        state.quota.check_ip(ip).await?;
    }
    let login = validate_login(&input.login)?;
    let display_name = validate_display_name(&input.display_name, &login)?;
    let email = validate_email(input.email.as_deref())?;
    validate_password(&state.config.auth, &input.password)?;
    if !setup_required(&state.db).await? {
        return Err(AppError::conflict("setup is already complete"));
    }
    let hash = state.passwords.hash(&input.password).await?;
    let now = state.clock.now_unix();
    let presented = token_hash(input.setup_token.expose_secret());

    let mut tx = state.db.begin_immediate().await?;
    if users::count_in(&mut tx).await? != 0 {
        return Err(AppError::conflict("setup is already complete"));
    }
    let stored: Option<StoredSetupToken> = get_json_in(&mut tx, SETUP_TOKEN_KEY).await?;
    let expected = stored
        .and_then(|s| hex::decode(s.sha256).ok())
        .unwrap_or_default();
    if !constant_time_eq(&expected, &presented) {
        tx.rollback().await?;
        let event = AuditEvent::new(
            AuditActor::anonymous(),
            "setup.complete",
            AuditOutcome::Denied,
        )
        .details(json!({ "reason": "bad_token" }));
        if let Err(err) = state.audit.record(event).await {
            tracing::error!(error = ?err, "could not record a setup audit event");
        }
        return Err(AppError::Unauthorized);
    }
    let user = users::insert_in(
        &mut tx,
        &NewUser {
            login,
            email,
            display_name,
            role: UserRole::Admin,
            policy_id: None,
            password_hash: Some(hash),
            oidc: None,
            oidc_groups: Vec::new(),
        },
        now,
    )
    .await?;
    sqlx::query("DELETE FROM settings WHERE key = ?")
        .bind(SETUP_TOKEN_KEY)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    users::record_login(&state.db, &user.id, now).await?;
    let event = AuditEvent::new(
        AuditActor::user(user.id.clone()),
        "setup.complete",
        AuditOutcome::Success,
    )
    .target("user", user.id.as_str())
    .details(json!({ "login": user.login }));
    if let Err(err) = state.audit.record(event).await {
        tracing::error!(error = ?err, "could not record a setup audit event");
    }
    Ok(user)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::session::testing::{self, PASSWORD};

    fn input(token: &str, login: &str) -> SetupInput {
        SetupInput {
            setup_token: SecretString::from(token),
            login: login.to_owned(),
            display_name: String::new(),
            email: None,
            password: SecretString::from(PASSWORD),
        }
    }

    #[tokio::test]
    async fn token_is_issued_only_while_no_user_exists() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let first = init_setup_token(&state.db, state.clock.as_ref())
            .await
            .expect("init")
            .expect("token");
        assert_eq!(first.len(), 64);
        let second = init_setup_token(&state.db, state.clock.as_ref())
            .await
            .expect("init")
            .expect("token");
        assert_ne!(first, second, "every start issues a fresh token");
        let stale = complete_setup(state, &input(&first, "root"), None).await;
        assert!(matches!(stale, Err(AppError::Unauthorized)));

        testing::user(state, "someone", UserRole::User).await;
        assert!(
            init_setup_token(&state.db, state.clock.as_ref())
                .await
                .expect("init")
                .is_none()
        );
        assert!(
            crate::db::SettingsRepo::new(state.db.clone(), state.clock.clone())
                .get_json::<serde_json::Value>(SETUP_TOKEN_KEY)
                .await
                .expect("get")
                .is_none()
        );
    }

    #[tokio::test]
    async fn setup_creates_one_admin_and_burns_the_token() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let token = init_setup_token(&state.db, state.clock.as_ref())
            .await
            .expect("init")
            .expect("token");
        let wrong = complete_setup(state, &input("0".repeat(64).as_str(), "root"), None).await;
        assert!(matches!(wrong, Err(AppError::Unauthorized)));
        let weak = SetupInput {
            password: SecretString::from("short"),
            ..input(&token, "root")
        };
        assert!(matches!(
            complete_setup(state, &weak, None).await,
            Err(AppError::BadRequest(_))
        ));
        let admin = complete_setup(state, &input(&token, "root"), None)
            .await
            .expect("setup");
        assert!(admin.is_active_admin());
        assert_eq!(admin.display_name, "root");
        let again = complete_setup(state, &input(&token, "other"), None).await;
        assert!(matches!(again, Err(AppError::Conflict(_))));
        assert_eq!(users::count(&state.db).await.expect("count"), 1);
    }
}
