//! `kigi admin ...` and `kigi crypto ...` commands. They open the database
//! directly (the server must be stopped: the database lock is exclusive).

use std::io::BufRead;
use std::sync::Arc;

use anyhow::Context;
use secrecy::SecretString;
use serde_json::json;

use super::{AdminCommand, CryptoCommand};
use crate::auth::local::{validate_login, validate_password};
use crate::auth::principal::UserRole;
use crate::clock::{Clock, SystemClock};
use crate::config::Config;
use crate::crypto::keys::MASTER_KEY_ENV;
use crate::crypto::{MasterKey, PasswordHasher};
use crate::db::users::{self, NewUser, UserPatch, UserRow};
use crate::db::{Db, DbAuditSink, DbPqSecurity, DbSecretStore};
use crate::state::{
    AuditActor, AuditEvent, AuditOutcome, AuditSink, AuditVerificationReport, PqSecurityManager,
    PqStatus,
};

/// Services the CLI commands need, opened from the configuration.
pub struct CliContext {
    pub config: Config,
    pub db: Db,
    pub clock: Arc<dyn Clock>,
    pub passwords: PasswordHasher,
    pub audit: Arc<DbAuditSink>,
    pub pq: DbPqSecurity,
}

impl CliContext {
    /// Loads the existing master key (never generates one) and opens the
    /// database, secret store and audit sink.
    pub async fn open(config: Config) -> anyhow::Result<Self> {
        let env_key = std::env::var(MASTER_KEY_ENV).ok();
        let key_file = &config.crypto.master_key_file;
        if env_key.as_deref().is_none_or(|v| v.trim().is_empty()) && !key_file.exists() {
            anyhow::bail!(
                "no master key: set {MASTER_KEY_ENV} or point crypto.master_key_file at {}",
                key_file.display()
            );
        }
        let (master, _) = MasterKey::load_or_generate(env_key.as_deref(), key_file)
            .context("loading the master key")?;
        let keys = master.key_ring().context("deriving subkeys")?;
        drop(master);
        let db = Db::open(&config.database)
            .await
            .context("opening the database (is the server still running?)")?;
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let secrets = Arc::new(
            DbSecretStore::open(db.clone(), &keys, &config.crypto, clock.clone())
                .await
                .context("opening the secret store")?,
        );
        let audit = Arc::new(
            DbAuditSink::open(db.clone(), &keys, &config.crypto, clock.clone())
                .await
                .context("opening the audit log")?,
        );
        let pq = DbPqSecurity::new(secrets, audit.clone(), config.tls.clone());
        Ok(Self {
            passwords: PasswordHasher::new().context("password hasher")?,
            config,
            db,
            clock,
            audit,
            pq,
        })
    }

    async fn record(&self, action: &str, user: &UserRow) -> anyhow::Result<()> {
        let event = AuditEvent::new(AuditActor::system(), action, AuditOutcome::Success)
            .target("user", user.id.as_str())
            .details(json!({ "login": user.login, "via": "cli" }));
        self.audit.record(event).await?;
        Ok(())
    }
}

/// Reads one line from stdin as the password (trailing newline removed).
fn read_password() -> anyhow::Result<SecretString> {
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .context("reading the password from stdin")?;
    let password = line.trim_end_matches(['\r', '\n']).to_owned();
    line.clear();
    Ok(SecretString::from(password))
}

/// Creates a local user with the given role.
pub async fn create_admin(
    ctx: &CliContext,
    login: &str,
    role: UserRole,
    password: &SecretString,
) -> anyhow::Result<UserRow> {
    let login = validate_login(login)?;
    validate_password(&ctx.config.auth, password)?;
    let hash = ctx.passwords.hash(password).await?;
    let user = users::insert(
        &ctx.db,
        &NewUser {
            display_name: login.clone(),
            login,
            email: None,
            role,
            policy_id: None,
            password_hash: Some(hash),
            oidc: None,
            oidc_groups: Vec::new(),
        },
        ctx.clock.now_unix(),
    )
    .await?;
    ctx.record("user.create", &user).await?;
    Ok(user)
}

/// Sets a new password (which clears a lockout) and revokes every session.
pub async fn reset_password(
    ctx: &CliContext,
    login: &str,
    password: &SecretString,
) -> anyhow::Result<UserRow> {
    validate_password(&ctx.config.auth, password)?;
    let user = users::by_login(&ctx.db, login.trim())
        .await?
        .with_context(|| format!("no user with login {login:?}"))?;
    let hash = ctx.passwords.hash(password).await?;
    let now = ctx.clock.now_unix();
    let patch = UserPatch {
        password_hash: Some(hash),
        ..UserPatch::default()
    };
    let updated = users::update(&ctx.db, &user.id, &patch, now).await?;
    ctx.record("user.password_reset", &updated.user).await?;
    Ok(updated.user)
}

pub async fn pq_status(ctx: &CliContext) -> anyhow::Result<PqStatus> {
    Ok(ctx.pq.status().await?)
}

pub async fn verify_audit(ctx: &CliContext) -> anyhow::Result<AuditVerificationReport> {
    Ok(ctx.pq.verify_audit().await?)
}

/// Runs an admin subcommand. Passwords are read from stdin.
pub async fn run(config: Config, command: AdminCommand) -> anyhow::Result<()> {
    let ctx = CliContext::open(config).await?;
    let result = match command {
        AdminCommand::Create { login, admin } => {
            let role = if admin {
                UserRole::Admin
            } else {
                UserRole::User
            };
            let password = read_password()?;
            let user = create_admin(&ctx, &login, role, &password).await?;
            println!(
                "created {} user {} ({})",
                role.as_str(),
                user.login,
                user.id
            );
            Ok(())
        }
        AdminCommand::ResetPassword { login } => {
            let password = read_password()?;
            let user = reset_password(&ctx, &login, &password).await?;
            println!("password reset for {}; all sessions revoked", user.login);
            Ok(())
        }
    };
    ctx.db.close().await;
    result
}

/// Runs a crypto subcommand and prints the report as JSON. Fails when the
/// audit chain does not verify.
pub async fn run_crypto(config: Config, command: CryptoCommand) -> anyhow::Result<()> {
    let ctx = CliContext::open(config).await?;
    let result = match command {
        CryptoCommand::Status => {
            let status = pq_status(&ctx).await?;
            println!("{}", serde_json::to_string_pretty(&status)?);
            Ok(())
        }
        CryptoCommand::VerifyAudit => {
            let report = verify_audit(&ctx).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if report.valid {
                Ok(())
            } else {
                Err(anyhow::anyhow!("the audit log failed verification"))
            }
        }
    };
    ctx.db.close().await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn context(dir: &std::path::Path) -> CliContext {
        let mut config = Config::default();
        config.database.path = dir.join("kigi.db");
        config.crypto.master_key_file = dir.join("master.key");
        MasterKey::load_or_generate(None, &config.crypto.master_key_file).expect("key file");
        let mut ctx = CliContext::open(config).await.expect("open");
        ctx.passwords = PasswordHasher::with_params(1024, 1, 1).expect("fast hasher");
        ctx
    }

    #[tokio::test]
    async fn refuses_to_invent_a_master_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = Config::default();
        config.database.path = dir.path().join("kigi.db");
        config.crypto.master_key_file = dir.path().join("missing.key");
        if std::env::var(MASTER_KEY_ENV).is_err() {
            assert!(CliContext::open(config).await.is_err());
            assert!(!dir.path().join("missing.key").exists());
        }
    }

    #[tokio::test]
    async fn create_reset_and_verify() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path()).await;
        let password = SecretString::from("a long enough password");
        let admin = create_admin(&ctx, "root", UserRole::Admin, &password)
            .await
            .expect("create");
        assert!(admin.is_active_admin());
        let short = SecretString::from("short");
        assert!(
            create_admin(&ctx, "x", UserRole::User, &short)
                .await
                .is_err()
        );
        assert!(
            create_admin(&ctx, "ROOT", UserRole::User, &password)
                .await
                .is_err()
        );
        let fresh = SecretString::from("another long password");
        let reset = reset_password(&ctx, "root", &fresh).await.expect("reset");
        let hash = reset.password_hash.expect("hash");
        assert!(ctx.passwords.verify(&fresh, &hash).await.expect("verify"));
        assert!(reset_password(&ctx, "nobody", &fresh).await.is_err());
        let status = pq_status(&ctx).await.expect("status");
        assert_eq!(status.audit.entries_total, 2);
        let report = verify_audit(&ctx).await.expect("verify");
        assert!(report.valid && report.entries_checked == 2);
        ctx.db.close().await;
    }
}
