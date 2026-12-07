//! Connection pools, pragmas, file permissions, the process lock and
//! migrations.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteSynchronous,
};
use sqlx::{Sqlite, Transaction};

use crate::config::DatabaseConfig;
use crate::error::AppError;

/// Embedded migrations from `./migrations`.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Read and write pools over one SQLite database.
#[derive(Clone)]
pub struct Db {
    /// Readers. `query_only` is on, so writes through this pool fail.
    pub read: SqlitePool,
    /// The only writer (`max_connections = 1`). Use [`Db::begin_immediate`]
    /// for read-modify-write transactions.
    pub write: SqlitePool,
    lock: Option<Arc<File>>,
}

impl std::fmt::Debug for Db {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Db")
            .field("read_size", &self.read.size())
            .field("write_size", &self.write.size())
            .field("locked", &self.lock.is_some())
            .finish()
    }
}

fn lock_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    PathBuf::from(name)
}

fn owner_only_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

/// Creates the file with mode 0600, or tightens an existing file to 0600.
fn ensure_private_file(path: &Path) -> Result<(), AppError> {
    owner_only_options()
        .open(path)
        .map_err(|e| AppError::Internal(format!("opening {}: {e}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path)
            .map_err(|e| AppError::Internal(format!("stat {}: {e}", path.display())))?;
        if meta.permissions().mode() & 0o077 != 0 {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| AppError::Internal(format!("chmod {}: {e}", path.display())))?;
        }
    }
    Ok(())
}

fn acquire_lock(path: &Path) -> Result<File, AppError> {
    let lock_file = lock_path(path);
    let file = owner_only_options()
        .open(&lock_file)
        .map_err(|e| AppError::Internal(format!("opening {}: {e}", lock_file.display())))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(AppError::Unavailable(format!(
            "database {} is in use by another Kigi process",
            path.display()
        ))),
        Err(std::fs::TryLockError::Error(e)) => Err(AppError::Internal(format!(
            "locking {}: {e}",
            lock_file.display()
        ))),
    }
}

fn base_options() -> SqliteConnectOptions {
    SqliteConnectOptions::new()
        .foreign_keys(true)
        .busy_timeout(BUSY_TIMEOUT)
        .pragma("trusted_schema", "OFF")
        .pragma("temp_store", "MEMORY")
}

impl Db {
    /// Opens (creating if needed) the database file, takes the exclusive
    /// `<path>.lock`, applies pragmas and runs migrations.
    pub async fn open(config: &DatabaseConfig) -> Result<Self, AppError> {
        let path = config.path.as_path();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .map_err(|e| AppError::Internal(format!("creating {}: {e}", parent.display())))?;
        }
        let lock = acquire_lock(path)?;
        ensure_private_file(path)?;

        let file_options = base_options()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal);
        let write = SqlitePoolOptions::new()
            .max_connections(1)
            .min_connections(1)
            .acquire_timeout(Duration::from_secs(30))
            .connect_with(file_options.clone())
            .await?;
        MIGRATOR
            .run(&write)
            .await
            .map_err(|e| AppError::Internal(format!("migrations: {e}")))?;
        for suffix in ["-wal", "-shm"] {
            let mut side = path.as_os_str().to_owned();
            side.push(suffix);
            let side = PathBuf::from(side);
            if side.exists() {
                ensure_private_file(&side)?;
            }
        }
        let read = SqlitePoolOptions::new()
            .max_connections(config.read_pool_size)
            .acquire_timeout(Duration::from_secs(30))
            .connect_with(file_options.pragma("query_only", "ON"))
            .await?;
        Ok(Self {
            read,
            write,
            lock: Some(Arc::new(lock)),
        })
    }

    /// A migrated in-memory database for tests. Both pools share ONE
    /// connection, so do not hold a write transaction while querying `read`.
    pub async fn in_memory_for_tests() -> Result<Self, AppError> {
        let options = base_options().in_memory(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .min_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .acquire_timeout(Duration::from_secs(10))
            .connect_with(options)
            .await?;
        MIGRATOR
            .run(&pool)
            .await
            .map_err(|e| AppError::Internal(format!("migrations: {e}")))?;
        Ok(Self {
            read: pool.clone(),
            write: pool,
            lock: None,
        })
    }

    /// Starts a write transaction that takes the SQLite write lock up front.
    pub async fn begin_immediate(&self) -> Result<Transaction<'static, Sqlite>, AppError> {
        Ok(self.write.begin_with("BEGIN IMMEDIATE").await?)
    }

    pub async fn close(&self) {
        self.read.close().await;
        self.write.close().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pragma(pool: &SqlitePool, name: &'static str) -> String {
        let sql = format!("PRAGMA {name}");
        let row: (String,) = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .fetch_one(pool)
            .await
            .expect("pragma");
        row.0
    }

    async fn pragma_int(pool: &SqlitePool, name: &'static str) -> i64 {
        let sql = format!("PRAGMA {name}");
        let row: (i64,) = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .fetch_one(pool)
            .await
            .expect("pragma");
        row.0
    }

    fn config(dir: &Path) -> DatabaseConfig {
        DatabaseConfig {
            path: dir.join("kigi.db"),
            read_pool_size: 2,
        }
    }

    #[tokio::test]
    async fn file_database_has_wal_pragmas_permissions_and_lock() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Db::open(&config(dir.path())).await.expect("open");
        assert_eq!(pragma(&db.write, "journal_mode").await, "wal");
        assert_eq!(pragma_int(&db.write, "synchronous").await, 1, "NORMAL");
        assert_eq!(pragma_int(&db.write, "foreign_keys").await, 1);
        assert_eq!(pragma_int(&db.write, "busy_timeout").await, 5000);
        assert_eq!(pragma_int(&db.write, "trusted_schema").await, 0);
        assert_eq!(pragma_int(&db.read, "query_only").await, 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join("kigi.db"))
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let second = Db::open(&config(dir.path())).await;
        assert!(
            matches!(second, Err(AppError::Unavailable(_))),
            "lock must be exclusive"
        );

        let write_via_reader = sqlx::query("DELETE FROM settings").execute(&db.read).await;
        assert!(write_via_reader.is_err(), "read pool must be query_only");
        db.close().await;
        drop(db);
        let reopened = Db::open(&config(dir.path()))
            .await
            .expect("reopen after release");
        reopened.close().await;
    }

    #[tokio::test]
    async fn migrations_seed_default_policy() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let row: (String, i64, String) = sqlx::query_as(
            "SELECT name, is_default, model_patterns FROM policies WHERE id = 'policy_default'",
        )
        .fetch_one(&db.read)
        .await
        .expect("default policy");
        assert_eq!(row, ("default".to_owned(), 1, "[\"*\"]".to_owned()));
        let second_default = sqlx::query(
            "INSERT INTO policies (id, name, is_default, created_at, updated_at) VALUES ('p2', 'other', 1, 0, 0)",
        )
        .execute(&db.write)
        .await;
        assert!(second_default.is_err(), "only one default policy");
    }

    #[tokio::test]
    async fn strict_tables_reject_wrong_types() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let result = sqlx::query(
            "INSERT INTO settings (key, value, updated_at) VALUES ('k', '{}', 'not-a-number')",
        )
        .execute(&db.write)
        .await;
        assert!(result.is_err(), "STRICT must reject TEXT in INTEGER column");
        let result = sqlx::query(
            "INSERT INTO settings (key, value, updated_at) VALUES ('k', 'not json', 1)",
        )
        .execute(&db.write)
        .await;
        assert!(result.is_err(), "json_valid CHECK must reject invalid JSON");
        let fk = sqlx::query(
            "INSERT INTO sessions (id, token_hash, user_id, csrf_token, auth_method, created_at, last_seen_at, idle_expires_at, absolute_expires_at) \
             VALUES ('s', zeroblob(32), 'missing-user', 'c', 'local', 0, 0, 0, 0)",
        )
        .execute(&db.write)
        .await;
        assert!(fk.is_err(), "foreign keys must be enforced");
    }

    #[tokio::test]
    async fn begin_immediate_commits() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let mut tx = db.begin_immediate().await.expect("begin");
        sqlx::query("INSERT INTO settings (key, value, updated_at) VALUES ('a', '1', 1)")
            .execute(&mut *tx)
            .await
            .expect("insert");
        tx.commit().await.expect("commit");
        let count: (i64,) = sqlx::query_as("SELECT count(*) FROM settings")
            .fetch_one(&db.read)
            .await
            .expect("count");
        assert_eq!(count.0, 1);
    }
}
