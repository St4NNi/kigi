//! SQLite persistence. Every repository uses runtime `sqlx::query*` calls
//! (no compile-time query macros) against [`Db`]: one single-connection write
//! pool (serialized writes, `BEGIN IMMEDIATE`) and one read pool.
//!
//! sqlx 0.9 note: `sqlx::query*` takes `impl SqlSafeStr`. String literals
//! work directly; dynamic SQL must be wrapped in `sqlx::AssertSqlSafe(..)`.

pub mod audit;
pub mod backends;
pub mod budgets;
pub mod conversations;
pub mod keys;
pub mod mcp;
pub mod models;
pub mod policies;
pub mod pool;
pub mod secrets;
pub mod security;
pub mod sessions;
pub mod settings;
pub mod usage;
pub mod users;

pub use audit::DbAuditSink;
pub use pool::{Db, MIGRATOR};
pub use secrets::DbSecretStore;
pub use security::DbPqSecurity;
pub use settings::SettingsRepo;

/// SQLite booleans are `INTEGER` 0/1 in this schema.
pub fn bool_to_int(value: bool) -> i64 {
    i64::from(value)
}

pub fn int_to_bool(value: i64) -> bool {
    value != 0
}
