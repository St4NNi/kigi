//! `backends` repository. API keys live in `secrets`; a row only holds the
//! secret ID, never key material.

use std::collections::BTreeMap;

use secrecy::SecretString;
use serde::{Deserialize, Serialize};

use super::{Db, bool_to_int, int_to_bool};
use crate::config::ProviderKind;
use crate::error::AppError;
use crate::ids::{BackendId, SecretId};
use crate::net::NetworkScope;
use crate::state::{SecretPurpose, SecretStore};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendSource {
    Admin,
    Config,
    Setup,
    Discovery,
}

impl BackendSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Config => "config",
            Self::Setup => "setup",
            Self::Discovery => "discovery",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "admin" => Some(Self::Admin),
            "config" => Some(Self::Config),
            "setup" => Some(Self::Setup),
            "discovery" => Some(Self::Discovery),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    Healthy,
    Degraded,
    Down,
}

impl HealthStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Down => "down",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "healthy" => Some(Self::Healthy),
            "degraded" => Some(Self::Degraded),
            "down" => Some(Self::Down),
            _ => None,
        }
    }
}

/// One `backends` row with parsed columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendRecord {
    pub id: BackendId,
    pub name: String,
    pub kind: ProviderKind,
    pub preset: Option<String>,
    pub base_url: String,
    pub network_scope: NetworkScope,
    pub api_key_secret_id: Option<SecretId>,
    pub headers: BTreeMap<String, String>,
    pub extra_params: Vec<String>,
    pub api_version: Option<String>,
    pub enabled: bool,
    pub is_local: bool,
    pub priority: i64,
    pub weight: u32,
    pub max_concurrency: Option<u32>,
    pub connect_timeout_ms: u64,
    pub first_byte_timeout_ms: u64,
    pub idle_timeout_ms: u64,
    pub total_timeout_ms: u64,
    pub discovery_enabled: bool,
    pub source: BackendSource,
    pub health_status: Option<HealthStatus>,
    pub health_checked_at: Option<i64>,
    pub last_error: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Default route priority: local backends (0) before cloud backends (100).
pub fn default_priority(is_local: bool) -> i64 {
    if is_local { 0 } else { 100 }
}

impl BackendRecord {
    /// A new admin backend with schema defaults; loopback and private
    /// backends count as local.
    pub fn new(
        name: impl Into<String>,
        kind: ProviderKind,
        base_url: impl Into<String>,
        network_scope: NetworkScope,
        now: i64,
    ) -> Self {
        let is_local = network_scope != NetworkScope::Public;
        Self {
            id: BackendId::new_v7(),
            name: name.into(),
            kind,
            preset: None,
            base_url: base_url.into(),
            network_scope,
            api_key_secret_id: None,
            headers: BTreeMap::new(),
            extra_params: Vec::new(),
            api_version: None,
            enabled: true,
            is_local,
            priority: default_priority(is_local),
            weight: 1,
            max_concurrency: None,
            connect_timeout_ms: 5_000,
            first_byte_timeout_ms: 120_000,
            idle_timeout_ms: 60_000,
            total_timeout_ms: 600_000,
            discovery_enabled: is_local,
            source: BackendSource::Admin,
            health_status: None,
            health_checked_at: None,
            last_error: None,
            created_at: now,
            updated_at: now,
        }
    }
}

#[derive(sqlx::FromRow)]
struct BackendRow {
    id: BackendId,
    name: String,
    kind: String,
    preset: Option<String>,
    base_url: String,
    network_scope: String,
    api_key_secret_id: Option<SecretId>,
    headers: String,
    extra_params: String,
    api_version: Option<String>,
    enabled: i64,
    is_local: i64,
    priority: i64,
    weight: i64,
    max_concurrency: Option<i64>,
    connect_timeout_ms: i64,
    first_byte_timeout_ms: i64,
    idle_timeout_ms: i64,
    total_timeout_ms: i64,
    discovery_enabled: i64,
    source: String,
    health_status: Option<String>,
    health_checked_at: Option<i64>,
    last_error: Option<String>,
    created_at: i64,
    updated_at: i64,
}

fn invalid(column: &str) -> AppError {
    AppError::Internal(format!("invalid backends.{column} value"))
}

fn unsigned<T: TryFrom<i64>>(value: i64, column: &str) -> Result<T, AppError> {
    T::try_from(value).map_err(|_| invalid(column))
}

impl TryFrom<BackendRow> for BackendRecord {
    type Error = AppError;

    fn try_from(row: BackendRow) -> Result<Self, AppError> {
        Ok(Self {
            id: row.id,
            name: row.name,
            kind: ProviderKind::parse(&row.kind).ok_or_else(|| invalid("kind"))?,
            preset: row.preset,
            base_url: row.base_url,
            network_scope: row
                .network_scope
                .parse()
                .map_err(|_| invalid("network_scope"))?,
            api_key_secret_id: row.api_key_secret_id,
            headers: serde_json::from_str(&row.headers).map_err(|_| invalid("headers"))?,
            extra_params: serde_json::from_str(&row.extra_params)
                .map_err(|_| invalid("extra_params"))?,
            api_version: row.api_version,
            enabled: int_to_bool(row.enabled),
            is_local: int_to_bool(row.is_local),
            priority: row.priority,
            weight: unsigned(row.weight, "weight")?,
            max_concurrency: row
                .max_concurrency
                .map(|value| unsigned(value, "max_concurrency"))
                .transpose()?,
            connect_timeout_ms: unsigned(row.connect_timeout_ms, "connect_timeout_ms")?,
            first_byte_timeout_ms: unsigned(row.first_byte_timeout_ms, "first_byte_timeout_ms")?,
            idle_timeout_ms: unsigned(row.idle_timeout_ms, "idle_timeout_ms")?,
            total_timeout_ms: unsigned(row.total_timeout_ms, "total_timeout_ms")?,
            discovery_enabled: int_to_bool(row.discovery_enabled),
            source: BackendSource::parse(&row.source).ok_or_else(|| invalid("source"))?,
            health_status: row
                .health_status
                .map(|value| HealthStatus::parse(&value).ok_or_else(|| invalid("health_status")))
                .transpose()?,
            health_checked_at: row.health_checked_at,
            last_error: row.last_error,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

/// Maps unique and foreign key violations to client errors.
pub(crate) fn constraint_error(err: sqlx::Error, conflict: &str) -> AppError {
    match &err {
        sqlx::Error::Database(db) if db.is_unique_violation() => AppError::conflict(conflict),
        sqlx::Error::Database(db) if db.is_foreign_key_violation() => {
            AppError::bad_request("a referenced record does not exist")
        }
        _ => AppError::from(err),
    }
}

fn to_i64<T: TryInto<i64>>(value: T) -> Result<i64, AppError> {
    value
        .try_into()
        .map_err(|_| AppError::bad_request("a numeric value is out of range"))
}

macro_rules! select_backends {
    ($tail:literal) => {
        concat!(
            "SELECT id, name, kind, preset, base_url, network_scope, api_key_secret_id, headers, \
             extra_params, api_version, enabled, is_local, priority, weight, max_concurrency, \
             connect_timeout_ms, first_byte_timeout_ms, idle_timeout_ms, total_timeout_ms, \
             discovery_enabled, source, health_status, health_checked_at, last_error, \
             created_at, updated_at FROM backends ",
            $tail
        )
    };
}

/// All backends, preferred tier first.
pub async fn list(db: &Db) -> Result<Vec<BackendRecord>, AppError> {
    let rows: Vec<BackendRow> = sqlx::query_as(select_backends!("ORDER BY priority, name"))
        .fetch_all(&db.read)
        .await?;
    rows.into_iter().map(BackendRecord::try_from).collect()
}

pub async fn list_enabled(db: &Db) -> Result<Vec<BackendRecord>, AppError> {
    let rows: Vec<BackendRow> = sqlx::query_as(select_backends!(
        "WHERE enabled = 1 ORDER BY priority, name"
    ))
    .fetch_all(&db.read)
    .await?;
    rows.into_iter().map(BackendRecord::try_from).collect()
}

pub async fn get(db: &Db, id: &BackendId) -> Result<Option<BackendRecord>, AppError> {
    let row: Option<BackendRow> = sqlx::query_as(select_backends!("WHERE id = ?"))
        .bind(id)
        .fetch_optional(&db.read)
        .await?;
    row.map(BackendRecord::try_from).transpose()
}

pub async fn insert(db: &Db, record: &BackendRecord) -> Result<(), AppError> {
    let mut tx = db.begin_immediate().await?;
    sqlx::query(
        "INSERT INTO backends (id, name, kind, preset, base_url, network_scope, \
         api_key_secret_id, headers, extra_params, api_version, enabled, is_local, priority, \
         weight, max_concurrency, connect_timeout_ms, first_byte_timeout_ms, idle_timeout_ms, \
         total_timeout_ms, discovery_enabled, source, health_status, health_checked_at, \
         last_error, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&record.id)
    .bind(&record.name)
    .bind(record.kind.as_str())
    .bind(&record.preset)
    .bind(&record.base_url)
    .bind(record.network_scope.as_str())
    .bind(&record.api_key_secret_id)
    .bind(serde_json::to_string(&record.headers)?)
    .bind(serde_json::to_string(&record.extra_params)?)
    .bind(&record.api_version)
    .bind(bool_to_int(record.enabled))
    .bind(bool_to_int(record.is_local))
    .bind(record.priority)
    .bind(i64::from(record.weight))
    .bind(record.max_concurrency.map(i64::from))
    .bind(to_i64(record.connect_timeout_ms)?)
    .bind(to_i64(record.first_byte_timeout_ms)?)
    .bind(to_i64(record.idle_timeout_ms)?)
    .bind(to_i64(record.total_timeout_ms)?)
    .bind(bool_to_int(record.discovery_enabled))
    .bind(record.source.as_str())
    .bind(record.health_status.map(HealthStatus::as_str))
    .bind(record.health_checked_at)
    .bind(&record.last_error)
    .bind(record.created_at)
    .bind(record.updated_at)
    .execute(&mut *tx)
    .await
    .map_err(|e| constraint_error(e, "a backend with this name already exists"))?;
    tx.commit().await?;
    Ok(())
}

/// Writes every admin-editable column; health and source stay untouched.
pub async fn update(db: &Db, record: &BackendRecord, now: i64) -> Result<(), AppError> {
    let mut tx = db.begin_immediate().await?;
    let result = sqlx::query(
        "UPDATE backends SET name = ?, kind = ?, preset = ?, base_url = ?, network_scope = ?, \
         api_key_secret_id = ?, headers = ?, extra_params = ?, api_version = ?, enabled = ?, \
         is_local = ?, priority = ?, weight = ?, max_concurrency = ?, connect_timeout_ms = ?, \
         first_byte_timeout_ms = ?, idle_timeout_ms = ?, total_timeout_ms = ?, \
         discovery_enabled = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&record.name)
    .bind(record.kind.as_str())
    .bind(&record.preset)
    .bind(&record.base_url)
    .bind(record.network_scope.as_str())
    .bind(&record.api_key_secret_id)
    .bind(serde_json::to_string(&record.headers)?)
    .bind(serde_json::to_string(&record.extra_params)?)
    .bind(&record.api_version)
    .bind(bool_to_int(record.enabled))
    .bind(bool_to_int(record.is_local))
    .bind(record.priority)
    .bind(i64::from(record.weight))
    .bind(record.max_concurrency.map(i64::from))
    .bind(to_i64(record.connect_timeout_ms)?)
    .bind(to_i64(record.first_byte_timeout_ms)?)
    .bind(to_i64(record.idle_timeout_ms)?)
    .bind(to_i64(record.total_timeout_ms)?)
    .bind(bool_to_int(record.discovery_enabled))
    .bind(now)
    .bind(&record.id)
    .execute(&mut *tx)
    .await
    .map_err(|e| constraint_error(e, "a backend with this name already exists"))?;
    if result.rows_affected() == 0 {
        return Err(AppError::not_found("backend"));
    }
    tx.commit().await?;
    Ok(())
}

pub async fn set_health(
    db: &Db,
    id: &BackendId,
    status: HealthStatus,
    last_error: Option<&str>,
    checked_at: i64,
) -> Result<(), AppError> {
    let mut tx = db.begin_immediate().await?;
    sqlx::query(
        "UPDATE backends SET health_status = ?, health_checked_at = ?, last_error = ? \
         WHERE id = ?",
    )
    .bind(status.as_str())
    .bind(checked_at)
    .bind(last_error)
    .bind(id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Deletes the row (routes cascade) and returns its API key secret ID.
pub async fn delete(db: &Db, id: &BackendId) -> Result<Option<SecretId>, AppError> {
    let mut tx = db.begin_immediate().await?;
    let row: Option<(Option<SecretId>,)> =
        sqlx::query_as("SELECT api_key_secret_id FROM backends WHERE id = ?")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((secret_id,)) = row else {
        return Err(AppError::not_found("backend"));
    };
    sqlx::query("DELETE FROM backends WHERE id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(secret_id)
}

/// Deletes the backend and then its API key secret.
pub async fn delete_with_secret(
    db: &Db,
    secrets: &dyn SecretStore,
    id: &BackendId,
) -> Result<(), AppError> {
    if let Some(secret_id) = delete(db, id).await? {
        secrets.delete(&secret_id).await?;
    }
    Ok(())
}

/// Stores an API key: replaces the existing secret or creates a new one.
pub async fn store_api_key(
    secrets: &dyn SecretStore,
    current: Option<&SecretId>,
    value: SecretString,
) -> Result<SecretId, AppError> {
    match current {
        Some(id) => {
            secrets.replace(id, value).await?;
            Ok(id.clone())
        }
        None => secrets.put(SecretPurpose::BackendApiKey, value).await,
    }
}

/// Saves an edited backend. `api_key`: `None` keeps the key, `Some(None)`
/// removes it, `Some(Some(_))` stores it under a new secret ID. The row then
/// points at that ID; the old secret is deleted only after the row was saved,
/// and the new one when saving fails, so a failed edit keeps the stored key.
pub async fn update_with_key(
    db: &Db,
    secrets: &dyn SecretStore,
    record: &mut BackendRecord,
    api_key: Option<Option<SecretString>>,
    now: i64,
) -> Result<(), AppError> {
    let old = record.api_key_secret_id.clone();
    let mut created = None;
    match api_key {
        None => {}
        Some(None) => record.api_key_secret_id = None,
        Some(Some(value)) => {
            let id = secrets.put(SecretPurpose::BackendApiKey, value).await?;
            record.api_key_secret_id = Some(id.clone());
            created = Some(id);
        }
    }
    if let Err(err) = update(db, record, now).await {
        record.api_key_secret_id = old;
        if let Some(id) = created
            && let Err(cleanup) = secrets.delete(&id).await
        {
            tracing::warn!(error = %cleanup, "could not remove an unused backend secret");
        }
        return Err(err);
    }
    if let Some(old) = old.filter(|old| record.api_key_secret_id.as_ref() != Some(old))
        && let Err(cleanup) = secrets.delete(&old).await
    {
        tracing::warn!(error = %cleanup, "could not remove a replaced backend secret");
    }
    Ok(())
}

/// Inserts a backend, storing `api_key` as a secret first and removing that
/// secret again if the insert fails.
pub async fn insert_with_key(
    db: &Db,
    secrets: &dyn SecretStore,
    record: &mut BackendRecord,
    api_key: Option<SecretString>,
) -> Result<(), AppError> {
    if let Some(value) = api_key {
        record.api_key_secret_id = Some(store_api_key(secrets, None, value).await?);
    }
    if let Err(err) = insert(db, record).await {
        if let Some(secret_id) = record.api_key_secret_id.take() {
            secrets.delete(&secret_id).await?;
        }
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use secrecy::ExposeSecret;

    use super::*;
    use crate::clock::{Clock, FixedClock};
    use crate::config::CryptoConfig;
    use crate::crypto::MasterKey;
    use crate::db::DbSecretStore;

    async fn store(db: &Db) -> DbSecretStore {
        let clock: Arc<dyn Clock> = Arc::new(FixedClock::at_default());
        let keys = MasterKey::from_bytes([7u8; 32]).key_ring().expect("keys");
        DbSecretStore::open(db.clone(), &keys, &CryptoConfig::default(), clock)
            .await
            .expect("secret store")
    }

    #[tokio::test]
    async fn crud_roundtrip_with_health() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let mut record = BackendRecord::new(
            "ollama",
            ProviderKind::Ollama,
            "http://127.0.0.1:11434",
            NetworkScope::Loopback,
            100,
        );
        record.headers.insert("x-team".into(), "ml".into());
        record.max_concurrency = Some(2);
        insert(&db, &record).await.expect("insert");
        assert_eq!(
            get(&db, &record.id).await.expect("get"),
            Some(record.clone())
        );
        assert_eq!(record.priority, 0);

        let duplicate = BackendRecord::new(
            "ollama",
            ProviderKind::Ollama,
            "http://127.0.0.1:11435",
            NetworkScope::Loopback,
            100,
        );
        let err = insert(&db, &duplicate).await.expect_err("duplicate");
        assert_eq!(err.status_code(), 409);

        record.enabled = false;
        record.weight = 5;
        update(&db, &record, 200).await.expect("update");
        set_health(&db, &record.id, HealthStatus::Down, Some("refused"), 300)
            .await
            .expect("health");
        let stored = get(&db, &record.id).await.expect("get").expect("row");
        assert!(!stored.enabled && stored.weight == 5 && stored.updated_at == 200);
        assert_eq!(stored.health_status, Some(HealthStatus::Down));
        assert_eq!(stored.last_error.as_deref(), Some("refused"));
        assert_eq!(stored.health_checked_at, Some(300));
        assert!(list_enabled(&db).await.expect("list").is_empty());
        assert_eq!(list(&db).await.expect("list").len(), 1);

        assert_eq!(delete(&db, &record.id).await.expect("delete"), None);
        assert_eq!(
            delete(&db, &record.id)
                .await
                .expect_err("gone")
                .status_code(),
            404
        );
    }

    #[tokio::test]
    async fn api_key_lives_in_secrets_and_is_removed_with_the_backend() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let secrets = store(&db).await;
        let mut record = BackendRecord::new(
            "openai",
            ProviderKind::OpenaiCompat,
            "https://api.openai.com/v1",
            NetworkScope::Public,
            100,
        );
        insert_with_key(&db, &secrets, &mut record, Some("sk-first".into()))
            .await
            .expect("insert");
        let secret_id = record.api_key_secret_id.clone().expect("secret id");
        assert_eq!(record.priority, 100);
        let raw: (String,) = sqlx::query_as("SELECT headers || base_url FROM backends")
            .fetch_one(&db.read)
            .await
            .expect("row");
        assert!(!raw.0.contains("sk-first"));

        let same = store_api_key(&secrets, Some(&secret_id), "sk-second".into())
            .await
            .expect("replace");
        assert_eq!(same, secret_id);
        let value = secrets.get(&secret_id).await.expect("get");
        assert_eq!(value.expose_secret(), "sk-second");

        delete_with_secret(&db, &secrets, &record.id)
            .await
            .expect("delete");
        assert_eq!(
            secrets
                .get(&secret_id)
                .await
                .expect_err("gone")
                .status_code(),
            404
        );
    }

    #[tokio::test]
    async fn failed_insert_removes_the_new_secret() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let secrets = store(&db).await;
        let first = BackendRecord::new(
            "cloud",
            ProviderKind::Anthropic,
            "https://api.anthropic.com",
            NetworkScope::Public,
            1,
        );
        insert(&db, &first).await.expect("insert");
        let mut second = first.clone();
        second.id = BackendId::new_v7();
        let err = insert_with_key(&db, &secrets, &mut second, Some("sk-x".into()))
            .await
            .expect_err("conflict");
        assert_eq!(err.status_code(), 409);
        assert!(second.api_key_secret_id.is_none());
        let count: (i64,) = sqlx::query_as("SELECT count(*) FROM secrets WHERE purpose = ?")
            .bind(SecretPurpose::BackendApiKey.as_str())
            .fetch_one(&db.read)
            .await
            .expect("count");
        assert_eq!(count.0, 0);
    }
}
