//! `models`, `model_prices` and `model_routes` repository.

use serde::{Deserialize, Serialize};

use super::backends::{BackendRecord, constraint_error};
use super::{Db, bool_to_int, int_to_bool};
use crate::error::AppError;
use crate::ids::{BackendId, ModelId, RouteId};
use crate::llm::{DiscoveredModel, ModelCapability, ModelKind};
use crate::state::PriceTier;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelSource {
    Admin,
    Config,
    Discovery,
}

impl ModelSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Config => "config",
            Self::Discovery => "discovery",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "admin" => Some(Self::Admin),
            "config" => Some(Self::Config),
            "discovery" => Some(Self::Discovery),
            _ => None,
        }
    }
}

/// Client-visible model names: `^[A-Za-z0-9._:/@-]{1,128}$`.
pub fn is_valid_model_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".:_/@-".contains(&b))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelRecord {
    pub id: ModelId,
    pub name: String,
    pub display_name: String,
    pub description: String,
    pub kind: ModelKind,
    pub capabilities: Vec<ModelCapability>,
    pub context_window: Option<u32>,
    pub max_output_tokens: Option<u32>,
    pub enabled: bool,
    pub visible: bool,
    pub source: ModelSource,
    pub created_at: i64,
    pub updated_at: i64,
}

impl ModelRecord {
    pub fn new(name: impl Into<String>, kind: ModelKind, source: ModelSource, now: i64) -> Self {
        Self {
            id: ModelId::new_v7(),
            name: name.into(),
            display_name: String::new(),
            description: String::new(),
            kind,
            capabilities: Vec::new(),
            context_window: None,
            max_output_tokens: None,
            enabled: true,
            visible: true,
            source,
            created_at: now,
            updated_at: now,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteRecord {
    pub id: RouteId,
    pub model_id: ModelId,
    pub backend_id: BackendId,
    pub upstream_model: String,
    /// Lower is preferred.
    pub priority: i64,
    pub weight: u32,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

impl RouteRecord {
    /// An enabled route with the backend's priority and weight.
    pub fn new(
        model_id: ModelId,
        backend: &BackendRecord,
        upstream_model: impl Into<String>,
        now: i64,
    ) -> Self {
        Self {
            id: RouteId::new_v7(),
            model_id,
            backend_id: backend.id.clone(),
            upstream_model: upstream_model.into(),
            priority: backend.priority,
            weight: backend.weight,
            enabled: true,
            created_at: now,
            updated_at: now,
        }
    }
}

#[derive(sqlx::FromRow)]
struct ModelRow {
    id: ModelId,
    name: String,
    display_name: String,
    description: String,
    kind: String,
    capabilities: String,
    context_window: Option<i64>,
    max_output_tokens: Option<i64>,
    enabled: i64,
    visible: i64,
    source: String,
    created_at: i64,
    updated_at: i64,
}

fn invalid(column: &str) -> AppError {
    AppError::Internal(format!("invalid {column} value"))
}

fn optional_u32(value: Option<i64>, column: &str) -> Result<Option<u32>, AppError> {
    value
        .map(|v| u32::try_from(v).map_err(|_| invalid(column)))
        .transpose()
}

impl TryFrom<ModelRow> for ModelRecord {
    type Error = AppError;

    fn try_from(row: ModelRow) -> Result<Self, AppError> {
        Ok(Self {
            id: row.id,
            name: row.name,
            display_name: row.display_name,
            description: row.description,
            kind: ModelKind::parse(&row.kind).ok_or_else(|| invalid("models.kind"))?,
            capabilities: serde_json::from_str(&row.capabilities)
                .map_err(|_| invalid("models.capabilities"))?,
            context_window: optional_u32(row.context_window, "models.context_window")?,
            max_output_tokens: optional_u32(row.max_output_tokens, "models.max_output_tokens")?,
            enabled: int_to_bool(row.enabled),
            visible: int_to_bool(row.visible),
            source: ModelSource::parse(&row.source).ok_or_else(|| invalid("models.source"))?,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

#[derive(sqlx::FromRow)]
struct RouteRow {
    id: RouteId,
    model_id: ModelId,
    backend_id: BackendId,
    upstream_model: String,
    priority: i64,
    weight: i64,
    enabled: i64,
    created_at: i64,
    updated_at: i64,
}

impl TryFrom<RouteRow> for RouteRecord {
    type Error = AppError;

    fn try_from(row: RouteRow) -> Result<Self, AppError> {
        Ok(Self {
            id: row.id,
            model_id: row.model_id,
            backend_id: row.backend_id,
            upstream_model: row.upstream_model,
            priority: row.priority,
            weight: u32::try_from(row.weight).map_err(|_| invalid("model_routes.weight"))?,
            enabled: int_to_bool(row.enabled),
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

#[derive(sqlx::FromRow)]
struct PriceRow {
    model_id: ModelId,
    min_input_tokens: i64,
    input_micro_usd_per_mtok: i64,
    output_micro_usd_per_mtok: i64,
    cache_read_micro_usd_per_mtok: i64,
    cache_write_micro_usd_per_mtok: i64,
}

impl TryFrom<PriceRow> for (ModelId, PriceTier) {
    type Error = AppError;

    fn try_from(row: PriceRow) -> Result<Self, AppError> {
        let tier = PriceTier {
            min_input_tokens: u64::try_from(row.min_input_tokens)
                .map_err(|_| invalid("model_prices.min_input_tokens"))?,
            input_micro_usd_per_mtok: row.input_micro_usd_per_mtok,
            output_micro_usd_per_mtok: row.output_micro_usd_per_mtok,
            cache_read_micro_usd_per_mtok: row.cache_read_micro_usd_per_mtok,
            cache_write_micro_usd_per_mtok: row.cache_write_micro_usd_per_mtok,
        };
        Ok((row.model_id, tier))
    }
}

macro_rules! select_models {
    ($tail:literal) => {
        concat!(
            "SELECT id, name, display_name, description, kind, capabilities, context_window, \
             max_output_tokens, enabled, visible, source, created_at, updated_at FROM models ",
            $tail
        )
    };
}

macro_rules! select_routes {
    ($tail:literal) => {
        concat!(
            "SELECT id, model_id, backend_id, upstream_model, priority, weight, enabled, \
             created_at, updated_at FROM model_routes ",
            $tail
        )
    };
}

macro_rules! select_prices {
    ($tail:literal) => {
        concat!(
            "SELECT model_id, min_input_tokens, input_micro_usd_per_mtok, \
             output_micro_usd_per_mtok, cache_read_micro_usd_per_mtok, \
             cache_write_micro_usd_per_mtok FROM model_prices ",
            $tail
        )
    };
}

const MODEL_CONFLICT: &str = "a model with this name already exists";
const ROUTE_CONFLICT: &str = "this route already exists";

pub async fn list_models(db: &Db) -> Result<Vec<ModelRecord>, AppError> {
    let rows: Vec<ModelRow> = sqlx::query_as(select_models!("ORDER BY name"))
        .fetch_all(&db.read)
        .await?;
    rows.into_iter().map(ModelRecord::try_from).collect()
}

pub async fn get_model(db: &Db, id: &ModelId) -> Result<Option<ModelRecord>, AppError> {
    let row: Option<ModelRow> = sqlx::query_as(select_models!("WHERE id = ?"))
        .bind(id)
        .fetch_optional(&db.read)
        .await?;
    row.map(ModelRecord::try_from).transpose()
}

pub async fn find_model(db: &Db, name: &str) -> Result<Option<ModelRecord>, AppError> {
    let row: Option<ModelRow> = sqlx::query_as(select_models!("WHERE name = ?"))
        .bind(name)
        .fetch_optional(&db.read)
        .await?;
    row.map(ModelRecord::try_from).transpose()
}

async fn insert_model_in(
    conn: &mut sqlx::SqliteConnection,
    model: &ModelRecord,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO models (id, name, display_name, description, kind, capabilities, \
         context_window, max_output_tokens, enabled, visible, source, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&model.id)
    .bind(&model.name)
    .bind(&model.display_name)
    .bind(&model.description)
    .bind(model.kind.as_str())
    .bind(serde_json::to_string(&model.capabilities)?)
    .bind(model.context_window.map(i64::from))
    .bind(model.max_output_tokens.map(i64::from))
    .bind(bool_to_int(model.enabled))
    .bind(bool_to_int(model.visible))
    .bind(model.source.as_str())
    .bind(model.created_at)
    .bind(model.updated_at)
    .execute(&mut *conn)
    .await
    .map_err(|e| constraint_error(e, MODEL_CONFLICT))?;
    Ok(())
}

pub async fn insert_model(db: &Db, model: &ModelRecord) -> Result<(), AppError> {
    let mut tx = db.begin_immediate().await?;
    insert_model_in(&mut tx, model).await?;
    tx.commit().await?;
    Ok(())
}

/// Writes every editable column of a model.
pub async fn update_model(db: &Db, model: &ModelRecord, now: i64) -> Result<(), AppError> {
    let mut tx = db.begin_immediate().await?;
    let result = sqlx::query(
        "UPDATE models SET name = ?, display_name = ?, description = ?, kind = ?, \
         capabilities = ?, context_window = ?, max_output_tokens = ?, enabled = ?, visible = ?, \
         updated_at = ? WHERE id = ?",
    )
    .bind(&model.name)
    .bind(&model.display_name)
    .bind(&model.description)
    .bind(model.kind.as_str())
    .bind(serde_json::to_string(&model.capabilities)?)
    .bind(model.context_window.map(i64::from))
    .bind(model.max_output_tokens.map(i64::from))
    .bind(bool_to_int(model.enabled))
    .bind(bool_to_int(model.visible))
    .bind(now)
    .bind(&model.id)
    .execute(&mut *tx)
    .await
    .map_err(|e| constraint_error(e, MODEL_CONFLICT))?;
    if result.rows_affected() == 0 {
        return Err(AppError::not_found("model"));
    }
    tx.commit().await?;
    Ok(())
}

/// Deletes a model with its prices and routes.
pub async fn delete_model(db: &Db, id: &ModelId) -> Result<(), AppError> {
    let mut tx = db.begin_immediate().await?;
    let result = sqlx::query("DELETE FROM models WHERE id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::not_found("model"));
    }
    tx.commit().await?;
    Ok(())
}

/// Every price tier, by model and ascending threshold.
pub async fn list_prices(db: &Db) -> Result<Vec<(ModelId, PriceTier)>, AppError> {
    let rows: Vec<PriceRow> = sqlx::query_as(select_prices!("ORDER BY model_id, min_input_tokens"))
        .fetch_all(&db.read)
        .await?;
    rows.into_iter().map(TryFrom::try_from).collect()
}

pub async fn model_prices(db: &Db, model_id: &ModelId) -> Result<Vec<PriceTier>, AppError> {
    let rows: Vec<PriceRow> = sqlx::query_as(select_prices!(
        "WHERE model_id = ? ORDER BY min_input_tokens"
    ))
    .bind(model_id)
    .fetch_all(&db.read)
    .await?;
    rows.into_iter()
        .map(|row| <(ModelId, PriceTier)>::try_from(row).map(|(_, tier)| tier))
        .collect()
}

/// Replaces all tiers of a model in one transaction; returns them sorted.
pub async fn replace_prices(
    db: &Db,
    model_id: &ModelId,
    tiers: &[PriceTier],
    now: i64,
) -> Result<Vec<PriceTier>, AppError> {
    let mut sorted = tiers.to_vec();
    sorted.sort_by_key(|tier| tier.min_input_tokens);
    let mut tx = db.begin_immediate().await?;
    let exists: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM models WHERE id = ?")
        .bind(model_id)
        .fetch_optional(&mut *tx)
        .await?;
    if exists.is_none() {
        return Err(AppError::not_found("model"));
    }
    sqlx::query("DELETE FROM model_prices WHERE model_id = ?")
        .bind(model_id)
        .execute(&mut *tx)
        .await?;
    for tier in &sorted {
        let min_input_tokens = i64::try_from(tier.min_input_tokens)
            .map_err(|_| AppError::bad_request("min_input_tokens is out of range"))?;
        sqlx::query(
            "INSERT INTO model_prices (id, model_id, min_input_tokens, input_micro_usd_per_mtok, \
             output_micro_usd_per_mtok, cache_read_micro_usd_per_mtok, \
             cache_write_micro_usd_per_mtok, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(uuid::Uuid::now_v7().to_string())
        .bind(model_id)
        .bind(min_input_tokens)
        .bind(tier.input_micro_usd_per_mtok)
        .bind(tier.output_micro_usd_per_mtok)
        .bind(tier.cache_read_micro_usd_per_mtok)
        .bind(tier.cache_write_micro_usd_per_mtok)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| constraint_error(e, "price tier thresholds must be unique"))?;
    }
    tx.commit().await?;
    Ok(sorted)
}
