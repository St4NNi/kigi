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

pub async fn list_routes(db: &Db) -> Result<Vec<RouteRecord>, AppError> {
    let rows: Vec<RouteRow> = sqlx::query_as(select_routes!("ORDER BY model_id, priority, id"))
        .fetch_all(&db.read)
        .await?;
    rows.into_iter().map(RouteRecord::try_from).collect()
}

pub async fn model_routes(db: &Db, model_id: &ModelId) -> Result<Vec<RouteRecord>, AppError> {
    let rows: Vec<RouteRow> =
        sqlx::query_as(select_routes!("WHERE model_id = ? ORDER BY priority, id"))
            .bind(model_id)
            .fetch_all(&db.read)
            .await?;
    rows.into_iter().map(RouteRecord::try_from).collect()
}

async fn insert_route_in(
    conn: &mut sqlx::SqliteConnection,
    route: &RouteRecord,
) -> Result<u64, AppError> {
    let result = sqlx::query(
        "INSERT INTO model_routes (id, model_id, backend_id, upstream_model, priority, weight, \
         enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT (model_id, backend_id, upstream_model) DO NOTHING",
    )
    .bind(&route.id)
    .bind(&route.model_id)
    .bind(&route.backend_id)
    .bind(&route.upstream_model)
    .bind(route.priority)
    .bind(i64::from(route.weight))
    .bind(bool_to_int(route.enabled))
    .bind(route.created_at)
    .bind(route.updated_at)
    .execute(&mut *conn)
    .await
    .map_err(|e| constraint_error(e, ROUTE_CONFLICT))?;
    Ok(result.rows_affected())
}

/// Inserts a route; `Conflict` if the same model, backend and upstream model
/// is already routed.
pub async fn insert_route(db: &Db, route: &RouteRecord) -> Result<(), AppError> {
    let mut tx = db.begin_immediate().await?;
    if insert_route_in(&mut tx, route).await? == 0 {
        return Err(AppError::conflict(ROUTE_CONFLICT));
    }
    tx.commit().await?;
    Ok(())
}

pub async fn update_route(db: &Db, route: &RouteRecord, now: i64) -> Result<(), AppError> {
    let mut tx = db.begin_immediate().await?;
    let result = sqlx::query(
        "UPDATE model_routes SET upstream_model = ?, priority = ?, weight = ?, enabled = ?, \
         updated_at = ? WHERE id = ? AND model_id = ?",
    )
    .bind(&route.upstream_model)
    .bind(route.priority)
    .bind(i64::from(route.weight))
    .bind(bool_to_int(route.enabled))
    .bind(now)
    .bind(&route.id)
    .bind(&route.model_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| constraint_error(e, ROUTE_CONFLICT))?;
    if result.rows_affected() == 0 {
        return Err(AppError::not_found("route"));
    }
    tx.commit().await?;
    Ok(())
}

pub async fn delete_route(db: &Db, model_id: &ModelId, route_id: &RouteId) -> Result<(), AppError> {
    let mut tx = db.begin_immediate().await?;
    let result = sqlx::query("DELETE FROM model_routes WHERE id = ? AND model_id = ?")
        .bind(route_id)
        .bind(model_id)
        .execute(&mut *tx)
        .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::not_found("route"));
    }
    tx.commit().await?;
    Ok(())
}

/// What [`upsert_discovered`] changed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UpsertOutcome {
    pub model_created: bool,
    pub route_created: bool,
}

/// Attaches a discovered upstream model to `backend`: creates the public
/// model when no model has that name yet, then adds the route. Two hosts
/// serving the same model name become two routes of one model.
pub async fn upsert_discovered(
    db: &Db,
    backend: &BackendRecord,
    found: &DiscoveredModel,
    now: i64,
) -> Result<UpsertOutcome, AppError> {
    if !is_valid_model_name(&found.id) {
        return Ok(UpsertOutcome::default());
    }
    let mut tx = db.begin_immediate().await?;
    let existing: Option<(ModelId,)> = sqlx::query_as("SELECT id FROM models WHERE name = ?")
        .bind(&found.id)
        .fetch_optional(&mut *tx)
        .await?;
    let mut outcome = UpsertOutcome::default();
    let model_id = match existing {
        Some((id,)) => id,
        None => {
            let mut model = ModelRecord::new(&found.id, found.kind, ModelSource::Discovery, now);
            model.display_name = found.display_name.clone().unwrap_or_default();
            model.capabilities = found.capabilities.clone();
            model.context_window = found.context_window.filter(|&n| n > 0);
            model.max_output_tokens = found.max_output_tokens.filter(|&n| n > 0);
            insert_model_in(&mut tx, &model).await?;
            outcome.model_created = true;
            model.id
        }
    };
    let route = RouteRecord::new(model_id, backend, &found.id, now);
    outcome.route_created = insert_route_in(&mut tx, &route).await? > 0;
    tx.commit().await?;
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProviderKind;
    use crate::db::backends;
    use crate::net::NetworkScope;

    async fn backend(db: &Db, name: &str, port: u16) -> BackendRecord {
        let record = BackendRecord::new(
            name,
            ProviderKind::Ollama,
            format!("http://127.0.0.1:{port}"),
            NetworkScope::Loopback,
            10,
        );
        backends::insert(db, &record).await.expect("backend");
        record
    }

    fn tier(min: u64, input: i64) -> PriceTier {
        PriceTier {
            min_input_tokens: min,
            input_micro_usd_per_mtok: input,
            output_micro_usd_per_mtok: input * 5,
            ..PriceTier::default()
        }
    }

    #[test]
    fn model_name_rules() {
        for ok in ["qwen3:8b", "hf.co/org/model@main", "gpt-4.1_mini"] {
            assert!(is_valid_model_name(ok), "{ok}");
        }
        let long = "a".repeat(129);
        for bad in [
            "",
            "has space",
            "emoji\u{1f600}",
            "semi;colon",
            long.as_str(),
        ] {
            assert!(!is_valid_model_name(bad), "{bad}");
        }
    }

    #[tokio::test]
    async fn model_crud_and_tiered_prices() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let mut model = ModelRecord::new("claude-x", ModelKind::Chat, ModelSource::Admin, 10);
        model.capabilities = vec![ModelCapability::Tools, ModelCapability::Vision];
        model.context_window = Some(200_000);
        insert_model(&db, &model).await.expect("insert");
        let dup = ModelRecord::new("claude-x", ModelKind::Chat, ModelSource::Admin, 10);
        assert_eq!(
            insert_model(&db, &dup)
                .await
                .expect_err("dup")
                .status_code(),
            409
        );
        assert_eq!(
            get_model(&db, &model.id).await.expect("get"),
            Some(model.clone())
        );

        model.visible = false;
        model.max_output_tokens = Some(8192);
        update_model(&db, &model, 20).await.expect("update");
        let stored = find_model(&db, "claude-x")
            .await
            .expect("find")
            .expect("row");
        assert!(!stored.visible && stored.max_output_tokens == Some(8192));

        let saved = replace_prices(&db, &model.id, &[tier(200_000, 6), tier(0, 3)], 30)
            .await
            .expect("prices");
        assert_eq!(saved, vec![tier(0, 3), tier(200_000, 6)]);
        let saved = replace_prices(&db, &model.id, &[tier(0, 1)], 31)
            .await
            .expect("replace");
        assert_eq!(model_prices(&db, &model.id).await.expect("read"), saved);
        let err = replace_prices(&db, &model.id, &[tier(0, 1), tier(0, 2)], 32)
            .await
            .expect_err("duplicate thresholds");
        assert_eq!(err.status_code(), 409);
        assert_eq!(
            model_prices(&db, &model.id).await.expect("read"),
            saved,
            "rolled back"
        );
        let missing = ModelId::from("missing");
        assert_eq!(
            replace_prices(&db, &missing, &[], 33)
                .await
                .expect_err("missing")
                .status_code(),
            404
        );

        delete_model(&db, &model.id).await.expect("delete");
        assert!(list_prices(&db).await.expect("prices").is_empty());
        assert!(list_models(&db).await.expect("models").is_empty());
    }

    #[tokio::test]
    async fn route_crud() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let ollama = backend(&db, "ollama", 11434).await;
        let model = ModelRecord::new("qwen3:8b", ModelKind::Chat, ModelSource::Admin, 1);
        insert_model(&db, &model).await.expect("model");
        let mut route = RouteRecord::new(model.id.clone(), &ollama, "qwen3:8b", 2);
        insert_route(&db, &route).await.expect("route");
        let mut again = route.clone();
        again.id = RouteId::new_v7();
        assert_eq!(
            insert_route(&db, &again)
                .await
                .expect_err("dup")
                .status_code(),
            409
        );
        let mut dangling = route.clone();
        dangling.id = RouteId::new_v7();
        dangling.backend_id = BackendId::from("nope");
        assert_eq!(
            insert_route(&db, &dangling)
                .await
                .expect_err("fk")
                .status_code(),
            400
        );

        route.weight = 4;
        route.enabled = false;
        update_route(&db, &route, 3).await.expect("update");
        let stored = model_routes(&db, &model.id).await.expect("routes");
        assert_eq!(stored.len(), 1);
        assert!(stored[0].weight == 4 && !stored[0].enabled && stored[0].updated_at == 3);

        let other = ModelId::from("other");
        assert_eq!(
            delete_route(&db, &other, &route.id)
                .await
                .expect_err("scoped")
                .status_code(),
            404
        );
        delete_route(&db, &model.id, &route.id)
            .await
            .expect("delete");
        assert!(list_routes(&db).await.expect("routes").is_empty());
    }

    #[tokio::test]
    async fn discovered_models_merge_into_one_load_balanced_model() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let first = backend(&db, "gpu-a", 11434).await;
        let second = backend(&db, "gpu-b", 11435).await;
        let found = DiscoveredModel {
            id: "qwen3:8b".into(),
            display_name: None,
            kind: ModelKind::Chat,
            capabilities: vec![ModelCapability::Tools],
            context_window: Some(32_768),
            max_output_tokens: Some(0),
            owned_by: None,
        };
        let created = upsert_discovered(&db, &first, &found, 5)
            .await
            .expect("first");
        assert_eq!(
            created,
            UpsertOutcome {
                model_created: true,
                route_created: true
            }
        );
        let attached = upsert_discovered(&db, &second, &found, 6)
            .await
            .expect("second");
        assert_eq!(
            attached,
            UpsertOutcome {
                model_created: false,
                route_created: true
            }
        );
        let repeat = upsert_discovered(&db, &second, &found, 7)
            .await
            .expect("repeat");
        assert_eq!(repeat, UpsertOutcome::default());

        let models = list_models(&db).await.expect("models");
        assert_eq!(models.len(), 1);
        assert_eq!(models[0].source, ModelSource::Discovery);
        assert_eq!(models[0].max_output_tokens, None);
        let routes = model_routes(&db, &models[0].id).await.expect("routes");
        let mut backends: Vec<_> = routes.iter().map(|r| r.backend_id.clone()).collect();
        backends.sort();
        let mut expected = vec![first.id.clone(), second.id.clone()];
        expected.sort();
        assert_eq!(backends, expected);
        assert!(routes.iter().all(|r| r.priority == 0 && r.weight == 1));

        let odd = DiscoveredModel {
            id: "bad name".into(),
            ..found
        };
        let skipped = upsert_discovered(&db, &first, &odd, 8).await.expect("skip");
        assert_eq!(skipped, UpsertOutcome::default());
    }
}
