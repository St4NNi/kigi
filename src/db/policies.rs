//! `policies` and policy snapshot loading.
//! Owned by the quota, pricing and usage workstream.

use serde::Serialize;
use sqlx::SqliteExecutor;

use super::Db;
use crate::auth::principal::PolicySnapshot;
use crate::error::AppError;
use crate::ids::PolicyId;

const COLUMNS: &str = "id, name, description, is_default, model_patterns, max_api_keys, \
     api_key_max_ttl_secs, rpm_limit, tpm_limit, max_concurrency, max_output_tokens, \
     daily_budget_nusd, monthly_budget_nusd, mcp_enabled, created_at, updated_at";
const MAX_NAME_CHARS: usize = 64;
const MAX_DESCRIPTION_CHARS: usize = 1024;
const MAX_PATTERN_CHARS: usize = 256;

/// The fields an administrator sets on a policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyFields {
    pub name: String,
    pub description: String,
    pub is_default: bool,
    /// Exact model names or prefixes ending in `*`.
    pub model_patterns: Vec<String>,
    pub max_api_keys: u32,
    pub api_key_max_ttl_secs: Option<i64>,
    pub rpm_limit: Option<u32>,
    pub tpm_limit: Option<u32>,
    pub max_concurrency: Option<u32>,
    pub max_output_tokens: Option<u32>,
    pub daily_budget_nusd: Option<i64>,
    pub monthly_budget_nusd: Option<i64>,
    pub mcp_enabled: bool,
}

impl Default for PolicyFields {
    /// The schema defaults.
    fn default() -> Self {
        Self {
            name: String::new(),
            description: String::new(),
            is_default: false,
            model_patterns: vec!["*".to_owned()],
            max_api_keys: 10,
            api_key_max_ttl_secs: None,
            rpm_limit: None,
            tpm_limit: None,
            max_concurrency: None,
            max_output_tokens: None,
            daily_budget_nusd: None,
            monthly_budget_nusd: None,
            mcp_enabled: true,
        }
    }
}

impl PolicyFields {
    pub fn validate(&self) -> Result<(), AppError> {
        let name = self.name.trim();
        if name.is_empty() || name.chars().count() > MAX_NAME_CHARS || name != self.name {
            return Err(AppError::bad_request(format!(
                "name must be 1 to {MAX_NAME_CHARS} characters without surrounding spaces"
            )));
        }
        if name.chars().any(char::is_control) {
            return Err(AppError::bad_request(
                "name must not contain control characters",
            ));
        }
        if self.description.chars().count() > MAX_DESCRIPTION_CHARS {
            return Err(AppError::bad_request(format!(
                "description must be at most {MAX_DESCRIPTION_CHARS} characters"
            )));
        }
        for pattern in &self.model_patterns {
            let prefix = pattern.strip_suffix('*').unwrap_or(pattern);
            if pattern.is_empty()
                || pattern.chars().count() > MAX_PATTERN_CHARS
                || prefix.contains('*')
                || pattern.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(AppError::bad_request(format!(
                    "invalid model pattern {pattern:?}: use an exact name or a prefix ending in '*'"
                )));
            }
        }
        if self.api_key_max_ttl_secs.is_some_and(|ttl| ttl <= 0) {
            return Err(AppError::bad_request(
                "api_key_max_ttl_secs must be positive",
            ));
        }
        if self.max_output_tokens == Some(0) {
            return Err(AppError::bad_request("max_output_tokens must be positive"));
        }
        if self.daily_budget_nusd.is_some_and(|b| b < 0)
            || self.monthly_budget_nusd.is_some_and(|b| b < 0)
        {
            return Err(AppError::bad_request("budgets must not be negative"));
        }
        Ok(())
    }
}

/// A stored policy (also the admin API `PolicyDto`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Policy {
    pub id: PolicyId,
    #[serde(flatten)]
    pub fields: PolicyFields,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Policy {
    pub fn snapshot(&self) -> PolicySnapshot {
        let fields = &self.fields;
        PolicySnapshot {
            id: self.id.clone(),
            name: fields.name.clone(),
            model_patterns: fields.model_patterns.clone(),
            max_api_keys: fields.max_api_keys,
            api_key_max_ttl_secs: fields.api_key_max_ttl_secs,
            rpm_limit: fields.rpm_limit,
            tpm_limit: fields.tpm_limit,
            max_concurrency: fields.max_concurrency,
            max_output_tokens: fields.max_output_tokens,
            daily_budget_nusd: fields.daily_budget_nusd,
            monthly_budget_nusd: fields.monthly_budget_nusd,
            mcp_enabled: fields.mcp_enabled,
        }
    }
}

#[derive(sqlx::FromRow)]
struct PolicyRow {
    id: PolicyId,
    name: String,
    description: String,
    is_default: bool,
    model_patterns: String,
    max_api_keys: i64,
    api_key_max_ttl_secs: Option<i64>,
    rpm_limit: Option<i64>,
    tpm_limit: Option<i64>,
    max_concurrency: Option<i64>,
    max_output_tokens: Option<i64>,
    daily_budget_nusd: Option<i64>,
    monthly_budget_nusd: Option<i64>,
    mcp_enabled: bool,
    created_at: i64,
    updated_at: i64,
}

fn to_u32(value: i64) -> u32 {
    u32::try_from(value.max(0)).unwrap_or(u32::MAX)
}

impl PolicyRow {
    fn into_policy(self) -> Result<Policy, AppError> {
        let model_patterns = serde_json::from_str(&self.model_patterns)?;
        Ok(Policy {
            id: self.id,
            fields: PolicyFields {
                name: self.name,
                description: self.description,
                is_default: self.is_default,
                model_patterns,
                max_api_keys: to_u32(self.max_api_keys),
                api_key_max_ttl_secs: self.api_key_max_ttl_secs,
                rpm_limit: self.rpm_limit.map(to_u32),
                tpm_limit: self.tpm_limit.map(to_u32),
                max_concurrency: self.max_concurrency.map(to_u32),
                max_output_tokens: self.max_output_tokens.map(to_u32),
                daily_budget_nusd: self.daily_budget_nusd,
                monthly_budget_nusd: self.monthly_budget_nusd,
                mcp_enabled: self.mcp_enabled,
            },
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

fn name_conflict(err: sqlx::Error) -> AppError {
    match err.as_database_error() {
        Some(db_err) if db_err.is_unique_violation() => {
            AppError::conflict("a policy with this name already exists")
        }
        _ => AppError::from(err),
    }
}

/// Every policy, the default first.
pub async fn list<'e>(executor: impl SqliteExecutor<'e>) -> Result<Vec<Policy>, AppError> {
    let sql = format!("SELECT {COLUMNS} FROM policies ORDER BY is_default DESC, name");
    let rows: Vec<PolicyRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .fetch_all(executor)
        .await?;
    rows.into_iter().map(PolicyRow::into_policy).collect()
}

pub async fn get<'e>(
    executor: impl SqliteExecutor<'e>,
    id: &PolicyId,
) -> Result<Option<Policy>, AppError> {
    let sql = format!("SELECT {COLUMNS} FROM policies WHERE id = ?");
    let row: Option<PolicyRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(executor)
        .await?;
    row.map(PolicyRow::into_policy).transpose()
}

/// The effective policy of a user: `policy_id`, or the default policy when
/// it is `None` or no longer exists.
pub async fn load_snapshot(
    db: &Db,
    policy_id: Option<&PolicyId>,
) -> Result<PolicySnapshot, AppError> {
    let sql = format!(
        "SELECT {COLUMNS} FROM policies WHERE id = ?1 OR is_default = 1 \
         ORDER BY (id = ?1) DESC LIMIT 1"
    );
    let row: Option<PolicyRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(policy_id)
        .fetch_optional(&db.read)
        .await?;
    let policy = row
        .ok_or_else(|| AppError::internal("no default policy"))?
        .into_policy()?;
    Ok(policy.snapshot())
}

async fn write_fields(
    conn: &mut sqlx::SqliteConnection,
    id: &PolicyId,
    fields: &PolicyFields,
    now: i64,
    insert: bool,
) -> Result<(), AppError> {
    if fields.is_default {
        sqlx::query(
            "UPDATE policies SET is_default = 0, updated_at = ? WHERE is_default = 1 AND id <> ?",
        )
        .bind(now)
        .bind(id)
        .execute(&mut *conn)
        .await?;
    }
    let sql = if insert {
        "INSERT INTO policies (name, description, is_default, model_patterns, max_api_keys, \
         api_key_max_ttl_secs, rpm_limit, tpm_limit, max_concurrency, max_output_tokens, \
         daily_budget_nusd, monthly_budget_nusd, mcp_enabled, updated_at, id, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?14)"
    } else {
        "UPDATE policies SET name = ?1, description = ?2, is_default = ?3, model_patterns = ?4, \
         max_api_keys = ?5, api_key_max_ttl_secs = ?6, rpm_limit = ?7, tpm_limit = ?8, \
         max_concurrency = ?9, max_output_tokens = ?10, daily_budget_nusd = ?11, \
         monthly_budget_nusd = ?12, mcp_enabled = ?13, updated_at = ?14 WHERE id = ?15"
    };
    sqlx::query(sql)
        .bind(&fields.name)
        .bind(&fields.description)
        .bind(fields.is_default)
        .bind(serde_json::to_string(&fields.model_patterns)?)
        .bind(i64::from(fields.max_api_keys))
        .bind(fields.api_key_max_ttl_secs)
        .bind(fields.rpm_limit.map(i64::from))
        .bind(fields.tpm_limit.map(i64::from))
        .bind(fields.max_concurrency.map(i64::from))
        .bind(fields.max_output_tokens.map(i64::from))
        .bind(fields.daily_budget_nusd)
        .bind(fields.monthly_budget_nusd)
        .bind(fields.mcp_enabled)
        .bind(now)
        .bind(id)
        .execute(&mut *conn)
        .await
        .map_err(name_conflict)?;
    Ok(())
}

/// Creates a policy. Marking it default moves the flag from the old default.
pub async fn create(db: &Db, now: i64, fields: PolicyFields) -> Result<Policy, AppError> {
    fields.validate()?;
    let id = PolicyId::new_v7();
    let mut tx = db.begin_immediate().await?;
    write_fields(&mut tx, &id, &fields, now, true).await?;
    let policy = get(&mut *tx, &id)
        .await?
        .ok_or_else(|| AppError::internal("created policy vanished"))?;
    tx.commit().await?;
    Ok(policy)
}

/// Applies `edit` to the stored fields. Exactly one default policy always
/// exists: the default flag can be moved to another policy, never cleared.
pub async fn update(
    db: &Db,
    now: i64,
    id: &PolicyId,
    edit: impl FnOnce(&mut PolicyFields),
) -> Result<Policy, AppError> {
    let mut tx = db.begin_immediate().await?;
    let current = get(&mut *tx, id)
        .await?
        .ok_or_else(|| AppError::not_found("policy"))?;
    let mut fields = current.fields.clone();
    edit(&mut fields);
    fields.validate()?;
    if current.fields.is_default && !fields.is_default {
        return Err(AppError::conflict(
            "the default policy stays default until another policy is made default",
        ));
    }
    write_fields(&mut tx, id, &fields, now, false).await?;
    let policy = get(&mut *tx, id)
        .await?
        .ok_or_else(|| AppError::internal("updated policy vanished"))?;
    tx.commit().await?;
    Ok(policy)
}

/// Deletes a policy that is not the default, not assigned to any user and
/// not mapped to an OIDC group.
pub async fn delete(db: &Db, id: &PolicyId) -> Result<(), AppError> {
    let mut tx = db.begin_immediate().await?;
    let policy = get(&mut *tx, id)
        .await?
        .ok_or_else(|| AppError::not_found("policy"))?;
    if policy.fields.is_default {
        return Err(AppError::conflict("the default policy cannot be deleted"));
    }
    let (users,): (i64,) = sqlx::query_as("SELECT count(*) FROM users WHERE policy_id = ?")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    if users > 0 {
        return Err(AppError::conflict(format!(
            "the policy is assigned to {users} users; assign them another policy first"
        )));
    }
    let (mapped,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM settings, json_each(settings.value, '$.group_policies') \
         WHERE settings.key = ? AND json_each.value = ?",
    )
    .bind(crate::auth::oidc::SETTINGS_KEY)
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    if mapped > 0 {
        return Err(AppError::conflict(
            "the policy is mapped to single sign-on groups; remove the mapping first",
        ));
    }
    sqlx::query("DELETE FROM policies WHERE id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::DEFAULT_POLICY_ID;

    fn named(name: &str) -> PolicyFields {
        PolicyFields {
            name: name.to_owned(),
            ..PolicyFields::default()
        }
    }

    #[tokio::test]
    async fn crud_keeps_exactly_one_default() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let team = create(
            &db,
            10,
            PolicyFields {
                model_patterns: vec!["llama*".into(), "qwen3".into()],
                daily_budget_nusd: Some(5_000_000_000),
                rpm_limit: Some(30),
                ..named("team")
            },
        )
        .await
        .expect("create");
        assert_eq!(team.fields.model_patterns, vec!["llama*", "qwen3"]);
        assert_eq!(team.created_at, 10);
        let all = list(&db.read).await.expect("list");
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].id.as_str(), DEFAULT_POLICY_ID);

        let team = update(&db, 20, &team.id, |f| {
            f.is_default = true;
            f.rpm_limit = None;
        })
        .await
        .expect("make default");
        assert!(team.fields.is_default && team.fields.rpm_limit.is_none());
        let old = get(&db.read, &PolicyId::from(DEFAULT_POLICY_ID))
            .await
            .expect("get")
            .expect("old default");
        assert!(!old.fields.is_default);
        let err = update(&db, 30, &team.id, |f| f.is_default = false)
            .await
            .expect_err("cannot clear default");
        assert!(matches!(err, AppError::Conflict(_)));
        let err = delete(&db, &team.id).await.expect_err("default");
        assert!(matches!(err, AppError::Conflict(_)));
        delete(&db, &old.id)
            .await
            .expect("old default is deletable now");
        assert!(matches!(
            delete(&db, &old.id).await,
            Err(AppError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn assigned_policies_and_duplicate_names_conflict() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let team = create(&db, 1, named("team")).await.expect("create");
        let err = create(&db, 1, named("team")).await.expect_err("duplicate");
        assert!(matches!(err, AppError::Conflict(_)));
        sqlx::query(
            "INSERT INTO users (id, login, policy_id, created_at, updated_at) VALUES ('u1', 'u1', ?, 0, 0)",
        )
        .bind(&team.id)
        .execute(&db.write)
        .await
        .expect("user");
        let err = delete(&db, &team.id).await.expect_err("assigned");
        assert!(matches!(err, AppError::Conflict(_)));
    }

    #[tokio::test]
    async fn policies_mapped_to_oidc_groups_conflict() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let team = create(&db, 1, named("team")).await.expect("create");
        let mapped = serde_json::json!({ "group_policies": { "staff": team.id } });
        let store = |value: String| {
            sqlx::query(
                "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, 0) \
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            )
            .bind(crate::auth::oidc::SETTINGS_KEY)
            .bind(value)
            .execute(&db.write)
        };
        store(mapped.to_string()).await.expect("settings");
        let err = delete(&db, &team.id).await.expect_err("mapped");
        assert!(matches!(err, AppError::Conflict(_)));
        store(r#"{"group_policies":{}}"#.to_owned())
            .await
            .expect("settings");
        delete(&db, &team.id).await.expect("no longer mapped");
    }

    #[tokio::test]
    async fn snapshot_falls_back_to_the_default() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let team = create(
            &db,
            1,
            PolicyFields {
                monthly_budget_nusd: Some(7),
                ..named("team")
            },
        )
        .await
        .expect("create");
        let snapshot = load_snapshot(&db, Some(&team.id)).await.expect("team");
        assert_eq!(
            (snapshot.name.as_str(), snapshot.monthly_budget_nusd),
            ("team", Some(7))
        );
        let fallback = load_snapshot(&db, Some(&PolicyId::from("gone")))
            .await
            .expect("gone");
        assert_eq!(fallback.id.as_str(), DEFAULT_POLICY_ID);
        assert_eq!(fallback.rpm_limit, Some(120));
        let none = load_snapshot(&db, None).await.expect("none");
        assert_eq!(none.id.as_str(), DEFAULT_POLICY_ID);
    }

    #[test]
    fn validation_rejects_bad_input() {
        assert!(named("ok").validate().is_ok());
        for bad in [
            named(""),
            named(" padded"),
            named(&"x".repeat(65)),
            PolicyFields {
                model_patterns: vec!["*-mini".into()],
                ..named("p")
            },
            PolicyFields {
                model_patterns: vec![String::new()],
                ..named("p")
            },
            PolicyFields {
                max_output_tokens: Some(0),
                ..named("p")
            },
            PolicyFields {
                daily_budget_nusd: Some(-1),
                ..named("p")
            },
            PolicyFields {
                api_key_max_ttl_secs: Some(0),
                ..named("p")
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
    }
}
