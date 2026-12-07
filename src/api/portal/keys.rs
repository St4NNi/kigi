//! `/api/portal/keys`: the caller's own API keys. Every query is scoped by
//! the session user. Key settings may only narrow the user's policy, and the
//! plaintext key appears only in the `201` create and rotate responses.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use secrecy::{ExposeSecret, SecretString};
use serde_json::json;

use crate::api::authn::{ApiJson, audit_event, no_store, record_audit};
use crate::api::dto::identity::{
    ApiKeySummary, CreateKeyRequest, CreatedKeyResponse, KeyListResponse, RotateKeyRequest,
    RotatedKeyResponse,
};
use crate::api::errors::ApiError;
use crate::api::extract::{RequestContext, RequireSession};
use crate::auth::apikey;
use crate::auth::principal::{KeyScope, PolicySnapshot};
use crate::crypto::token::generate_api_key;
use crate::db::keys::{self, NewApiKey, OldKeyFate};
use crate::error::AppError;
use crate::ids::{ApiKeyId, UserId};
use crate::state::{AppState, AuditOutcome};

pub const MAX_KEY_NAME_CHARS: usize = 100;
pub const MAX_PATTERN_CHARS: usize = 200;
pub const MAX_SERVER_ID_CHARS: usize = 128;
/// Longest overlap of old and new key during a rotation (7 days).
pub const MAX_GRACE_SECS: i64 = 7 * 24 * 3600;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/portal/keys", get(list).post(create))
        .route("/api/portal/keys/{id}", delete(revoke))
        .route("/api/portal/keys/{id}/rotate", post(rotate))
}

fn clean_text(value: &str, max: usize, what: &str) -> Result<String, AppError> {
    let value = value.trim();
    if value.is_empty() || value.chars().count() > max || value.chars().any(char::is_control) {
        return Err(AppError::bad_request(format!(
            "{what} must have 1 to {max} printable characters"
        )));
    }
    Ok(value.to_owned())
}

fn validate_scopes(
    policy: &PolicySnapshot,
    scopes: Option<Vec<KeyScope>>,
) -> Result<Vec<KeyScope>, AppError> {
    let mut scopes = scopes.unwrap_or_else(|| vec![KeyScope::Inference]);
    scopes.sort();
    scopes.dedup();
    if scopes.is_empty() {
        return Err(AppError::bad_request("an API key needs at least one scope"));
    }
    if scopes.contains(&KeyScope::Mcp) && !policy.mcp_enabled {
        return Err(AppError::forbidden("your policy does not allow MCP access"));
    }
    Ok(scopes)
}

/// Whether every model `pattern` matches is also allowed by the policy.
pub fn pattern_within(policy_patterns: &[String], pattern: &str) -> bool {
    let is_prefix = pattern.ends_with('*');
    policy_patterns
        .iter()
        .any(|allowed| match allowed.strip_suffix('*') {
            Some(prefix) => pattern.starts_with(prefix),
            None => !is_prefix && allowed == pattern,
        })
}

fn validate_patterns(
    policy: &PolicySnapshot,
    patterns: Option<Vec<String>>,
) -> Result<Vec<String>, AppError> {
    let mut out = Vec::new();
    for pattern in patterns.unwrap_or_default() {
        let pattern = clean_text(&pattern, MAX_PATTERN_CHARS, "a model pattern")?;
        let star_inside = pattern.trim_end_matches('*').contains('*') || pattern.ends_with("**");
        if star_inside || pattern.chars().any(char::is_whitespace) {
            return Err(AppError::bad_request(
                "model patterns are exact names or end with a single '*'",
            ));
        }
        if !pattern_within(&policy.model_patterns, &pattern) {
            return Err(AppError::forbidden(format!(
                "model pattern {pattern:?} is outside your policy"
            )));
        }
        if !out.contains(&pattern) {
            out.push(pattern);
        }
    }
    Ok(out)
}

fn validate_servers(servers: Option<Vec<String>>) -> Result<Vec<String>, AppError> {
    let mut out = Vec::new();
    for server in servers.unwrap_or_default() {
        let server = clean_text(&server, MAX_SERVER_ID_CHARS, "an MCP server ID")?;
        if !out.contains(&server) {
            out.push(server);
        }
    }
    Ok(out)
}

/// A key limit: non-negative and not above the policy limit.
fn narrow(value: Option<i64>, policy: Option<i64>, what: &str) -> Result<Option<i64>, AppError> {
    match (value, policy) {
        (Some(v), _) if v < 0 => Err(AppError::bad_request(format!(
            "{what} must not be negative"
        ))),
        (Some(v), Some(max)) if v > max => Err(AppError::bad_request(format!(
            "{what} exceeds your policy limit of {max}"
        ))),
        (value, _) => Ok(value),
    }
}

/// Requested TTL capped by the policy; the policy maximum is the default.
fn key_ttl(policy: &PolicySnapshot, ttl: Option<i64>) -> Result<Option<i64>, AppError> {
    match (ttl, policy.api_key_max_ttl_secs) {
        (Some(ttl), _) if ttl <= 0 => Err(AppError::bad_request("ttl_secs must be positive")),
        (Some(ttl), Some(max)) if ttl > max => Err(AppError::bad_request(format!(
            "ttl_secs exceeds your policy maximum of {max} seconds"
        ))),
        (None, max) => Ok(max),
        (ttl, _) => Ok(ttl),
    }
}

/// Validated settings of a key to mint.
struct KeyFields {
    name: String,
    scopes: Vec<KeyScope>,
    model_patterns: Vec<String>,
    mcp_servers: Vec<String>,
    /// rpm, tpm, daily budget, monthly budget.
    limits: [Option<i64>; 4],
    expires_at: Option<i64>,
}

fn validated_fields(
    policy: &PolicySnapshot,
    request: CreateKeyRequest,
    now: i64,
) -> Result<KeyFields, AppError> {
    let limits = [
        narrow(
            request.rpm_limit,
            policy.rpm_limit.map(i64::from),
            "rpm_limit",
        )?,
        narrow(
            request.tpm_limit,
            policy.tpm_limit.map(i64::from),
            "tpm_limit",
        )?,
        narrow(
            request.daily_budget_nusd,
            policy.daily_budget_nusd,
            "daily_budget_nusd",
        )?,
        narrow(
            request.monthly_budget_nusd,
            policy.monthly_budget_nusd,
            "monthly_budget_nusd",
        )?,
    ];
    Ok(KeyFields {
        name: clean_text(&request.name, MAX_KEY_NAME_CHARS, "the key name")?,
        scopes: validate_scopes(policy, request.scopes)?,
        model_patterns: validate_patterns(policy, request.model_patterns)?,
        mcp_servers: validate_servers(request.mcp_servers)?,
        limits,
        expires_at: key_ttl(policy, request.ttl_secs)?.map(|ttl| now.saturating_add(ttl)),
    })
}

/// Mints a key secret and the row to store for it.
fn mint(state: &AppState, user_id: &UserId, fields: KeyFields) -> (NewApiKey, SecretString) {
    let generated = generate_api_key(state.keys.api_key_pepper.expose());
    let [rpm_limit, tpm_limit, daily_budget_nusd, monthly_budget_nusd] = fields.limits;
    let key = NewApiKey {
        user_id: user_id.clone(),
        name: fields.name,
        digest: generated.digest,
        display_hint: generated.display_hint,
        scopes: fields.scopes,
        model_patterns: fields.model_patterns,
        mcp_servers: fields.mcp_servers,
        rpm_limit,
        tpm_limit,
        daily_budget_nusd,
        monthly_budget_nusd,
        expires_at: fields.expires_at,
    };
    (key, generated.secret)
}

async fn list(
    State(state): State<AppState>,
    RequireSession(principal): RequireSession,
) -> Result<Json<KeyListResponse>, ApiError> {
    let keys = keys::list_for_user(&state.db, &principal.user_id).await?;
    Ok(Json(KeyListResponse {
        keys: keys.iter().map(ApiKeySummary::from).collect(),
    }))
}

async fn create(
    State(state): State<AppState>,
    RequireSession(principal): RequireSession,
    ctx: RequestContext,
    ApiJson(request): ApiJson<CreateKeyRequest>,
) -> Result<Response, ApiError> {
    let now = state.clock.now_unix();
    let fields = validated_fields(&principal.policy, request, now)?;
    let (spec, secret) = mint(&state, &principal.user_id, fields);
    let row = keys::create(&state.db, &spec, principal.policy.max_api_keys, now).await?;
    let event = audit_event(&principal, &ctx, "api_key.create", AuditOutcome::Success)
        .target("api_key", row.id.as_str())
        .details(json!({
            "name": row.name,
            "scopes": row.scopes(),
            "expires_at": row.expires_at,
        }));
    record_audit(&state, event).await;
    let body = CreatedKeyResponse {
        key: ApiKeySummary::from(&row),
        plaintext_key: secret.expose_secret().to_owned(),
    };
    Ok(no_store((StatusCode::CREATED, Json(body)).into_response()))
}

async fn revoke(
    State(state): State<AppState>,
    RequireSession(principal): RequireSession,
    ctx: RequestContext,
    Path(id): Path<ApiKeyId>,
) -> Result<StatusCode, ApiError> {
    let now = state.clock.now_unix();
    let row = keys::revoke_for_user(&state.db, &principal.user_id, &id, now)
        .await?
        .ok_or_else(|| AppError::not_found("API key"))?;
    apikey::invalidate_row(&row).await;
    let event = audit_event(&principal, &ctx, "api_key.revoke", AuditOutcome::Success)
        .target("api_key", row.id.as_str())
        .details(json!({ "name": row.name }));
    record_audit(&state, event).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Rotation keeps name, scopes and restrictions, re-applies the current
/// policy, and revokes the old key now or after `grace_secs`.
async fn rotate(
    State(state): State<AppState>,
    RequireSession(principal): RequireSession,
    ctx: RequestContext,
    Path(id): Path<ApiKeyId>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let request: RotateKeyRequest = if body.iter().all(u8::is_ascii_whitespace) {
        RotateKeyRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|err| AppError::bad_request(format!("invalid request body: {err}")))?
    };
    let grace = match request.grace_secs {
        Some(grace) if !(0..=MAX_GRACE_SECS).contains(&grace) => {
            return Err(AppError::bad_request(format!(
                "grace_secs must be between 0 and {MAX_GRACE_SECS}"
            ))
            .into());
        }
        Some(grace) if grace > 0 => Some(grace),
        _ => None,
    };
    let now = state.clock.now_unix();
    let policy = &principal.policy;
    let old = keys::get_for_user(&state.db, &principal.user_id, &id)
        .await?
        .filter(|key| key.is_active(now))
        .ok_or_else(|| AppError::not_found("API key"))?;
    let scopes: Vec<KeyScope> = old
        .scopes()
        .into_iter()
        .filter(|scope| *scope != KeyScope::Mcp || policy.mcp_enabled)
        .collect();
    if scopes.is_empty() {
        return Err(AppError::forbidden("your policy no longer allows this key's scopes").into());
    }
    let clamp = |value: Option<i64>, max: Option<i64>| match (value, max) {
        (Some(v), Some(m)) => Some(v.min(m)),
        (v, _) => v,
    };
    let original_ttl = old.expires_at.map(|at| at - old.created_at);
    let ttl = match (original_ttl, policy.api_key_max_ttl_secs) {
        (Some(ttl), Some(max)) => Some(ttl.min(max)),
        (None, max) => max,
        (ttl, None) => ttl,
    };
    let fields = KeyFields {
        name: old.name.clone(),
        scopes,
        model_patterns: old.model_patterns(),
        mcp_servers: old.mcp_servers().into_iter().map(String::from).collect(),
        limits: [
            clamp(old.rpm_limit, policy.rpm_limit.map(i64::from)),
            clamp(old.tpm_limit, policy.tpm_limit.map(i64::from)),
            clamp(old.daily_budget_nusd, policy.daily_budget_nusd),
            clamp(old.monthly_budget_nusd, policy.monthly_budget_nusd),
        ],
        expires_at: ttl.map(|ttl| now.saturating_add(ttl.max(1))),
    };
    let (spec, secret) = mint(&state, &principal.user_id, fields);
    let fate = grace.map_or(OldKeyFate::RevokeNow, |grace| {
        OldKeyFate::ExpireAt(now.saturating_add(grace))
    });
    let (created, previous) =
        keys::rotate_for_user(&state.db, &principal.user_id, &id, &spec, fate, now).await?;
    apikey::invalidate_row(&previous).await;
    let event = audit_event(&principal, &ctx, "api_key.rotate", AuditOutcome::Success)
        .target("api_key", created.id.as_str())
        .details(json!({
            "previous_key_id": previous.id,
            "grace_secs": grace,
        }));
    record_audit(&state, event).await;
    let body = RotatedKeyResponse {
        key: ApiKeySummary::from(&created),
        plaintext_key: secret.expose_secret().to_owned(),
        previous_key_id: previous.id,
    };
    Ok(no_store((StatusCode::CREATED, Json(body)).into_response()))
}

