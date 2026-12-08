//! API key authentication for `/v1/*` and `/mcp`: `Authorization: Bearer
//! kigi_...` or `x-api-key: kigi_...`, looked up by HMAC-SHA-256 digest
//! through a short-lived cache. Revocation, rotation and user changes must
//! call [`invalidate_key`] or [`invalidate_user`].

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use http::{HeaderMap, header};
use moka::future::Cache;
use serde::{Deserialize, Serialize};

use super::principal::{AuthVia, KeyScope, PolicySnapshot, Principal, UserRole, UserStatus};
use crate::crypto::token::{api_key_digest, looks_like_api_key};
use crate::db::keys::{self, ApiKeyRow};
use crate::db::users;
use crate::db::{Db, SettingsRepo};
use crate::error::AppError;
use crate::ids::{ApiKeyId, McpServerId, UserId};
use crate::state::AppState;

/// Cached entries live this long, which bounds how stale a policy can be.
const CACHE_TTL: Duration = Duration::from_secs(30);
const CACHE_CAPACITY: u64 = 10_000;
/// Loads tried before failing closed while invalidations keep racing them.
const LOAD_ATTEMPTS: usize = 3;

/// Everything needed to build a principal without touching the database.
#[derive(Debug)]
struct CachedKey {
    key_id: ApiKeyId,
    user_id: UserId,
    login: String,
    display_name: String,
    role: UserRole,
    status: UserStatus,
    policy: Arc<PolicySnapshot>,
    scopes: BTreeSet<KeyScope>,
    model_patterns: Vec<String>,
    mcp_servers: Vec<McpServerId>,
    expires_at: Option<i64>,
    /// `CACHE_EPOCH` when the load started; any later invalidation makes the
    /// entry stale.
    epoch: u64,
    /// Last time `last_used_at` was written from this entry.
    last_touch: AtomicI64,
}

static CACHE: LazyLock<Cache<[u8; 32], Arc<CachedKey>>> = LazyLock::new(|| {
    Cache::builder()
        .max_capacity(CACHE_CAPACITY)
        .time_to_live(CACHE_TTL)
        .build()
});

/// Bumped by every invalidation. A cache miss stores what it loaded only when
/// no invalidation ran since the load started, and a hit is used only while
/// the entry's epoch is current.
static CACHE_EPOCH: AtomicU64 = AtomicU64::new(0);

/// The presented key: `Authorization: Bearer` wins over `x-api-key`.
pub fn presented_key(headers: &HeaderMap) -> Option<&str> {
    if let Some(value) = headers.get(header::AUTHORIZATION) {
        let value = value.to_str().ok()?;
        if let Some((scheme, token)) = value.split_once(' ')
            && scheme.eq_ignore_ascii_case("bearer")
        {
            return Some(token.trim());
        }
    }
    headers
        .get("x-api-key")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
}

async fn load(
    state: &AppState,
    digest: &[u8; 32],
    now: i64,
    epoch: u64,
) -> Result<Option<CachedKey>, AppError> {
    let Some(key) = keys::find_active_by_digest(&state.db, digest, now).await? else {
        return Ok(None);
    };
    let Some(user) = users::get(&state.db, &key.user_id).await? else {
        return Ok(None);
    };
    let policy = users::load_policy(&state.db, user.policy_id.as_ref()).await?;
    Ok(Some(CachedKey {
        scopes: key.scopes().into_iter().collect(),
        model_patterns: key.model_patterns(),
        mcp_servers: key.mcp_servers(),
        key_id: key.id,
        user_id: user.id.clone(),
        login: user.login.clone(),
        display_name: user.display_name.clone(),
        role: user.role(),
        status: user.status(),
        policy: Arc::new(policy),
        expires_at: key.expires_at,
        epoch,
        last_touch: AtomicI64::new(key.last_used_at.unwrap_or(i64::MIN)),
    }))
}

/// Caches a key loaded at `epoch` unless an invalidation ran since. The second
/// check removes an entry that raced with an invalidation's eviction.
async fn store(digest: [u8; 32], key: Arc<CachedKey>, epoch: u64) -> bool {
    if CACHE_EPOCH.load(Ordering::Acquire) != epoch {
        return false;
    }
    CACHE.insert(digest, key).await;
    if CACHE_EPOCH.load(Ordering::Acquire) != epoch {
        CACHE.invalidate(&digest).await;
        return false;
    }
    true
}

/// Loads and caches a key. A load raced by an invalidation runs again, so the
/// request sees the change; after [`LOAD_ATTEMPTS`] races it fails closed.
async fn load_fresh<F, Fut>(digest: [u8; 32], mut load_once: F) -> Result<Arc<CachedKey>, AppError>
where
    F: FnMut(u64) -> Fut,
    Fut: Future<Output = Result<Option<CachedKey>, AppError>>,
{
    for _ in 0..LOAD_ATTEMPTS {
        let epoch = CACHE_EPOCH.load(Ordering::Acquire);
        let key = Arc::new(load_once(epoch).await?.ok_or(AppError::Unauthorized)?);
        if store(digest, key.clone(), epoch).await {
            return Ok(key);
        }
    }
    Err(AppError::Unauthorized)
}

/// Authenticates an API key request. Never reads cookies.
pub async fn authenticate(state: &AppState, headers: &HeaderMap) -> Result<Principal, AppError> {
    let key = presented_key(headers)
        .filter(|key| looks_like_api_key(key))
        .ok_or(AppError::Unauthorized)?;
    let digest = api_key_digest(state.keys.api_key_pepper.expose(), key);
    let now = state.clock.now_unix();
    let cached = match CACHE.get(&digest).await {
        Some(cached) if cached.epoch == CACHE_EPOCH.load(Ordering::Acquire) => cached,
        stale => {
            if stale.is_some() {
                CACHE.invalidate(&digest).await;
            }
            load_fresh(digest, |epoch| load(state, &digest, now, epoch)).await?
        }
    };
    if cached.expires_at.is_some_and(|at| at <= now) || cached.status != UserStatus::Active {
        return Err(AppError::Unauthorized);
    }
    let last = cached.last_touch.load(Ordering::Relaxed);
    if now.saturating_sub(last) >= keys::TOUCH_INTERVAL_SECS {
        cached.last_touch.store(now, Ordering::Relaxed);
        if let Err(err) = keys::touch_last_used(&state.db, &cached.key_id, now).await {
            tracing::warn!(error = ?err, "could not record API key use");
        }
    }
    Ok(Principal {
        user_id: cached.user_id.clone(),
        login: cached.login.clone(),
        display_name: cached.display_name.clone(),
        role: cached.role,
        status: cached.status,
        policy: cached.policy.clone(),
        via: AuthVia::ApiKey {
            key_id: cached.key_id.clone(),
            scopes: cached.scopes.clone(),
            model_patterns: cached.model_patterns.clone(),
            mcp_servers: cached.mcp_servers.clone(),
        },
    })
}

/// Drops one key from the cache (revoke, rotate).
pub async fn invalidate_key(digest: &[u8; 32]) {
    CACHE_EPOCH.fetch_add(1, Ordering::AcqRel);
    CACHE.invalidate(digest).await;
}

/// Drops every cached key (a policy edit can affect many users at once).
pub fn invalidate_all() {
    CACHE_EPOCH.fetch_add(1, Ordering::AcqRel);
    CACHE.invalidate_all();
}

/// Drops cached keys by raw digest bytes (for example from a deleted user).
pub async fn invalidate_digests(digests: &[Vec<u8>]) {
    CACHE_EPOCH.fetch_add(1, Ordering::AcqRel);
    for digest in digests {
        if let Ok(digest) = <[u8; 32]>::try_from(digest.as_slice()) {
            invalidate_key(&digest).await;
        }
    }
}

/// Drops every cached key of a user (status, role or policy change).
pub async fn invalidate_user(db: &Db, user_id: &UserId) -> Result<(), AppError> {
    CACHE_EPOCH.fetch_add(1, Ordering::AcqRel);
    let digests = keys::digests_for_user(db, user_id).await?;
    invalidate_digests(&digests).await;
    Ok(())
}

/// Convenience for handlers holding a key row.
pub async fn invalidate_row(key: &ApiKeyRow) {
    CACHE_EPOCH.fetch_add(1, Ordering::AcqRel);
    if let Some(digest) = key.digest_array() {
        invalidate_key(&digest).await;
    }
}

/// `settings` key of the admin-set [`AuthSettings`].
pub const SETTINGS_KEY: &str = "auth.api_key_max_ttl_secs";

/// Global API key settings (`GET/PUT /api/admin/auth/settings`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthSettings {
    /// Longest lifetime of a new or rotated key under every policy.
    pub api_key_max_ttl_secs: Option<i64>,
}

impl AuthSettings {
    /// The stored settings, or `[auth]` from the configuration while none are
    /// stored. A stored `null` clears a configured limit.
    pub async fn load(state: &AppState) -> Result<Self, AppError> {
        let stored = SettingsRepo::new(state.db.clone(), state.clock.clone())
            .get_json::<Self>(SETTINGS_KEY)
            .await?;
        Ok(stored.unwrap_or(Self {
            api_key_max_ttl_secs: state.config.auth.api_key_max_ttl_secs,
        }))
    }

    pub async fn save(&self, state: &AppState) -> Result<(), AppError> {
        SettingsRepo::new(state.db.clone(), state.clock.clone())
            .set_json(SETTINGS_KEY, self)
            .await
    }

    pub fn validated(self) -> Result<Self, AppError> {
        if self.api_key_max_ttl_secs.is_some_and(|ttl| ttl <= 0) {
            return Err(AppError::bad_request(
                "api_key_max_ttl_secs must be positive",
            ));
        }
        Ok(self)
    }
}

/// The tighter of the global and the policy key lifetime limit.
pub fn effective_api_key_max_ttl(global: Option<i64>, policy: Option<i64>) -> Option<i64> {
    match (global, policy) {
        (Some(global), Some(policy)) => Some(global.min(policy)),
        (global, policy) => global.or(policy),
    }
}

/// The key lifetime limit that applies to a user of `policy`.
pub async fn max_ttl_for(
    state: &AppState,
    policy: &PolicySnapshot,
) -> Result<Option<i64>, AppError> {
    let global = AuthSettings::load(state).await?.api_key_max_ttl_secs;
    Ok(effective_api_key_max_ttl(
        global,
        policy.api_key_max_ttl_secs,
    ))
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;
    use secrecy::ExposeSecret;

    use super::*;
    use crate::auth::session::testing::{self, T0};
    use crate::crypto::token::generate_api_key;
    use crate::db::keys::NewApiKey;
    use crate::db::users::UserPatch;

    fn bearer(key: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {key}")).expect("header"),
        );
        headers
    }

    async fn issue_key(
        state: &AppState,
        user: &UserId,
        expires_at: Option<i64>,
    ) -> (String, ApiKeyRow) {
        let generated = generate_api_key(state.keys.api_key_pepper.expose());
        let row = keys::create(
            &state.db,
            &NewApiKey {
                user_id: user.clone(),
                name: "test".into(),
                digest: generated.digest,
                display_hint: generated.display_hint.clone(),
                scopes: vec![KeyScope::Inference],
                model_patterns: vec!["llama*".into()],
                mcp_servers: vec!["srv-1".into()],
                rpm_limit: None,
                tpm_limit: None,
                daily_budget_nusd: None,
                monthly_budget_nusd: None,
                expires_at,
            },
            10,
            T0,
        )
        .await
        .expect("key");
        (generated.secret.expose_secret().to_owned(), row)
    }

    #[test]
    fn extracts_keys_from_both_headers() {
        assert_eq!(presented_key(&bearer("kigi_x")), Some("kigi_x"));
        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", HeaderValue::from_static(" kigi_y "));
        assert_eq!(presented_key(&headers), Some("kigi_y"));
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Basic abc"));
        assert_eq!(presented_key(&headers), Some("kigi_y"));
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("bearer kigi_z"),
        );
        assert_eq!(presented_key(&headers), Some("kigi_z"));
        assert_eq!(presented_key(&HeaderMap::new()), None);
    }

    #[test]
    fn the_tighter_lifetime_limit_wins() {
        let six_months = Some(180 * 86_400);
        let thirty_days = Some(30 * 86_400);
        assert_eq!(effective_api_key_max_ttl(None, None), None);
        assert_eq!(effective_api_key_max_ttl(six_months, None), six_months);
        assert_eq!(effective_api_key_max_ttl(None, thirty_days), thirty_days);
        assert_eq!(
            effective_api_key_max_ttl(six_months, thirty_days),
            thirty_days
        );
        assert_eq!(
            effective_api_key_max_ttl(thirty_days, six_months),
            thirty_days
        );
    }

    #[tokio::test]
    async fn valid_keys_become_narrowed_principals() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let user = testing::user(state, "olga", UserRole::User).await;
        let (secret, row) = issue_key(state, &user.id, None).await;
        let principal = authenticate(state, &bearer(&secret)).await.expect("auth");
        assert_eq!(principal.user_id, user.id);
        assert_eq!(principal.api_key_id(), Some(&row.id));
        assert!(principal.has_scope(KeyScope::Inference));
        assert!(!principal.has_scope(KeyScope::Mcp));
        assert!(principal.can_use_model("llama3") && !principal.can_use_model("qwen3"));
        assert!(principal.key_allows_mcp_server(&McpServerId::from("srv-1")));
        assert!(principal.csrf_token().is_none());
        let used = keys::get_for_user(&state.db, &user.id, &row.id)
            .await
            .expect("get")
            .expect("row");
        assert_eq!(used.last_used_at, Some(T0));

        let mut tampered = secret.clone();
        tampered.pop();
        tampered.push(if secret.ends_with('A') { 'B' } else { 'A' });
        assert!(matches!(
            authenticate(state, &bearer(&tampered)).await,
            Err(AppError::Unauthorized)
        ));
        assert!(matches!(
            authenticate(state, &bearer("sk-not-ours")).await,
            Err(AppError::Unauthorized)
        ));
    }

    #[tokio::test]
    async fn revocation_takes_effect_through_the_cache() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let user = testing::user(state, "pia", UserRole::User).await;
        let (secret, row) = issue_key(state, &user.id, None).await;
        let digest = row.digest_array().expect("digest");
        for _ in 0..100 {
            authenticate(state, &bearer(&secret))
                .await
                .expect("warm cache");
            if CACHE.contains_key(&digest) {
                break;
            }
        }
        let revoked = keys::revoke_for_user(&state.db, &user.id, &row.id, T0 + 1)
            .await
            .expect("revoke")
            .expect("row");
        invalidate_row(&revoked).await;
        assert!(matches!(
            authenticate(state, &bearer(&secret)).await,
            Err(AppError::Unauthorized)
        ));
    }

    #[tokio::test]
    async fn invalidation_during_a_load_prevents_caching() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let user = testing::user(state, "rae", UserRole::User).await;
        let (secret, row) = issue_key(state, &user.id, None).await;
        let digest = row.digest_array().expect("digest");
        let epoch = CACHE_EPOCH.load(Ordering::Acquire);
        let loaded = load(state, &digest, T0, epoch)
            .await
            .expect("load")
            .expect("key");
        let revoked = keys::revoke_for_user(&state.db, &user.id, &row.id, T0)
            .await
            .expect("revoke")
            .expect("row");
        invalidate_row(&revoked).await;
        assert!(!store(digest, Arc::new(loaded), epoch).await);
        assert!(
            !CACHE.contains_key(&digest),
            "the stale snapshot is not cached"
        );
        assert!(matches!(
            authenticate(state, &bearer(&secret)).await,
            Err(AppError::Unauthorized)
        ));
    }

    #[tokio::test]
    async fn raced_loads_retry_and_see_the_change() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let user = testing::user(state, "sam", UserRole::User).await;
        let (_, row) = issue_key(state, &user.id, None).await;
        let digest = row.digest_array().expect("digest");
        let (user_id, key_id) = (&user.id, &row.id);
        let mut attempts = 0;
        let revoked = load_fresh(digest, |epoch| {
            attempts += 1;
            let first = attempts == 1;
            async move {
                let loaded = load(state, &digest, T0, epoch).await;
                if first {
                    let row = keys::revoke_for_user(&state.db, user_id, key_id, T0)
                        .await?
                        .expect("row");
                    invalidate_row(&row).await;
                }
                loaded
            }
        })
        .await;
        assert!(matches!(revoked, Err(AppError::Unauthorized)));
        assert_eq!(attempts, 2, "the revocation is seen by the same request");

        let user = testing::user(state, "tia", UserRole::User).await;
        let (_, row) = issue_key(state, &user.id, None).await;
        let digest = row.digest_array().expect("digest");
        let user_id = &user.id;
        sqlx::query(
            "INSERT INTO policies (id, name, model_patterns, mcp_enabled, created_at, \
             updated_at) VALUES ('narrow', 'narrow', '[]', 0, 0, 0)",
        )
        .execute(&state.db.write)
        .await
        .expect("policy");
        let mut attempts = 0;
        let key = load_fresh(digest, |epoch| {
            attempts += 1;
            let first = attempts == 1;
            async move {
                let loaded = load(state, &digest, T0, epoch).await;
                if first {
                    sqlx::query("UPDATE users SET policy_id = 'narrow' WHERE id = ?")
                        .bind(user_id)
                        .execute(&state.db.write)
                        .await?;
                    invalidate_user(&state.db, user_id).await?;
                }
                loaded
            }
        })
        .await
        .expect("reloaded");
        assert_eq!(key.policy.id.as_str(), "narrow");
        assert!(!key.policy.mcp_enabled);
        assert!(attempts >= 2);
    }

    #[tokio::test]
    async fn stale_cache_hits_are_reloaded() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let user = testing::user(state, "uma", UserRole::User).await;
        let (secret, row) = issue_key(state, &user.id, None).await;
        let digest = row.digest_array().expect("digest");
        for _ in 0..100 {
            authenticate(state, &bearer(&secret))
                .await
                .expect("warm cache");
            if CACHE.contains_key(&digest) {
                break;
            }
        }
        keys::revoke_for_user(&state.db, &user.id, &row.id, T0)
            .await
            .expect("revoke")
            .expect("row");
        invalidate_key(&[0u8; 32]).await;
        assert!(
            matches!(
                authenticate(state, &bearer(&secret)).await,
                Err(AppError::Unauthorized)
            ),
            "an entry older than the last invalidation is loaded again"
        );
    }

    #[tokio::test]
    async fn expiry_and_disabled_users_are_enforced() {
        let ctx = testing::state().await;
        let state = &ctx.state;
        let user = testing::user(state, "quinn", UserRole::User).await;
        let (secret, _) = issue_key(state, &user.id, Some(T0 + 100)).await;
        authenticate(state, &bearer(&secret)).await.expect("valid");
        ctx.clock.set(T0 + 100);
        assert!(
            matches!(
                authenticate(state, &bearer(&secret)).await,
                Err(AppError::Unauthorized)
            ),
            "cached entries still honor expiry"
        );

        ctx.clock.set(T0);
        let (secret, _) = issue_key(state, &user.id, None).await;
        authenticate(state, &bearer(&secret)).await.expect("valid");
        let disable = UserPatch {
            status: Some(UserStatus::Disabled),
            ..UserPatch::default()
        };
        users::update(&state.db, &user.id, &disable, T0)
            .await
            .expect("disable");
        invalidate_user(&state.db, &user.id)
            .await
            .expect("invalidate");
        assert!(matches!(
            authenticate(state, &bearer(&secret)).await,
            Err(AppError::Unauthorized)
        ));
    }
}
