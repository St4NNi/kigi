//! API key authentication for `/v1/*` and `/mcp`: `Authorization: Bearer
//! kigi_...` or `x-api-key: kigi_...`, looked up by HMAC-SHA-256 digest
//! through a short-lived cache. Revocation, rotation and user changes must
//! call [`invalidate_key`] or [`invalidate_user`].

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use http::{HeaderMap, header};
use moka::future::Cache;

use super::principal::{AuthVia, KeyScope, PolicySnapshot, Principal, UserRole, UserStatus};
use crate::crypto::token::{api_key_digest, looks_like_api_key};
use crate::db::Db;
use crate::db::keys::{self, ApiKeyRow};
use crate::db::users;
use crate::error::AppError;
use crate::ids::{ApiKeyId, McpServerId, UserId};
use crate::state::AppState;

/// Cached entries live this long, which bounds how stale a policy can be.
const CACHE_TTL: Duration = Duration::from_secs(30);
const CACHE_CAPACITY: u64 = 10_000;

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
/// no invalidation ran since the load started.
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

/// Authenticates an API key request. Never reads cookies.
pub async fn authenticate(state: &AppState, headers: &HeaderMap) -> Result<Principal, AppError> {
    let key = presented_key(headers)
        .filter(|key| looks_like_api_key(key))
        .ok_or(AppError::Unauthorized)?;
    let digest = api_key_digest(state.keys.api_key_pepper.expose(), key);
    let now = state.clock.now_unix();
    let cached = match CACHE.get(&digest).await {
        Some(cached) => cached,
        None => {
            let epoch = CACHE_EPOCH.load(Ordering::Acquire);
            let loaded = load(state, &digest, now)
                .await?
                .ok_or(AppError::Unauthorized)?;
            let loaded = Arc::new(loaded);
            store(digest, loaded.clone(), epoch).await;
            loaded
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
        assert!(
            authenticate(state, &bearer(&secret)).await.is_ok(),
            "still cached until invalidated"
        );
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
        let loaded = load(state, &digest, T0).await.expect("load").expect("key");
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
