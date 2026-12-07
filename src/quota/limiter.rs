//! In-memory RPM/TPM windows, concurrency semaphores, per-IP `governor`.
//! Owned by the quota, pricing and usage workstream.
//!
//! RPM and TPM use a sliding window counter: the previous minute's count,
//! weighted by how much of it still overlaps the last 60 seconds, plus the
//! current minute's count. State older than two minutes is dropped about
//! once a minute, so memory follows the set of active callers. TPM also
//! counts the estimated tokens of requests still in flight.

use std::collections::HashMap;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use governor::clock::Clock as _;
use governor::{DefaultKeyedRateLimiter, Quota};
use tokio::sync::Semaphore;

use crate::auth::principal::Principal;
use crate::clock::Clock;
use crate::error::{AppError, QuotaPeriod, QuotaScope};
use crate::ids::{ApiKeyId, UserId};
use crate::state::AdmissionPermit;

const WINDOW_MS: i64 = 60_000;

/// Rate limits stored on the API key row.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeyLimits {
    pub rpm_limit: Option<u32>,
    pub tpm_limit: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum CounterKey {
    User(UserId),
    ApiKey(ApiKeyId),
}

/// Two one-minute buckets of a sliding window counter.
#[derive(Debug, Default)]
struct Window {
    start_ms: i64,
    current: u64,
    previous: u64,
}

impl Window {
    fn roll(&mut self, now_ms: i64) {
        let bucket = now_ms - now_ms.rem_euclid(WINDOW_MS);
        if bucket == self.start_ms {
            return;
        }
        self.previous = if bucket - self.start_ms == WINDOW_MS {
            self.current
        } else {
            0
        };
        self.current = 0;
        self.start_ms = bucket;
    }

    /// Weighted count over the last 60 seconds. Call after `roll`.
    fn load(&self, now_ms: i64) -> u64 {
        let elapsed = (now_ms - self.start_ms).clamp(0, WINDOW_MS);
        let overlap = u128::try_from(WINDOW_MS - elapsed).unwrap_or(0);
        let carried =
            (u128::from(self.previous) * overlap).div_ceil(u128::from(WINDOW_MS.unsigned_abs()));
        u64::try_from(carried)
            .unwrap_or(u64::MAX)
            .saturating_add(self.current)
    }

    fn retry_after_secs(&self, now_ms: i64) -> u64 {
        let rest = (self.start_ms + WINDOW_MS - now_ms).clamp(0, WINDOW_MS);
        rest.unsigned_abs().div_ceil(1000).max(1)
    }

    fn is_stale(&self, now_ms: i64) -> bool {
        now_ms - self.start_ms >= 2 * WINDOW_MS
    }
}

#[derive(Debug)]
struct Slots {
    limit: u32,
    semaphore: Arc<Semaphore>,
}

#[derive(Debug, Default)]
struct Counters {
    requests: HashMap<CounterKey, Window>,
    tokens: HashMap<CounterKey, Window>,
    /// Estimated tokens of admitted requests that have not settled yet.
    in_flight: HashMap<CounterKey, u64>,
    slots: HashMap<UserId, Slots>,
    last_cleanup_ms: i64,
}

/// TPM limits of a user (policy) and of the API key used.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TpmLimits {
    pub user: Option<u32>,
    pub api_key: Option<u32>,
}

/// Estimated tokens counted against TPM limits until the request settles.
/// Dropping it releases them; settlement records the measured tokens.
#[derive(Debug)]
pub struct TpmReservation {
    limiter: Arc<Limiter>,
    keys: Vec<CounterKey>,
    tokens: u64,
}

impl Drop for TpmReservation {
    fn drop(&mut self) {
        if self.keys.is_empty() {
            return;
        }
        let mut counters = self.limiter.lock();
        for key in &self.keys {
            if let Some(count) = counters.in_flight.get_mut(key) {
                *count = count.saturating_sub(self.tokens);
                if *count == 0 {
                    counters.in_flight.remove(key);
                }
            }
        }
    }
}

/// Process-local rate and concurrency limits.
pub struct Limiter {
    clock: Arc<dyn Clock>,
    ip: Option<DefaultKeyedRateLimiter<IpAddr>>,
    counters: Mutex<Counters>,
}

impl std::fmt::Debug for Limiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Limiter")
            .field("ip_limit", &self.ip.is_some())
            .finish_non_exhaustive()
    }
}

fn rate_limited(retry_after_secs: u64) -> AppError {
    AppError::RateLimited { retry_after_secs }
}

impl Limiter {
    /// `ip_requests_per_minute` of `None` or `0` disables the per-IP limit.
    pub fn new(clock: Arc<dyn Clock>, ip_requests_per_minute: Option<u32>) -> Self {
        let ip = ip_requests_per_minute
            .and_then(NonZeroU32::new)
            .map(|rpm| DefaultKeyedRateLimiter::keyed(Quota::per_minute(rpm)));
        Self {
            clock,
            ip,
            counters: Mutex::new(Counters::default()),
        }
    }

    fn now_ms(&self) -> i64 {
        self.clock.now_utc().timestamp_millis()
    }

    fn lock(&self) -> MutexGuard<'_, Counters> {
        self.counters.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Per-IP limit for unauthenticated endpoints.
    pub fn check_ip(&self, ip: IpAddr) -> Result<(), AppError> {
        self.cleanup_if_due(&mut self.lock());
        let Some(limiter) = &self.ip else {
            return Ok(());
        };
        limiter.check_key(&ip).map_err(|not_until| {
            let wait = not_until.wait_time_from(limiter.clock().now());
            rate_limited(wait.as_secs().saturating_add(1))
        })
    }

    /// Takes a concurrency slot and counts one request against the user and
    /// API key RPM windows, after checking RPM and TPM for both.
    pub fn admit(
        &self,
        principal: &Principal,
        key: KeyLimits,
    ) -> Result<AdmissionPermit, AppError> {
        let now = self.now_ms();
        let mut counters = self.lock();
        self.cleanup_if_due(&mut counters);
        let policy = &principal.policy;
        let mut keys = vec![(
            CounterKey::User(principal.user_id.clone()),
            policy.rpm_limit,
            policy.tpm_limit,
        )];
        if let Some(key_id) = principal.api_key_id() {
            keys.push((
                CounterKey::ApiKey(key_id.clone()),
                key.rpm_limit,
                key.tpm_limit,
            ));
        }

        let mut permit = AdmissionPermit::none();
        if let Some(limit) = policy.max_concurrency {
            permit = permit.hold(counters.acquire_slot(&principal.user_id, limit)?);
        }
        for (key, rpm, tpm) in &keys {
            if let Some(limit) = tpm {
                let in_flight = counters.in_flight.get(key).copied().unwrap_or(0);
                let window = counters.tokens.entry(key.clone()).or_default();
                window.roll(now);
                if window.load(now).saturating_add(in_flight) >= u64::from(*limit) {
                    return Err(rate_limited(window.retry_after_secs(now)));
                }
            }
            if let Some(limit) = rpm {
                let window = counters.requests.entry(key.clone()).or_default();
                window.roll(now);
                if window.load(now).saturating_add(1) > u64::from(*limit) {
                    return Err(rate_limited(window.retry_after_secs(now)));
                }
            }
        }
        for (key, _, _) in keys {
            let window = counters.requests.entry(key).or_default();
            window.roll(now);
            window.current = window.current.saturating_add(1);
        }
        Ok(permit)
    }

    /// Counts `estimated_tokens` against every TPM limit that applies until
    /// the returned reservation drops. Fails with `RateLimited` unless the
    /// settled tokens of the last minute, the tokens in flight and the
    /// estimate fit each limit.
    pub fn reserve_tpm(
        self: &Arc<Self>,
        user_id: &UserId,
        api_key_id: Option<&ApiKeyId>,
        estimated_tokens: u64,
        limits: TpmLimits,
    ) -> Result<TpmReservation, AppError> {
        let now = self.now_ms();
        let mut counters = self.lock();
        let mut keys = Vec::new();
        let user = CounterKey::User(user_id.clone());
        keys.extend(limits.user.map(|limit| (user, limit)));
        let key = api_key_id.cloned().map(CounterKey::ApiKey);
        keys.extend(key.zip(limits.api_key));
        for (key, limit) in &keys {
            let in_flight = counters.in_flight.get(key).copied().unwrap_or(0);
            let window = counters.tokens.entry(key.clone()).or_default();
            window.roll(now);
            let load = window
                .load(now)
                .saturating_add(in_flight)
                .saturating_add(estimated_tokens);
            if load > u64::from(*limit) {
                return Err(rate_limited(window.retry_after_secs(now)));
            }
        }
        for (key, _) in &keys {
            let count = counters.in_flight.entry(key.clone()).or_default();
            *count = count.saturating_add(estimated_tokens);
        }
        Ok(TpmReservation {
            limiter: self.clone(),
            keys: keys.into_iter().map(|(key, _)| key).collect(),
            tokens: estimated_tokens,
        })
    }

    /// Debits settled tokens against the user and API key TPM windows.
    pub fn record_tokens(
        &self,
        user_id: &UserId,
        api_key_id: Option<&ApiKeyId>,
        total_tokens: u64,
    ) {
        if total_tokens == 0 {
            return;
        }
        let now = self.now_ms();
        let mut counters = self.lock();
        let mut keys = vec![CounterKey::User(user_id.clone())];
        keys.extend(api_key_id.cloned().map(CounterKey::ApiKey));
        for key in keys {
            let window = counters.tokens.entry(key).or_default();
            window.roll(now);
            window.current = window.current.saturating_add(total_tokens);
        }
    }

    fn cleanup_if_due(&self, counters: &mut Counters) {
        let now = self.now_ms();
        if (now - counters.last_cleanup_ms).abs() >= WINDOW_MS {
            self.cleanup_locked(counters, now);
        }
    }

    fn cleanup_locked(&self, counters: &mut Counters, now: i64) {
        counters.requests.retain(|_, window| !window.is_stale(now));
        counters.tokens.retain(|_, window| !window.is_stale(now));
        // A held permit keeps a second reference to its semaphore.
        counters
            .slots
            .retain(|_, slots| Arc::strong_count(&slots.semaphore) > 1);
        if let Some(ip) = &self.ip {
            ip.retain_recent();
            ip.shrink_to_fit();
        }
        counters.last_cleanup_ms = now;
    }

    /// Drops idle state now.
    pub fn cleanup(&self) {
        let now = self.now_ms();
        self.cleanup_locked(&mut self.lock(), now);
    }

    /// Number of tracked windows and semaphores.
    pub fn tracked_entries(&self) -> usize {
        let counters = self.lock();
        counters.requests.len() + counters.tokens.len() + counters.slots.len()
    }
}

impl Counters {
    fn acquire_slot(
        &mut self,
        user_id: &UserId,
        limit: u32,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, AppError> {
        let slots = self.slots.entry(user_id.clone()).or_insert_with(|| Slots {
            limit,
            semaphore: Arc::new(Semaphore::new(limit as usize)),
        });
        // A changed policy limit starts a fresh semaphore; permits on the
        // old one drain on their own.
        if slots.limit != limit {
            *slots = Slots {
                limit,
                semaphore: Arc::new(Semaphore::new(limit as usize)),
            };
        }
        slots
            .semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| AppError::QuotaExceeded {
                scope: QuotaScope::User,
                period: QuotaPeriod::Concurrent,
                message: format!("at most {limit} concurrent requests are allowed"),
            })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::auth::principal::{AuthVia, KeyScope, PolicySnapshot, UserRole, UserStatus};
    use crate::clock::FixedClock;
    use crate::ids::PolicyId;

    const T0: i64 = 1_767_225_600;

    fn principal(rpm: Option<u32>, tpm: Option<u32>, conc: Option<u32>, key: bool) -> Principal {
        let via = if key {
            AuthVia::ApiKey {
                key_id: ApiKeyId::from("k1"),
                scopes: BTreeSet::from([KeyScope::Inference]),
                model_patterns: Vec::new(),
                mcp_servers: Vec::new(),
            }
        } else {
            AuthVia::Session {
                session_hash: [0; 32],
                csrf_token: "c".into(),
            }
        };
        Principal {
            user_id: UserId::from("u1"),
            login: "u1".into(),
            display_name: "U1".into(),
            role: UserRole::User,
            status: UserStatus::Active,
            policy: Arc::new(PolicySnapshot {
                id: PolicyId::from("p"),
                name: "p".into(),
                model_patterns: vec!["*".into()],
                max_api_keys: 1,
                api_key_max_ttl_secs: None,
                rpm_limit: rpm,
                tpm_limit: tpm,
                max_concurrency: conc,
                max_output_tokens: None,
                daily_budget_nusd: None,
                monthly_budget_nusd: None,
                mcp_enabled: true,
            }),
            via,
        }
    }

    fn limiter() -> (Arc<FixedClock>, Limiter) {
        let clock = Arc::new(FixedClock::new(T0));
        (clock.clone(), Limiter::new(clock, Some(2)))
    }

    #[test]
    fn rpm_window_slides() {
        let (clock, limiter) = limiter();
        let user = principal(Some(3), None, None, false);
        for _ in 0..3 {
            limiter.admit(&user, KeyLimits::default()).expect("admit");
        }
        let err = limiter
            .admit(&user, KeyLimits::default())
            .expect_err("limited");
        assert!(matches!(err, AppError::RateLimited { retry_after_secs } if retry_after_secs >= 1));
        // 30s into the next minute, half of the previous count (rounded up)
        // still applies.
        clock.advance(90);
        limiter
            .admit(&user, KeyLimits::default())
            .expect("one slot free");
        assert!(limiter.admit(&user, KeyLimits::default()).is_err());
        clock.advance(60);
        limiter
            .admit(&user, KeyLimits::default())
            .expect("window moved on");
    }

    #[test]
    fn api_key_limits_apply_on_top_of_the_policy() {
        let (_, limiter) = limiter();
        let keyed = principal(Some(100), None, None, true);
        let limits = KeyLimits {
            rpm_limit: Some(1),
            tpm_limit: None,
        };
        limiter.admit(&keyed, limits).expect("first");
        assert!(limiter.admit(&keyed, limits).is_err());
        // The session (no key) still has room under the user limit.
        let session = principal(Some(100), None, None, false);
        limiter.admit(&session, limits).expect("session unaffected");
    }

    #[test]
    fn tpm_counts_settled_tokens() {
        let (clock, limiter) = limiter();
        let user = principal(None, Some(1_000), None, false);
        limiter.admit(&user, KeyLimits::default()).expect("admit");
        limiter.record_tokens(&user.user_id, None, 1_000);
        assert!(limiter.admit(&user, KeyLimits::default()).is_err());
        clock.advance(120);
        limiter
            .admit(&user, KeyLimits::default())
            .expect("tokens aged out");
    }

    #[test]
    fn tpm_counts_tokens_in_flight() {
        let (_, limiter) = limiter();
        let limiter = Arc::new(limiter);
        let user = principal(None, Some(1_000), None, true);
        let limits = TpmLimits {
            user: Some(1_000),
            api_key: Some(700),
        };
        let reserve =
            |tokens| limiter.reserve_tpm(&user.user_id, user.api_key_id(), tokens, limits);
        let first = reserve(400).expect("first");
        let err = reserve(400).expect_err("the key limit counts the first request");
        assert!(matches!(err, AppError::RateLimited { .. }));
        let second = reserve(300).expect("fits exactly");
        // Nothing fits until a reservation settles; admission sees it too.
        assert!(reserve(1).is_err());
        let key = KeyLimits {
            rpm_limit: None,
            tpm_limit: Some(700),
        };
        assert!(limiter.admit(&user, key).is_err());
        // Settlement records the measured tokens and releases the estimate.
        limiter.record_tokens(&user.user_id, user.api_key_id(), 100);
        drop(first);
        reserve(200).expect("released");
        drop(second);
        let unlimited = limiter
            .reserve_tpm(&user.user_id, None, 1_000_000, TpmLimits::default())
            .expect("no limit");
        drop(unlimited);
        assert!(limiter.lock().in_flight.is_empty());
    }

    #[test]
    fn concurrency_slots_are_released_on_drop() {
        let (_, limiter) = limiter();
        let user = principal(None, None, Some(1), false);
        let first = limiter.admit(&user, KeyLimits::default()).expect("first");
        let err = limiter
            .admit(&user, KeyLimits::default())
            .expect_err("busy");
        assert!(matches!(
            err,
            AppError::QuotaExceeded {
                period: QuotaPeriod::Concurrent,
                ..
            }
        ));
        drop(first);
        limiter
            .admit(&user, KeyLimits::default())
            .expect("slot free again");
        let blocked = principal(None, None, Some(0), false);
        assert!(limiter.admit(&blocked, KeyLimits::default()).is_err());
    }

    #[test]
    fn idle_state_is_cleaned_up() {
        let (clock, limiter) = limiter();
        let user = principal(Some(10), Some(10), Some(2), true);
        let permit = limiter.admit(&user, KeyLimits::default()).expect("admit");
        limiter.record_tokens(&user.user_id, user.api_key_id(), 5);
        assert!(limiter.tracked_entries() >= 3);
        drop(permit);
        clock.advance(180);
        limiter.cleanup();
        assert_eq!(limiter.tracked_entries(), 0);
    }

    #[test]
    fn ip_limit_uses_governor() {
        let (_, limiter) = limiter();
        let ip: IpAddr = "192.0.2.7".parse().expect("ip");
        limiter.check_ip(ip).expect("first");
        limiter.check_ip(ip).expect("second");
        let err = limiter.check_ip(ip).expect_err("third");
        assert!(matches!(err, AppError::RateLimited { retry_after_secs } if retry_after_secs >= 1));
        limiter
            .check_ip("192.0.2.8".parse().expect("ip"))
            .expect("other ip");
        let open = Limiter::new(Arc::new(FixedClock::new(T0)), None);
        for _ in 0..10 {
            open.check_ip(ip).expect("disabled");
        }
    }
}
