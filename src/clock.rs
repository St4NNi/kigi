//! Injectable time source. Production code uses [`SystemClock`]; tests use
//! [`FixedClock`] so time-dependent logic stays deterministic.

use std::sync::atomic::{AtomicI64, Ordering};

use chrono::{DateTime, TimeZone, Utc};

pub trait Clock: Send + Sync + 'static {
    /// Seconds since the Unix epoch (UTC).
    fn now_unix(&self) -> i64;

    /// Current time as a UTC timestamp.
    fn now_utc(&self) -> DateTime<Utc>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> i64 {
        Utc::now().timestamp()
    }

    fn now_utc(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// A clock that only moves when told to.
#[derive(Debug)]
pub struct FixedClock {
    unix: AtomicI64,
}

impl FixedClock {
    pub fn new(unix: i64) -> Self {
        Self {
            unix: AtomicI64::new(unix),
        }
    }

    /// 2026-01-01T00:00:00Z, a convenient fixed start for tests.
    pub fn at_default() -> Self {
        Self::new(1_767_225_600)
    }

    pub fn set(&self, unix: i64) {
        self.unix.store(unix, Ordering::SeqCst);
    }

    pub fn advance(&self, secs: i64) {
        self.unix.fetch_add(secs, Ordering::SeqCst);
    }
}

impl Clock for FixedClock {
    fn now_unix(&self) -> i64 {
        self.unix.load(Ordering::SeqCst)
    }

    fn now_utc(&self) -> DateTime<Utc> {
        Utc.timestamp_opt(self.now_unix(), 0)
            .single()
            .unwrap_or(DateTime::<Utc>::UNIX_EPOCH)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_clock_advances() {
        let clock = FixedClock::at_default();
        let start = clock.now_unix();
        clock.advance(90);
        assert_eq!(clock.now_unix(), start + 90);
        assert_eq!(clock.now_utc().timestamp(), start + 90);
    }
}
