//! Per-backend circuit breaker.
//!
//! Closed until `failure_threshold` consecutive tripping failures, then open
//! for an exponential cooldown (5s, 10s, 20s, 40s, capped at 60s). After the
//! cooldown exactly one probe call is admitted (half-open): success closes
//! the breaker, failure reopens it with the next longer cooldown.

use std::sync::{Arc, Mutex, MutexGuard};

use crate::clock::Clock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreakerConfig {
    pub failure_threshold: u32,
    pub base_cooldown_secs: i64,
    pub max_cooldown_secs: i64,
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 3,
            base_cooldown_secs: 5,
            max_cooldown_secs: 60,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    Closed,
    /// Rejects calls until `reopen_at` (Unix seconds). `failures` counts the
    /// consecutive tripping failures, including failed probes.
    Open {
        reopen_at: i64,
        failures: u32,
    },
    HalfOpen {
        probe_in_flight: bool,
    },
}

#[derive(Debug)]
struct Inner {
    state: BreakerState,
    failures: u32,
}

/// How a permitted call ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Success,
    Failure,
    /// Ended without a verdict on backend health (for example a 400).
    Release,
}

pub struct CircuitBreaker {
    clock: Arc<dyn Clock>,
    config: BreakerConfig,
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for CircuitBreaker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CircuitBreaker")
            .field("state", &self.state())
            .finish_non_exhaustive()
    }
}

impl CircuitBreaker {
    pub fn new(clock: Arc<dyn Clock>, config: BreakerConfig) -> Self {
        Self {
            clock,
            config,
            inner: Mutex::new(Inner {
                state: BreakerState::Closed,
                failures: 0,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn cooldown_secs(&self, failures: u32) -> i64 {
        let doublings = failures
            .saturating_sub(self.config.failure_threshold)
            .min(16);
        self.config
            .base_cooldown_secs
            .saturating_mul(1i64 << doublings)
            .min(self.config.max_cooldown_secs)
    }

    fn open(&self, inner: &mut Inner) {
        inner.state = BreakerState::Open {
            reopen_at: self.clock.now_unix() + self.cooldown_secs(inner.failures),
            failures: inner.failures,
        };
    }

    /// The current state; an open breaker past its cooldown reports half-open.
    pub fn state(&self) -> BreakerState {
        let state = self.lock().state;
        match state {
            BreakerState::Open { reopen_at, .. } if self.clock.now_unix() >= reopen_at => {
                BreakerState::HalfOpen {
                    probe_in_flight: false,
                }
            }
            other => other,
        }
    }

    /// A call would be admitted right now.
    pub fn allows(&self) -> bool {
        match self.state() {
            BreakerState::Closed => true,
            BreakerState::HalfOpen { probe_in_flight } => !probe_in_flight,
            BreakerState::Open { .. } => false,
        }
    }

    /// Admits a call, or `None` while open or while the probe is in flight.
    pub fn try_acquire(self: &Arc<Self>) -> Option<BreakerPermit> {
        let mut inner = self.lock();
        let probe = match inner.state {
            BreakerState::Closed => false,
            BreakerState::Open { reopen_at, .. } if self.clock.now_unix() >= reopen_at => true,
            BreakerState::HalfOpen {
                probe_in_flight: false,
            } => true,
            _ => return None,
        };
        if probe {
            inner.state = BreakerState::HalfOpen {
                probe_in_flight: true,
            };
        }
        Some(BreakerPermit {
            breaker: self.clone(),
            probe,
            finished: false,
        })
    }

    /// A passive success signal (only affects a closed breaker).
    pub fn record_success(&self) {
        let mut inner = self.lock();
        if inner.state == BreakerState::Closed {
            inner.failures = 0;
        }
    }

    /// A passive failure signal, for example a stream that broke mid-way.
    pub fn record_failure(&self) {
        let mut inner = self.lock();
        if inner.state == BreakerState::Closed {
            inner.failures += 1;
            if inner.failures >= self.config.failure_threshold {
                self.open(&mut inner);
            }
        }
    }

    fn finish(&self, probe: bool, outcome: Outcome) {
        if !probe {
            match outcome {
                Outcome::Success => self.record_success(),
                Outcome::Failure => self.record_failure(),
                Outcome::Release => {}
            }
            return;
        }
        let mut inner = self.lock();
        let probing = BreakerState::HalfOpen {
            probe_in_flight: true,
        };
        if inner.state != probing {
            return;
        }
        match outcome {
            Outcome::Success => {
                inner.failures = 0;
                inner.state = BreakerState::Closed;
            }
            Outcome::Failure => {
                inner.failures += 1;
                self.open(&mut inner);
            }
            Outcome::Release => {
                inner.state = BreakerState::HalfOpen {
                    probe_in_flight: false,
                };
            }
        }
    }
}

/// Admission for one call. Report the result with [`BreakerPermit::success`]
/// or [`BreakerPermit::failure`]; dropping it releases the probe slot.
#[must_use]
pub struct BreakerPermit {
    breaker: Arc<CircuitBreaker>,
    probe: bool,
    finished: bool,
}

impl std::fmt::Debug for BreakerPermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BreakerPermit")
            .field("probe", &self.probe)
            .finish_non_exhaustive()
    }
}

impl BreakerPermit {
    /// This call is the single half-open probe.
    pub fn is_probe(&self) -> bool {
        self.probe
    }

    pub fn success(mut self) {
        self.finish(Outcome::Success);
    }

    pub fn failure(mut self) {
        self.finish(Outcome::Failure);
    }

    fn finish(&mut self, outcome: Outcome) {
        if !self.finished {
            self.finished = true;
            self.breaker.finish(self.probe, outcome);
        }
    }
}

impl Drop for BreakerPermit {
    fn drop(&mut self) {
        self.finish(Outcome::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::FixedClock;

    fn breaker() -> (Arc<FixedClock>, Arc<CircuitBreaker>) {
        let clock = Arc::new(FixedClock::at_default());
        let breaker = Arc::new(CircuitBreaker::new(clock.clone(), BreakerConfig::default()));
        (clock, breaker)
    }

    fn fail(breaker: &Arc<CircuitBreaker>) {
        breaker.try_acquire().expect("admitted").failure();
    }

    #[test]
    fn opens_after_three_consecutive_failures() {
        let (clock, breaker) = breaker();
        fail(&breaker);
        fail(&breaker);
        breaker.try_acquire().expect("admitted").success();
        fail(&breaker);
        fail(&breaker);
        assert_eq!(breaker.state(), BreakerState::Closed);
        fail(&breaker);
        assert_eq!(
            breaker.state(),
            BreakerState::Open {
                reopen_at: clock.now_unix() + 5,
                failures: 3
            }
        );
        assert!(!breaker.allows());
        assert!(breaker.try_acquire().is_none());
    }

    #[test]
    fn half_open_admits_one_probe_and_backs_off() {
        let (clock, breaker) = breaker();
        for _ in 0..3 {
            fail(&breaker);
        }
        for cooldown in [5, 10, 20, 40, 60, 60] {
            clock.advance(cooldown - 1);
            assert!(breaker.try_acquire().is_none(), "still cooling down");
            clock.advance(1);
            assert_eq!(
                breaker.state(),
                BreakerState::HalfOpen {
                    probe_in_flight: false
                }
            );
            let probe = breaker.try_acquire().expect("probe");
            assert!(probe.is_probe());
            assert!(breaker.try_acquire().is_none(), "only one probe");
            probe.failure();
        }
    }

    #[test]
    fn successful_probe_closes_and_resets() {
        let (clock, breaker) = breaker();
        for _ in 0..3 {
            fail(&breaker);
        }
        clock.advance(5);
        breaker.try_acquire().expect("probe").success();
        assert_eq!(breaker.state(), BreakerState::Closed);
        fail(&breaker);
        fail(&breaker);
        assert_eq!(breaker.state(), BreakerState::Closed);
        fail(&breaker);
        assert!(
            matches!(breaker.state(), BreakerState::Open { reopen_at, .. } if reopen_at == clock.now_unix() + 5)
        );
    }

    #[test]
    fn dropped_probe_releases_the_slot() {
        let (clock, breaker) = breaker();
        for _ in 0..3 {
            fail(&breaker);
        }
        clock.advance(5);
        drop(breaker.try_acquire().expect("probe"));
        assert!(breaker.allows());
        let probe = breaker.try_acquire().expect("second probe");
        assert!(probe.is_probe());
    }

    #[test]
    fn passive_failures_count_only_while_closed() {
        let (_clock, breaker) = breaker();
        breaker.record_failure();
        breaker.record_failure();
        breaker.record_success();
        breaker.record_failure();
        breaker.record_failure();
        assert_eq!(breaker.state(), BreakerState::Closed);
        breaker.record_failure();
        assert!(!breaker.allows());
        breaker.record_success();
        assert!(
            !breaker.allows(),
            "late success does not close an open breaker"
        );
    }
}
