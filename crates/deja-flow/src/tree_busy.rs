//! Circuit breaker for screens whose accessibility tree never becomes readable, such as games and
//! endless animations.
//!
//! Without it, every poll waits for the full timeout of the platform. The breaker opens after a few
//! failures in a row and then answers at once with [`DriverError::TreeBusy`] until a cooldown has passed.
//! After that one short probe decides whether it closes again, and everybody else is still refused while it
//! runs. A single readable tree resets it, so it never affects a screen that works.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::driver::DriverError;

/// When a [`TreeBusyBreaker`] opens, and for how long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeBusyConfig {
    /// Failures in a row that open the breaker, of any kind.
    pub threshold: u32,
    /// Timed-out captures in a row that open it. Lower, since each one costs a full timeout.
    pub timeout_threshold: u32,
    /// Two failures further apart than this do not count as in a row.
    pub window: Duration,
    /// How long the breaker answers without asking the device.
    pub cooldown: Duration,
    /// Time limit of the capture that is tried after the cooldown.
    pub probe_timeout: Duration,
}

impl Default for TreeBusyConfig {
    fn default() -> Self {
        Self {
            threshold: 5,
            timeout_threshold: 2,
            window: Duration::from_secs(60),
            cooldown: Duration::from_secs(5),
            probe_timeout: Duration::from_secs(5),
        }
    }
}

/// How a capture failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeBusyKind {
    /// The agent answered quickly that it is busy, or with an empty tree.
    Refused,
    /// No answer before the time limit.
    Timeout,
}

/// What [`TreeBusyBreaker::admit`] allows.
#[derive(Debug)]
pub enum TreeAccess<'a> {
    Normal,
    /// The first capture after a trip. Use [`TreeBusyConfig::probe_timeout`], and keep the value until the
    /// capture has ended.
    Probe(TreeProbe<'a>),
}

/// The only capture that a half-open breaker allows. If it is dropped without a result, for example because
/// the capture was cancelled, the next one may try.
#[derive(Debug)]
pub struct TreeProbe<'a> {
    breaker: &'a TreeBusyBreaker,
    id: u64,
}

impl Drop for TreeProbe<'_> {
    fn drop(&mut self) {
        let mut state = self.breaker.state();
        if let Phase::HalfOpen { probe } = &mut state.phase
            && *probe == Some(self.id)
        {
            *probe = None;
        }
    }
}

/// The breaker is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeBusyOpen {
    pub consecutive: u32,
    pub retry_after: Duration,
}

impl TreeBusyOpen {
    #[must_use]
    pub fn into_error(self, operation: &str, detail: impl Into<String>) -> DriverError {
        DriverError::TreeBusy {
            operation: operation.to_string(),
            consecutive: self.consecutive,
            retry_after_ms: u64::try_from(self.retry_after.as_millis()).unwrap_or(u64::MAX),
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
enum Phase {
    #[default]
    Closed,
    Open {
        until: Instant,
    },
    HalfOpen {
        /// [`TreeProbe::id`] of the capture that is in flight.
        probe: Option<u64>,
    },
}

#[derive(Debug, Default)]
struct State {
    phase: Phase,
    failures: u32,
    timeouts: u32,
    last_failure: Option<Instant>,
}

/// See the [module documentation](self).
#[derive(Debug, Default)]
pub struct TreeBusyBreaker {
    config: TreeBusyConfig,
    state: Mutex<State>,
    next_probe: AtomicU64,
}

impl TreeBusyBreaker {
    #[must_use]
    pub fn new(config: TreeBusyConfig) -> Self {
        Self {
            config,
            state: Mutex::default(),
            next_probe: AtomicU64::new(0),
        }
    }

    #[must_use]
    pub const fn config(&self) -> &TreeBusyConfig {
        &self.config
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Call before every capture.
    pub fn admit(&self) -> Result<TreeAccess<'_>, TreeBusyOpen> {
        self.admit_at(Instant::now())
    }

    fn admit_at(&self, now: Instant) -> Result<TreeAccess<'_>, TreeBusyOpen> {
        let mut state = self.state();
        let refused = |retry_after| {
            Err(TreeBusyOpen {
                consecutive: state.failures,
                retry_after,
            })
        };
        match state.phase {
            Phase::Closed => Ok(TreeAccess::Normal),
            Phase::Open { until } if now < until => refused(until - now),
            // The probe has decided by then.
            Phase::HalfOpen { probe: Some(_) } => refused(self.config.probe_timeout),
            Phase::Open { .. } | Phase::HalfOpen { probe: None } => {
                let id = self.next_probe.fetch_add(1, Ordering::Relaxed);
                state.phase = Phase::HalfOpen { probe: Some(id) };
                Ok(TreeAccess::Probe(TreeProbe { breaker: self, id }))
            }
        }
    }

    /// Whether captures are neither refused nor limited to a probe.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        matches!(self.state().phase, Phase::Closed)
    }

    /// Counts a failed capture. `Some` if the breaker is open now.
    pub fn record_busy(&self, kind: TreeBusyKind) -> Option<TreeBusyOpen> {
        self.record_busy_at(kind, Instant::now())
    }

    fn record_busy_at(&self, kind: TreeBusyKind, now: Instant) -> Option<TreeBusyOpen> {
        let mut state = self.state();
        let is_probe = !matches!(state.phase, Phase::Closed);
        let in_window = state
            .last_failure
            .is_some_and(|last| now.saturating_duration_since(last) <= self.config.window);
        if !in_window && !is_probe {
            state.failures = 0;
            state.timeouts = 0;
        }
        state.last_failure = Some(now);
        state.failures = state.failures.saturating_add(1);
        state.timeouts = match kind {
            TreeBusyKind::Timeout => state.timeouts.saturating_add(1),
            TreeBusyKind::Refused => state.timeouts,
        };
        let trips = is_probe
            || state.failures >= self.config.threshold.max(1)
            || state.timeouts >= self.config.timeout_threshold.max(1);
        trips.then(|| {
            state.phase = Phase::Open {
                until: now + self.config.cooldown,
            };
            TreeBusyOpen {
                consecutive: state.failures,
                retry_after: self.config.cooldown,
            }
        })
    }

    /// The tree was readable, or another app was launched: forgets every failure.
    pub fn reset(&self) {
        *self.state() = State::default();
    }

    /// Something was done that can lead to another screen, so an open breaker allows one probe early.
    pub fn expect_new_screen(&self) {
        let mut state = self.state();
        if matches!(state.phase, Phase::Open { .. }) {
            state.phase = Phase::HalfOpen { probe: None };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    fn breaker() -> (TreeBusyBreaker, Instant) {
        let config = TreeBusyConfig {
            threshold: 3,
            timeout_threshold: 2,
            window: 10 * SECOND,
            cooldown: 5 * SECOND,
            probe_timeout: SECOND,
        };
        (TreeBusyBreaker::new(config), Instant::now())
    }

    fn is_normal(access: Result<TreeAccess<'_>, TreeBusyOpen>) -> bool {
        matches!(access, Ok(TreeAccess::Normal))
    }

    fn is_probe(access: Result<TreeAccess<'_>, TreeBusyOpen>) -> bool {
        matches!(access, Ok(TreeAccess::Probe(_)))
    }

    #[test]
    fn opens_at_the_threshold_and_answers_without_the_device() {
        let (breaker, t0) = breaker();
        assert_eq!(breaker.record_busy_at(TreeBusyKind::Refused, t0), None);
        assert_eq!(breaker.record_busy_at(TreeBusyKind::Refused, t0), None);
        assert!(is_normal(breaker.admit_at(t0)) && breaker.is_closed());
        let open = breaker
            .record_busy_at(TreeBusyKind::Refused, t0)
            .expect("third failure");
        assert_eq!((open.consecutive, open.retry_after), (3, 5 * SECOND));
        let refused = breaker.admit_at(t0 + 2 * SECOND).unwrap_err();
        assert_eq!((refused.consecutive, refused.retry_after), (3, 3 * SECOND));
        let err = refused.into_error("hierarchy", "HTTP 409");
        assert!(err.to_string().contains("tree-busy circuit breaker"));
        assert!(matches!(
            err,
            DriverError::TreeBusy {
                retry_after_ms: 3_000,
                ..
            }
        ));
    }

    #[test]
    fn timeouts_open_it_sooner() {
        let (breaker, t0) = breaker();
        assert_eq!(breaker.record_busy_at(TreeBusyKind::Timeout, t0), None);
        assert!(
            breaker
                .record_busy_at(TreeBusyKind::Timeout, t0 + 9 * SECOND)
                .is_some()
        );
    }

    #[test]
    fn a_probe_after_the_cooldown_closes_or_reopens_it() {
        let (breaker, t0) = breaker();
        for _ in 0..3 {
            breaker.record_busy_at(TreeBusyKind::Refused, t0);
        }
        let later = t0 + 5 * SECOND;
        assert!(is_probe(breaker.admit_at(later)) && !breaker.is_closed());
        // One failed probe is enough, however late it ends.
        let ended = later + 60 * SECOND;
        let open = breaker
            .record_busy_at(TreeBusyKind::Refused, ended)
            .expect("reopens");
        assert_eq!(open.consecutive, 4);
        assert!(breaker.admit_at(ended + 4 * SECOND).is_err());
        assert!(is_probe(breaker.admit_at(ended + 5 * SECOND)));
        breaker.reset();
        assert!(is_normal(breaker.admit_at(ended + 5 * SECOND)));
        assert_eq!(breaker.record_busy_at(TreeBusyKind::Refused, ended), None);
    }

    #[test]
    fn a_readable_tree_or_a_long_gap_starts_the_count_again() {
        let (breaker, t0) = breaker();
        for _ in 0..10 {
            assert_eq!(breaker.record_busy_at(TreeBusyKind::Refused, t0), None);
            assert_eq!(breaker.record_busy_at(TreeBusyKind::Refused, t0), None);
            breaker.reset();
            assert!(is_normal(breaker.admit_at(t0)));
        }
        for n in 0..10 {
            let at = t0 + n * 11 * SECOND;
            assert_eq!(breaker.record_busy_at(TreeBusyKind::Timeout, at), None);
        }
    }

    #[test]
    fn an_action_allows_one_probe_and_never_opens_or_resets_anything() {
        let (breaker, t0) = breaker();
        breaker.expect_new_screen();
        assert!(is_normal(breaker.admit_at(t0)));
        for _ in 0..3 {
            breaker.record_busy_at(TreeBusyKind::Refused, t0);
        }
        assert!(breaker.admit_at(t0).is_err());
        breaker.expect_new_screen();
        assert!(is_probe(breaker.admit_at(t0)));
        assert!(breaker.record_busy_at(TreeBusyKind::Refused, t0).is_some());
        assert!(breaker.admit_at(t0).is_err());
    }

    #[test]
    fn only_one_probe_is_in_flight() {
        let (breaker, t0) = breaker();
        for _ in 0..3 {
            breaker.record_busy_at(TreeBusyKind::Refused, t0);
        }
        let later = t0 + 5 * SECOND;
        let probe = breaker.admit_at(later).unwrap();
        let refused = breaker.admit_at(later).unwrap_err();
        assert_eq!((refused.consecutive, refused.retry_after), (3, SECOND));
        // Another action does not allow a second one either.
        breaker.expect_new_screen();
        assert!(breaker.admit_at(later).is_err());

        // A cancelled probe says nothing, so the next one may try.
        drop(probe);
        let probe = breaker.admit_at(later).unwrap();
        assert!(matches!(probe, TreeAccess::Probe(_)));

        // One that ends after the next one has started does not let in a third.
        breaker.record_busy_at(TreeBusyKind::Timeout, later);
        let next = breaker.admit_at(later + 5 * SECOND).unwrap();
        drop(probe);
        assert!(breaker.admit_at(later + 5 * SECOND).is_err());
        breaker.reset();
        assert!(is_normal(breaker.admit_at(later + 5 * SECOND)));
        drop(next);
        assert!(breaker.is_closed());
    }
}
