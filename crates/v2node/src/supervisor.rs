//! Reload backoff for the server supervision loop.
//!
//! Bug this fixes: when a node controller exited with an error
//! (e.g. the panel was unreachable), `main` reloaded it immediately,
//! so a 35 s live-panel test restarted the controller hundreds of
//! times (~every 150 ms), spamming the log and hammering the panel
//! the moment it came back.
//!
//! Policy: a failed run waits before reloading — [`BASE_DELAY`]
//! doubling per consecutive failure, capped at [`MAX_DELAY`]. A run
//! that stayed up for at least one sync interval ([`HEALTHY_RUN`],
//! the panel's default pull interval) counts as healthy and resets
//! the failure streak, so a long-lived controller that eventually
//! fails starts again from the base delay. Clean reloads (config
//! watch, healthy exit) are never delayed and also reset the
//! streak via [`ReloadBackoff::reset`].

use std::time::Duration;

/// First wait after a controller failure.
pub const BASE_DELAY: Duration = Duration::from_secs(5);
/// Upper bound for the wait, however long the failure streak is.
pub const MAX_DELAY: Duration = Duration::from_secs(60);
/// A run at least this long counts as healthy: the panel's default
/// sync (pull) interval is 60 s, so a controller that survived one
/// full interval was demonstrably working before it failed.
pub const HEALTHY_RUN: Duration = Duration::from_secs(60);

/// Exponential-backoff state for controller restarts. Pure state
/// machine (no sleeping) so the policy is unit-testable.
#[derive(Debug, Default)]
pub struct ReloadBackoff {
    consecutive_failures: u32,
}

impl ReloadBackoff {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of consecutive failed runs since the last healthy
    /// run or clean reload.
    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// Record a failed run that lasted `ran_for` and return how
    /// long to wait before reloading. A healthy-length run resets
    /// the streak *before* the delay is computed, so its failure is
    /// treated as the first of a new streak.
    pub fn failure_delay(&mut self, ran_for: Duration) -> Duration {
        if ran_for >= HEALTHY_RUN {
            self.consecutive_failures = 0;
        }
        // 5s, 10s, 20s, 40s, then capped at 60s. The shift is
        // clamped so the streak can grow forever without overflow.
        let shift = self.consecutive_failures.min(4);
        let delay = BASE_DELAY.saturating_mul(1u32 << shift).min(MAX_DELAY);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        delay
    }

    /// Clear the failure streak (clean reload: config-watch change
    /// or a healthy controller exit).
    pub fn reset(&mut self) {
        self.consecutive_failures = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHORT: Duration = Duration::from_millis(150); // the observed tight-loop runtime
    const HEALTHY: Duration = Duration::from_secs(60);

    #[test]
    fn first_failure_waits_base_delay() {
        let mut b = ReloadBackoff::new();
        assert_eq!(b.failure_delay(SHORT), Duration::from_secs(5));
        assert_eq!(b.consecutive_failures(), 1);
    }

    #[test]
    fn delays_double_until_capped() {
        let mut b = ReloadBackoff::new();
        let expected = [5, 10, 20, 40, 60, 60, 60];
        for secs in expected {
            assert_eq!(b.failure_delay(SHORT), Duration::from_secs(secs));
        }
        assert_eq!(b.consecutive_failures(), expected.len() as u32);
    }

    #[test]
    fn long_streak_never_exceeds_cap_or_overflows() {
        let mut b = ReloadBackoff::new();
        for _ in 0..1_000 {
            assert!(b.failure_delay(SHORT) <= MAX_DELAY);
        }
        assert_eq!(b.failure_delay(SHORT), MAX_DELAY);
    }

    #[test]
    fn healthy_run_resets_streak() {
        let mut b = ReloadBackoff::new();
        // Build up a streak: next uncapped delay would be 40s.
        assert_eq!(b.failure_delay(SHORT), Duration::from_secs(5));
        assert_eq!(b.failure_delay(SHORT), Duration::from_secs(10));
        assert_eq!(b.failure_delay(SHORT), Duration::from_secs(20));
        // A run that survived a full sync interval fails: treated
        // as the first failure of a new streak.
        assert_eq!(b.failure_delay(HEALTHY), Duration::from_secs(5));
        assert_eq!(b.consecutive_failures(), 1);
    }

    #[test]
    fn run_just_under_one_interval_does_not_reset() {
        let mut b = ReloadBackoff::new();
        assert_eq!(b.failure_delay(SHORT), Duration::from_secs(5));
        let almost = HEALTHY - Duration::from_millis(1);
        assert_eq!(b.failure_delay(almost), Duration::from_secs(10));
    }

    #[test]
    fn reset_clears_streak() {
        let mut b = ReloadBackoff::new();
        b.failure_delay(SHORT);
        b.failure_delay(SHORT);
        b.reset();
        assert_eq!(b.consecutive_failures(), 0);
        assert_eq!(b.failure_delay(SHORT), Duration::from_secs(5));
    }
}
