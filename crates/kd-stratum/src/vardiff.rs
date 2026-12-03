//! Per-connection share difficulty (simple vardiff, integer arithmetic only).
//!
//! The connection's accepted shares are counted over a window. When the window is at least
//! [`VardiffConfig::retarget`] long, or holds [`RETARGET_SHARES`] shares, the difficulty is
//! rescaled so that one share arrives every [`VardiffConfig::share_time`]:
//! `diff' = diff · shares · share_time / elapsed`, changed by at most 4× per step, kept in
//! `[min, max]`, and ignored when within 10 % of the current value. A window without shares
//! halves the difficulty.

use std::time::{Duration, Instant};

/// Shares after which the difficulty is retargeted even inside the window (fast convergence
/// from a too-low start difficulty).
pub const RETARGET_SHARES: u64 = 16;

/// Vardiff settings.
#[derive(Clone, Copy, Debug)]
pub struct VardiffConfig {
    /// Difficulty of a new connection.
    pub start: u64,
    /// Lowest difficulty.
    pub min: u64,
    /// Highest difficulty.
    pub max: u64,
    /// Desired mean time between shares.
    pub share_time: Duration,
    /// Window length.
    pub retarget: Duration,
}

impl Default for VardiffConfig {
    fn default() -> Self {
        Self {
            start: 10_000,
            min: 1,
            max: u64::MAX,
            share_time: Duration::from_secs(30),
            retarget: Duration::from_secs(90),
        }
    }
}

fn millis(d: Duration) -> u128 {
    d.as_millis().max(1)
}

/// The new difficulty after `shares` accepted shares in `elapsed` at difficulty `diff`.
pub fn next_diff(cfg: &VardiffConfig, diff: u64, shares: u64, elapsed: Duration) -> u64 {
    let lo = cfg.min.max(1);
    let hi = cfg.max.max(lo);
    let diff = diff.clamp(lo, hi);
    let ideal: u128 = if shares == 0 {
        u128::from(diff / 2)
    } else {
        u128::from(diff) * u128::from(shares) * millis(cfg.share_time) / millis(elapsed)
    };
    let d = u128::from(diff);
    let step = ideal.clamp((d / 4).max(1), d * 4);
    let next = u64::try_from(step).unwrap_or(u64::MAX).clamp(lo, hi);
    // Ignore changes within 10 %.
    if u128::from(next.abs_diff(diff)) * 10 <= d {
        diff
    } else {
        next
    }
}

/// Vardiff state of one connection.
#[derive(Debug)]
pub struct Vardiff {
    cfg: VardiffConfig,
    diff: u64,
    window_start: Instant,
    shares: u64,
}

impl Vardiff {
    /// New state at the start difficulty.
    pub fn new(cfg: VardiffConfig, now: Instant) -> Self {
        let lo = cfg.min.max(1);
        Self {
            cfg,
            diff: cfg.start.clamp(lo, cfg.max.max(lo)),
            window_start: now,
            shares: 0,
        }
    }

    /// Current difficulty.
    pub fn diff(&self) -> u64 {
        self.diff
    }

    /// Records an accepted share; returns the new difficulty if it changed.
    pub fn on_share(&mut self, now: Instant) -> Option<u64> {
        self.shares = self.shares.saturating_add(1);
        self.check(now)
    }

    /// Periodic check; returns the new difficulty if it changed.
    pub fn tick(&mut self, now: Instant) -> Option<u64> {
        self.check(now)
    }

    fn check(&mut self, now: Instant) -> Option<u64> {
        let elapsed = now.saturating_duration_since(self.window_start);
        if elapsed < self.cfg.retarget && self.shares < RETARGET_SHARES {
            return None;
        }
        let next = next_diff(&self.cfg, self.diff, self.shares, elapsed);
        self.window_start = now;
        self.shares = 0;
        (next != self.diff).then(|| {
            self.diff = next;
            next
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> VardiffConfig {
        VardiffConfig {
            start: 1000,
            min: 10,
            max: 1_000_000,
            share_time: Duration::from_secs(30),
            retarget: Duration::from_secs(90),
        }
    }

    #[test]
    fn rescales_towards_the_share_time() {
        let c = cfg();
        // 3 shares in 90 s at 30 s target: unchanged.
        assert_eq!(next_diff(&c, 1000, 3, Duration::from_secs(90)), 1000);
        // 6 shares in 90 s: twice too fast.
        assert_eq!(next_diff(&c, 1000, 6, Duration::from_secs(90)), 2000);
        // 1 share in 90 s: three times too slow.
        assert_eq!(next_diff(&c, 900, 1, Duration::from_secs(90)), 300);
        // Within 10 %: unchanged.
        assert_eq!(next_diff(&c, 1000, 3, Duration::from_secs(85)), 1000);
    }

    #[test]
    fn steps_are_bounded() {
        let c = cfg();
        assert_eq!(next_diff(&c, 1000, 16, Duration::from_millis(1)), 4000);
        assert_eq!(next_diff(&c, 1000, 0, Duration::from_secs(900)), 500);
        assert_eq!(next_diff(&c, 12, 0, Duration::from_secs(900)), 10);
        assert_eq!(next_diff(&c, 900_000, 16, Duration::ZERO), 1_000_000);
        let wide = VardiffConfig {
            min: 0,
            max: u64::MAX,
            ..c
        };
        assert_eq!(
            next_diff(&wide, u64::MAX, 16, Duration::ZERO),
            u64::MAX,
            "no overflow"
        );
        assert_eq!(next_diff(&wide, 1, 0, Duration::from_secs(900)), 1);
    }

    #[test]
    fn state_machine() {
        let c = cfg();
        let t0 = Instant::now();
        let mut v = Vardiff::new(c, t0);
        assert_eq!(v.diff(), 1000);
        for i in 1..RETARGET_SHARES {
            assert_eq!(v.on_share(t0 + Duration::from_millis(i)), None);
        }
        // 16 shares in a few milliseconds: ×4.
        assert_eq!(v.on_share(t0 + Duration::from_millis(16)), Some(4000));
        assert_eq!(v.tick(t0 + Duration::from_secs(10)), None);
        // No shares for a whole window: halved.
        assert_eq!(v.tick(t0 + Duration::from_secs(200)), Some(2000));
    }
}
