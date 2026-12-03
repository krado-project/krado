//! Payout destinations of own shares (07 §7.12, D167): a fixed `pd`, or a sequence `pd_j`
//! (the wallet's mining key, 02 §2.7) rotated per PPLNS window (default) or per share. The
//! next index is saved **before** an index is used, so an index is never reused, also across
//! restarts.

use std::collections::HashMap;
use std::path::PathBuf;

use crate::share::Pd;

/// Destinations of this many indices below the next one are recognised as own (the status
/// API's own shares in the window): two PPLNS windows of `W_MAX` shares with a destination per
/// share fit.
pub const OWN_LOOKBACK: u32 = 4_352;

/// A sequence of payout destinations (e.g. the mining destinations of a mining key).
pub trait PdSource: Send + Sync + std::fmt::Debug {
    /// Destination `j`.
    fn pd(&self, j: u32) -> Option<Pd>;
}

/// When a rotating payout takes the next destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    /// Once the share chain advanced by the window's share count (default, D167).
    Window,
    /// After every own share.
    Share,
}

/// The payout state.
#[derive(Debug)]
pub struct Payout {
    source: Option<Box<dyn PdSource>>,
    policy: Policy,
    index_path: Option<PathBuf>,
    /// Index of `current` (rotating payouts).
    index: u32,
    current: Pd,
    /// Share height at which `current` was taken (window rotation).
    since: Option<u64>,
    rotate: bool,
    /// Own destinations and their indices (the current one and up to [`OWN_LOOKBACK`] before).
    own: HashMap<Pd, u32>,
}

fn read_index(path: &std::path::Path) -> Result<u32, String> {
    match std::fs::read_to_string(path) {
        Ok(s) => s
            .trim()
            .parse::<u32>()
            .map_err(|_| format!("{}: not an index", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn write_index(path: &std::path::Path, next: u32) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, format!("{next}\n")).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

impl Payout {
    /// Every share pays `pd`.
    pub fn fixed(pd: Pd) -> Self {
        Self {
            source: None,
            policy: Policy::Window,
            index_path: None,
            index: 0,
            current: pd,
            since: None,
            rotate: false,
            own: HashMap::from([(pd, 0)]),
        }
    }

    /// Destinations from `source` under `policy`; the next unused index is kept in
    /// `index_path` (`None`: memory only, for tests).
    pub fn rotating(
        source: Box<dyn PdSource>,
        policy: Policy,
        index_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        let mut p = Self {
            source: Some(source),
            policy,
            index_path,
            index: 0,
            current: [0; 32],
            since: None,
            rotate: false,
            own: HashMap::new(),
        };
        let next = match &p.index_path {
            Some(path) => read_index(path)?,
            None => 0,
        };
        // Destinations used before a restart still earn in the window.
        if let Some(src) = &p.source {
            for j in next.saturating_sub(OWN_LOOKBACK)..next {
                if let Some(pd) = src.pd(j) {
                    p.own.insert(pd, j);
                }
            }
        }
        p.take(next)?;
        Ok(p)
    }

    fn take(&mut self, j: u32) -> Result<(), String> {
        let next = j.checked_add(1).ok_or("payout indices exhausted")?;
        if let Some(path) = &self.index_path {
            write_index(path, next)?;
        }
        let pd = self
            .source
            .as_ref()
            .and_then(|s| s.pd(j))
            .ok_or("payout destination unavailable")?;
        self.index = j;
        self.current = pd;
        self.since = None;
        self.rotate = false;
        self.own.insert(pd, j);
        if self.own.len() > 2 * OWN_LOOKBACK as usize {
            self.own.retain(|_, i| i.saturating_add(OWN_LOOKBACK) >= j);
        }
        Ok(())
    }

    /// Whether `pd` is one of this node's payout destinations (the current one or one of the
    /// [`OWN_LOOKBACK`] before it).
    pub fn is_own(&self, pd: &Pd) -> bool {
        self.own.contains_key(pd)
    }

    /// The index of the current destination (rotating payouts).
    pub fn index(&self) -> u32 {
        self.index
    }

    /// The destination of the next share on a tip at `tip_height` whose PPLNS window holds
    /// `window_shares` shares.
    pub fn current(&mut self, tip_height: Option<u64>, window_shares: Option<u64>) -> Pd {
        if self.source.is_none() {
            return self.current;
        }
        let h = tip_height.map_or(0, |t| t + 1);
        let since = *self.since.get_or_insert(h);
        let due = match self.policy {
            Policy::Share => self.rotate,
            Policy::Window => window_shares.is_some_and(|w| h.saturating_sub(since) >= w.max(1)),
        };
        if due {
            let next = self.index.saturating_add(1);
            if let Err(e) = self.take(next) {
                tracing::error!("payout rotation failed, keeping the destination: {e}");
            } else {
                self.since = Some(h);
            }
        }
        self.current
    }

    /// An own share at `side_height` was stored.
    pub fn on_own_share(&mut self, _side_height: u64) {
        if self.policy == Policy::Share {
            self.rotate = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Seq;
    impl PdSource for Seq {
        fn pd(&self, j: u32) -> Option<Pd> {
            let mut p = [0u8; 32];
            p[..4].copy_from_slice(&j.to_le_bytes());
            Some(p)
        }
    }

    fn idx(pd: Pd) -> u32 {
        u32::from_le_bytes([pd[0], pd[1], pd[2], pd[3]])
    }

    #[test]
    fn window_rotation() {
        let mut p = Payout::rotating(Box::new(Seq), Policy::Window, None).expect("payout");
        assert_eq!(idx(p.current(Some(9), Some(5))), 0);
        assert_eq!(idx(p.current(Some(13), Some(5))), 0);
        assert_eq!(idx(p.current(Some(14), Some(5))), 1);
        assert_eq!(idx(p.current(Some(18), Some(5))), 1);
        assert_eq!(idx(p.current(Some(19), Some(5))), 2);
    }

    #[test]
    fn share_rotation_and_persistence() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("payout-index");
        let mut p =
            Payout::rotating(Box::new(Seq), Policy::Share, Some(path.clone())).expect("payout");
        assert_eq!(idx(p.current(None, None)), 0);
        assert_eq!(read_index(&path), Ok(1), "saved before use");
        p.on_own_share(0);
        assert_eq!(idx(p.current(Some(0), None)), 1);
        assert_eq!(idx(p.current(Some(1), None)), 1);
        drop(p);
        // A restart never reuses an index.
        let mut p = Payout::rotating(Box::new(Seq), Policy::Share, Some(path)).expect("payout");
        assert_eq!(idx(p.current(None, None)), 2);
    }

    #[test]
    fn own_destinations_survive_a_restart() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("payout-index");
        let mut p =
            Payout::rotating(Box::new(Seq), Policy::Share, Some(path.clone())).expect("payout");
        for h in 0..5 {
            p.on_own_share(h);
            let _ = p.current(Some(h), None);
        }
        assert_eq!(p.index(), 5);
        assert!((0..=5).all(|j| p.is_own(&Seq.pd(j).expect("pd"))));
        assert!(!p.is_own(&Seq.pd(6).expect("pd")));
        drop(p);
        let p = Payout::rotating(Box::new(Seq), Policy::Share, Some(path)).expect("payout");
        assert_eq!(p.index(), 6);
        assert!((0..=6).all(|j| p.is_own(&Seq.pd(j).expect("pd"))));
        assert!(!p.is_own(&[0xee; 32]));
        let f = Payout::fixed([7; 32]);
        assert!(f.is_own(&[7; 32]) && !f.is_own(&[8; 32]));
    }

    #[test]
    fn fixed_never_rotates() {
        let mut p = Payout::fixed([7; 32]);
        p.on_own_share(1);
        assert_eq!(p.current(Some(100), Some(1)), [7; 32]);
    }
}
