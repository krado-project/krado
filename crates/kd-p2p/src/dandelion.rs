//! Dandelion++ routing decisions (spec 06 §6.3, decision D41).
//!
//! Pure state machine: the caller supplies time, the current outbound peers
//! and randomness.
//!
//! # Epochs
//!
//! Time is divided into epochs (default 10 minutes). At the start of each
//! epoch the node
//!
//! - chooses its **mode**: *diffuser* with probability `fluff_permille /
//!   1000`, otherwise *relay*;
//! - chooses up to **two** outbound peers as its **stem relays**;
//! - draws a secret salt that maps every inbound peer deterministically to
//!   one of the two relays for the whole epoch.
//!
//! # Routing
//!
//! - **Own transactions** always go to a stem relay (whatever the mode); they
//!   are never fluffed first. Without any outbound peer the result is
//!   [`Route::Hold`]: the caller keeps the transaction and asks again later.
//!   A caller that cannot send it to the chosen relay does the same, after
//!   [`Dandelion::own_not_sent`] (no embargo runs while it is held).
//! - **Stem transactions received from a peer** are fluffed in diffuser
//!   mode; in relay mode they are forwarded to the relay that peer maps to
//!   (never back to the sender).
//! - Every transaction sent on the stem gets an **embargo** timer; if it has
//!   not been seen fluffed when the timer expires, the node fluffs it itself
//!   ([`Dandelion::expired`]). The embargo map is bounded
//!   ([`Config::max_embargo`]); when it is full the entry with the earliest
//!   expiry is evicted, which means it is fluffed now (it is returned by the
//!   next [`Dandelion::expired`] call).
//!
//! # Relay loss
//!
//! When a stem relay disconnects, the node keeps using the remaining relay
//! of the epoch (all inbound peers then map to it). Only when no relay of
//! the epoch is left does it start a new epoch. A peer therefore cannot
//! make the node re-pick relays at will by connecting and disconnecting:
//! at most two new relays per epoch can be forced, and only by disconnecting
//! both relays.

use std::collections::{BTreeSet, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};

/// Peer identifier (opaque to this module).
pub type PeerId = u64;
/// Transaction identifier (a 48-byte id, D340).
pub type TxKey = [u8; kd_core::field::ID_BYTES];

/// Number of stem relays chosen per epoch (Dandelion++).
pub const STEM_RELAYS: usize = 2;

/// Configuration (provisional values from spec 06 §6.3).
#[derive(Clone, Debug)]
pub struct Config {
    /// Epoch length in seconds.
    pub epoch_secs: u64,
    /// Probability, in permille, that the node is a diffuser in an epoch
    /// (fluffs every stem transaction it receives).
    pub fluff_permille: u32,
    /// Minimum embargo in seconds.
    pub embargo_min_secs: u64,
    /// Random extra embargo in seconds (uniform in `[0, embargo_jitter_secs]`).
    pub embargo_jitter_secs: u64,
    /// Maximum number of transactions under embargo.
    pub max_embargo: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            epoch_secs: 600,
            fluff_permille: 100,
            embargo_min_secs: 30,
            embargo_jitter_secs: 30,
            max_embargo: 10_000,
        }
    }
}

/// What to do with a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// Send to this peer only, as a stem transaction.
    Stem(PeerId),
    /// Broadcast normally to all peers.
    Fluff,
    /// Own transaction and no stem relay available: keep it queued and call
    /// [`Dandelion::route_own`] again later (for example when an outbound
    /// peer connects). It must not be broadcast.
    Hold,
}

/// The node's mode in the current epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Fluffs every stem transaction it receives.
    Diffuser,
    /// Forwards stem transactions to a stem relay.
    Relay,
}

/// Source of randomness (injected for determinism in tests).
pub trait Rng {
    /// Uniform value in `[0, bound)`; `bound > 0`.
    fn below(&mut self, bound: u64) -> u64;
}

#[derive(Debug)]
struct Epoch {
    start: u64,
    mode: Mode,
    /// Distinct outbound peers, at most [`STEM_RELAYS`]; shrinks on
    /// disconnect, never grows within an epoch.
    relays: Vec<PeerId>,
    /// Secret per-epoch key of the inbound-peer → relay map.
    salt: u64,
}

/// Dandelion++ state.
#[derive(Debug)]
pub struct Dandelion {
    cfg: Config,
    epoch: Option<Epoch>,
    /// tx → embargo expiry.
    embargo: HashMap<TxKey, u64>,
    /// The same entries ordered by expiry (for expiry and eviction).
    by_expiry: BTreeSet<(u64, TxKey)>,
    /// Evicted from a full embargo map; fluffed by the next `expired` call.
    evicted: Vec<TxKey>,
}

impl Dandelion {
    /// New state.
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg,
            epoch: None,
            embargo: HashMap::new(),
            by_expiry: BTreeSet::new(),
            evicted: Vec::new(),
        }
    }

    /// The mode of the current epoch (`None` before the first routing call).
    pub fn mode(&self) -> Option<Mode> {
        self.epoch.as_ref().map(|e| e.mode)
    }

    /// The stem relays of the current epoch still connected at the last
    /// routing call.
    pub fn relays(&self) -> &[PeerId] {
        self.epoch.as_ref().map_or(&[], |e| &e.relays)
    }

    /// Number of transactions under embargo.
    pub fn embargoed(&self) -> usize {
        self.embargo.len()
    }

    fn new_epoch(&mut self, now: u64, outbound: &[PeerId], rng: &mut impl Rng) {
        let mode = if rng.below(1000) < u64::from(self.cfg.fluff_permille) {
            Mode::Diffuser
        } else {
            Mode::Relay
        };
        let mut candidates: Vec<PeerId> = outbound.to_vec();
        candidates.sort_unstable();
        candidates.dedup();
        let mut relays = Vec::with_capacity(STEM_RELAYS);
        while relays.len() < STEM_RELAYS && !candidates.is_empty() {
            let n = u64::try_from(candidates.len()).unwrap_or(u64::MAX);
            let i = usize::try_from(rng.below(n)).unwrap_or(0);
            relays.push(candidates.swap_remove(i.min(candidates.len() - 1)));
        }
        let salt = rng.below(u64::MAX);
        self.epoch = Some(Epoch {
            start: now,
            mode,
            relays,
            salt,
        });
    }

    /// Starts a new epoch if the current one expired or has no relay left;
    /// otherwise only forgets relays that disconnected.
    fn update_epoch(&mut self, now: u64, outbound: &[PeerId], rng: &mut impl Rng) {
        let renew = match &mut self.epoch {
            None => true,
            Some(e) => {
                e.relays.retain(|p| outbound.contains(p));
                now.saturating_sub(e.start) >= self.cfg.epoch_secs
                    || (e.relays.is_empty() && !outbound.is_empty())
            }
        };
        if renew {
            self.new_epoch(now, outbound, rng);
        }
    }

    /// The relay `key` maps to in the current epoch, avoiding `exclude`.
    fn relay_for(&self, key: Option<PeerId>, exclude: Option<PeerId>) -> Option<PeerId> {
        let e = self.epoch.as_ref()?;
        let usable: Vec<PeerId> = e
            .relays
            .iter()
            .copied()
            .filter(|p| Some(*p) != exclude)
            .collect();
        if usable.is_empty() {
            return None;
        }
        let mut h = DefaultHasher::new();
        (e.salt, key).hash(&mut h);
        let n = u64::try_from(usable.len()).unwrap_or(1);
        let i = usize::try_from(h.finish() % n).unwrap_or(0);
        usable.get(i).copied()
    }

    fn arm_embargo(&mut self, tx: TxKey, now: u64, rng: &mut impl Rng) {
        if self.embargo.contains_key(&tx) {
            return;
        }
        if self.cfg.max_embargo == 0 {
            self.evicted.push(tx);
            return;
        }
        while self.embargo.len() >= self.cfg.max_embargo {
            let Some(first) = self.by_expiry.pop_first() else {
                break;
            };
            self.embargo.remove(&first.1);
            self.evicted.push(first.1);
        }
        let jitter = rng.below(self.cfg.embargo_jitter_secs.saturating_add(1));
        let expiry = now
            .saturating_add(self.cfg.embargo_min_secs)
            .saturating_add(jitter);
        self.embargo.insert(tx, expiry);
        self.by_expiry.insert((expiry, tx));
    }

    fn cancel_embargo(&mut self, tx: &TxKey) {
        if let Some(expiry) = self.embargo.remove(tx) {
            self.by_expiry.remove(&(expiry, *tx));
        }
    }

    /// Routes a transaction this node created itself: always to a stem relay
    /// of the current epoch, in either mode; [`Route::Hold`] if there is no
    /// outbound peer. Never [`Route::Fluff`].
    pub fn route_own(
        &mut self,
        tx: TxKey,
        now: u64,
        outbound: &[PeerId],
        rng: &mut impl Rng,
    ) -> Route {
        self.update_epoch(now, outbound, rng);
        match self.relay_for(None, None) {
            Some(p) => {
                self.arm_embargo(tx, now, rng);
                Route::Stem(p)
            }
            None => Route::Hold,
        }
    }

    /// Routes a stem transaction received from `from`: fluff in diffuser
    /// mode; in relay mode forward it to the relay `from` maps to in this
    /// epoch (never back to `from`), or fluff if there is none.
    pub fn route_stem(
        &mut self,
        tx: TxKey,
        from: PeerId,
        now: u64,
        outbound: &[PeerId],
        rng: &mut impl Rng,
    ) -> Route {
        self.update_epoch(now, outbound, rng);
        let relay = match self.mode() {
            Some(Mode::Relay) => self.relay_for(Some(from), Some(from)),
            _ => None,
        };
        match relay {
            Some(p) => {
                self.arm_embargo(tx, now, rng);
                Route::Stem(p)
            }
            None => {
                self.cancel_embargo(&tx);
                Route::Fluff
            }
        }
    }

    /// Routes again an own transaction whose embargo expired while the node may not fluff it
    /// itself (a node that sends its own transactions only into the Tor zone, which carries no
    /// fluff; 06 §6.3, D380): to a stem relay among `outbound` that has not had it yet
    /// (`tried`) — first a relay of the current epoch, then any other outbound peer — else to
    /// a relay of the epoch again, with a new embargo. [`Route::Hold`] without an outbound
    /// peer. Never [`Route::Fluff`].
    pub fn route_own_again(
        &mut self,
        tx: TxKey,
        now: u64,
        outbound: &[PeerId],
        tried: &[PeerId],
        rng: &mut impl Rng,
    ) -> Route {
        self.update_epoch(now, outbound, rng);
        let fresh_relay = self.relays().iter().copied().find(|p| !tried.contains(p));
        let pick = fresh_relay.or_else(|| {
            let mut others: Vec<PeerId> = outbound
                .iter()
                .copied()
                .filter(|p| !tried.contains(p))
                .collect();
            others.sort_unstable();
            others.dedup();
            let n = u64::try_from(others.len()).ok().filter(|n| *n > 0)?;
            let i = usize::try_from(rng.below(n)).unwrap_or(0);
            others.get(i).copied()
        });
        match pick.or_else(|| self.relay_for(None, None)) {
            Some(p) => {
                self.arm_embargo(tx, now, rng);
                Route::Stem(p)
            }
            None => Route::Hold,
        }
    }

    /// The transaction was seen in fluff phase (or in a block): cancel its embargo.
    pub fn seen_fluffed(&mut self, tx: &TxKey) {
        self.cancel_embargo(tx);
    }

    /// The caller could not send an own transaction that [`Dandelion::route_own`] routed
    /// with [`Route::Stem`] (for example, the relay's outgoing queue is full): cancel the
    /// embargo armed for it. The caller keeps it and routes it again later, as for
    /// [`Route::Hold`]; otherwise the embargo would expire and the originator would be
    /// the first to fluff a transaction nobody else holds.
    pub fn own_not_sent(&mut self, tx: &TxKey) {
        self.cancel_embargo(tx);
    }

    /// Transactions the caller must fluff now: those whose embargo expired
    /// at `now`, and those evicted from the full embargo map since the last
    /// call. Call it periodically and after routing calls.
    pub fn expired(&mut self, now: u64) -> Vec<TxKey> {
        let mut due = std::mem::take(&mut self.evicted);
        while let Some(&(expiry, tx)) = self.by_expiry.first() {
            if expiry > now {
                break;
            }
            self.by_expiry.pop_first();
            self.embargo.remove(&tx);
            due.push(tx);
        }
        due
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// Replays a fixed sequence of values (each reduced modulo the bound).
    struct Seq(Vec<u64>, usize);
    impl Rng for Seq {
        fn below(&mut self, bound: u64) -> u64 {
            let v = self.0[self.1 % self.0.len()] % bound;
            self.1 += 1;
            v
        }
    }

    /// xorshift64 for property-style tests.
    struct XorShift(u64);
    impl Rng for XorShift {
        fn below(&mut self, bound: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % bound
        }
    }

    /// Fails the test if a new epoch is drawn (mode draw or salt); other
    /// draws (embargo jitter) return 0.
    struct NoReroll;
    impl Rng for NoReroll {
        fn below(&mut self, bound: u64) -> u64 {
            assert!(bound != 1000 && bound != u64::MAX, "unexpected new epoch");
            0
        }
    }

    /// Mode draw, relay picks, salt (Seq order in `new_epoch`).
    fn relay_epoch(picks: [u64; 2]) -> Vec<u64> {
        vec![999, picks[0], picks[1], 12345]
    }

    fn tx(i: u8) -> TxKey {
        [i; 48]
    }

    #[test]
    fn own_tx_is_held_without_outbound_peer_then_stemmed() {
        let mut d = Dandelion::new(Config::default());
        let mut rng = XorShift(7);
        assert_eq!(d.route_own(tx(1), 0, &[], &mut rng), Route::Hold);
        assert_eq!(d.embargoed(), 0, "held transactions are not embargoed");
        assert!(d.expired(1000).is_empty());
        // The caller retries once an outbound peer exists: the epoch is
        // re-rolled immediately (it had no relay).
        let r = d.route_own(tx(1), 5, &[10], &mut rng);
        assert_eq!(r, Route::Stem(10));
        assert_eq!(d.embargoed(), 1);
    }

    #[test]
    fn own_tx_not_sent_has_no_embargo_until_routed_again() {
        let mut d = Dandelion::new(Config::default());
        let mut rng = XorShift(11);
        assert_eq!(d.route_own(tx(1), 0, &[10], &mut rng), Route::Stem(10));
        assert_eq!(d.embargoed(), 1);
        d.own_not_sent(&tx(1));
        assert_eq!(d.embargoed(), 0);
        assert!(d.expired(1000).is_empty(), "never fluffed while held");
        assert_eq!(d.route_own(tx(1), 1000, &[10], &mut rng), Route::Stem(10));
        assert_eq!(d.embargoed(), 1);
    }

    #[test]
    fn an_expired_own_tx_goes_to_a_relay_that_has_not_had_it() {
        let mut d = Dandelion::new(Config::default());
        let mut rng = XorShift(5);
        let Route::Stem(first) = d.route_own(tx(1), 0, &[10, 11, 12], &mut rng) else {
            panic!("stemmed");
        };
        assert_eq!(d.expired(1000), vec![tx(1)]);
        let mut tried = vec![first];
        // Every outbound peer gets it once before any gets it again.
        for t in 1..3u64 {
            let r = d.route_own_again(tx(1), 1000 + t, &[10, 11, 12], &tried, &mut rng);
            let Route::Stem(p) = r else { panic!("{r:?}") };
            assert!(!tried.contains(&p), "{p} again");
            assert_eq!(d.embargoed(), 1, "a new embargo");
            tried.push(p);
            assert!(d.expired(1000 + t).is_empty());
            d.seen_fluffed(&tx(1));
        }
        let r = d.route_own_again(tx(1), 2000, &[10, 11, 12], &tried, &mut rng);
        assert!(matches!(r, Route::Stem(10..=12)), "{r:?}");
        assert_eq!(
            d.route_own_again(tx(2), 2001, &[], &[], &mut rng),
            Route::Hold
        );
    }

    #[test]
    fn own_tx_is_never_fluffed_even_as_diffuser() {
        let cfg = Config {
            fluff_permille: 1000, // always diffuser
            ..Config::default()
        };
        let mut d = Dandelion::new(cfg);
        let mut rng = XorShift(99);
        for i in 0..50u8 {
            let r = d.route_own(tx(i), u64::from(i) * 100, &[1, 2, 3], &mut rng);
            assert!(matches!(r, Route::Stem(1..=3)), "{r:?}");
            assert_eq!(d.mode(), Some(Mode::Diffuser));
        }
        // But received stem transactions are fluffed.
        assert_eq!(
            d.route_stem(tx(200), 7, 5000, &[1, 2, 3], &mut rng),
            Route::Fluff
        );
    }

    #[test]
    fn diffuser_epoch_fluffs_every_stem_tx() {
        let mut d = Dandelion::new(Config::default());
        // below(1000) = 50 < 100: diffuser.
        let mut rng = Seq(vec![50, 0, 0, 1], 0);
        for i in 0..20u8 {
            let r = d.route_stem(tx(i), 100 + u64::from(i), u64::from(i), &[10, 20], &mut rng);
            assert_eq!(r, Route::Fluff);
        }
        assert_eq!(d.mode(), Some(Mode::Diffuser));
        assert_eq!(d.relays().len(), 2);
        assert_eq!(d.embargoed(), 0);
    }

    #[test]
    fn relay_epoch_picks_two_relays_and_maps_inbound_peers_deterministically() {
        let mut d = Dandelion::new(Config::default());
        let outbound = [10, 20, 30, 40];
        let mut rng = Seq(relay_epoch([1, 1]), 0);
        d.route_own(tx(0), 0, &outbound, &mut rng);
        assert_eq!(d.mode(), Some(Mode::Relay));
        let relays = d.relays().to_vec();
        assert_eq!(relays.len(), 2);
        assert_ne!(relays[0], relays[1]);
        assert!(relays.iter().all(|r| outbound.contains(r)));

        // Each inbound peer always maps to the same relay within the epoch,
        // and the inbound peers are spread over both relays.
        let mut used = BTreeSet::new();
        for from in 100..140u64 {
            let first = d.route_stem(tx(1), from, 10, &outbound, &mut XorShift(from));
            for t in 0..5u8 {
                let again = d.route_stem(
                    tx(t + 2),
                    from,
                    11 + u64::from(t),
                    &outbound,
                    &mut XorShift(3),
                );
                assert_eq!(again, first, "peer {from}");
            }
            let Route::Stem(p) = first else {
                panic!("relay mode must stem, got {first:?}")
            };
            assert!(relays.contains(&p));
            used.insert(p);
        }
        assert_eq!(used.len(), 2, "inbound peers use both relays");
        // Own transactions go to a fixed relay of the epoch.
        let own = d.route_own(tx(50), 20, &outbound, &mut XorShift(5));
        assert_eq!(d.route_own(tx(51), 21, &outbound, &mut XorShift(6)), own);
    }

    #[test]
    fn never_back_to_the_sender() {
        let mut d = Dandelion::new(Config::default());
        let mut rng = Seq(relay_epoch([0, 0]), 0);
        d.route_own(tx(0), 0, &[10, 20], &mut rng);
        assert_eq!(d.mode(), Some(Mode::Relay));
        // A relay that sends us a stem tx gets it forwarded to the other one.
        assert_eq!(
            d.route_stem(tx(1), 10, 1, &[10, 20], &mut XorShift(1)),
            Route::Stem(20)
        );
        assert_eq!(
            d.route_stem(tx(2), 20, 1, &[10, 20], &mut XorShift(1)),
            Route::Stem(10)
        );
        // With a single relay that is also the sender: fluff.
        let mut d = Dandelion::new(Config::default());
        let mut rng = Seq(relay_epoch([0, 0]), 0);
        d.route_own(tx(0), 0, &[10], &mut rng);
        assert_eq!(d.relays(), &[10]);
        assert_eq!(
            d.route_stem(tx(3), 10, 1, &[10], &mut XorShift(1)),
            Route::Fluff
        );
        assert_eq!(
            d.route_stem(tx(4), 7, 1, &[10], &mut XorShift(1)),
            Route::Stem(10)
        );
    }

    #[test]
    fn relay_loss_uses_remaining_relay_and_rerolls_only_when_none_left() {
        let mut d = Dandelion::new(Config::default());
        let mut rng = Seq(relay_epoch([0, 0]), 0);
        // Sorted candidates [10, 20, 30]; picks 10 then (after swap_remove)
        // 30.
        d.route_own(tx(0), 0, &[10, 20, 30], &mut rng);
        assert_eq!(d.relays(), &[10, 30]);
        let mode = d.mode();

        // Relay 10 disconnects, new outbound peers appear: no re-roll (NoReroll
        // would panic), every inbound peer now maps to 30.
        let outbound = [20, 30, 40, 50];
        for from in 100..120u64 {
            let r = d.route_stem(tx(1), from, 10, &outbound, &mut NoReroll);
            assert_eq!(r, Route::Stem(30), "peer {from}");
        }
        assert_eq!(
            d.route_own(tx(2), 11, &outbound, &mut NoReroll),
            Route::Stem(30)
        );
        assert_eq!(d.relays(), &[30]);
        assert_eq!(d.mode(), mode);

        // A flapping peer cannot force new picks: reconnecting 10 does not
        // bring it back, and churn among non-relays changes nothing.
        for (i, out) in [[10, 30, 60], [30, 70, 80], [10, 20, 30]]
            .iter()
            .enumerate()
        {
            let now = 20 + u64::try_from(i).unwrap();
            assert_eq!(
                d.route_stem(tx(3), 101, now, out, &mut NoReroll),
                Route::Stem(30)
            );
        }

        // Only when the last relay is gone is a new epoch started.
        let mut rng = Seq(relay_epoch([0, 0]), 0);
        let r = d.route_stem(tx(4), 101, 30, &[20, 40], &mut rng);
        assert!(matches!(r, Route::Stem(20 | 40)), "{r:?}");
        assert_eq!(d.relays(), &[20, 40]);
    }

    #[test]
    fn epoch_expiry_rerolls_mode_and_relays() {
        let mut d = Dandelion::new(Config::default());
        let mut rng = Seq(relay_epoch([0, 0]), 0);
        d.route_own(tx(0), 0, &[10, 20, 30], &mut rng);
        assert_eq!(d.relays(), &[10, 30]);
        // Still the same epoch at 599.
        d.route_own(tx(1), 599, &[10, 20, 30], &mut NoReroll);
        // New epoch at 600: diffuser this time, relays 20 and 10.
        let mut rng = Seq(vec![0, 1, 0, 7], 0);
        d.route_own(tx(2), 600, &[10, 20, 30], &mut rng);
        assert_eq!(d.mode(), Some(Mode::Diffuser));
        assert_eq!(d.relays(), &[20, 10]);
    }

    #[test]
    fn embargo_fires_and_is_cancelled_when_seen() {
        let mut d = Dandelion::new(Config::default());
        // Relay epoch (mode, pick, salt), embargo jitter 0.
        let mut rng = Seq(vec![999, 0, 0, 0], 0);
        assert!(matches!(
            d.route_own(tx(1), 0, &[10], &mut rng),
            Route::Stem(10)
        ));
        let mut rng = Seq(vec![0], 0);
        assert!(matches!(
            d.route_own(tx(2), 0, &[10], &mut rng),
            Route::Stem(10)
        ));
        d.seen_fluffed(&tx(2));
        assert!(d.expired(29).is_empty());
        assert_eq!(d.expired(30), vec![tx(1)]);
        assert!(d.expired(100).is_empty());
        assert_eq!(d.embargoed(), 0);
    }

    #[test]
    fn embargo_map_is_bounded_and_evicts_earliest_expiry() {
        let cfg = Config {
            max_embargo: 3,
            embargo_jitter_secs: 0,
            ..Config::default()
        };
        let mut d = Dandelion::new(cfg);
        let mut rng = Seq(relay_epoch([0, 0]), 0);
        d.route_own(tx(0), 0, &[10], &mut rng); // expiry 30
        for (i, now) in [(1u8, 5u64), (2, 3)] {
            d.route_own(tx(i), now, &[10], &mut XorShift(1)); // 35, 33
        }
        assert_eq!(d.embargoed(), 3);
        // A fourth entry evicts the earliest expiry (tx 0) — to be fluffed now.
        d.route_own(tx(3), 6, &[10], &mut XorShift(1));
        assert_eq!(d.embargoed(), 3);
        assert_eq!(d.expired(0), vec![tx(0)]);
        // Re-routing an embargoed transaction does not add an entry.
        d.route_own(tx(3), 7, &[10], &mut XorShift(1));
        assert_eq!(d.embargoed(), 3);
        // Then the next earliest (tx 2, expiry 33).
        d.route_own(tx(4), 8, &[10], &mut XorShift(1));
        assert_eq!(d.expired(0), vec![tx(2)]);
        assert_eq!(d.expired(36), vec![tx(1), tx(3)]);
        assert_eq!(d.expired(38), vec![tx(4)]);

        // Many transactions never exceed the bound.
        let mut d = Dandelion::new(Config {
            max_embargo: 100,
            ..Config::default()
        });
        let mut rng = XorShift(42);
        let mut fluffed = 0;
        for i in 0..10_000u32 {
            let mut t = [0u8; 48];
            t[..4].copy_from_slice(&i.to_le_bytes());
            d.route_own(t, u64::from(i / 100), &[1, 2, 3], &mut rng);
            assert!(d.embargoed() <= 100);
            fluffed += d.expired(u64::from(i / 100)).len();
        }
        assert_eq!(fluffed + d.embargoed(), 10_000);
    }
}
