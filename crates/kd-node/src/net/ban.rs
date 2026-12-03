//! Ban scores, bans, discouragement and the verification back-off.
//!
//! Every peer starts at score 0. Misbehaviour adds to the score, and the score decays by one
//! point per [`super::NetConfig::ban_decay`] (so that the occasional timeout or race of an
//! honest peer during a long sync never adds up to a ban). At [`BAN_THRESHOLD`] the peer is
//! disconnected and its key is sanctioned. Data that
//! is provably invalid (malformed messages, oversized frames, invalid blocks, invalid proofs)
//! costs the whole threshold at once; protocol sloppiness that an honest but buggy or racing
//! peer could produce costs a little.
//!
//! Sanctions (06 §6.8, D181):
//! - a peer we dialled (an address we chose) is **banned**: not dialled again and refused
//!   inbound for [`super::NetConfig::ban_duration`];
//! - an inbound clearnet peer is **discouraged** for as long instead (Bitcoin Core's
//!   discouragement): its address may still connect while inbound slots are free, is the first
//!   to be evicted, never evicts anyone and is never dialled. An inbound address can be a Tor
//!   exit or a NAT shared by many honest users, which a 24 h ban would lock out for one
//!   malformed frame (H5 of the 2026-11-15 audit);
//! - an inbound Tor circuit (D137) is banned for at most
//!   [`super::NetConfig::circuit_ban_duration`]; an inbound onion connection without a
//!   circuit id is only closed (like Monero, which never blocks anonymity-network inbound).
//!
//! The key of a peer that disconnected before a verification of its data finished is kept for a
//! while ([`Tombstones`]), so the result still sanctions it (H3). Proofs and proof of work that
//! fail verification also start a back-off of the key ([`Backoff`], the values of the RPC's
//! D142): its next proofs are dropped unverified until the wait ends, so that reconnecting does
//! not buy more verifications.
//!
//! Bans apply to address prefixes (default /32 for IPv4 and /64 for IPv6, see
//! [`super::NetConfig::ban_prefix_v4`]): one host usually controls a whole IPv6 /64.
//! Inbound connections through our onion service all arrive from the local Tor daemon, so they
//! are never keyed by `127.0.0.1`: by their Tor circuit ([`BanKey::Circuit`], D137) when Tor
//! exports circuit ids, else by connection ([`BanKey::Conn`]).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use tokio::time::Instant;

/// Default score at which a peer is banned.
pub const BAN_THRESHOLD: u32 = 100;

/// A malformed message (decoding failed: unknown type, bad counts, trailing bytes, ...).
pub const MALFORMED: u32 = 100;
/// A frame above the size limit of its message type.
pub const OVERSIZED: u32 = 100;
/// A block that fails validation, or whose body does not match its header; a header without
/// valid proof of work.
pub const INVALID_BLOCK: u32 = 100;
/// A transaction or epoch proof whose proof does not verify.
pub const INVALID_PROOF: u32 = 100;
/// Data that contradicts what was announced (wrong transaction for a short id, too many
/// witnesses, oversized witnesses, duplicate short ids, ...).
pub const WRONG_DATA: u32 = 50;
/// Headers that are not a chain, or a low-work header chain that does not end.
pub const BAD_HEADERS: u32 = 20;
/// A request (headers, block data, witnesses, block transactions) not answered in time.
pub const TIMEOUT: u32 = 10;
/// A reply nobody asked for, or a message the protocol does not allow in this direction.
pub const UNSOLICITED: u32 = 5;

/// What a ban applies to.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum BanKey {
    /// Direct TCP peer: its address masked to the configured prefix length.
    Prefix {
        /// Masked address.
        ip: IpAddr,
        /// Prefix length in bits.
        len: u8,
    },
    /// Proxied peer (onion host or IP literal sent to the SOCKS5 proxy).
    Host(String),
    /// An inbound connection through our onion service without a circuit id (no address is
    /// known).
    Conn(u64),
    /// The Tor circuit of inbound connections through our onion service (D137).
    Circuit(kd_p2p::CircuitId),
}

/// IPv4-mapped IPv6 addresses count as IPv4.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// `ip` with all but its first `len` bits cleared.
pub fn mask(ip: IpAddr, len: u8) -> IpAddr {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let len = u32::from(len.min(32));
            let m = if len == 0 { 0 } else { u32::MAX << (32 - len) };
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & m))
        }
        IpAddr::V6(v6) => {
            let len = u32::from(len.min(128));
            let m = if len == 0 {
                0
            } else {
                u128::MAX << (128 - len)
            };
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & m))
        }
    }
}

/// The ban key of a direct peer at `ip` for prefix lengths `v4` and `v6`.
pub fn prefix_key(ip: IpAddr, v4: u8, v6: u8) -> BanKey {
    let ip = canonical_ip(ip);
    let len = if ip.is_ipv4() {
        v4.min(32)
    } else {
        v6.min(128)
    };
    BanKey::Prefix {
        ip: mask(ip, len),
        len,
    }
}

/// A decaying ban score.
#[derive(Clone, Copy, Debug)]
pub struct Score {
    value: u32,
    since: Instant,
}

impl Score {
    /// Score 0 at `now`.
    pub fn new(now: Instant) -> Self {
        Self {
            value: 0,
            since: now,
        }
    }

    /// The score at `now`, after decaying by one point per `decay`.
    pub fn get(&mut self, now: Instant, decay: Duration) -> u32 {
        if decay.is_zero() {
            return self.value;
        }
        let elapsed = now.saturating_duration_since(self.since);
        let steps = elapsed.as_nanos() / decay.as_nanos().max(1);
        if steps > 0 {
            let steps32 = u32::try_from(steps).unwrap_or(u32::MAX);
            self.value = self.value.saturating_sub(steps32);
            // Advance by whole steps only, so fractional progress is kept.
            let adv = decay.saturating_mul(u32::try_from(steps.min(1 << 20)).unwrap_or(1 << 20));
            self.since = if self.value == 0 {
                now
            } else {
                self.since + adv
            };
        }
        self.value
    }

    /// Add `points` at `now`; returns the new score.
    pub fn add(&mut self, points: u32, now: Instant, decay: Duration) -> u32 {
        let v = self.get(now, decay);
        if v == 0 {
            self.since = now;
        }
        self.value = v.saturating_add(points);
        self.value
    }
}

/// What a key is sanctioned with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Sanction {
    /// Refused inbound and never dialled.
    Ban,
    /// Accepted inbound only while slots are free, evicted first, never dialled.
    Discourage,
}

/// Sanctioned keys kept at most per zone; when full, the sanction ending first makes room
/// (an attacker with many addresses must not grow the list without bound).
pub const MAX_SANCTIONED: usize = 65_536;

/// Banned and discouraged keys.
#[derive(Debug, Default)]
pub struct BanList {
    until: HashMap<BanKey, (Instant, Sanction)>,
}

impl BanList {
    /// Ban `key` for `duration`.
    pub fn ban(&mut self, key: BanKey, duration: Duration) {
        self.sanction(key, Sanction::Ban, Instant::now() + duration);
    }

    /// Discourage `key` for `duration` (a ban in force is kept).
    pub fn discourage(&mut self, key: BanKey, duration: Duration) {
        self.sanction(key, Sanction::Discourage, Instant::now() + duration);
    }

    /// Records `sanction` of `key` until `until`; a ban is never weakened to a discouragement,
    /// and a sanction never shortened.
    pub fn sanction(&mut self, key: BanKey, sanction: Sanction, until: Instant) {
        let entry = match self.until.get(&key) {
            Some(&(t, s)) => {
                let s = if s == Sanction::Ban {
                    Sanction::Ban
                } else {
                    sanction
                };
                (t.max(until), s)
            }
            None => (until, sanction),
        };
        if !self.until.contains_key(&key) && self.until.len() >= MAX_SANCTIONED {
            self.expire();
            if self.until.len() >= MAX_SANCTIONED {
                let first = self
                    .until
                    .iter()
                    .min_by_key(|(_, (t, _))| *t)
                    .map(|(k, _)| k.clone());
                if let Some(k) = first {
                    self.until.remove(&k);
                }
            }
        }
        self.until.insert(key, entry);
    }

    /// True if `key` is banned now.
    pub fn is_banned(&self, key: &BanKey) -> bool {
        self.until
            .get(key)
            .is_some_and(|(t, s)| *s == Sanction::Ban && *t > Instant::now())
    }

    /// True if `key` is banned or discouraged now.
    pub fn is_discouraged(&self, key: &BanKey) -> bool {
        self.until
            .get(key)
            .is_some_and(|(t, _)| *t > Instant::now())
    }

    /// Forget expired sanctions.
    pub fn expire(&mut self) {
        let now = Instant::now();
        self.until.retain(|_, (t, _)| *t > now);
    }

    /// Every sanction in force: key, end, kind.
    pub fn iter(&self) -> impl Iterator<Item = (&BanKey, Instant, Sanction)> {
        let now = Instant::now();
        self.until
            .iter()
            .filter(move |(_, (t, _))| *t > now)
            .map(|(k, (t, s))| (k, *t, *s))
    }

    /// Number of sanctions kept.
    pub fn len(&self) -> usize {
        self.until.len()
    }

    /// True if nothing is sanctioned.
    pub fn is_empty(&self) -> bool {
        self.until.is_empty()
    }
}

/// Peers remembered after they disconnected, so that the result of a verification still
/// sanctions them ([`Tombstones`]).
pub const MAX_TOMBSTONES: usize = 4096;

/// What is kept of a disconnected peer: its key, its score and how it was connected.
#[derive(Clone, Debug)]
pub struct Tombstone {
    /// The ban key.
    pub key: BanKey,
    /// Its score when it left.
    pub score: Score,
    /// We dialled it.
    pub outbound: bool,
    /// Its zone's index ([`super::Zone`]).
    pub zone: super::Zone,
}

/// Recently disconnected peers (H3 of the 2026-11-15 audit: before, a peer that closed its
/// connection before its invalid proof was verified was never banned, and could keep the
/// verification threads busy for free).
#[derive(Debug, Default)]
pub struct Tombstones {
    map: HashMap<u64, Tombstone>,
    order: VecDeque<u64>,
}

impl Tombstones {
    /// Remember a peer that just left.
    pub fn insert(&mut self, peer: u64, t: Tombstone) {
        if self.map.insert(peer, t).is_none() {
            self.order.push_back(peer);
        }
        while self.order.len() > MAX_TOMBSTONES {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            }
        }
    }

    /// The tombstone of `peer`, if still kept.
    pub fn get_mut(&mut self, peer: u64) -> Option<&mut Tombstone> {
        self.map.get_mut(&peer)
    }
}

/// First wait after a proof or proof of work that failed verification (D142's values).
pub const BACKOFF_FIRST: Duration = Duration::from_secs(1);
/// Longest wait.
pub const BACKOFF_MAX: Duration = Duration::from_secs(600);
/// The count of failures is forgotten this long after the last one.
pub const BACKOFF_FORGET: Duration = Duration::from_secs(600);
/// Keys with a back-off kept at most.
pub const MAX_BACKOFF_KEYS: usize = 16_384;

/// Verification back-off per key: after a failed verification the key waits
/// [`BACKOFF_FIRST`], twice as long after every further failure up to [`BACKOFF_MAX`]; the
/// count is forgotten [`BACKOFF_FORGET`] after the last failure. Proofs (transactions, epoch
/// proofs) and proof-of-work checks of a key that is waiting are dropped unverified.
#[derive(Debug, Default)]
pub struct Backoff {
    keys: HashMap<BanKey, (u32, Instant)>,
}

impl Backoff {
    /// A verification of `key` failed at `now`.
    pub fn failed(&mut self, key: &BanKey, now: Instant) {
        if !self.keys.contains_key(key) && self.keys.len() >= MAX_BACKOFF_KEYS {
            self.keys
                .retain(|_, (_, t)| now.saturating_duration_since(*t) < BACKOFF_FORGET);
            if self.keys.len() >= MAX_BACKOFF_KEYS {
                let oldest = self
                    .keys
                    .iter()
                    .min_by_key(|(_, (_, t))| *t)
                    .map(|(k, _)| k.clone());
                if let Some(k) = oldest {
                    self.keys.remove(&k);
                }
            }
        }
        let e = self.keys.entry(key.clone()).or_insert((0, now));
        if now.saturating_duration_since(e.1) >= BACKOFF_FORGET {
            e.0 = 0;
        }
        e.0 = e.0.saturating_add(1);
        e.1 = now;
    }

    /// The wait after `n` failures.
    fn wait(n: u32) -> Duration {
        let shift = n.saturating_sub(1).min(20);
        BACKOFF_FIRST.saturating_mul(1 << shift).min(BACKOFF_MAX)
    }

    /// True if verifications of `key` are refused at `now`.
    pub fn waiting(&self, key: &BanKey, now: Instant) -> bool {
        self.keys.get(key).is_some_and(|(n, t)| {
            let since = now.saturating_duration_since(*t);
            since < BACKOFF_FORGET && since < Self::wait(*n)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bans_expire() {
        let mut b = BanList::default();
        let k = prefix_key(IpAddr::from([1, 2, 3, 4]), 32, 64);
        b.ban(k.clone(), Duration::from_millis(30));
        assert!(b.is_banned(&k));
        assert!(!b.is_banned(&BanKey::Host("x.onion".into())));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!b.is_banned(&k));
        b.expire();
        assert!(b.until.is_empty());
    }

    /// H5 (D181): a discouragement is not a ban, never weakens a ban, and the list is bounded.
    #[test]
    fn discouragement_is_weaker_than_a_ban_and_the_list_is_bounded() {
        let mut b = BanList::default();
        let k = prefix_key(IpAddr::from([1, 2, 3, 4]), 32, 64);
        b.discourage(k.clone(), Duration::from_secs(60));
        assert!(b.is_discouraged(&k) && !b.is_banned(&k));
        b.ban(k.clone(), Duration::from_secs(1));
        assert!(b.is_banned(&k));
        b.discourage(k.clone(), Duration::from_secs(3600));
        assert!(b.is_banned(&k), "a discouragement never weakens a ban");
        for i in 0..(u64::try_from(MAX_SANCTIONED).expect("small") + 10) {
            b.discourage(BanKey::Conn(i), Duration::from_secs(10));
        }
        assert_eq!(b.len(), MAX_SANCTIONED);
    }

    /// H3 (D181): the verification back-off doubles from 1 s to 10 min and is forgotten 10 min
    /// after the last failure.
    #[test]
    fn verification_backoff_doubles_and_is_forgotten() {
        let t0 = Instant::now();
        let k = BanKey::Host("x.onion".into());
        let mut b = Backoff::default();
        assert!(!b.waiting(&k, t0));
        b.failed(&k, t0);
        assert!(b.waiting(&k, t0 + Duration::from_millis(900)));
        assert!(!b.waiting(&k, t0 + Duration::from_secs(1)));
        b.failed(&k, t0);
        assert!(b.waiting(&k, t0 + Duration::from_millis(1900)));
        assert!(!b.waiting(&k, t0 + Duration::from_secs(2)));
        for _ in 0..30 {
            b.failed(&k, t0);
        }
        assert!(b.waiting(&k, t0 + Duration::from_secs(599)));
        assert!(!b.waiting(&k, t0 + Duration::from_secs(600)));
        // Forgotten: the next failure waits 1 s again.
        let t1 = t0 + Duration::from_secs(601);
        b.failed(&k, t1);
        assert!(!b.waiting(&k, t1 + Duration::from_secs(1)));
    }

    /// H3 (D181): tombstones are kept for the most recent peers only.
    #[test]
    fn tombstones_are_bounded() {
        let mut t = Tombstones::default();
        let now = Instant::now();
        for i in 0..(u64::try_from(MAX_TOMBSTONES).expect("small") + 5) {
            t.insert(
                i,
                Tombstone {
                    key: BanKey::Conn(i),
                    score: Score::new(now),
                    outbound: false,
                    zone: super::super::Zone::Clearnet,
                },
            );
        }
        assert!(t.get_mut(0).is_none());
        assert!(
            t.get_mut(u64::try_from(MAX_TOMBSTONES).expect("small") + 4)
                .is_some()
        );
    }

    /// The scores of 06 §6.8 (the snapshot sync scores with these too; F5 of the 2026-11-15
    /// audit removed an unused copy in kd-p2p).
    #[test]
    fn scores_are_those_of_the_spec() {
        assert_eq!(
            [
                MALFORMED,
                OVERSIZED,
                INVALID_BLOCK,
                INVALID_PROOF,
                WRONG_DATA,
                BAD_HEADERS,
                TIMEOUT,
                UNSOLICITED
            ],
            [100, 100, 100, 100, 50, 20, 10, 5]
        );
        assert_eq!(BAN_THRESHOLD, 100);
    }

    #[test]
    fn ipv6_bans_cover_the_whole_64() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().expect("ip");
        let b: IpAddr = "2001:db8:1:2:ffff:1:2:3".parse().expect("ip");
        let c: IpAddr = "2001:db8:1:3::1".parse().expect("ip");
        assert_eq!(prefix_key(a, 32, 64), prefix_key(b, 32, 64));
        assert_ne!(prefix_key(a, 32, 64), prefix_key(c, 32, 64));
        // IPv4 defaults to the exact address; a configurable /24 groups neighbours.
        let x = IpAddr::from([10, 0, 0, 1]);
        let y = IpAddr::from([10, 0, 0, 2]);
        assert_ne!(prefix_key(x, 32, 64), prefix_key(y, 32, 64));
        assert_eq!(prefix_key(x, 24, 64), prefix_key(y, 24, 64));
        // IPv4-mapped addresses are IPv4.
        let mapped: IpAddr = "::ffff:10.0.0.1".parse().expect("ip");
        assert_eq!(prefix_key(mapped, 32, 64), prefix_key(x, 32, 64));
    }

    #[test]
    fn scores_decay_one_point_per_interval() {
        let t0 = Instant::now();
        let d = Duration::from_secs(60);
        let mut s = Score::new(t0);
        assert_eq!(s.add(10, t0, d), 10);
        assert_eq!(s.get(t0 + Duration::from_secs(59), d), 10);
        assert_eq!(s.get(t0 + Duration::from_secs(60), d), 9);
        assert_eq!(s.get(t0 + Duration::from_secs(150), d), 8);
        assert_eq!(s.add(5, t0 + Duration::from_secs(150), d), 13);
        assert_eq!(s.get(t0 + Duration::from_secs(3600), d), 0);
        // Ten timeouts spread over a long sync never reach the threshold.
        let mut s = Score::new(t0);
        for k in 0..100u64 {
            let v = s.add(TIMEOUT, t0 + Duration::from_secs(k * 600), d);
            assert!(v < BAN_THRESHOLD);
        }
    }
}
