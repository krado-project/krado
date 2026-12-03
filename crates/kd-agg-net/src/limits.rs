//! Resource bounds of the overlay (06 §6.10, in the style of 06 §6.8): integer token buckets,
//! decaying ban scores, bounded seen-sets and inbound connection limits. Times are milliseconds
//! of a monotonic clock supplied by the caller.

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;

/// Ban points (06 §6.8 scale).
pub mod ban {
    /// Malformed, oversized or non-canonical message; invalid proof; proof not matching its id;
    /// unit sum above `U(k, i)`.
    pub const INVALID: u32 = 100;
    /// Evidence that fails a takeover check.
    pub const BAD_EVIDENCE: u32 = 50;
    /// `HELD` announced but `AggNotFound` or a fetch timeout.
    pub const UNSERVED: u32 = 20;
    /// Unsolicited or misdirected message.
    pub const UNSOLICITED: u32 = 5;
    /// Score at which a peer is disconnected and banned.
    pub const THRESHOLD: u32 = 100;
}

/// Ban duration (24 h) in ms.
pub const BAN_MS: u64 = 24 * 3600 * 1000;

/// A token bucket in milli-tokens. A request may borrow up to `max_wait_ms` of future refill
/// (modelling "a request that would wait more than 2 s is dropped" without delaying it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenBucket {
    burst: u64,
    per_s: u64,
    max_wait_ms: u64,
    /// Milli-tokens; may go below zero by the borrowed amount, hence signed.
    level: i64,
    last_ms: u64,
}

impl TokenBucket {
    /// A full bucket of `burst` tokens refilled at `per_s` tokens per second.
    pub fn new(burst: u64, per_s: u64, now_ms: u64) -> Self {
        Self {
            burst,
            per_s,
            max_wait_ms: 2000,
            level: i64::try_from(burst.saturating_mul(1000)).unwrap_or(i64::MAX),
            last_ms: now_ms,
        }
    }

    fn refill(&mut self, now_ms: u64) {
        let dt = now_ms.saturating_sub(self.last_ms);
        self.last_ms = self.last_ms.max(now_ms);
        // per_s tokens per 1000 ms = per_s milli-tokens per ms.
        let add = i64::try_from(dt.saturating_mul(self.per_s)).unwrap_or(i64::MAX);
        let cap = i64::try_from(self.burst.saturating_mul(1000)).unwrap_or(i64::MAX);
        self.level = self.level.saturating_add(add).min(cap);
    }

    /// Takes `n` tokens if they are available within the wait bound; `false` = drop the request.
    pub fn take(&mut self, n: u64, now_ms: u64) -> bool {
        self.refill(now_ms);
        let need = i64::try_from(n.saturating_mul(1000)).unwrap_or(i64::MAX);
        let borrow = i64::try_from(self.max_wait_ms.saturating_mul(self.per_s)).unwrap_or(0);
        if self.level.saturating_add(borrow) < need {
            return false;
        }
        self.level = self.level.saturating_sub(need);
        true
    }
}

/// A ban score decaying by one point per minute.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BanScore {
    score: u32,
    last_ms: u64,
}

impl BanScore {
    /// Adds `points` at `now_ms`; returns `true` once the threshold is reached.
    pub fn add(&mut self, points: u32, now_ms: u64) -> bool {
        self.decay(now_ms);
        self.score = self.score.saturating_add(points);
        self.score >= ban::THRESHOLD
    }

    fn decay(&mut self, now_ms: u64) {
        let minutes = now_ms.saturating_sub(self.last_ms) / 60_000;
        if minutes > 0 {
            self.score = self
                .score
                .saturating_sub(u32::try_from(minutes).unwrap_or(u32::MAX));
            self.last_ms = now_ms;
        } else if self.last_ms == 0 {
            self.last_ms = now_ms;
        }
    }

    /// The current score.
    pub fn score(&mut self, now_ms: u64) -> u32 {
        self.decay(now_ms);
        self.score
    }
}

/// A set that remembers at most `cap` keys (oldest forgotten first).
#[derive(Clone, Debug)]
pub struct BoundedSet<K> {
    cap: usize,
    set: HashSet<K>,
    order: VecDeque<K>,
}

impl<K: Clone + Eq + Hash> BoundedSet<K> {
    /// An empty set of capacity `cap ≥ 1`.
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            set: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    /// Inserts `k`; `false` if it was present.
    pub fn insert(&mut self, k: K) -> bool {
        if self.set.contains(&k) {
            return false;
        }
        if self.order.len() >= self.cap
            && let Some(old) = self.order.pop_front()
        {
            self.set.remove(&old);
        }
        self.set.insert(k.clone());
        self.order.push_back(k);
        true
    }

    /// `true` if present.
    pub fn contains(&self, k: &K) -> bool {
        self.set.contains(k)
    }

    /// Number of keys.
    pub fn len(&self) -> usize {
        self.set.len()
    }

    /// `true` if empty.
    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }
}

/// Network group of an address for connection limits: the IPv4 /24 or the IPv6 /64.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NetGroup {
    /// IPv4 /24.
    V4([u8; 3]),
    /// IPv6 /64.
    V6([u16; 4]),
}

impl NetGroup {
    /// The group of `ip` (IPv4-mapped IPv6 counts as IPv4).
    pub fn of(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                Self::V4([o[0], o[1], o[2]])
            }
            IpAddr::V6(v6) => {
                let s = v6.segments();
                Self::V6([s[0], s[1], s[2], s[3]])
            }
        }
    }
}

/// Ban key of a peer: the IPv4 address or the IPv6 /64 (06 §6.8), a proxied host name, or the
/// Tor circuit of an inbound connection through our onion service (D137, D138).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum BanKey {
    /// IPv4 /32.
    V4([u8; 4]),
    /// IPv6 /64.
    V6([u16; 4]),
    /// Host requested from a proxy.
    Host(String),
    /// Tor circuit of an inbound onion-service connection (its bans last at most
    /// [`CIRCUIT_BAN_MS`]).
    Circuit(kd_p2p::CircuitId),
}

/// Bans of a Tor circuit last at most 1 h (Tor renumbers circuits when it restarts; 06 §6.8).
pub const CIRCUIT_BAN_MS: u64 = 3600 * 1000;

impl BanKey {
    /// The key of a direct peer's IP address.
    pub fn of_ip(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => Self::V4(v4.octets()),
            IpAddr::V6(v6) => {
                let s = v6.segments();
                Self::V6([s[0], s[1], s[2], s[3]])
            }
        }
    }
}

/// Connection-count limits (design §8): `max_outbound`, `max_inbound`, and per IP / per
/// network group for direct inbound connections; inbound connections through our onion
/// service are counted separately, per Tor circuit when Tor exports circuit ids (06 §6.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnLimits {
    /// Most outbound connections.
    pub max_outbound: usize,
    /// Most inbound connections.
    pub max_inbound: usize,
    /// Most inbound connections from one IP address.
    pub per_ip: usize,
    /// Most inbound connections from one /24 (IPv6 /64).
    pub per_group: usize,
    /// Most inbound connections through our onion service.
    pub max_onion_inbound: usize,
    /// Most inbound onion connections of one Tor circuit (with circuit ids).
    pub per_circuit: usize,
}

impl Default for ConnLimits {
    fn default() -> Self {
        Self {
            max_outbound: 16,
            max_inbound: 32,
            per_ip: 2,
            per_group: 4,
            max_onion_inbound: 16,
            per_circuit: 2,
        }
    }
}

/// Counts live inbound connections by IP and group.
#[derive(Clone, Debug, Default)]
pub struct InboundCounter {
    total: usize,
    per_ip: HashMap<IpAddr, usize>,
    per_group: HashMap<NetGroup, usize>,
}

impl InboundCounter {
    /// Admits a new inbound connection from `ip` under `limits` (and counts it), or refuses it.
    pub fn admit(&mut self, ip: IpAddr, limits: &ConnLimits) -> bool {
        let ip = ip.to_canonical();
        let g = NetGroup::of(ip);
        if self.total >= limits.max_inbound
            || self.per_ip.get(&ip).copied().unwrap_or(0) >= limits.per_ip
            || self.per_group.get(&g).copied().unwrap_or(0) >= limits.per_group
        {
            return false;
        }
        self.total += 1;
        *self.per_ip.entry(ip).or_insert(0) += 1;
        *self.per_group.entry(g).or_insert(0) += 1;
        true
    }

    /// Releases a connection admitted earlier.
    pub fn release(&mut self, ip: IpAddr) {
        let ip = ip.to_canonical();
        self.total = self.total.saturating_sub(1);
        if let Some(n) = self.per_ip.get_mut(&ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_ip.remove(&ip);
            }
        }
        let g = NetGroup::of(ip);
        if let Some(n) = self.per_group.get_mut(&g) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_group.remove(&g);
            }
        }
    }

    /// Live inbound connections.
    pub fn total(&self) -> usize {
        self.total
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_burst_rate_and_wait_bound() {
        let mut b = TokenBucket::new(8, 1, 0);
        for _ in 0..8 {
            assert!(b.take(1, 0));
        }
        // Two more within the 2 s wait bound, then refused.
        assert!(b.take(1, 0));
        assert!(b.take(1, 0));
        assert!(!b.take(1, 0));
        // After 5 s, 5 tokens refilled but 2 were borrowed.
        assert!(b.take(3, 5_000));
        assert!(b.take(2, 5_000));
        assert!(!b.take(1, 5_000));
        // Never above burst.
        let mut b = TokenBucket::new(4, 4, 0);
        assert!(b.take(4, 1_000_000));
        assert!(b.take(8, 1_000_000));
        assert!(!b.take(1, 1_000_000));
    }

    #[test]
    fn ban_score_decays() {
        let mut s = BanScore::default();
        assert!(!s.add(50, 1_000));
        assert_eq!(s.score(61_000), 49);
        assert!(!s.add(50, 61_000));
        assert!(s.add(1, 61_000));
    }

    #[test]
    fn bounded_set_forgets_oldest() {
        let mut s = BoundedSet::new(2);
        assert!(s.insert(1));
        assert!(!s.insert(1));
        assert!(s.insert(2));
        assert!(s.insert(3));
        assert!(!s.contains(&1));
        assert_eq!(s.len(), 2);
    }

    #[test]
    fn inbound_limits() {
        let l = ConnLimits {
            max_inbound: 5,
            ..ConnLimits::default()
        };
        let mut c = InboundCounter::default();
        let ip = |d: u8| IpAddr::from([10, 0, 0, d]);
        assert!(c.admit(ip(1), &l));
        assert!(c.admit(ip(1), &l));
        assert!(!c.admit(ip(1), &l));
        assert!(c.admit(ip(2), &l));
        assert!(c.admit(ip(3), &l));
        assert!(!c.admit(ip(4), &l)); // /24 full
        assert!(c.admit(IpAddr::from([10, 0, 1, 1]), &l));
        assert!(!c.admit(IpAddr::from([10, 0, 2, 1]), &l)); // total
        c.release(ip(1));
        assert!(c.admit(ip(4), &l));
        assert_eq!(c.total(), 5);
    }
}
