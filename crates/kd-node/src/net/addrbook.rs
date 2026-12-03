//! The address book of one network zone (spec 06 §6.8 "Addresses", D177): the manager keeps
//! one per zone, IP addresses in the clearnet zone and onion addresses in the Tor zone.
//!
//! Configured peers are kept apart and never evicted. Learned addresses go into a bucketed
//! table: the bucket of an address depends on a secret salt, the network group (/16 for
//! IPv4, /32 for IPv6, one group for all anonymity-network addresses) of the peer that told
//! us about it and the group of the address, such that one source group can only reach
//! [`SOURCE_SPREAD`] of the [`BUCKETS`] buckets. A flood of addresses from one network
//! therefore displaces at most a small part of the table. A full bucket makes room by
//! evicting its entry with the most failed connection attempts; if none has failed, the new
//! address is dropped. Learned entries are forgotten after [`MAX_FAILS`] failures.
//!
//! Onion addresses (D140) live in the same table under the same rules, with two more bounds:
//! at most [`MAX_ONION`] learned onion entries, of which at most [`MAX_ONION_INBOUND`] are
//! unverified claims of inbound peers (their `Hello`). When a bound is reached, the entry with
//! the most failed attempts makes room, else a random unverified one, else the newcomer is
//! dropped. An entry is *verified* (Monero's "white", Bitcoin's "tried") when a connection to
//! it completed the handshake ([`AddrBook::mark_verified`]); only fresh verified onion entries
//! are relayed (the manager's rule), and outbound selection prefers verified entries.
//!
//! The book can be exported and rebuilt with its salt and buckets ([`AddrBook::export`],
//! [`AddrBook::import`]) so that it survives a restart ([`super::persist`]).

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::IpAddr;

use kd_p2p::message::PeerAddr;
use tokio::time::Instant;

/// Number of buckets of learned addresses.
pub(crate) const BUCKETS: usize = 256;
/// Entries per bucket.
pub(crate) const BUCKET_SIZE: usize = 16;
/// Buckets reachable from one source group.
pub(crate) const SOURCE_SPREAD: u64 = 8;
/// Failed attempts after which a learned address is forgotten.
pub(crate) const MAX_FAILS: u32 = 5;
/// Learned onion addresses kept at most (06 §6.8, D140).
pub(crate) const MAX_ONION: usize = 512;
/// Unverified onion addresses claimed by inbound peers (their `Hello`) kept at most.
pub(crate) const MAX_ONION_INBOUND: usize = 64;

/// One address.
#[derive(Clone, Debug)]
pub(crate) struct AddrEntry {
    pub(crate) persistent: bool,
    pub(crate) fails: u32,
    pub(crate) next_try: Instant,
    /// Last time (Unix seconds) a connection to the address completed the handshake.
    pub(crate) verified: Option<u64>,
    /// An unverified onion address claimed by an inbound peer (counts against
    /// [`MAX_ONION_INBOUND`] until verified).
    pub(crate) inbound: bool,
}

impl AddrEntry {
    fn new(persistent: bool, inbound: bool, now: Instant) -> Self {
        Self {
            persistent,
            fails: 0,
            next_try: now,
            verified: None,
            inbound,
        }
    }
}

/// A learned entry as kept across restarts ([`super::persist`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StoredEntry {
    pub(crate) addr: PeerAddr,
    pub(crate) bucket: usize,
    pub(crate) fails: u32,
    pub(crate) verified: Option<u64>,
    pub(crate) inbound: bool,
}

/// Network group of an IP address: /16 for IPv4, /32 for IPv6.
pub(crate) fn ip_group(ip: IpAddr) -> Vec<u8> {
    match super::ban::canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            vec![4, o[0], o[1]]
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            vec![6, o[0], o[1], o[2], o[3]]
        }
    }
}

/// Network group of a peer address.
pub(crate) fn group(a: &PeerAddr) -> Vec<u8> {
    match a {
        PeerAddr::Ipv4 { ip, .. } => ip_group(IpAddr::V4(*ip)),
        PeerAddr::Ipv6 { ip, .. } => ip_group(IpAddr::V6(*ip)),
        // Every onion host is its own group (D140), so that the onion addresses of one source
        // spread over its `SOURCE_SPREAD` buckets like IP addresses of different networks.
        PeerAddr::Anon(x) => onion_group(x.host()),
    }
}

/// Group of an onion host: the onion kind byte `0x10` and the host.
pub(crate) fn onion_group(host: &str) -> Vec<u8> {
    let mut g = Vec::with_capacity(1 + host.len());
    g.push(0x10);
    g.extend_from_slice(host.as_bytes());
    g
}

/// True if `a` is a publicly routable address worth dialing on a public network: not
/// loopback, private, link-local, shared (CGNAT), documentation, multicast, broadcast,
/// unspecified or reserved; port not 0. Anonymity-network addresses are always routable.
pub(crate) fn routable(a: &PeerAddr) -> bool {
    match a {
        PeerAddr::Ipv4 { ip, port } => {
            let o = ip.octets();
            *port != 0
                && !(ip.is_loopback()
                    || ip.is_private()
                    || ip.is_link_local()
                    || ip.is_multicast()
                    || ip.is_broadcast()
                    || ip.is_documentation()
                    || ip.is_unspecified()
                    || o[0] == 0
                    || (o[0] == 100 && (o[1] & 0xc0) == 64)
                    || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                    || (o[0] == 198 && (o[1] & 0xfe) == 18)
                    || o[0] >= 240)
        }
        PeerAddr::Ipv6 { ip, port } => {
            let s = ip.segments();
            *port != 0
                && !(ip.is_loopback()
                    || ip.is_unspecified()
                    || ip.is_multicast()
                    || (s[0] & 0xfe00) == 0xfc00
                    || (s[0] & 0xffc0) == 0xfe80
                    || (s[0] == 0x2001 && s[1] == 0x0db8)
                    || ip.to_ipv4_mapped().is_some()
                    || s[..6] == [0; 6])
        }
        PeerAddr::Anon(_) => true,
    }
}

/// The address book.
#[derive(Debug)]
pub(crate) struct AddrBook {
    salt: u64,
    persistent: HashMap<PeerAddr, AddrEntry>,
    buckets: Vec<Vec<(PeerAddr, AddrEntry)>>,
    /// Bucket of every learned address.
    index: HashMap<PeerAddr, usize>,
    /// Learned onion entries.
    onions: usize,
    /// Learned onion entries with [`AddrEntry::inbound`].
    onions_inbound: usize,
}

impl AddrBook {
    pub(crate) fn new(salt: u64) -> Self {
        Self {
            salt,
            persistent: HashMap::new(),
            buckets: vec![Vec::new(); BUCKETS],
            index: HashMap::new(),
            onions: 0,
            onions_inbound: 0,
        }
    }

    /// The secret salt of the buckets.
    pub(crate) fn salt(&self) -> u64 {
        self.salt
    }

    /// Every learned entry with its bucket (configured addresses are not exported).
    pub(crate) fn export(&self) -> Vec<StoredEntry> {
        self.buckets
            .iter()
            .enumerate()
            .flat_map(|(b, bucket)| {
                bucket.iter().map(move |(a, e)| StoredEntry {
                    addr: a.clone(),
                    bucket: b,
                    fails: e.fails,
                    verified: e.verified,
                    inbound: e.inbound && e.verified.is_none(),
                })
            })
            .collect()
    }

    /// A book with `salt` and the learned `entries` (as exported). Entries beyond a bucket's
    /// size or the onion bounds, duplicates, entries with [`MAX_FAILS`] failures and entries
    /// in an invalid bucket are dropped.
    pub(crate) fn import(salt: u64, entries: Vec<StoredEntry>, now: Instant) -> Self {
        let mut book = Self::new(salt);
        for e in entries {
            let onion = matches!(e.addr, PeerAddr::Anon(_));
            let inbound = onion && e.inbound && e.verified.is_none();
            if e.fails >= MAX_FAILS
                || book.index.contains_key(&e.addr)
                || (onion && book.onions >= MAX_ONION)
                || (inbound && book.onions_inbound >= MAX_ONION_INBOUND)
            {
                continue;
            }
            let Some(bucket) = book.buckets.get_mut(e.bucket) else {
                continue;
            };
            if bucket.len() >= BUCKET_SIZE {
                continue;
            }
            let mut entry = AddrEntry::new(false, inbound, now);
            entry.fails = e.fails;
            entry.verified = e.verified;
            bucket.push((e.addr.clone(), entry));
            book.index.insert(e.addr, e.bucket);
            if onion {
                book.onions += 1;
            }
            if inbound {
                book.onions_inbound += 1;
            }
        }
        book
    }

    fn hash(&self, parts: &[&[u8]]) -> u64 {
        let mut h = DefaultHasher::new();
        self.salt.hash(&mut h);
        for p in parts {
            p.hash(&mut h);
        }
        h.finish()
    }

    fn bucket_of(&self, a: &PeerAddr, source: &[u8]) -> usize {
        let ag = group(a);
        let slot = self.hash(&[b"slot", &ag]) % SOURCE_SPREAD;
        let b = self.hash(&[b"bucket", source, &slot.to_le_bytes()]);
        usize::try_from(b % BUCKETS as u64).unwrap_or(0)
    }

    /// Number of known addresses.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.persistent.len() + self.index.len()
    }

    pub(crate) fn contains(&self, a: &PeerAddr) -> bool {
        self.persistent.contains_key(a) || self.index.contains_key(a)
    }

    /// Add a configured address (kept forever).
    pub(crate) fn add_persistent(&mut self, a: PeerAddr, now: Instant) {
        self.remove(&a);
        self.persistent.insert(a, AddrEntry::new(true, false, now));
    }

    /// Add an IP address learned from a peer in network group `source`. Returns true if it
    /// was added. Onion addresses go through [`AddrBook::add_onion`] (refused here).
    pub(crate) fn add_learned(&mut self, a: PeerAddr, source: &[u8], now: Instant) -> bool {
        !matches!(a, PeerAddr::Anon(_)) && self.insert(a, source, false, now)
    }

    /// Add an onion address learned from a peer in group `source` (D140); with `inbound`, an
    /// unverified claim of an inbound peer. Enforces [`MAX_ONION`] and [`MAX_ONION_INBOUND`];
    /// `below(n)` is a uniform random number below `n`. Returns true if it was added.
    pub(crate) fn add_onion(
        &mut self,
        a: PeerAddr,
        source: &[u8],
        inbound: bool,
        now: Instant,
        mut below: impl FnMut(u64) -> u64,
    ) -> bool {
        if !matches!(a, PeerAddr::Anon(_)) || self.contains(&a) {
            return false;
        }
        // Nothing is evicted for an address its bucket would refuse anyway.
        let fits = self
            .buckets
            .get(self.bucket_of(&a, source))
            .is_some_and(|b| b.len() < BUCKET_SIZE || b.iter().any(|(_, e)| e.fails > 0));
        if !fits {
            return false;
        }
        if inbound
            && self.onions_inbound >= MAX_ONION_INBOUND
            && !self.evict_onion(true, &mut below)
        {
            return false;
        }
        if self.onions >= MAX_ONION && !self.evict_onion(false, &mut below) {
            return false;
        }
        self.insert(a, source, inbound, now)
    }

    /// Make room among the learned onion entries (only among the inbound claims with
    /// `inbound_only`): the entry with the most failures, else a random unverified one.
    /// False if there is none.
    fn evict_onion(&mut self, inbound_only: bool, below: &mut impl FnMut(u64) -> u64) -> bool {
        let cands: Vec<(&PeerAddr, &AddrEntry)> = self
            .buckets
            .iter()
            .flatten()
            .filter(|(a, e)| matches!(a, PeerAddr::Anon(_)) && (!inbound_only || e.inbound))
            .map(|(a, e)| (a, e))
            .collect();
        let failed = cands
            .iter()
            .filter(|(_, e)| e.fails > 0)
            .max_by_key(|(_, e)| e.fails)
            .map(|(a, _)| (*a).clone());
        let victim = failed.or_else(|| {
            let unverified: Vec<&PeerAddr> = cands
                .iter()
                .filter(|(_, e)| e.verified.is_none())
                .map(|(a, _)| *a)
                .collect();
            let n = u64::try_from(unverified.len()).unwrap_or(u64::MAX);
            (n > 0).then(|| {
                let i = usize::try_from(below(n)).unwrap_or(0);
                unverified[i.min(unverified.len() - 1)].clone()
            })
        });
        match victim {
            Some(v) => {
                self.remove(&v);
                true
            }
            None => false,
        }
    }

    /// Put a learned address into its bucket; a full bucket evicts its most-failed entry,
    /// else the newcomer is refused.
    fn insert(&mut self, a: PeerAddr, source: &[u8], inbound: bool, now: Instant) -> bool {
        if self.contains(&a) {
            return false;
        }
        let b = self.bucket_of(&a, source);
        let Some(bucket) = self.buckets.get(b) else {
            return false;
        };
        if bucket.len() >= BUCKET_SIZE {
            let worst = bucket
                .iter()
                .filter(|(_, e)| e.fails > 0)
                .max_by_key(|(_, e)| e.fails)
                .map(|(x, _)| x.clone());
            let Some(old) = worst else {
                return false;
            };
            self.remove(&old);
        }
        let onion = matches!(a, PeerAddr::Anon(_));
        let inbound = inbound && onion;
        let Some(bucket) = self.buckets.get_mut(b) else {
            return false;
        };
        bucket.push((a.clone(), AddrEntry::new(false, inbound, now)));
        self.index.insert(a, b);
        if onion {
            self.onions += 1;
        }
        if inbound {
            self.onions_inbound += 1;
        }
        true
    }

    pub(crate) fn remove(&mut self, a: &PeerAddr) {
        self.persistent.remove(a);
        if let Some(b) = self.index.remove(a)
            && let Some(bucket) = self.buckets.get_mut(b)
            && let Some(i) = bucket.iter().position(|(x, _)| x == a)
        {
            let (x, e) = bucket.swap_remove(i);
            if matches!(x, PeerAddr::Anon(_)) {
                self.onions = self.onions.saturating_sub(1);
                if e.inbound {
                    self.onions_inbound = self.onions_inbound.saturating_sub(1);
                }
            }
        }
    }

    /// Learned onion entries and, among them, the unverified claims of inbound peers.
    #[cfg(test)]
    pub(crate) fn onion_counts(&self) -> (usize, usize) {
        (self.onions, self.onions_inbound)
    }

    pub(crate) fn get_mut(&mut self, a: &PeerAddr) -> Option<&mut AddrEntry> {
        if let Some(e) = self.persistent.get_mut(a) {
            return Some(e);
        }
        let b = *self.index.get(a)?;
        self.buckets
            .get_mut(b)?
            .iter_mut()
            .find(|(x, _)| x == a)
            .map(|(_, e)| e)
    }

    /// A connection to `a` worked.
    pub(crate) fn mark_good(&mut self, a: &PeerAddr) {
        if let Some(e) = self.get_mut(a) {
            e.fails = 0;
        }
    }

    /// A connection to `a` completed the handshake (D140): the address is verified as of `now`
    /// (Unix seconds) and no longer counts as an inbound claim.
    pub(crate) fn mark_verified(&mut self, a: &PeerAddr, now: u64) {
        let was_inbound = match self.get_mut(a) {
            Some(e) => {
                e.fails = 0;
                e.verified = Some(now);
                std::mem::take(&mut e.inbound)
            }
            None => false,
        };
        if was_inbound {
            self.onions_inbound = self.onions_inbound.saturating_sub(1);
        }
    }

    /// A connection attempt to `a` failed; learned addresses are forgotten after
    /// [`MAX_FAILS`] failures.
    pub(crate) fn mark_failed(&mut self, a: &PeerAddr) {
        let forget = match self.get_mut(a) {
            Some(e) => {
                e.fails = e.fails.saturating_add(1);
                !e.persistent && e.fails >= MAX_FAILS
            }
            None => false,
        };
        if forget {
            self.remove(a);
        }
    }

    /// Every entry.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&PeerAddr, &AddrEntry)> {
        self.persistent
            .iter()
            .chain(self.buckets.iter().flatten().map(|(a, e)| (a, e)))
    }

    /// Up to `n` distinct addresses chosen uniformly at random among those that pass
    /// `keep` and have not failed.
    pub(crate) fn sample(
        &self,
        n: usize,
        keep: impl Fn(&PeerAddr, &AddrEntry) -> bool,
        mut below: impl FnMut(u64) -> u64,
    ) -> Vec<PeerAddr> {
        let mut pool: Vec<&PeerAddr> = self
            .iter()
            .filter(|(a, e)| e.fails == 0 && keep(a, e))
            .map(|(a, _)| a)
            .collect();
        let mut out = Vec::with_capacity(n.min(pool.len()));
        while out.len() < n && !pool.is_empty() {
            let len = u64::try_from(pool.len()).unwrap_or(u64::MAX);
            let i = usize::try_from(below(len)).unwrap_or(0).min(pool.len() - 1);
            out.push(pool.swap_remove(i).clone());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4(a: u8, b: u8, c: u8, d: u8) -> PeerAddr {
        PeerAddr::Ipv4 {
            ip: Ipv4Addr::new(a, b, c, d),
            port: 1000,
        }
    }

    #[test]
    fn non_routable_addresses_are_filtered() {
        for a in [
            v4(127, 0, 0, 1),
            v4(10, 1, 2, 3),
            v4(192, 168, 1, 1),
            v4(172, 16, 0, 1),
            v4(169, 254, 1, 1),
            v4(100, 64, 0, 1),
            v4(224, 0, 0, 1),
            v4(255, 255, 255, 255),
            v4(0, 1, 2, 3),
            v4(240, 0, 0, 1),
            v4(192, 0, 2, 1),
            PeerAddr::Ipv4 {
                ip: Ipv4Addr::new(8, 8, 8, 8),
                port: 0,
            },
            PeerAddr::Ipv6 {
                ip: Ipv6Addr::LOCALHOST,
                port: 1,
            },
            PeerAddr::Ipv6 {
                ip: "fd00::1".parse().expect("ip"),
                port: 1,
            },
            PeerAddr::Ipv6 {
                ip: "fe80::1".parse().expect("ip"),
                port: 1,
            },
            PeerAddr::Ipv6 {
                ip: "ff02::1".parse().expect("ip"),
                port: 1,
            },
            PeerAddr::Ipv6 {
                ip: "2001:db8::1".parse().expect("ip"),
                port: 1,
            },
        ] {
            assert!(!routable(&a), "{a:?} must not be routable");
        }
        assert!(routable(&v4(8, 8, 8, 8)));
        assert!(routable(&PeerAddr::Ipv6 {
            ip: "2a01:4f8::1".parse().expect("ip"),
            port: 1
        }));
    }

    #[test]
    fn one_source_group_fills_only_a_few_buckets() {
        let now = Instant::now();
        let mut book = AddrBook::new(42);
        let attacker = ip_group(IpAddr::from([6, 6, 6, 6]));
        let mut added = 0;
        for i in 0..20_000u32 {
            let b = i.to_be_bytes();
            if book.add_learned(v4(b[0].max(1), b[1], b[2], b[3]), &attacker, now) {
                added += 1;
            }
        }
        let max = usize::try_from(SOURCE_SPREAD).expect("small") * BUCKET_SIZE;
        assert!(added <= max, "{added} > {max}");
        // Honest sources still find room elsewhere.
        let mut honest = 0;
        for s in 0..64u8 {
            let src = ip_group(IpAddr::from([s, 1, 1, 1]));
            if book.add_learned(v4(99, s, 0, 1), &src, now) {
                honest += 1;
            }
        }
        assert!(honest > 32, "honest addresses were crowded out: {honest}");
    }

    #[test]
    fn failed_entries_are_evicted_and_forgotten() {
        let now = Instant::now();
        let mut book = AddrBook::new(1);
        let src = ip_group(IpAddr::from([1, 1, 1, 1]));
        let a = v4(8, 8, 8, 8);
        assert!(book.add_learned(a.clone(), &src, now));
        assert!(!book.add_learned(a.clone(), &src, now));
        for _ in 0..MAX_FAILS {
            book.mark_failed(&a);
        }
        assert!(!book.contains(&a));
        // Persistent addresses are never forgotten.
        book.add_persistent(a.clone(), now);
        for _ in 0..10 {
            book.mark_failed(&a);
        }
        assert!(book.contains(&a));
        // A full bucket evicts its most-failed entry for a newcomer.
        let mut book = AddrBook::new(7);
        let mut inserted = Vec::new();
        for i in 0..5_000u32 {
            let b = i.to_be_bytes();
            let x = v4(9, b[1], b[2], b[3]);
            if book.add_learned(x.clone(), &src, now) {
                inserted.push(x);
            }
        }
        let before = book.len();
        let victim = inserted[0].clone();
        book.mark_failed(&victim);
        let mut replaced = false;
        for i in 5_000..50_000u32 {
            let b = i.to_be_bytes();
            if book.add_learned(v4(9, b[1], b[2], b[3]), &src, now) {
                replaced = true;
                break;
            }
        }
        assert!(replaced);
        assert!(!book.contains(&victim));
        assert_eq!(book.len(), before);
    }

    #[test]
    fn samples_are_distinct_and_filtered() {
        let now = Instant::now();
        let mut book = AddrBook::new(3);
        for s in 0..50u8 {
            let src = ip_group(IpAddr::from([s, 2, 3, 4]));
            book.add_learned(v4(50, s, 1, 1), &src, now);
        }
        let excluded = v4(50, 0, 1, 1);
        let mut x = 0u64;
        let s = book.sample(
            20,
            |a, _| *a != excluded,
            |n| {
                x += 7;
                x % n
            },
        );
        assert_eq!(s.len(), 20);
        let set: std::collections::HashSet<_> = s.iter().collect();
        assert_eq!(set.len(), 20);
        assert!(!s.contains(&excluded));
    }

    fn onion(i: u32) -> PeerAddr {
        let host = format!("{:0>56}", format!("{i:x}"));
        PeerAddr::Anon(kd_p2p::AnonAddress::new(&format!("{host}.onion:1")).expect("onion"))
    }

    /// D140: onion addresses spread over the buckets of their source like IP networks, but
    /// at most `MAX_ONION` are kept; `add_learned` refuses them.
    #[test]
    fn onion_entries_are_capped() {
        let now = Instant::now();
        let mut book = AddrBook::new(5);
        assert!(!book.add_learned(onion(0), &[1], now));
        let mut seq = 0u64;
        let mut below = |n: u64| {
            seq += 1;
            seq % n
        };
        // One source group reaches at most its SOURCE_SPREAD buckets.
        let mut from_one = 0;
        for i in 0..2_000 {
            if book.add_onion(onion(i), &onion_group("src"), false, now, &mut below) {
                from_one += 1;
            }
        }
        let spread = usize::try_from(SOURCE_SPREAD).expect("small") * BUCKET_SIZE;
        assert!(from_one <= spread && from_one > BUCKET_SIZE, "{from_one}");
        // Many sources: the total stays at MAX_ONION.
        for s in 0..200u32 {
            let src = onion_group(&format!("src{s}"));
            for i in 0..40 {
                book.add_onion(onion(10_000 + s * 40 + i), &src, false, now, &mut below);
            }
        }
        assert_eq!(book.onion_counts().0, MAX_ONION);
        // A full table makes room for a newcomer by dropping a random unverified entry, and
        // first an entry that failed.
        let failed = (10_000..20_000)
            .map(onion)
            .find(|a| book.contains(a))
            .expect("a learned onion");
        book.mark_failed(&failed);
        let added = (0..64).any(|k| {
            book.add_onion(
                onion(99_999),
                &onion_group(&format!("new{k}")),
                false,
                now,
                &mut below,
            )
        });
        assert!(added);
        assert!(!book.contains(&failed));
        assert_eq!(book.onion_counts().0, MAX_ONION);
    }

    /// D140: unverified claims of inbound peers are capped at `MAX_ONION_INBOUND`; a newcomer
    /// replaces a random unverified claim, and a verified address no longer counts as a claim
    /// and is never evicted for one.
    #[test]
    fn inbound_onion_claims_are_capped_and_verified_ones_kept() {
        let now = Instant::now();
        let mut book = AddrBook::new(9);
        let src = onion_group("inbound");
        let claims = u32::try_from(MAX_ONION_INBOUND).expect("small");
        let mut seq = 0u64;
        let mut below = |n: u64| {
            seq += 3;
            seq % n
        };
        let mut added = Vec::new();
        for i in 0..claims * 4 {
            // A distinct source per claim, so that the buckets are not the limit here.
            let s = [src.as_slice(), &i.to_le_bytes()].concat();
            if book.add_onion(onion(i), &s, true, now, &mut below) {
                added.push(onion(i));
            }
            assert!(book.onion_counts().1 <= MAX_ONION_INBOUND);
        }
        assert_eq!(book.onion_counts().1, MAX_ONION_INBOUND);
        let live: Vec<PeerAddr> = added.into_iter().filter(|a| book.contains(a)).collect();
        assert_eq!(live.len(), MAX_ONION_INBOUND);
        // Verify all of them: they leave the inbound class and survive further claims.
        for a in &live {
            book.mark_verified(a, 1);
        }
        assert_eq!(book.onion_counts().1, 0);
        for i in 0..claims * 2 {
            let s = [src.as_slice(), &(5_000 + i).to_le_bytes()].concat();
            book.add_onion(onion(5_000 + i), &s, true, now, &mut below);
        }
        assert!(live.iter().all(|a| book.contains(a)));
        assert_eq!(book.onion_counts().1, MAX_ONION_INBOUND);
        // Removing an entry keeps the counts right.
        let (total, claims) = book.onion_counts();
        book.remove(&live[0]);
        assert_eq!(book.onion_counts(), (total - 1, claims));
        // Verified entries carry their time; a sample can select on it.
        let verified = book.sample(1000, |_, e| e.verified.is_some(), |n| n - 1);
        assert_eq!(verified.len(), MAX_ONION_INBOUND - 1);
    }

    /// H8 (D181): a book exported and imported with its salt keeps every learned entry in its
    /// bucket with its failures, verification and claim flag; malformed input is bounded.
    #[test]
    fn books_survive_export_and_import() {
        let now = Instant::now();
        let mut book = AddrBook::new(11);
        for s in 0..40u8 {
            let src = ip_group(IpAddr::from([s, 9, 9, 9]));
            book.add_learned(v4(60, s, 1, 1), &src, now);
        }
        let mut seq = 0u64;
        for i in 0..20 {
            book.add_onion(onion(i), &onion_group("x"), i % 2 == 0, now, |n| {
                seq += 1;
                seq % n
            });
        }
        book.mark_verified(&v4(60, 3, 1, 1), 1234);
        book.mark_failed(&v4(60, 4, 1, 1));
        book.add_persistent(v4(70, 0, 0, 1), now);
        let exported = book.export();
        assert_eq!(
            exported.len(),
            book.len() - 1,
            "configured addresses are not kept"
        );
        let back = AddrBook::import(book.salt(), exported.clone(), now);
        let mut a = back.export();
        let mut b = exported;
        a.sort_by_key(|e| format!("{:?}", e.addr));
        b.sort_by_key(|e| format!("{:?}", e.addr));
        assert_eq!(a, b);
        assert_eq!(back.onion_counts(), book.onion_counts());
        // The same salt puts a newcomer into the same bucket as before.
        let src = ip_group(IpAddr::from([1, 1, 1, 1]));
        assert_eq!(
            back.bucket_of(&v4(61, 0, 0, 1), &src),
            book.bucket_of(&v4(61, 0, 0, 1), &src)
        );
        // Bad buckets, duplicates and overfull buckets are dropped.
        let bad = vec![
            StoredEntry {
                addr: v4(62, 0, 0, 1),
                bucket: BUCKETS,
                fails: 0,
                verified: None,
                inbound: false,
            };
            3
        ];
        assert_eq!(AddrBook::import(1, bad, now).len(), 0);
        let full: Vec<StoredEntry> = (0..40u8)
            .map(|i| StoredEntry {
                addr: v4(63, i, 0, 1),
                bucket: 7,
                fails: 0,
                verified: None,
                inbound: false,
            })
            .collect();
        assert_eq!(AddrBook::import(1, full, now).len(), BUCKET_SIZE);
    }
}
