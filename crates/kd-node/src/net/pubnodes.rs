//! Public RPC endpoints of other nodes (spec 06 §6.8 "Public RPC endpoints", D136).
//!
//! Nodes that serve their JSON-RPC to light wallets advertise one endpoint (`RpcEndpoint`,
//! a *direct* report) and every node relays the endpoints it knows (`PublicNodes`, with an age
//! in whole hours). For every endpoint the table keeps the time of its freshest report: a
//! direct report counts as fresh for as long as its connection lasts, a gossiped one as
//! `now − age`. Endpoints whose freshest report is [`TTL_SECS`] old are forgotten, so an
//! endpoint expires a day after its node stopped advertising it, however many hops it
//! travelled.
//!
//! Bounds: at most [`MAX_ENTRIES`] endpoints; a full table replaces its entry with the oldest
//! report if that is older than the newcomer. Endpoints refreshed last by a direct report over
//! an inbound connection (peers the node did not choose) count against [`MAX_INBOUND_DIRECT`].
//!
//! Every endpoint travels with the fingerprint of the RPC key that serves it (D162), and the
//! table is keyed by the pair ([`Key`]): the same endpoint with another fingerprint is another
//! entry, so a peer that gossips a wrong fingerprint cannot replace or refresh the true one.

use std::collections::HashMap;

use kd_p2p::message::{MAX_PUBLIC_NODE_AGE, PeerAddr};

/// An entry's key: the endpoint and the fingerprint of the key serving it (06 §6.8, D162).
pub(crate) type Key = (PeerAddr, [u8; 32]);

/// Endpoints kept, at most.
pub(crate) const MAX_ENTRIES: usize = 1024;
/// Endpoints whose freshest report came directly over an inbound connection, at most.
pub(crate) const MAX_INBOUND_DIRECT: usize = 128;
/// An endpoint is forgotten when its freshest report is this old (24 h).
pub(crate) const TTL_SECS: i64 = 24 * 3600;

/// One endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    /// Time of the freshest report (manager seconds; may be negative for gossiped reports
    /// older than the manager).
    seen: i64,
    /// The connected peer whose direct report this is (fresh while it lasts).
    pub(crate) connected: Option<u64>,
    /// The freshest report was a direct one over an inbound connection.
    inbound_direct: bool,
}

/// The table.
#[derive(Debug, Default)]
pub(crate) struct PublicNodes {
    entries: HashMap<Key, Entry>,
}

impl PublicNodes {
    /// Number of endpoints.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// The freshest report time of an entry (`now` while its connection lasts).
    fn fresh(e: &Entry, now: i64) -> i64 {
        if e.connected.is_some() { now } else { e.seen }
    }

    /// Age of an entry in whole hours (at most [`MAX_PUBLIC_NODE_AGE`] for a live entry).
    fn age(e: &Entry, now: i64) -> u8 {
        let hours = (now - Self::fresh(e, now)).max(0) / 3600;
        u8::try_from(hours.min(i64::from(MAX_PUBLIC_NODE_AGE))).unwrap_or(MAX_PUBLIC_NODE_AGE)
    }

    fn live(e: &Entry, now: i64) -> bool {
        now - Self::fresh(e, now) < TTL_SECS
    }

    /// Drops expired endpoints.
    pub(crate) fn expire(&mut self, now: i64) {
        self.entries.retain(|_, e| Self::live(e, now));
    }

    /// Makes room for a new entry reported at `seen` (`inbound`: a direct report over an
    /// inbound connection). Returns false if the newcomer is to be dropped.
    fn make_room(&mut self, seen: i64, inbound: bool, now: i64) -> bool {
        self.expire(now);
        if inbound {
            let n = self.entries.values().filter(|e| e.inbound_direct).count();
            if n >= MAX_INBOUND_DIRECT && !self.evict_oldest(seen, now, true) {
                return false;
            }
        }
        self.entries.len() < MAX_ENTRIES || self.evict_oldest(seen, now, false)
    }

    /// Evicts the entry with the oldest report (among the inbound-direct ones if
    /// `inbound_only`) if that is older than `seen`; never one whose connection lasts.
    fn evict_oldest(&mut self, seen: i64, now: i64, inbound_only: bool) -> bool {
        let victim = self
            .entries
            .iter()
            .filter(|(_, e)| e.connected.is_none() && (!inbound_only || e.inbound_direct))
            .min_by_key(|(_, e)| Self::fresh(e, now))
            .filter(|(_, e)| Self::fresh(e, now) < seen)
            .map(|(a, _)| a.clone());
        match victim {
            Some(a) => {
                self.entries.remove(&a);
                true
            }
            None => false,
        }
    }

    /// A direct report: `peer` advertised its own endpoint and fingerprint `a` (`inbound`: over
    /// an inbound connection). Returns true if it is kept.
    pub(crate) fn direct(&mut self, a: Key, peer: u64, inbound: bool, now: i64) -> bool {
        if let Some(e) = self.entries.get_mut(&a) {
            // An inbound peer refreshing an endpoint that another source vouched for does not
            // move it into the inbound share.
            e.inbound_direct = inbound && (e.inbound_direct || e.connected.is_none());
            e.connected = Some(peer);
            e.seen = now;
            return true;
        }
        if !self.make_room(now, inbound, now) {
            return false;
        }
        self.entries.insert(
            a,
            Entry {
                seen: now,
                connected: Some(peer),
                inbound_direct: inbound,
            },
        );
        true
    }

    /// A gossiped report of `a` (endpoint and fingerprint) with an age of `age` hours. Returns
    /// true if it is kept or made an entry fresher.
    pub(crate) fn gossiped(&mut self, a: Key, age: u8, now: i64) -> bool {
        let seen = now - i64::from(age) * 3600;
        if let Some(e) = self.entries.get_mut(&a) {
            if e.connected.is_none() && seen > e.seen {
                e.seen = seen;
                e.inbound_direct = false;
                return true;
            }
            return false;
        }
        if now - seen >= TTL_SECS || !self.make_room(seen, false, now) {
            return false;
        }
        self.entries.insert(
            a,
            Entry {
                seen,
                connected: None,
                inbound_direct: false,
            },
        );
        true
    }

    /// The connection of `peer` closed: its direct reports are fresh as of now.
    pub(crate) fn disconnected(&mut self, peer: u64, now: i64) {
        for e in self.entries.values_mut() {
            if e.connected == Some(peer) {
                e.connected = None;
                e.seen = now;
            }
        }
    }

    /// Every live entry `keep` accepts: (endpoint, fingerprint, age in hours).
    pub(crate) fn live_entries(
        &self,
        now: i64,
        keep: impl Fn(&PeerAddr, &Entry) -> bool,
    ) -> Vec<(PeerAddr, [u8; 32], u8)> {
        self.entries
            .iter()
            .filter(|((a, _), e)| Self::live(e, now) && keep(a, e))
            .map(|((a, fp), e)| (a.clone(), *fp, Self::age(e, now)))
            .collect()
    }

    /// Up to `n` distinct live entries (endpoint, fingerprint) with their age in hours, chosen
    /// uniformly at random among those `keep` accepts. (The manager samples across zones from
    /// [`PublicNodes::live_entries`].)
    #[cfg(test)]
    pub(crate) fn sample(
        &self,
        n: usize,
        now: i64,
        keep: impl Fn(&PeerAddr, &Entry) -> bool,
        mut below: impl FnMut(u64) -> u64,
    ) -> Vec<(PeerAddr, [u8; 32], u8)> {
        let mut pool: Vec<(&Key, &Entry)> = self
            .entries
            .iter()
            .filter(|((a, _), e)| Self::live(e, now) && keep(a, e))
            .collect();
        let mut out = Vec::with_capacity(n.min(pool.len()));
        while out.len() < n && !pool.is_empty() {
            let len = u64::try_from(pool.len()).unwrap_or(u64::MAX);
            let i = usize::try_from(below(len)).unwrap_or(0).min(pool.len() - 1);
            let ((a, fp), e) = pool.swap_remove(i);
            out.push((a.clone(), *fp, Self::age(e, now)));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ep(i: u32) -> Key {
        let b = i.to_be_bytes();
        (
            PeerAddr::Ipv4 {
                ip: Ipv4Addr::new(9, b[1], b[2], b[3]),
                port: 18_481,
            },
            [b[3]; 32],
        )
    }

    fn all(t: &PublicNodes, now: i64) -> Vec<(Key, u8)> {
        let mut x = 0u64;
        let v = t.sample(
            usize::MAX,
            now,
            |_, _| true,
            |n| {
                x += 1;
                x % n
            },
        );
        let mut v: Vec<(Key, u8)> = v.into_iter().map(|(a, fp, age)| ((a, fp), age)).collect();
        v.sort_by_key(|(a, _)| format!("{a:?}"));
        v
    }

    #[test]
    fn ages_and_expiry() {
        let mut t = PublicNodes::default();
        assert!(t.direct(ep(1), 7, false, 0));
        assert!(t.gossiped(ep(2), 5, 0));
        // Too old to be kept at all.
        assert!(!t.gossiped(ep(3), 24, 0));
        // A connected direct report is always fresh.
        let now = 30 * 3600;
        assert_eq!(all(&t, now), vec![(ep(1), 0)]);
        // After the disconnect it ages from then on.
        t.disconnected(7, now);
        assert_eq!(all(&t, now + 2 * 3600 + 59), vec![(ep(1), 2)]);
        t.expire(now + TTL_SECS);
        assert_eq!(t.len(), 0);
        // A fresher gossiped report refreshes an entry, an older one does not.
        assert!(t.gossiped(ep(4), 10, now));
        assert!(!t.gossiped(ep(4), 12, now));
        assert!(t.gossiped(ep(4), 1, now));
        assert_eq!(all(&t, now), vec![(ep(4), 1)]);
    }

    #[test]
    fn bounds_keep_the_freshest() {
        let mut t = PublicNodes::default();
        for i in 0..u32::try_from(MAX_ENTRIES).expect("small") {
            assert!(t.gossiped(ep(i), 5, 0));
        }
        assert_eq!(t.len(), MAX_ENTRIES);
        // Not fresher than the oldest: dropped. Fresher: replaces one.
        assert!(!t.gossiped(ep(100_000), 6, 0));
        assert!(t.gossiped(ep(100_001), 4, 0));
        assert_eq!(t.len(), MAX_ENTRIES);
        // Inbound peers fill at most their share; further ones replace the oldest of it.
        let mut t = PublicNodes::default();
        for i in 0..u32::try_from(MAX_INBOUND_DIRECT).expect("small") {
            assert!(t.direct(ep(i), u64::from(i), true, 0));
        }
        // All of them are still connected: nothing to replace.
        assert!(!t.direct(ep(5000), 5000, true, 1));
        t.disconnected(0, 1);
        assert!(t.direct(ep(5001), 5001, true, 2));
        assert_eq!(t.len(), MAX_INBOUND_DIRECT);
        // Outbound peers and gossip are not limited by the inbound share.
        assert!(t.direct(ep(6000), 6000, false, 2));
        assert!(t.gossiped(ep(6001), 0, 2));
        assert_eq!(t.len(), MAX_INBOUND_DIRECT + 2);
    }

    /// D162: the same endpoint with another fingerprint is another entry; a gossiped wrong
    /// fingerprint neither replaces nor refreshes the direct report of the true one.
    #[test]
    fn entries_are_keyed_by_endpoint_and_fingerprint() {
        let mut t = PublicNodes::default();
        let (a, fp) = ep(1);
        assert!(t.direct((a.clone(), fp), 7, false, 0));
        let wrong = [0xee; 32];
        assert!(t.gossiped((a.clone(), wrong), 0, 10));
        assert_eq!(t.len(), 2);
        t.disconnected(7, 3600);
        // A fresher gossiped report of the wrong fingerprint does not refresh the true one.
        assert!(t.gossiped((a.clone(), wrong), 0, 5 * 3600));
        let got = all(&t, 5 * 3600);
        assert_eq!(got, {
            let mut v = vec![((a.clone(), fp), 4), ((a.clone(), wrong), 0)];
            v.sort_by_key(|(a, _)| format!("{a:?}"));
            v
        });
    }
}
