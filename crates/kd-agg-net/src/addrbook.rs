//! Overlay address book (design §7.2): configured peers and seeds are kept by the runtime; this
//! table holds addresses learned from `Peers` replies of overlay peers. It is bounded (1024
//! entries, at most 64 learned from one source network group) and forgets an address after 5
//! failed connection attempts. On mainnet and testnet, non-routable addresses are ignored. The
//! engine keeps one book per network zone (06 §6.10.1, D185).

use std::collections::HashMap;
use std::net::IpAddr;

use kd_p2p::message::PeerAddr;

use crate::limits::NetGroup;

/// Most learned addresses.
pub const MAX_BOOK: usize = 1024;
/// Most learned addresses from one source group.
pub const MAX_PER_SOURCE: usize = 64;
/// Failed attempts after which a learned address is forgotten.
pub const MAX_FAILURES: u32 = 5;
/// Most addresses in one `Peers` reply.
pub const MAX_PEERS_REPLY: usize = 250;

#[derive(Clone, Debug)]
struct Entry {
    addr: PeerAddr,
    source: Option<NetGroup>,
    failures: u32,
    /// Connected to, and no attempt failed since (seeds are asked only while a zone has none,
    /// 06 §6.10.1, D185).
    verified: bool,
}

/// Learned overlay addresses.
#[derive(Clone, Debug, Default)]
pub struct AddrBook {
    entries: Vec<Entry>,
    per_source: HashMap<Option<NetGroup>, usize>,
    allow_local: bool,
}

/// `true` for IP addresses that are routable on the public internet.
pub fn is_routable(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xFE00) == 0xFC00
                || (s[0] & 0xFFC0) == 0xFE80
                || (s[0] == 0x2001 && s[1] == 0x0DB8))
        }
    }
}

impl AddrBook {
    /// An empty book; `allow_local` accepts loopback and private addresses (devnet).
    pub fn new(allow_local: bool) -> Self {
        Self {
            allow_local,
            ..Self::default()
        }
    }

    fn acceptable(&self, a: &PeerAddr) -> bool {
        match a {
            PeerAddr::Ipv4 { ip, .. } => self.allow_local || is_routable(IpAddr::V4(*ip)),
            PeerAddr::Ipv6 { ip, .. } => self.allow_local || is_routable(IpAddr::V6(*ip)),
            PeerAddr::Anon(_) => true,
        }
    }

    /// Adds an address learned from a peer in group `source`; `false` if refused or known.
    pub fn add(&mut self, addr: PeerAddr, source: Option<NetGroup>) -> bool {
        if !self.acceptable(&addr) || self.entries.iter().any(|e| e.addr == addr) {
            return false;
        }
        if self.per_source.get(&source).copied().unwrap_or(0) >= MAX_PER_SOURCE {
            return false;
        }
        if self.entries.len() >= MAX_BOOK {
            // Evict the entry with the most failures, if any failed; else refuse.
            let Some((j, _)) = self
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| e.failures > 0)
                .max_by_key(|(_, e)| e.failures)
            else {
                return false;
            };
            self.remove_at(j);
        }
        *self.per_source.entry(source).or_insert(0) += 1;
        self.entries.push(Entry {
            addr,
            source,
            failures: 0,
            verified: false,
        });
        true
    }

    fn remove_at(&mut self, j: usize) {
        let e = self.entries.swap_remove(j);
        if let Some(n) = self.per_source.get_mut(&e.source) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_source.remove(&e.source);
            }
        }
    }

    /// A connection attempt to `addr` failed.
    pub fn failed(&mut self, addr: &PeerAddr) {
        if let Some(j) = self.entries.iter().position(|e| &e.addr == addr) {
            self.entries[j].failures += 1;
            self.entries[j].verified = false;
            if self.entries[j].failures >= MAX_FAILURES {
                self.remove_at(j);
            }
        }
    }

    /// A connection to `addr` succeeded.
    pub fn succeeded(&mut self, addr: &PeerAddr) {
        if let Some(e) = self.entries.iter_mut().find(|e| &e.addr == addr) {
            e.failures = 0;
            e.verified = true;
        }
    }

    /// `true` if some address was connected to and has not failed since.
    pub fn has_verified(&self) -> bool {
        self.entries.iter().any(|e| e.verified)
    }

    /// Up to `n` addresses, starting at a rotating offset `salt`, skipping `exclude`.
    pub fn sample(&self, n: usize, salt: usize, exclude: &[PeerAddr]) -> Vec<PeerAddr> {
        self.sample_where(n, salt, exclude, |_| true)
    }

    /// [`AddrBook::sample`] of the addresses for which `keep` holds.
    pub fn sample_where(
        &self,
        n: usize,
        salt: usize,
        exclude: &[PeerAddr],
        keep: impl Fn(&PeerAddr) -> bool,
    ) -> Vec<PeerAddr> {
        let len = self.entries.len();
        if len == 0 {
            return Vec::new();
        }
        (0..len)
            .map(|k| &self.entries[(salt + k) % len].addr)
            .filter(|a| !exclude.contains(a) && keep(a))
            .take(n)
            .cloned()
            .collect()
    }

    /// Number of learned addresses.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// `true` if empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> PeerAddr {
        PeerAddr::Ipv4 {
            ip: Ipv4Addr::new(a, b, c, d),
            port: 9000,
        }
    }

    #[test]
    fn bounds_and_failures() {
        let mut b = AddrBook::new(false);
        assert!(!b.add(v4(127, 0, 0, 1), None));
        assert!(!b.add(v4(10, 0, 0, 1), None));
        assert!(!b.add(v4(100, 64, 0, 1), None));
        assert!(b.add(v4(8, 8, 8, 8), None));
        assert!(!b.add(v4(8, 8, 8, 8), None));
        let src = Some(NetGroup::V4([1, 2, 3]));
        for i in 0..70u8 {
            b.add(v4(9, 9, i, 1), src);
        }
        assert_eq!(b.len(), 1 + MAX_PER_SOURCE);
        for _ in 0..MAX_FAILURES {
            b.failed(&v4(8, 8, 8, 8));
        }
        assert_eq!(b.len(), MAX_PER_SOURCE);
        assert_eq!(b.sample(10, 3, &[]).len(), 10);
        // Verified: connected to, and not failed since.
        assert!(!b.has_verified());
        let a = v4(9, 9, 0, 1);
        b.succeeded(&a);
        assert!(b.has_verified());
        b.failed(&a);
        assert!(!b.has_verified());
        let mut local = AddrBook::new(true);
        assert!(local.add(v4(127, 0, 0, 1), None));
    }
}
