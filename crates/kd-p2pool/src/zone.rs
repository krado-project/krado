//! Network zones of the pool overlay (spec 06 §6.12.6 **Network zones**, D196; as the
//! aggregator overlay's, 06 §6.10.1, D185, the node's, 06 §6.8, D177, and Monero's).
//!
//! A pool node may be on clearnet and on Tor at once (on mainnet and testnet only the Tor zone
//! exists, D170). Each network is a **zone** with its own identity and its own knowledge: its
//! own TLS certificate (one per listener, through [`kd_p2p::Transport`]), its own advertised
//! address, its own address book and its own bans. Nothing learned in one zone is served in the
//! other, so that a peer cannot link the node's pool onion service to its IP address by
//! planting an address over Tor and reading it back over clearnet.
//!
//! Shares of others are not zone state: they flow between the zones, one share chain. **Own
//! shares** (built from the node's own templates) originate in the **home zone** only and are
//! not shown in the other zone until other nodes are known to hold them ([`OwnShares`]).
//!
//! The zone of a connection follows the address of its other end: a connection to or from an
//! onion service (outbound to an `.onion` address through the Tor proxy, or inbound through
//! the node's pool onion service) is in the Tor zone; every other one, also a connection to an
//! IP address through a Tor exit, is in the clearnet zone.

use std::collections::HashSet;

use kd_p2p::message::PeerAddr;

use crate::chain::ShareChain;
use crate::math::Node;
use crate::share::{Id, Pd, Share};

/// A network zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Zone {
    /// IP addresses, reached directly or through a Tor exit.
    Clearnet,
    /// Onion services, reached through the Tor proxy or through the own pool onion service.
    Tor,
}

impl Zone {
    /// Every zone.
    pub const ALL: [Zone; 2] = [Zone::Clearnet, Zone::Tor];

    /// Index into per-zone arrays.
    pub const fn index(self) -> usize {
        match self {
            Zone::Clearnet => 0,
            Zone::Tor => 1,
        }
    }

    /// The zone of a peer address.
    pub fn of_addr(a: &PeerAddr) -> Zone {
        match a {
            PeerAddr::Anon(_) => Zone::Tor,
            PeerAddr::Ipv4 { .. } | PeerAddr::Ipv6 { .. } => Zone::Clearnet,
        }
    }

    /// The home zone, in which own shares originate: Tor if the node has a Tor zone (a Tor
    /// proxy or a pool onion service), else clearnet (06 §6.12.6, D196).
    pub const fn home(has_proxy: bool, has_onion_service: bool) -> Zone {
        if has_proxy || has_onion_service {
            Zone::Tor
        } else {
            Zone::Clearnet
        }
    }

    /// A short name (logs).
    pub const fn name(self) -> &'static str {
        match self {
            Zone::Clearnet => "clearnet",
            Zone::Tor => "tor",
        }
    }
}

/// The node's **unpropagated own shares** (06 §6.12.6, D196 as amended 2026-11-19): shares it
/// built from its own templates that other nodes are not yet known to hold. An own share is
/// propagated when (1) a peer **outside the home zone** sends the full share (byte-equal to
/// the stored one), or (2) a validated share of another node names it as parent or uncle;
/// the own shares a propagated one names are propagated with it. An echo from a home-zone peer
/// does not count: the node itself sent the share there. Until then the share is pushed,
/// served and announced in the home zone only. Every stored share that names an unpropagated
/// own share is itself one, so they are always at the top of the chain.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnShares {
    unpropagated: HashSet<Id>,
}

impl OwnShares {
    /// No own share.
    pub fn new() -> Self {
        Self::default()
    }

    /// A guess for a share store without a record of the own shares (a data directory of an
    /// older version, or a lost record): the shares that pay one of the node's destinations
    /// (`is_own`) and on which no share of another node, nor a propagated own share, builds
    /// (as parent or uncle) count as unpropagated. This errs on the side of hiding: a share of
    /// another node that pays the same destination is hidden until something builds on it.
    pub fn guess_from_chain(chain: &ShareChain, is_own: impl Fn(&Pd) -> bool) -> Self {
        let mut named = HashSet::new();
        let mut unpropagated = HashSet::new();
        // Children before their parents and uncles (a share is higher than both).
        for id in chain.ids_by_height().into_iter().rev() {
            let Some(n) = chain.node(&id) else {
                continue;
            };
            if is_own(&n.pd) && !named.contains(&id) {
                unpropagated.insert(id);
                continue;
            }
            named.insert(n.parent);
            named.extend(n.uncles.iter().copied());
        }
        Self { unpropagated }
    }

    /// The record kept next to the share store: one id in hex per line.
    pub fn encode(&self) -> String {
        let mut ids: Vec<&Id> = self.unpropagated.iter().collect();
        ids.sort_unstable();
        ids.into_iter().map(|id| hex::encode(id) + "\n").collect()
    }

    /// Reads [`OwnShares::encode`]; lines that are not an id of a stored share are skipped.
    pub fn decode(text: &str, chain: &ShareChain) -> Self {
        let unpropagated = text
            .lines()
            .filter_map(|l| <[u8; 32]>::try_from(hex::decode(l.trim()).ok()?).ok())
            .filter(|id| chain.contains(id))
            .collect();
        Self { unpropagated }
    }

    /// Records a newly stored own share.
    pub fn insert(&mut self, id: Id) {
        self.unpropagated.insert(id);
    }

    /// `true` if `id` is an unpropagated own share.
    pub fn contains(&self, id: &Id) -> bool {
        self.unpropagated.contains(id)
    }

    /// Number of unpropagated own shares.
    pub fn len(&self) -> usize {
        self.unpropagated.len()
    }

    /// `true` if every own share has been propagated.
    pub fn is_empty(&self) -> bool {
        self.unpropagated.is_empty()
    }

    /// Forgets the shares the chain no longer holds (pruned); `true` if any was forgotten.
    pub fn retain_stored(&mut self, chain: &ShareChain) -> bool {
        let n = self.unpropagated.len();
        self.unpropagated.retain(|id| chain.contains(id));
        self.unpropagated.len() != n
    }

    /// A validated share of another node, `share`, was stored: the own shares it names as
    /// parent or uncle are propagated (case 2). Returns the ids that stopped being
    /// unpropagated, oldest first.
    pub fn named_by(&mut self, chain: &ShareChain, share: &Share) -> Vec<Id> {
        let mut start = vec![share.side.parent];
        start.extend(share.side.uncles.iter().copied());
        self.propagate(chain, start)
    }

    /// A peer outside the home zone sent the own share `id` itself, byte-equal to the stored
    /// one (case 1; the caller compares). Returns the ids that stopped being unpropagated,
    /// oldest first.
    pub fn echoed(&mut self, chain: &ShareChain, id: Id) -> Vec<Id> {
        self.propagate(chain, vec![id])
    }

    /// Propagates `start` and, transitively, the own shares they name.
    fn propagate(&mut self, chain: &ShareChain, mut stack: Vec<Id>) -> Vec<Id> {
        let mut out = Vec::new();
        while let Some(id) = stack.pop() {
            if !self.unpropagated.remove(&id) {
                continue;
            }
            if let Some(n) = chain.node(&id) {
                stack.push(n.parent);
                stack.extend(n.uncles.iter().copied());
                out.push((n.side_height, id));
            } else {
                out.push((0, id));
            }
        }
        out.sort_unstable();
        out.into_iter().map(|(_, id)| id).collect()
    }

    /// The tip announced outside the home zone: the best visible stored share
    /// ([`ShareChain::best_visible`]), never an unpropagated own share.
    pub fn public_tip<'a>(&self, chain: &'a ShareChain) -> Option<&'a Node> {
        chain.best_visible(|id| self.unpropagated.contains(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zones_follow_addresses() {
        let ip = PeerAddr::Ipv4 {
            ip: std::net::Ipv4Addr::new(8, 8, 8, 8),
            port: 1,
        };
        let onion = PeerAddr::Anon(kd_p2p::AnonAddress::new("abc.onion:1").expect("onion"));
        assert_eq!(Zone::of_addr(&ip), Zone::Clearnet);
        assert_eq!(Zone::of_addr(&onion), Zone::Tor);
        assert_eq!(Zone::ALL.map(Zone::index), [0, 1]);
        assert_eq!(Zone::home(false, false), Zone::Clearnet);
        assert_eq!(Zone::home(true, false), Zone::Tor);
        assert_eq!(Zone::home(false, true), Zone::Tor);
    }
}
