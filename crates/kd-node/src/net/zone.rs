//! Network zones (spec 06 §6.8 "Network zones", D177; Monero's network zones).
//!
//! A node may be on clearnet and on Tor at once. Each network is a **zone** with its own
//! identity and its own knowledge: its own address book, its own table of public RPC
//! endpoints, its own bans and anchors, its own P2P TLS certificate (one per listener,
//! [`kd_p2p::Transport`]) and its own `Hello` services. Nothing learned in one zone
//! (addresses, endpoints and their fingerprints, markers) is ever served in the other one,
//! so that a peer cannot link a node's onion service to its IP address by planting something
//! in one zone and reading it back in the other.
//!
//! Blocks and transactions are not zone state: they flow between the zones as on one network.
//!
//! The zone of a connection follows the address of its other end, as Monero's: a connection
//! to or from an onion service (outbound to an `.onion` address through the Tor proxy, or
//! inbound through the node's own onion service) is in the Tor zone; every other one, also a
//! connection to an IP address through a Tor exit, is in the clearnet zone.

use kd_p2p::message::PeerAddr;

/// A network zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Zone {
    /// IP addresses, reached directly or through a Tor exit.
    Clearnet,
    /// Onion services, reached through the Tor proxy or through the node's own onion service.
    Tor,
}

impl Zone {
    /// Every zone.
    pub const ALL: [Zone; 2] = [Zone::Clearnet, Zone::Tor];

    /// Index into per-zone arrays.
    pub(crate) const fn index(self) -> usize {
        match self {
            Zone::Clearnet => 0,
            Zone::Tor => 1,
        }
    }

    /// The zone of a peer address (and of a public RPC endpoint).
    pub fn of_addr(a: &PeerAddr) -> Zone {
        match a {
            PeerAddr::Anon(_) => Zone::Tor,
            PeerAddr::Ipv4 { .. } | PeerAddr::Ipv6 { .. } => Zone::Clearnet,
        }
    }

    /// The zone of a connection: Tor if it runs over Tor end to end (to or from an onion
    /// service), else clearnet.
    pub(crate) const fn of_connection(onion_path: bool) -> Zone {
        if onion_path {
            Zone::Tor
        } else {
            Zone::Clearnet
        }
    }

    /// A short name (state file names, logs).
    pub const fn name(self) -> &'static str {
        match self {
            Zone::Clearnet => "clearnet",
            Zone::Tor => "tor",
        }
    }
}

/// Which public RPC endpoints a JSON-RPC listener hands to wallets (`get_public_nodes`, 06
/// §6.8): a listener belongs to a zone like a connection does, so the restricted (clearnet)
/// RPC never serves what was learned over Tor and the onion RPC never serves what was learned
/// over clearnet (D176, D177). The trusted RPC serves the node's own user, who owns both
/// zones.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RpcView {
    /// The trusted RPC (`--rpc-bind`, D176): onion endpoints, and IP endpoints if the node is
    /// on clearnet.
    #[default]
    Local,
    /// A restricted listener reached over one zone (the restricted RPC: clearnet; the onion
    /// listener: Tor): only that zone's endpoints (IP endpoints only if the node is on
    /// clearnet).
    Zone(Zone),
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
        assert_eq!(Zone::of_connection(true), Zone::Tor);
        assert_eq!(Zone::of_connection(false), Zone::Clearnet);
        assert_ne!(Zone::Clearnet.index(), Zone::Tor.index());
    }
}
