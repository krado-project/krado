//! Network zones of the overlay (spec 06 §6.10.1, D185; as the main network's, 06 §6.8, D177,
//! and Monero's network zones).
//!
//! A participant may be on clearnet and on Tor at once. Each network is a **zone** with its
//! own identity and its own knowledge: its own TLS certificate (one per listener, through
//! [`kd_p2p::Transport`]), its own advertised address and its own address book. Nothing
//! learned in one zone (addresses, markers planted by a peer) is served in the other, so that
//! a peer cannot link a participant's onion service to its IP address by planting an address
//! over Tor and reading it back over clearnet.
//!
//! Claims, announcements and node proofs are not zone state: they flow between the zones, as
//! on one overlay.
//!
//! The zone of a connection follows the address of its other end: a connection to or from an
//! onion service (outbound to an `.onion` address through the Tor proxy, or inbound through
//! the participant's overlay onion service) is in the Tor zone; every other one, also a
//! connection to an IP address through a Tor exit, is in the clearnet zone.

use kd_p2p::message::PeerAddr;

/// A network zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Zone {
    /// IP addresses, reached directly or through a Tor exit.
    Clearnet,
    /// Onion services, reached through the Tor proxy or through the own onion service.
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

    /// A short name (logs).
    pub const fn name(self) -> &'static str {
        match self {
            Zone::Clearnet => "clearnet",
            Zone::Tor => "tor",
        }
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
        assert_ne!(Zone::Clearnet.index(), Zone::Tor.index());
        assert_eq!(Zone::ALL.map(Zone::index), [0, 1]);
    }
}
