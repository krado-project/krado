//! Built-in seed nodes (spec 06 §6.8 "Seeds", D127, D178).
//!
//! A per-network list of `host:port` strings compiled into the binary. As Monero's seeds, a
//! node contacts one of them only to fetch address lists, while a network zone has no verified
//! address, and disconnects once they arrived; a seed never enters the address book and is
//! never a peer. Configured peers (`--peer`, `--onion-peer`) do not turn the seeds off, only
//! `--exclusive-peer` does.
//!
//! Entries are IP literals (`1.2.3.4:28480`, `[2001:db8::1]:28480`) or onion addresses
//! (`<56 chars>.onion[:port]`); I2P destinations were removed by D139. DNS names are not
//! allowed (no DNS lookups, which would leak outside a proxy and trust the DNS operator).
//! Anonymity-network rules ([`select`]): onion seeds are used only with a Tor proxy, and a
//! node with `--tx-proxy-only` never contacts a clearnet seed, neither directly nor through a
//! Tor exit.

use std::net::{IpAddr, SocketAddr};

use kd_p2p::AnonAddress;
use kd_p2p::message::PeerAddr;

use crate::config::Network;

// TODO(launch, docs/testnet-launch.md): fill in the seed nodes of each network in the release
// that announces it (testnet: after the D15 announcement, the operators' addresses on the
// testnet P2P port 28480; mainnet: at the mainnet launch). Empty until then.

/// Seed nodes of the main network.
pub const MAINNET: &[&str] = &[];
/// Seed nodes of the public test network.
pub const TESTNET: &[&str] = &[];
/// Seed nodes of the development network (private devnets give `--peer` instead).
pub const DEVNET: &[&str] = &[];

/// The compiled seed list of `network`.
pub fn list(network: Network) -> &'static [&'static str] {
    match network {
        Network::Mainnet => MAINNET,
        Network::Testnet => TESTNET,
        Network::Devnet => DEVNET,
    }
}

/// Parses one seed entry (see the module documentation).
pub fn parse(s: &str) -> Result<PeerAddr, String> {
    if let Ok(sa) = s.parse::<SocketAddr>() {
        if sa.port() == 0 {
            return Err(format!("seed {s}: port 0"));
        }
        return Ok(match crate::net::ban::canonical_ip(sa.ip()) {
            IpAddr::V4(ip) => PeerAddr::Ipv4 {
                ip,
                port: sa.port(),
            },
            IpAddr::V6(ip) => PeerAddr::Ipv6 {
                ip,
                port: sa.port(),
            },
        });
    }
    let a = AnonAddress::new(s).map_err(|e| format!("seed {s}: {e}"))?;
    Ok(PeerAddr::Anon(a))
}

/// What the node may contact (the anonymity-network rules of [`select`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reach {
    /// A Tor proxy is configured (onion seeds usable).
    pub tor: bool,
    /// `--tx-proxy-only`: no clearnet seeds at all.
    pub tx_proxy_only: bool,
    /// Accept non-routable IP addresses (devnet).
    pub allow_private: bool,
}

/// The seeds of `list` the node may use: invalid entries, non-routable IP addresses (except
/// with `allow_private`), onion seeds without a Tor proxy and, with `tx_proxy_only`, every
/// clearnet seed are left out.
pub fn select(list: &[&str], reach: Reach) -> Vec<PeerAddr> {
    list.iter()
        .filter_map(|s| match parse(s) {
            Ok(a) => Some(a),
            Err(e) => {
                tracing::warn!("ignoring built-in {e}");
                None
            }
        })
        .filter(|a| match a {
            PeerAddr::Anon(_) => reach.tor,
            ip => {
                !reach.tx_proxy_only && (reach.allow_private || crate::net::addrbook::routable(ip))
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONION: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion:28480";
    /// A former I2P destination (removed by D139).
    const I2P: &str = "ukeu3k5oycgaauneqgtnvselmt4yemvoilkln7jpvamvfx7dnkdq.b32.i2p";

    #[test]
    fn compiled_lists_parse() {
        for n in [Network::Mainnet, Network::Testnet, Network::Devnet] {
            for s in list(n) {
                parse(s).expect("every compiled seed parses");
            }
        }
    }

    #[test]
    fn parse_accepts_ip_and_onion_only() {
        assert!(matches!(parse("8.8.8.8:28480"), Ok(PeerAddr::Ipv4 { .. })));
        assert!(matches!(
            parse("[2a01:4f8::1]:28480"),
            Ok(PeerAddr::Ipv6 { .. })
        ));
        // IPv4-mapped IPv6 is stored as IPv4 (one canonical form).
        assert!(matches!(
            parse("[::ffff:8.8.8.8]:28480"),
            Ok(PeerAddr::Ipv4 { .. })
        ));
        assert!(matches!(parse(ONION), Ok(PeerAddr::Anon(_))));
        for bad in [
            "seed.example.com:28480",
            "8.8.8.8",
            "8.8.8.8:0",
            "stats.i2p",
            I2P,
            "",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn empty_list_selects_nothing() {
        let all = Reach {
            tor: true,
            tx_proxy_only: false,
            allow_private: true,
        };
        assert!(select(&[], all).is_empty());
    }

    #[test]
    fn anonymity_rules() {
        let seeds = ["8.8.8.8:28480", ONION, I2P, "127.0.0.1:28480", "bad"];
        let names = |r: Reach| -> Vec<String> {
            select(&seeds, r)
                .iter()
                .map(|a| match a {
                    PeerAddr::Anon(x) => x.as_str().to_owned(),
                    PeerAddr::Ipv4 { ip, port } => format!("{ip}:{port}"),
                    PeerAddr::Ipv6 { ip, port } => format!("[{ip}]:{port}"),
                })
                .collect()
        };
        // Clearnet only: the routable IP seed.
        assert_eq!(names(Reach::default()), ["8.8.8.8:28480"]);
        // Devnet: private addresses too.
        let r = Reach {
            allow_private: true,
            ..Reach::default()
        };
        assert_eq!(names(r), ["8.8.8.8:28480", "127.0.0.1:28480"]);
        // Tor proxy: onion seeds as well (a former I2P seed is invalid and ignored).
        let r = Reach {
            tor: true,
            ..Reach::default()
        };
        assert_eq!(names(r), ["8.8.8.8:28480", ONION]);
        // --tx-proxy-only: never a clearnet seed (not even through a Tor exit).
        let r = Reach {
            tor: true,
            tx_proxy_only: true,
            allow_private: true,
        };
        assert_eq!(names(r), [ONION]);
    }
}
