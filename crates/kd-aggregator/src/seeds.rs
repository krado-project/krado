//! Built-in overlay seeds (spec 06 §6.10.1 "Overlay seeds", D185; as the node's seeds,
//! `kd_node::seeds`, D178, and Monero's).
//!
//! A per-network list of overlay endpoints compiled into the binary. A participant contacts one
//! of them only to fetch addresses, while a network zone has no outbound connection and no
//! verified learned address, and closes the connection once the `Peers` reply arrived; a seed
//! is never a peer. Configured peers (`--overlay-peer`, `--overlay-onion-peer`) do not turn the
//! seeds off; closed mode (`--overlay-closed`) does. `--overlay-seed-node` replaces the list
//! (Monero's `--seed-node`).
//!
//! Entries are onion addresses with their port (`<56 chars>.onion:<port>`) or IP literals with
//! their port (`1.2.3.4:28490`, `[2001:db8::1]:28490`); the overlay has no fixed port, and DNS
//! names are not allowed (no DNS lookups, which would leak outside a proxy and trust the DNS
//! operator). Onion seeds are used only with a Tor proxy (`--overlay-proxy`).

use std::net::{IpAddr, SocketAddr};

use kd_agg_net::addrbook::is_routable;
use kd_agg_net::{AnonAddress, PeerAddr};
use kd_node::config::Network;

// TODO(launch, docs/testnet-launch.md): fill in the overlay seeds of each network in the release
// that announces it (the founders' launch infrastructure is onion-only, owner decision
// 2026-11-15). Empty until operators exist.

/// Overlay seeds of the main network.
pub const MAINNET: &[&str] = &[];
/// Overlay seeds of the public test network.
pub const TESTNET: &[&str] = &[];
/// Overlay seeds of the development network (private devnets give `--overlay-peer` instead).
pub const DEVNET: &[&str] = &[];

/// The compiled overlay seed list of `network`.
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
            return Err(format!("overlay seed {s}: port 0"));
        }
        return Ok(match sa.ip().to_canonical() {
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
    let a = AnonAddress::new(s).map_err(|e| format!("overlay seed {s}: {e}"))?;
    match a.port() {
        None => Err(format!(
            "overlay seed {s}: give the port (<name>.onion:<port>)"
        )),
        Some(0) => Err(format!("overlay seed {s}: port 0")),
        Some(_) => Ok(PeerAddr::Anon(a)),
    }
}

/// The seeds of `list` a participant may contact: invalid entries, onion seeds without a Tor
/// proxy (`tor = false`) and non-routable IP addresses (unless `allow_private`, devnet) are
/// left out.
pub fn select(list: &[&str], tor: bool, allow_private: bool) -> Vec<PeerAddr> {
    list.iter()
        .filter_map(|s| match parse(s) {
            Ok(a) => Some(a),
            Err(e) => {
                tracing::warn!("ignoring built-in {e}");
                None
            }
        })
        .filter(|a| match a {
            PeerAddr::Anon(_) => tor,
            PeerAddr::Ipv4 { ip, .. } => allow_private || is_routable(IpAddr::V4(*ip)),
            PeerAddr::Ipv6 { ip, .. } => allow_private || is_routable(IpAddr::V6(*ip)),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONION: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion:28490";

    #[test]
    fn compiled_lists_parse() {
        for n in [Network::Mainnet, Network::Testnet, Network::Devnet] {
            for s in list(n) {
                parse(s).expect("every compiled overlay seed parses");
            }
        }
    }

    #[test]
    fn parse_accepts_ip_and_onion_with_port_only() {
        assert!(matches!(parse("8.8.8.8:28490"), Ok(PeerAddr::Ipv4 { .. })));
        assert!(matches!(
            parse("[2a01:4f8::1]:28490"),
            Ok(PeerAddr::Ipv6 { .. })
        ));
        // IPv4-mapped IPv6 is stored as IPv4 (one canonical form).
        assert!(matches!(
            parse("[::ffff:8.8.8.8]:28490"),
            Ok(PeerAddr::Ipv4 { .. })
        ));
        assert!(matches!(parse(ONION), Ok(PeerAddr::Anon(_))));
        let no_port = ONION.split(':').next().unwrap_or_default();
        for bad in [
            "seed.example.com:28490",
            "8.8.8.8",
            "8.8.8.8:0",
            no_port,
            "ukeu3k5oycgaauneqgtnvselmt4yemvoilkln7jpvamvfx7dnkdq.b32.i2p:1",
            "",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn anonymity_and_routability_rules() {
        let seeds = [ONION, "8.8.8.8:28490", "127.0.0.1:28490", "bad"];
        let onion = parse(ONION).expect("onion");
        let public = parse("8.8.8.8:28490").expect("ip");
        let local = parse("127.0.0.1:28490").expect("ip");
        assert_eq!(select(&seeds, false, false), vec![public.clone()]);
        assert_eq!(
            select(&seeds, true, false),
            vec![onion.clone(), public.clone()]
        );
        assert_eq!(select(&seeds, true, true), vec![onion, public, local]);
        assert!(select(&[], true, true).is_empty());
    }
}
