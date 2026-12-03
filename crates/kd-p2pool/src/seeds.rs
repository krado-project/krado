//! Release pool seeds (06 §6.12.6, D184; owner decision 2026-11-15 O4/O6).
//!
//! A per-network list of pool seed endpoints compiled into each release. As P2Pool's seed
//! nodes, the seeds enter the address book (at start, and again whenever no pool peer is
//! ready) and are dialled like learned addresses; a seed is an ordinary peer once connected.
//! Closed mode (`--closed`) uses no seeds.
//!
//! Mainnet and testnet entries are onion services `<56 characters>.onion:<port>` (Tor only,
//! D170); a devnet list may also hold IP literals. DNS names are never allowed (no lookups
//! outside the Tor proxy). The lists stay empty until operators exist: the founders run the
//! launch infrastructure onion-only.

use std::net::SocketAddr;

use kd_p2p::handshake::AnonAddress;
use kd_p2p::message::PeerAddr;

// TODO(launch, docs/testnet-launch.md §5): fill in the pool seeds of each network in the
// release that announces it (the founders' onion pool nodes, 2–4 per list). Empty until then.

/// Pool seeds of the main network.
pub const MAINNET: &[&str] = &[];
/// Pool seeds of the public test network.
pub const TESTNET: &[&str] = &[];
/// Pool seeds of the development network (private devnets give `--peer` instead).
pub const DEVNET: &[&str] = &[];

/// The compiled seed list of the network named `network` (`mainnet`, `testnet`, `devnet`).
pub fn list(network: &str) -> &'static [&'static str] {
    match network {
        "mainnet" => MAINNET,
        "testnet" => TESTNET,
        "devnet" => DEVNET,
        _ => &[],
    }
}

/// An onion pool endpoint `<56 characters>.onion:<port>` (a v3 onion service name: 56
/// characters of base32, `a–z`, `2–7`).
pub fn parse_onion(s: &str) -> Result<AnonAddress, String> {
    let a = AnonAddress::new(s).map_err(|e| e.to_string())?;
    let v3 = a.host().strip_suffix(".onion").is_some_and(|n| {
        n.len() == 56
            && n.bytes()
                .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c))
    });
    if !v3 || a.port().is_none_or(|p| p == 0) {
        return Err("give `<56 characters>.onion:<port>`".into());
    }
    Ok(a)
}

/// Parses one seed entry: an onion endpoint, or (`clearnet`, devnets only) an IP literal with
/// a port.
pub fn parse(s: &str, clearnet: bool) -> Result<PeerAddr, String> {
    if let Ok(a) = s.parse::<SocketAddr>() {
        if !clearnet {
            return Err(format!(
                "pool seed {s}: an IP address (onion only here, D170)"
            ));
        }
        if a.port() == 0 {
            return Err(format!("pool seed {s}: port 0"));
        }
        return Ok(crate::net::peer_addr(a));
    }
    parse_onion(s)
        .map(PeerAddr::Anon)
        .map_err(|e| format!("pool seed {s}: {e}"))
}

/// The usable seeds of `list`: malformed entries are left out with a warning, onion seeds
/// need a Tor proxy (`tor`), IP seeds a network that allows clearnet (`clearnet`).
pub fn select(list: &[&str], clearnet: bool, tor: bool) -> Vec<PeerAddr> {
    let mut out: Vec<PeerAddr> = Vec::new();
    for s in list {
        match parse(s, clearnet) {
            Ok(a) if matches!(a, PeerAddr::Anon(_)) && !tor => {}
            Ok(a) => {
                if !out.contains(&a) {
                    out.push(a);
                }
            }
            Err(e) => tracing::warn!("ignoring built-in {e}"),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONION: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion:37889";

    #[test]
    fn compiled_lists_parse() {
        for (n, clearnet) in [("mainnet", false), ("testnet", false), ("devnet", true)] {
            for s in list(n) {
                let a = parse(s, clearnet).expect("every compiled pool seed parses");
                if !clearnet {
                    assert!(matches!(a, PeerAddr::Anon(_)), "{n}: onion only");
                }
            }
        }
        assert!(list("other").is_empty());
    }

    #[test]
    fn parse_accepts_onion_endpoints_and_devnet_ips() {
        assert!(matches!(parse(ONION, false), Ok(PeerAddr::Anon(_))));
        assert!(matches!(
            parse("10.0.0.1:37889", true),
            Ok(PeerAddr::Ipv4 { .. })
        ));
        for (bad, clearnet) in [
            ("10.0.0.1:37889", false),
            ("10.0.0.1:0", true),
            ("seeds.example.com:37889", true),
            (
                "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion",
                false,
            ),
            (
                "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion:0",
                false,
            ),
            ("short.onion:37889", false),
            ("", false),
        ] {
            assert!(parse(bad, clearnet).is_err(), "{bad}");
        }
    }

    #[test]
    fn select_follows_the_network() {
        let seeds = [ONION, "10.0.0.1:37889", "bad", ONION];
        // Mainnet/testnet with a Tor proxy: the onion seed once; IPs and junk ignored.
        assert_eq!(select(&seeds, false, true).len(), 1);
        // Without a proxy no onion seed is usable.
        assert!(select(&seeds, false, false).is_empty());
        // A devnet: both.
        assert_eq!(select(&seeds, true, true).len(), 2);
        assert!(select(&[], true, true).is_empty());
    }
}
