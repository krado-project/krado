//! Daemon configuration and network selection.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Parser, ValueEnum};
use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::params::{DEVNET_MIN_INITIAL_DIFFICULTY, Params, target_for_difficulty};
use kd_core::field::ID_BYTES;
use kd_p2p::AnonAddress;
use kd_p2p::message::PeerAddr;

/// Which network to join.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Network {
    /// Main network (parameters provisional until launch).
    Mainnet,
    /// Public test network.
    Testnet,
    /// Local development network (fast parameters, easy target).
    Devnet,
}

impl Network {
    /// Lower-case name.
    pub fn name(self) -> &'static str {
        match self {
            Network::Mainnet => "mainnet",
            Network::Testnet => "testnet",
            Network::Devnet => "devnet",
        }
    }

    /// The id of this network's preset genesis block (05 §5.11), without devnet overrides
    /// (see [`Config::genesis_id`]).
    pub fn genesis_id(self) -> [u8; ID_BYTES] {
        genesis_id(&self.params(), self.genesis_bitcoin_hash())
    }

    /// The P2P network id of this network's preset genesis (06 §6.7, D134), without devnet
    /// overrides: a node uses [`Config::network_id`].
    pub fn network_id(self) -> [u8; 32] {
        self.network_id_for(&self.genesis_id())
    }

    /// The P2P network id of this network with the genesis `genesis_id` (06 §6.7, D134):
    /// `KDF("network", name, genesis_id, 32)`.
    pub fn network_id_for(self, genesis_id: &[u8; ID_BYTES]) -> [u8; 32] {
        kd_p2p::network_id(self.name(), genesis_id)
    }

    /// Default P2P port.
    pub fn default_p2p_port(self) -> u16 {
        match self {
            Network::Mainnet => 18_480,
            Network::Testnet => 28_480,
            Network::Devnet => 38_480,
        }
    }

    /// Default RPC port.
    pub fn default_rpc_port(self) -> u16 {
        self.default_p2p_port() + 1
    }

    /// Consensus parameters.
    pub fn params(self) -> Params {
        match self {
            Network::Mainnet => Params::mainnet(),
            Network::Testnet => Params {
                genesis_time: 1_800_000_000,
                ..Params::testnet()
            },
            Network::Devnet => Params {
                genesis_time: 1_700_000_000,
                ..Params::devnet()
            },
        }
    }

    /// Bitcoin block hash committed in genesis (announced before launch; placeholder for
    /// testnet/devnet).
    pub fn genesis_bitcoin_hash(self) -> [u8; 32] {
        let mut h = [0u8; 32];
        h[0] = match self {
            Network::Mainnet => 1,
            Network::Testnet => 2,
            Network::Devnet => 3,
        };
        h
    }
}

/// The `block_id` of the genesis block of `params` and the Bitcoin block hash `btc_hash`
/// (05 §5.11). `T_A` (`params.initial_target`) is not part of it (D129).
pub fn genesis_id(params: &Params, btc_hash: [u8; 32]) -> [u8; ID_BYTES] {
    let (header, _) = kd_consensus::state::genesis_block(params, &PoseidonCrypto, btc_hash);
    kd_core::ids::block_id(&header)
}

/// Command-line options of `kradod`.
#[derive(Clone, Debug, Parser)]
#[command(
    name = "kradod",
    version = env!("KRADO_VERSION"),
    about = "krado full node",
    after_help = "Diagnostics: `kradod --rx-selftest` (as the only argument) runs the RandomX \
                  JIT self-test that kradod also runs at startup (in a child process) and \
                  exits with status 0 if it passes; if it fails, kradod uses the slower \
                  interpreter."
)]
pub struct Config {
    /// Network: `mainnet` (the default, as monerod's), `testnet` or `devnet`; `--testnet` and
    /// `--devnet` are short for the other two. Until the mainnet launches, kradod refuses to
    /// run it (D189).
    #[arg(
        long,
        value_enum,
        default_value = "mainnet",
        default_value_ifs = [("testnet", "true", Some("testnet")), ("devnet", "true", Some("devnet"))]
    )]
    pub network: Network,
    /// Run on the testnet (as monerod's `--testnet`): the same as `--network testnet`.
    #[arg(long, conflicts_with_all = ["network", "devnet"])]
    pub testnet: bool,
    /// Run on a devnet: the same as `--network devnet`.
    #[arg(long, conflicts_with = "network")]
    pub devnet: bool,
    /// Data directory: the node keeps its data in its network's subdirectory
    /// (`<datadir>/<network>/node.db`). Default: one per user, `~/.krado` on Linux and macOS,
    /// `%LOCALAPPDATA%\krado` on Windows (07 §7.15, D180).
    #[arg(long, alias = "data-dir")]
    pub datadir: Option<PathBuf>,
    /// P2P listen address (defaults to 127.0.0.1 and the network's port).
    #[arg(long)]
    pub p2p_bind: Option<SocketAddr>,
    /// Disable both P2P listeners for an archive staged from explicit outbound peers only.
    #[arg(long, requires_all = ["archive", "datadir", "exclusive_peers"], conflicts_with_all = ["p2p_bind", "onion_bind", "public_rpc", "rpc_restricted_bind", "rpc_onion_bind", "mine", "inspect_archive_anchor"])]
    pub archive_outbound_only: bool,
    /// The trusted RPC's listen address (defaults to 127.0.0.1 and the network's port): every
    /// method, for local tools (miner bridge, aggregator, P2Pool, wallet RPC). The RPC has no
    /// authentication; a non-loopback address needs `--confirm-external-bind` (06 §6.8, D176).
    /// Light wallets use the restricted RPC (`--rpc-restricted-bind`) instead.
    #[arg(long)]
    pub rpc_bind: Option<SocketAddr>,
    /// Allow a non-loopback `--rpc-bind` (as monerod's `--confirm-external-bind`). DANGEROUS:
    /// the trusted RPC serves EVERY method to everyone who can reach it — submitting blocks,
    /// peer statistics (peer addresses, the Dandelion++ stem relays), mining templates. Beyond
    /// the node's host it speaks TLS with the node's clearnet key (06 §6.11,
    /// `rpc-key-clearnet.p8`). For light wallets use `--rpc-restricted-bind`.
    #[arg(long, default_value_t = false)]
    pub confirm_external_bind: bool,
    /// The restricted RPC's listen address (as monerod's `--rpc-restricted-bind-ip` and
    /// `--rpc-restricted-bind-port`; off by default): only the methods a light wallet needs,
    /// with per-client limits, to every client — also one on this host (06 §6.8, D176). Beyond
    /// loopback TLS with the node's clearnet key (06 §6.11); an IP `--public-rpc` endpoint is
    /// served here.
    #[arg(long)]
    pub rpc_restricted_bind: Option<SocketAddr>,
    /// Removed (D176): it opened one listener to the public with a split by transport. Use
    /// `--rpc-restricted-bind` for light wallets, or `--confirm-external-bind` for a trusted
    /// RPC beyond loopback.
    #[arg(long, default_value_t = false, hide = true)]
    pub rpc_allow_public: bool,
    /// Print the fingerprints of the RPC keys of the configured TLS listeners (a public
    /// `--rpc-bind`, `--rpc-onion-bind`; missing keys are created) with curl's form and the URL
    /// of `--public-rpc`, then exit (06 §6.11).
    #[arg(long, default_value_t = false)]
    pub print_rpc_fingerprint: bool,
    /// Replace the RPC key `clearnet` or `onion` with a new one, print its fingerprint and
    /// exit. Refused while the node runs on this data directory; wallets that remember the old
    /// key will refuse the new one until they are given its fingerprint (06 §6.11, 07 §7.11).
    #[arg(long, value_parser = ["clearnet", "onion"])]
    pub rotate_rpc_key: Option<String>,
    /// Extra `Host` header value accepted by a loopback RPC and by `--rpc-onion-bind`
    /// (repeatable), e.g. the onion name of a hidden service that forwards to it; `name`
    /// matches any port. Requests from web browsers are refused regardless (an `Origin`
    /// header).
    #[arg(long)]
    pub rpc_allow_host: Vec<String>,
    /// A restricted RPC listener for the local Tor daemon of an onion service (loopback only;
    /// point its `HiddenServicePort` here, D137). Tor must export the circuit ids
    /// (`HiddenServiceExportCircuitID haproxy`): each connection starts with Tor's PROXY header,
    /// and the limits of the restricted RPC apply per Tor circuit. Then TLS only, with the
    /// node's onion key (06 §6.11, `rpc-key-onion.p8`). `--rpc-bind` stays trusted.
    #[arg(long)]
    pub rpc_onion_bind: Option<SocketAddr>,
    /// Prefix length of IPv4 bans (32: the address only).
    #[arg(long, default_value_t = 32, value_parser = clap::value_parser!(u8).range(8..=32))]
    pub ban_prefix_v4: u8,
    /// Prefix length of IPv6 bans (64: the whole /64 one host usually controls).
    #[arg(long, default_value_t = 64, value_parser = clap::value_parser!(u8).range(16..=128))]
    pub ban_prefix_v6: u8,
    /// Listen address for connections from the local Tor daemon to our onion service
    /// (treated as Tor connections; bans apply per Tor circuit with `--onion-circuit-id`,
    /// otherwise per connection, never to the loopback address). Must be a loopback address
    /// with `--tor-only` or `--onion-address`: whoever connects is told the node's onion
    /// address.
    #[arg(long)]
    pub onion_bind: Option<SocketAddr>,
    /// Tor exports the circuit ids of our onion service (`HiddenServiceExportCircuitID
    /// haproxy` in torrc, D137): every connection to `--onion-bind` starts with Tor's PROXY
    /// header, and limits and bans apply per circuit. Needs a loopback `--onion-bind`.
    #[arg(long, default_value_t = false, requires = "onion_bind")]
    pub onion_circuit_id: bool,
    /// Peers to connect to and keep connected (repeatable). The node still makes other
    /// connections and, while it has no verified address, asks the built-in seeds for
    /// addresses (D178).
    #[arg(long = "peer")]
    pub peers: Vec<SocketAddr>,
    /// Connect only to these peers (repeatable; `IP:port`, `[IPv6]:port` or
    /// `<name>.onion[:port]`, an onion one through `--tor-proxy`), as Monero's
    /// `--add-exclusive-node`: no other outbound connection, no seeds, no feelers; inbound
    /// connections are still accepted (D178).
    #[arg(long = "exclusive-peer", value_parser = parse_peer, conflicts_with_all = ["peers", "onion_peers"])]
    pub exclusive_peers: Vec<PeerAddr>,
    /// Onion peers (`host[:port]`, repeatable), reached through `--tor-proxy`.
    #[arg(long = "onion-peer", value_parser = parse_onion)]
    pub onion_peers: Vec<AnonAddress>,
    /// This node's own P2P onion address, `<name>.onion:<port>`: the onion service whose
    /// `HiddenServicePort` forwards to `--onion-bind` (06 §6.8, D140). It is advertised over
    /// Tor only (in `Hello` and `Peers` on connections to or from onion services), never over
    /// clearnet, so that other nodes find this node. Needs `--onion-bind` and `--tor-proxy`.
    #[arg(long, value_parser = parse_own_onion, requires_all = ["onion_bind", "tor_proxy"])]
    pub onion_address: Option<AnonAddress>,
    /// SOCKS5 proxy of a Tor client: connections to onion peers (the Tor zone, which carries
    /// only stem transactions and addresses, 06 §6.8, D380) and, with `--tor-only`, to IP
    /// addresses through exits.
    #[arg(long)]
    pub tor_proxy: Option<SocketAddr>,
    /// Plain SOCKS5 proxy (no authentication) for the outbound clearnet connections: the proxy
    /// connects to the peer's IP address and port, the peers see the proxy's address (06 §6.8,
    /// D381). Clearnet rules apply in full; it is not anonymity: the proxy sees which peers the
    /// node talks to and when (the content stays encrypted), and inbound connections still
    /// show the node's IP. Not with `--tor-only`, and not the `--tor-proxy` address.
    #[arg(long)]
    pub proxy: Option<SocketAddr>,
    /// Send own transactions only into the Tor zone (stem to onion peers of `--tor-proxy`),
    /// never to a clearnet peer, not even after their embargo (they are re-sent over Tor until
    /// seen in fluff or in a block; 06 §6.3, D380).
    #[arg(long, default_value_t = false)]
    pub tx_proxy_only: bool,
    /// Every outbound connection through `--tor-proxy` (onion peers, and clearnet peers through
    /// Tor exits), none directly; no clearnet listener (`--p2p-bind` loopback or unset);
    /// implies `--tx-proxy-only` (06 §6.8, D174). The node never reveals its IP address to
    /// peers.
    #[arg(long, default_value_t = false, requires = "tor_proxy")]
    pub tor_only: bool,
    /// Advertise this node's JSON-RPC to light wallets at `host:port` (06 §6.8, D136): usually
    /// the onion service whose `HiddenServicePort` forwards to `--rpc-onion-bind`,
    /// `<56 chars>.onion:<port>` (needs `--rpc-onion-bind` and `--tor-proxy` or
    /// `--onion-bind`; the onion host is an accepted `Host` there), or an IP address served by
    /// the restricted RPC (needs a non-loopback `--rpc-restricted-bind`, a non-loopback
    /// `--p2p-bind` and no `--tx-proxy-only`). No DNS
    /// names. The endpoint is sent only over connections of its own network.
    #[arg(long, value_parser = parse_public_rpc)]
    pub public_rpc: Option<PeerAddr>,
    /// Enable the built-in miner.
    #[arg(long, default_value_t = false)]
    pub mine: bool,
    /// Payment destination for mining rewards: a full address (`kdf1…` / `kdft1…`) or its
    /// `pd` (hex, 52 bytes).
    #[arg(long)]
    pub miner_pd: Option<String>,
    /// Mining threads.
    #[arg(long, default_value_t = 1)]
    pub mining_threads: usize,
    /// After each block it finds, the built-in miner waits on average this many milliseconds
    /// (uniformly random in [0, 2×]) before mining the next one (testing aid for devnets,
    /// whose minimum difficulty is low, D118; default: none).
    #[arg(long, default_value_t = 0)]
    pub mining_delay_ms: u64,
    /// Use RandomX light mode for mining (no 2 GiB dataset).
    #[arg(long, default_value_t = false)]
    pub mining_light: bool,
    /// Ceiling of the mempool capacity in weight units (D366). The mempool holds
    /// `20 · M_L` weight units (the stem pool `4 · M_L`), never less than `20 · Z` (`4 · Z`)
    /// and never more than this ceiling (the stem pool a fifth of it). Default `80 · Z` =
    /// 320 000 000 units on mainnet: about 1.27 GB of Q128 transactions (~3.97 bytes per unit,
    /// ~1 077 transactions), the stem pool about 0.25 GB more. Values below `20 · Z` act as
    /// `20 · Z`.
    #[arg(long)]
    pub mempool_max_weight: Option<u64>,
    /// Keep all witnesses and epoch proofs (archival node, `ARCHIVE`); syncs with every
    /// witness instead of from a snapshot.
    #[arg(long, default_value_t = false, conflicts_with = "state_only")]
    pub archive: bool,
    /// Keep only the state and the blocks above the snapshot base (05 §5.10, 06 §6.9): no
    /// `HISTORY` role, the bodies at or below the base are deleted.
    #[arg(long, default_value_t = false)]
    pub state_only: bool,
    /// Removed (D178, owner decision 2026-11-15): the seeds are asked for addresses only while
    /// the node has no verified address, and only `--exclusive-peer` turns them off. Refused
    /// with a pointer to it ([`Config::check_anonymity`]).
    #[arg(long, default_value_t = false, hide = true)]
    pub no_seeds: bool,
    /// DEVNET ONLY: genesis time (Unix seconds) of a private devnet, e.g. the current time, so
    /// that ASERT follows the real 120 s schedule from the start (default: the devnet preset,
    /// 1 700 000 000). Every node and wallet of that devnet must use the same value.
    #[arg(long)]
    pub genesis_time: Option<i64>,
    /// DEVNET ONLY: the 32-byte Bitcoin block hash committed in the genesis coinbase (05
    /// §5.11), 64 hex digits in the order block explorers and `getblockhash` print them; any
    /// 32 bytes make a distinct private devnet (default: the devnet placeholder).
    #[arg(long, value_parser = parse_btc_hash)]
    pub genesis_btc_hash: Option<[u8; 32]>,
    /// DEVNET ONLY: initial difficulty (expected hashes per block, at least 512) of a private
    /// devnet: the ASERT anchor target `T_A` becomes `MAX_TARGET / N` instead of the devnet
    /// minimum, so that a devnet started with `--genesis-time` adjusts like the testnet from
    /// the first block (D129). Every node and wallet of that devnet must use the same value.
    #[arg(long)]
    pub initial_difficulty: Option<u64>,
    /// DEVNET ONLY, INSECURE: accept mock proofs (proof bytes = statement hash) instead of
    /// verifying STARK proofs, for fast experiments. Anyone can forge transactions.
    #[arg(long, default_value_t = false)]
    pub insecure_mock_proofs: bool,
    /// Shut down cleanly when standard input reaches its end (for a parent process that holds
    /// the other end of a pipe, e.g. krado-lite: the node stops with it).
    #[arg(long, default_value_t = false)]
    pub stop_on_stdin_close: bool,
    /// Check an existing, stopped staging database for `HEIGHT:BLOCK_ID`, then exit without
    /// networking. This reopens the archive; use only on a staged copy, not a live data directory.
    #[arg(long, value_parser = parse_archive_anchor, requires_all = ["archive", "datadir"],
          conflicts_with_all = ["mine", "state_only", "insecure_mock_proofs", "print_rpc_fingerprint", "rotate_rpc_key"])]
    pub inspect_archive_anchor: Option<ArchiveAnchor>,
}

/// Canonical branch anchor used for an offline archive check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchiveAnchor {
    /// Positive height in the candidate.
    pub height: u64,
    /// Expected canonical block id.
    pub id: [u8; ID_BYTES],
}

fn parse_archive_anchor(s: &str) -> Result<ArchiveAnchor, String> {
    let (h, id) = s.split_once(':').ok_or("expected HEIGHT:BLOCK_ID")?;
    let height = h.parse::<u64>().map_err(|_| "invalid anchor height")?;
    if height == 0 || height.to_string() != h {
        return Err("anchor height must be a positive canonical integer".into());
    }
    let decoded = hex::decode(id)
        .ok()
        .and_then(|b| <[u8; ID_BYTES]>::try_from(b.as_slice()).ok())
        .ok_or("invalid anchor block id")?;
    if hex::encode(decoded) != id {
        return Err("anchor block id must be canonical lowercase hex".into());
    }
    Ok(ArchiveAnchor {
        height,
        id: decoded,
    })
}

/// A genesis Bitcoin block hash: 64 hex digits, kept in the order given (05 §5.11, D128).
pub fn parse_btc_hash(s: &str) -> Result<[u8; 32], String> {
    let b = hex::decode(s.trim()).map_err(|_| "not hex".to_owned())?;
    <[u8; 32]>::try_from(b.as_slice()).map_err(|_| "must be 32 bytes (64 hex digits)".to_owned())
}

/// An onion peer `host[:port]` (`AnonAddress` accepts `.onion` hosts only).
fn parse_onion(s: &str) -> Result<AnonAddress, String> {
    AnonAddress::new(s).map_err(|e| e.to_string())
}

/// A peer address: `IPv4:port`, `[IPv6]:port` or `<name>.onion[:port]` (no DNS names).
fn parse_peer(s: &str) -> Result<PeerAddr, String> {
    let s = s.trim();
    if let Ok(sa) = s.parse::<SocketAddr>() {
        if sa.port() == 0 {
            return Err("port 0".into());
        }
        return Ok(match crate::net::ban::canonical_ip(sa.ip()) {
            std::net::IpAddr::V4(ip) => PeerAddr::Ipv4 {
                ip,
                port: sa.port(),
            },
            std::net::IpAddr::V6(ip) => PeerAddr::Ipv6 {
                ip,
                port: sa.port(),
            },
        });
    }
    AnonAddress::new(&s.to_ascii_lowercase())
        .map(PeerAddr::Anon)
        .map_err(|_| "a peer is an IP address with a port or an .onion address".to_string())
}

/// The node's own onion address (D140): `<name>.onion:<port>`, the port required.
fn parse_own_onion(s: &str) -> Result<AnonAddress, String> {
    let a = AnonAddress::new(&s.trim().to_ascii_lowercase()).map_err(|e| e.to_string())?;
    if a.port().is_none() {
        return Err("the onion address needs a port (<name>.onion:<port>)".into());
    }
    Ok(a)
}

/// A public RPC endpoint (06 §6.8, D136): `IPv4:port`, `[IPv6]:port` or `<name>.onion:port`;
/// no DNS names, a port is required.
pub fn parse_public_rpc(s: &str) -> Result<PeerAddr, String> {
    let s = s.trim();
    if let Ok(sa) = s.parse::<SocketAddr>() {
        if sa.port() == 0 {
            return Err("port 0".into());
        }
        return Ok(match sa {
            SocketAddr::V4(v) => PeerAddr::Ipv4 {
                ip: *v.ip(),
                port: v.port(),
            },
            SocketAddr::V6(v) => match v.ip().to_ipv4_mapped() {
                Some(ip) => PeerAddr::Ipv4 { ip, port: v.port() },
                None => PeerAddr::Ipv6 {
                    ip: *v.ip(),
                    port: v.port(),
                },
            },
        });
    }
    let a = AnonAddress::new(&s.to_ascii_lowercase()).map_err(|_| {
        "the public RPC endpoint must be an .onion or an IP address with a port (host:port; \
         no DNS names)"
            .to_string()
    })?;
    if a.port().is_none() {
        return Err("the public RPC endpoint needs a port (host:port)".into());
    }
    Ok(PeerAddr::Anon(a))
}

impl Config {
    /// Checks the anonymity-network options (and refuses the removed `--no-seeds`, D178).
    pub fn check_anonymity(&self) -> Result<(), String> {
        if self.no_seeds {
            return Err(
                "--no-seeds was removed (D178): the built-in seeds are only asked for addresses \
                 while the node has no verified one; --exclusive-peer <address> connects to \
                 chosen peers only and turns the seeds off"
                    .into(),
            );
        }
        if self.tx_proxy_only && self.tor_proxy.is_none() {
            return Err("--tx-proxy-only requires --tor-proxy".into());
        }
        if let Some(px) = self.proxy {
            if self.tor_only {
                return Err(
                    "--proxy contradicts --tor-only: a Tor-only node makes every \
                            connection through --tor-proxy"
                        .into(),
                );
            }
            if self.tor_proxy == Some(px) {
                return Err(
                    "--proxy must not be the --tor-proxy address: blocks do not \
                            travel over Tor (D380); use --tor-only to reach clearnet peers \
                            through Tor exits"
                        .into(),
                );
            }
        }
        if self.tor_only {
            if self.tor_proxy.is_none() {
                return Err("--tor-only requires --tor-proxy".into());
            }
            if self.p2p_bind.is_some_and(|a| !a.ip().is_loopback()) {
                return Err(
                    "--tor-only allows no clearnet listener: --p2p-bind must be a \
                            loopback address (or unset)"
                        .into(),
                );
            }
        }
        // The onion listener treats every connection as a Tor peer and names the node's own
        // onion address in `Hello` (D140): reachable from elsewhere, it would link the onion
        // service to the server's IP address and let clearnet peers escape IP bans. With
        // `--tor-only` (no clearnet listener, D174) or an own onion address it must be loopback
        // (audit M3); otherwise `onion_bind_warning`.
        if (self.tor_only || self.onion_address.is_some())
            && self.onion_bind.is_some_and(|a| !a.ip().is_loopback())
        {
            return Err(
                "--onion-bind must be a loopback address with --tor-only or --onion-address \
                 (only the local Tor daemon may reach the onion listener)"
                    .into(),
            );
        }
        // A listener that trusts Tor's PROXY header must be reachable by the Tor daemon only:
        // anyone else could claim any circuit id (D137).
        if self.onion_circuit_id && self.onion_bind.is_some_and(|a| !a.ip().is_loopback()) {
            return Err("--onion-circuit-id needs a loopback --onion-bind".into());
        }
        // A published onion service (D140) is reached by everyone who learns its address:
        // without Tor's circuit ids its misbehaving clients can only be closed, never banned,
        // and all of them share the onion slots (owner decision 2026-11-15, 06 §6.8, D137).
        if self.onion_address.is_some() && !self.onion_circuit_id {
            return Err(
                "--onion-address needs --onion-circuit-id (torrc: HiddenServiceExportCircuitID \
                 haproxy): a published onion service limits and bans its clients per Tor \
                 circuit (D137)"
                    .into(),
            );
        }
        if self.rpc_onion_bind.is_some_and(|a| !a.ip().is_loopback()) {
            return Err("--rpc-onion-bind must be a loopback address".into());
        }
        if self.tor_proxy.is_none()
            && self
                .exclusive_peers
                .iter()
                .any(|a| matches!(a, PeerAddr::Anon(_)))
        {
            return Err("an onion --exclusive-peer requires --tor-proxy".into());
        }
        Ok(())
    }

    /// A warning for a non-loopback `--onion-bind` that [`Config::check_anonymity`] accepts
    /// (no `--tor-only`, no own onion address): its clients are treated as Tor peers.
    pub fn onion_bind_warning(&self) -> Option<String> {
        let a = self.onion_bind.filter(|a| !a.ip().is_loopback())?;
        Some(format!(
            "SECURITY: the onion listener --onion-bind {a} is not a loopback address: every \
             client that reaches it is treated as a Tor peer (no IP bans); bind it to 127.0.0.1 \
             unless the Tor daemon runs on another host"
        ))
    }

    /// The directory of this network's data: `<datadir>/<network>`, by default under the
    /// per-user root (07 §7.15, D180).
    pub fn network_dir(&self) -> Result<PathBuf, String> {
        kd_core::datadir::resolve(self.datadir.as_deref(), self.network.name())
    }

    /// Checks `--public-rpc` (06 §6.8, D136, D137, D176): an onion endpoint needs Tor and the
    /// onion service's RPC listener `--rpc-onion-bind` (restricted, limits per Tor circuit);
    /// an IP endpoint needs a non-loopback restricted bind (`--rpc-restricted-bind`), a
    /// non-loopback P2P listen address and no `--tx-proxy-only` (a node that runs over Tor
    /// only never advertises a clearnet address). Never the trusted `--rpc-bind`.
    pub fn check_public_rpc(&self) -> Result<(), String> {
        let Some(a) = &self.public_rpc else {
            return Ok(());
        };
        if matches!(a, PeerAddr::Anon(_)) {
            if self.rpc_onion_bind.is_none() {
                return Err(
                    "an onion --public-rpc endpoint needs --rpc-onion-bind (the onion \
                     service's RPC listener, with limits per Tor circuit)"
                        .into(),
                );
            }
        } else if self
            .rpc_restricted_bind
            .is_none_or(|a| a.ip().is_loopback())
        {
            return Err(
                "a clearnet --public-rpc endpoint needs the restricted RPC on a public address \
                 (--rpc-restricted-bind <address:port>)"
                    .into(),
            );
        }
        crate::net::check_public_rpc(&crate::net::NetConfig::from_config(self))
            .map_err(|e| format!("--public-rpc: {e}"))
    }

    /// The extra `Host` values of the onion service's RPC listener (`--rpc-onion-bind`):
    /// `--rpc-allow-host` and the host of an onion `--public-rpc` endpoint (wallets reach it
    /// under that name).
    pub fn rpc_onion_hosts(&self) -> Vec<String> {
        let mut h = self.rpc_allow_host.clone();
        if let Some(PeerAddr::Anon(a)) = &self.public_rpc {
            h.push(a.host().to_string());
        }
        h
    }

    /// Checks the genesis overrides: only a devnet may change its genesis.
    pub fn check_genesis(&self) -> Result<(), String> {
        if (self.genesis_time.is_some()
            || self.genesis_btc_hash.is_some()
            || self.initial_difficulty.is_some())
            && self.network != Network::Devnet
        {
            return Err(
                "--genesis-time, --genesis-btc-hash and --initial-difficulty are only \
                 allowed with --network devnet"
                    .into(),
            );
        }
        if self.genesis_time.is_some_and(|t| t < 0) {
            return Err("--genesis-time must not be negative".into());
        }
        if self
            .initial_difficulty
            .is_some_and(|d| d < DEVNET_MIN_INITIAL_DIFFICULTY)
        {
            return Err(format!(
                "--initial-difficulty must be at least {DEVNET_MIN_INITIAL_DIFFICULTY} (the devnet \
                 minimum difficulty)"
            ));
        }
        Ok(())
    }

    /// Refuses a network that cannot be run yet (audit consensus L3, D189): the mainnet while
    /// its genesis inputs are placeholders ([`kd_consensus::params::MAINNET_FINAL`], 05 §5.11),
    /// with the message of every krado program.
    pub fn check_network(&self) -> Result<(), String> {
        kd_consensus::params::check_launched(self.network.name()).map_err(String::from)
    }

    /// Consensus parameters of the network, with the devnet genesis override applied.
    pub fn params(&self) -> Params {
        let mut p = self.network.params();
        if self.network == Network::Devnet {
            if let Some(t) = self.genesis_time {
                p.genesis_time = t;
            }
            // Below the minimum the target would exceed `POW_LIMIT`: keep the preset
            // (`check_genesis` refuses such a value first).
            if let Some(t) = self
                .initial_difficulty
                .filter(|&d| d >= DEVNET_MIN_INITIAL_DIFFICULTY)
                .and_then(target_for_difficulty)
            {
                p.initial_target = t;
            }
        }
        p
    }

    /// Genesis Bitcoin block hash, with the devnet override applied.
    pub fn genesis_bitcoin_hash(&self) -> [u8; 32] {
        match self.genesis_btc_hash {
            Some(h) if self.network == Network::Devnet => h,
            _ => self.network.genesis_bitcoin_hash(),
        }
    }

    /// The id of the genesis block in effect (05 §5.11): the network's preset with the devnet
    /// overrides applied; the same block [`crate::node::NodeCore::open`] creates from
    /// [`Config::params`] and [`Config::genesis_bitcoin_hash`].
    pub fn genesis_id(&self) -> [u8; ID_BYTES] {
        genesis_id(&self.params(), self.genesis_bitcoin_hash())
    }

    /// The P2P network id (06 §6.7, D134): `KDF("network", name, genesis_id, 32)` of the
    /// genesis in effect, so that devnets of different genesis refuse each other at the
    /// handshake.
    pub fn network_id(&self) -> [u8; 32] {
        self.network.network_id_for(&self.genesis_id())
    }

    /// The built-in seeds this node may ask for addresses (`kd_node::seeds`, D178): the
    /// network's list filtered by the anonymity-network rules; none with `--exclusive-peer`.
    /// Configured peers (`--peer`) do not turn them off: a node whose configured peers are
    /// unreachable still finds the network (as Monero's priority nodes).
    pub fn seeds(&self) -> Vec<kd_p2p::message::PeerAddr> {
        self.seeds_from(crate::seeds::list(self.network))
    }

    /// [`Config::seeds`] of the list `list`.
    pub fn seeds_from(&self, list: &[&str]) -> Vec<kd_p2p::message::PeerAddr> {
        if !self.exclusive_peers.is_empty() {
            return Vec::new();
        }
        crate::seeds::select(
            list,
            crate::seeds::Reach {
                tor: self.tor_proxy.is_some(),
                // Clearnet seeds for every node, `--tx-proxy-only` too (D380: blocks come only
                // from the clearnet zone); a Tor-only node reaches them through Tor exits.
                allow_private: self.network == Network::Devnet,
            },
        )
    }

    /// Effective P2P address.
    pub fn p2p_addr(&self) -> SocketAddr {
        self.p2p_bind
            .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], self.network.default_p2p_port())))
    }

    /// Effective RPC address.
    pub fn rpc_addr(&self) -> SocketAddr {
        self.rpc_bind
            .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], self.network.default_rpc_port())))
    }

    /// Checks the trusted RPC bind address: a non-loopback address is refused unless
    /// `--confirm-external-bind` is given (06 §6.8, D176). Returns true if it is beyond
    /// loopback (then it speaks TLS with the clearnet key).
    pub fn check_rpc_bind(&self) -> Result<bool, String> {
        if self.rpc_allow_public {
            return Err(
                "--rpc-allow-public was removed (D176): light wallets use the \
                        restricted RPC (--rpc-restricted-bind <address:port>); a trusted RPC \
                        beyond loopback needs --confirm-external-bind"
                    .into(),
            );
        }
        let addr = self.rpc_addr();
        if addr.ip().is_loopback() {
            return Ok(false);
        }
        if self.archive_outbound_only {
            return Err("--archive-outbound-only requires a loopback trusted RPC".into());
        }
        if self.confirm_external_bind {
            Ok(true)
        } else {
            Err(format!(
                "refusing to bind the trusted RPC to the non-loopback address {addr}: it has no \
                 authentication and serves every method; light wallets use \
                 --rpc-restricted-bind, and --confirm-external-bind overrides this"
            ))
        }
    }

    /// True if a listener needs the clearnet TLS key (06 §6.11): a trusted bind beyond loopback
    /// or a restricted bind.
    pub fn needs_clearnet_key(&self) -> Result<bool, String> {
        Ok(self.check_rpc_bind()? || self.rpc_restricted_bind.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_anchor_requires_an_explicit_stopped_archive() {
        let id = "ab".repeat(48);
        let input = format!("234:{id}");
        let common = ["kradod", "--devnet", "--inspect-archive-anchor", &input];
        assert!(Config::try_parse_from(common).is_err());
        let mut args = common.to_vec();
        args.extend(["--datadir", "/candidate", "--archive"]);
        let config = Config::try_parse_from(&args).expect("archive inspection");
        assert_eq!(
            config.inspect_archive_anchor,
            Some(ArchiveAnchor {
                height: 234,
                id: [0xab; 48]
            })
        );
        args.push("--insecure-mock-proofs");
        assert!(Config::try_parse_from(args).is_err());
        assert!(parse_archive_anchor(&format!("0234:{id}")).is_err());
        assert!(parse_archive_anchor(&format!("234:{}", id.to_uppercase())).is_err());
    }
    use kd_consensus::params::{DEVNET_POW_LIMIT, MAX_TARGET};

    #[test]
    fn network_ids_differ_and_defaults_are_local() {
        assert_ne!(Network::Mainnet.network_id(), Network::Testnet.network_id());
        let c = Config::parse_from(["kradod", "--network", "testnet"]);
        assert_eq!(c.p2p_addr().port(), 28_480);
        assert!(c.rpc_addr().ip().is_loopback());
        assert_eq!(c.check_rpc_bind(), Ok(false));
        assert_eq!(c.network_id(), Network::Testnet.network_id());
    }

    /// The network id covers the genesis in effect (D134): every genesis override gives
    /// another id, the initial difficulty (not part of the genesis, D129) does not.
    #[test]
    fn network_id_follows_the_genesis_overrides() {
        let base = Config::parse_from(["kradod", "--devnet"]);
        assert_eq!(base.genesis_id(), Network::Devnet.genesis_id());
        assert_eq!(base.network_id(), Network::Devnet.network_id());
        let mut ids = vec![base.network_id()];
        let btc = "ab".repeat(32);
        for args in [
            &["kradod", "--devnet", "--genesis-time", "1760000000"][..],
            &["kradod", "--devnet", "--genesis-btc-hash", btc.as_str()][..],
        ] {
            let c = Config::parse_from(args);
            assert_ne!(c.genesis_id(), base.genesis_id(), "{args:?}");
            ids.push(c.network_id());
        }
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 3);
        let c = Config::parse_from(["kradod", "--devnet", "--initial-difficulty", "65536"]);
        assert_eq!(c.genesis_id(), base.genesis_id());
        assert_eq!(c.network_id(), base.network_id());
        // The id the P2P service uses.
        let c = Config::parse_from(["kradod", "--devnet", "--genesis-time", "1760000000"]);
        assert_eq!(
            crate::net::NetConfig::from_config(&c).network_id,
            c.network_id()
        );
    }

    /// The network ids and the genesis ids they cover match the conformance vectors
    /// (`kd-p2p/tests/vectors/m9_p2p.json`, spec 06 §6.7), which the Python reference checks
    /// independently: the three presets and a private devnet.
    #[test]
    fn network_ids_match_m9_vectors() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../kd-p2p/tests/vectors/m9_p2p.json"
        );
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).expect("vector file"))
                .expect("json");
        let list = doc["network_id"].as_array().expect("network_id section");
        let mut presets = Vec::new();
        for e in list {
            let n = [Network::Mainnet, Network::Testnet, Network::Devnet]
                .into_iter()
                .find(|n| n.name() == e["network"].as_str().unwrap_or_default())
                .expect("known network");
            let time = e["genesis_time"].as_i64().expect("genesis_time");
            let btc = e["bitcoin_hash"].as_str().expect("bitcoin_hash");
            let is_preset =
                time == n.params().genesis_time && btc == hex::encode(n.genesis_bitcoin_hash());
            let c = if n == Network::Devnet {
                Config::parse_from([
                    "kradod",
                    "--devnet",
                    "--genesis-time",
                    &time.to_string(),
                    "--genesis-btc-hash",
                    btc,
                ])
            } else {
                assert!(is_preset, "{n:?}: only a devnet overrides its genesis");
                Config::parse_from(["kradod", "--network", n.name()])
            };
            assert_eq!(c.check_genesis(), Ok(()));
            assert_eq!(
                e["genesis_id"].as_str(),
                Some(hex::encode(c.genesis_id()).as_str())
            );
            assert_eq!(e["id"].as_str(), Some(hex::encode(c.network_id()).as_str()));
            if is_preset {
                assert_eq!(c.network_id(), n.network_id());
                presets.push(n);
            }
        }
        assert_eq!(
            presets,
            [Network::Mainnet, Network::Testnet, Network::Devnet],
            "every preset, once"
        );
        assert!(list.len() > presets.len(), "a private devnet");
    }

    #[test]
    fn anonymity_options() {
        const ONION: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";
        let with_port = format!("{ONION}:28480");
        let c = Config::parse_from([
            "kradod",
            "--devnet",
            "--tor-proxy",
            "127.0.0.1:9050",
            "--onion-peer",
            ONION,
            "--onion-peer",
            &with_port,
            "--tx-proxy-only",
        ]);
        assert_eq!(c.onion_peers[1].port(), Some(28480));
        assert_eq!(c.check_anonymity(), Ok(()));
        let n = crate::net::NetConfig::from_config(&c);
        assert_eq!(n.onion_peers, c.onion_peers);
        assert!(n.tx_proxy_only);
        // `ONION` is set per connection, in the Tor zone only (L1 of the 2026-11-15 audit,
        // D177): it is not among the services sent on every connection.
        assert!(!n.services.contains(kd_p2p::Services::ONION));
        // I2P was removed (D139): its options and addresses are refused.
        for args in [
            &["kradod", "--devnet", "--onion-peer", "x.i2p"][..],
            &["kradod", "--devnet", "--onion-peer", "stats.i2p:1"][..],
            &["kradod", "--devnet", "--i2p-proxy", "127.0.0.1:4447"][..],
            &["kradod", "--devnet", "--i2p-bind", "127.0.0.1:28490"][..],
            &["kradod", "--devnet", "--i2p-peer", "x.i2p"][..],
        ] {
            assert!(Config::try_parse_from(args).is_err(), "{args:?}");
        }
        let c = Config::parse_from(["kradod", "--devnet", "--tx-proxy-only"]);
        assert!(c.check_anonymity().is_err());
    }

    /// D381: `--proxy` is refused with `--tor-only` and as the `--tor-proxy` address, allowed
    /// alone or next to a different `--tor-proxy`.
    #[test]
    fn plain_proxy_options() {
        let p = |args: &[&str]| {
            let mut v = vec!["kradod", "--devnet"];
            v.extend_from_slice(args);
            Config::parse_from(v)
        };
        let c = p(&["--proxy", "127.0.0.1:1080"]);
        assert_eq!(c.check_anonymity(), Ok(()));
        assert_eq!(crate::net::NetConfig::from_config(&c).proxy, c.proxy);
        let c = p(&["--proxy", "127.0.0.1:1080", "--tor-proxy", "127.0.0.1:9050"]);
        assert_eq!(c.check_anonymity(), Ok(()));
        let c = p(&["--proxy", "127.0.0.1:9050", "--tor-proxy", "127.0.0.1:9050"]);
        assert!(c.check_anonymity().is_err());
        let c = p(&[
            "--proxy",
            "127.0.0.1:1080",
            "--tor-proxy",
            "127.0.0.1:9050",
            "--tor-only",
        ]);
        assert!(c.check_anonymity().is_err());
        // A plain proxy is not anonymity: --tx-proxy-only still needs Tor.
        assert!(
            p(&["--proxy", "127.0.0.1:1080", "--tx-proxy-only"])
                .check_anonymity()
                .is_err()
        );
    }

    /// D174: `--tor-only` needs `--tor-proxy`, allows no clearnet listener, implies
    /// `--tx-proxy-only` and keeps clearnet seeds (reached through Tor); D197: its outbound
    /// limits per zone.
    #[test]
    fn tor_only_options() {
        assert!(Config::try_parse_from(["kradod", "--devnet", "--tor-only"]).is_err());
        let c = Config::parse_from([
            "kradod",
            "--devnet",
            "--tor-only",
            "--tor-proxy",
            "127.0.0.1:9050",
        ]);
        assert_eq!(c.check_anonymity(), Ok(()));
        let n = crate::net::NetConfig::from_config(&c);
        assert!(n.tor_only && n.tx_proxy_only);
        assert_eq!(n.tor_proxy, c.tor_proxy);
        // D197: the 8 outbound connections split between the zones, 4 each.
        assert_eq!((n.max_outbound, n.max_tor_outbound), (4, 4));
        let plain = crate::net::NetConfig::from_config(&Config::parse_from(["kradod", "--devnet"]));
        assert_eq!((plain.max_outbound, plain.max_tor_outbound), (8, 2));
        // Devnets too, with a loopback listener.
        let c = Config::parse_from([
            "kradod",
            "--network",
            "devnet",
            "--tor-only",
            "--tor-proxy",
            "127.0.0.1:9050",
            "--p2p-bind",
            "127.0.0.1:38480",
        ]);
        assert_eq!(c.check_anonymity(), Ok(()));
        for bind in ["0.0.0.0:28480", "[::]:28480", "192.0.2.1:28480"] {
            let c = Config::parse_from([
                "kradod",
                "--devnet",
                "--tor-only",
                "--tor-proxy",
                "127.0.0.1:9050",
                "--p2p-bind",
                bind,
            ]);
            assert!(c.check_anonymity().is_err(), "{bind}");
        }
        // Clearnet seeds stay (through Tor), and with `--tx-proxy-only` too: blocks come only
        // from the clearnet zone (D380).
        let seeds = |args: &[&str]| {
            Config::parse_from(args)
                .seeds_from(&["192.0.2.1:28480"])
                .len()
        };
        assert_eq!(
            seeds(&[
                "kradod",
                "--devnet",
                "--tor-only",
                "--tor-proxy",
                "127.0.0.1:9050"
            ]),
            1
        );
        assert_eq!(
            seeds(&[
                "kradod",
                "--devnet",
                "--tx-proxy-only",
                "--tor-proxy",
                "127.0.0.1:9050"
            ]),
            1
        );
        // A clearnet public RPC endpoint is refused (the node is not on clearnet).
        let c = Config::parse_from([
            "kradod",
            "--devnet",
            "--tor-only",
            "--tor-proxy",
            "127.0.0.1:9050",
            "--rpc-restricted-bind",
            "0.0.0.0:28481",
            "--public-rpc",
            "203.0.113.5:28481",
        ]);
        assert!(c.check_public_rpc().is_err());
    }

    /// D137: the listeners that trust Tor's PROXY header are loopback only.
    #[test]
    fn onion_circuit_id_options() {
        let c = Config::parse_from([
            "kradod",
            "--devnet",
            "--onion-bind",
            "127.0.0.1:38470",
            "--onion-circuit-id",
            "--rpc-onion-bind",
            "127.0.0.1:38472",
        ]);
        assert_eq!(c.check_anonymity(), Ok(()));
        let n = crate::net::NetConfig::from_config(&c);
        assert!(n.onion_circuit_ids);
        assert_eq!(n.onion_listen, c.onion_bind);
        assert!(Config::try_parse_from(["kradod", "--devnet", "--onion-circuit-id"]).is_err());
        let c = Config::parse_from([
            "kradod",
            "--devnet",
            "--onion-bind",
            "0.0.0.0:38470",
            "--onion-circuit-id",
        ]);
        assert!(c.check_anonymity().is_err());
        let c = Config::parse_from(["kradod", "--devnet", "--onion-bind", "0.0.0.0:38470"]);
        assert_eq!(c.check_anonymity(), Ok(()));
        assert!(c.onion_bind_warning().is_some());
        let c = Config::parse_from(["kradod", "--devnet", "--rpc-onion-bind", "0.0.0.0:38472"]);
        assert!(c.check_anonymity().is_err());
    }

    /// Audit M3: the onion listener names the node's onion address to whoever connects, so it
    /// must be loopback with `--tor-only` or an own onion address.
    #[test]
    fn onion_bind_is_loopback_when_it_matters() {
        let own = format!("{}.onion:28480", "b".repeat(56));
        let tor = ["--tor-proxy", "127.0.0.1:9050"];
        for bind in ["0.0.0.0:38470", "[::]:38470", "192.0.2.1:38470"] {
            let cases: [Vec<&str>; 2] = [
                vec!["kradod", "--devnet", "--tor-only", "--onion-bind", bind],
                vec![
                    "kradod",
                    "--devnet",
                    "--onion-address",
                    &own,
                    "--onion-bind",
                    bind,
                ],
            ];
            for mut args in cases {
                args.extend(tor);
                let c = Config::parse_from(args.iter().copied());
                assert!(
                    c.check_anonymity().is_err_and(|e| e.contains("loopback")),
                    "{args:?}"
                );
            }
        }
        for bind in ["127.0.0.1:38470", "[::1]:38470"] {
            let mut args = vec!["kradod", "--devnet", "--tor-only", "--onion-address", &own];
            args.extend(["--onion-bind", bind, "--onion-circuit-id"]);
            args.extend(tor);
            let c = Config::parse_from(args.iter().copied());
            assert_eq!(c.check_anonymity(), Ok(()), "{args:?}");
            assert_eq!(c.onion_bind_warning(), None);
        }
    }

    /// D180: the data directory is per user by default, `--datadir` (or `--data-dir`) replaces
    /// the root, the network's subdirectory is always appended.
    #[test]
    fn data_directory_defaults_per_user() {
        let c = Config::parse_from(["kradod", "--network", "testnet"]);
        assert_eq!(c.datadir, None);
        if let Some(root) = kd_core::datadir::default_root() {
            assert_eq!(c.network_dir(), Ok(root.join("testnet")));
        }
        for flag in ["--datadir", "--data-dir"] {
            let c = Config::parse_from(["kradod", flag, "/srv/k", "--network", "mainnet"]);
            assert_eq!(c.network_dir(), Ok(PathBuf::from("/srv/k/mainnet")));
        }
    }

    /// Owner decision 2026-11-15 (06 §6.8, D137): an own onion address needs Tor's circuit
    /// ids; an onion listener without an own onion address does not.
    #[test]
    fn onion_address_requires_circuit_ids() {
        let own = format!("{}.onion:28480", "b".repeat(56));
        let base = [
            "kradod",
            "--devnet",
            "--onion-bind",
            "127.0.0.1:38470",
            "--tor-proxy",
            "127.0.0.1:9050",
        ];
        let c = Config::parse_from(base.iter().copied().chain(["--onion-address", &own]));
        assert!(
            c.check_anonymity()
                .is_err_and(|e| e.contains("--onion-circuit-id")),
            "an own onion address without circuit ids was accepted"
        );
        let c = Config::parse_from(base.iter().copied().chain([
            "--onion-address",
            &own,
            "--onion-circuit-id",
        ]));
        assert_eq!(c.check_anonymity(), Ok(()));
        for extra in [&[][..], &["--onion-circuit-id"][..]] {
            let c = Config::parse_from(base.iter().copied().chain(extra.iter().copied()));
            assert_eq!(c.check_anonymity(), Ok(()), "{extra:?}");
        }
    }

    /// D140: the own onion address needs a port, `--onion-bind` and `--tor-proxy`.
    #[test]
    fn onion_address_option() {
        let own = format!("{}.onion:28480", "b".repeat(56));
        let base = [
            "kradod",
            "--devnet",
            "--onion-bind",
            "127.0.0.1:38470",
            "--tor-proxy",
            "127.0.0.1:9050",
        ];
        let c = Config::parse_from(base.iter().copied().chain(["--onion-address", &own]));
        let n = crate::net::NetConfig::from_config(&c);
        assert_eq!(
            n.onion_address.as_ref().map(AnonAddress::as_str),
            Some(own.as_str())
        );
        assert_eq!(crate::net::check_onion_address(&n), Ok(()));
        // Upper case is accepted and normalised.
        let c = Config::parse_from(
            base.iter()
                .copied()
                .chain(["--onion-address", &own.to_ascii_uppercase()]),
        );
        assert_eq!(
            c.onion_address.as_ref().map(AnonAddress::as_str),
            Some(own.as_str())
        );
        let no_port = format!("{}.onion", "b".repeat(56));
        for bad in [no_port.as_str(), "1.2.3.4:28480", "x.i2p:1"] {
            assert!(
                Config::try_parse_from(base.iter().copied().chain(["--onion-address", bad]))
                    .is_err(),
                "{bad}"
            );
        }
        // Both the onion listener and the Tor proxy are required.
        assert!(
            Config::try_parse_from([
                "kradod",
                "--devnet",
                "--onion-address",
                &own,
                "--tor-proxy",
                "127.0.0.1:9050"
            ])
            .is_err()
        );
        assert!(
            Config::try_parse_from([
                "kradod",
                "--devnet",
                "--onion-address",
                &own,
                "--onion-bind",
                "127.0.0.1:1"
            ])
            .is_err()
        );
    }

    #[test]
    fn genesis_overrides_only_on_devnet() {
        const H: &str = "00000000000000000001a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7";
        let c = Config::parse_from([
            "kradod",
            "--devnet",
            "--genesis-time",
            "1760000000",
            "--genesis-btc-hash",
            H,
        ]);
        assert_eq!(c.check_genesis(), Ok(()));
        assert_eq!(c.params().genesis_time, 1_760_000_000);
        assert_eq!(
            hex::encode(c.genesis_bitcoin_hash()),
            H,
            "kept in the order given"
        );
        // Everything else is the devnet preset.
        assert_eq!(
            Params {
                genesis_time: Network::Devnet.params().genesis_time,
                ..c.params()
            },
            Network::Devnet.params()
        );
        // Without overrides: the presets.
        let c = Config::parse_from(["kradod", "--devnet"]);
        assert_eq!(c.params(), Network::Devnet.params());
        assert_eq!(
            c.genesis_bitcoin_hash(),
            Network::Devnet.genesis_bitcoin_hash()
        );
        for (name, net) in [("testnet", Network::Testnet), ("mainnet", Network::Mainnet)] {
            for (flag, v) in [("--genesis-time", "1760000000"), ("--genesis-btc-hash", H)] {
                let c = Config::parse_from(["kradod", "--network", name, flag, v]);
                assert!(c.check_genesis().is_err(), "{name} {flag}");
                // Never applied, even if the check were skipped.
                assert_eq!(c.params(), net.params());
                assert_eq!(c.genesis_bitcoin_hash(), net.genesis_bitcoin_hash());
            }
        }
        let c = Config::parse_from(["kradod", "--devnet", "--genesis-time=-5"]);
        assert!(c.check_genesis().is_err());
        // Initial difficulty (D129): devnet only, at least the devnet minimum.
        let c = Config::parse_from(["kradod", "--devnet", "--initial-difficulty", "65536"]);
        assert_eq!(c.check_genesis(), Ok(()));
        assert_eq!(c.params().initial_target, MAX_TARGET >> 16);
        assert_eq!(c.params().validate(), Ok(()));
        assert_eq!(
            Params {
                initial_target: DEVNET_POW_LIMIT,
                ..c.params()
            },
            Network::Devnet.params()
        );
        let c = Config::parse_from(["kradod", "--devnet", "--initial-difficulty", "512"]);
        assert_eq!(c.check_genesis(), Ok(()));
        assert_eq!(c.params(), Network::Devnet.params());
        for low in ["0", "1", "511"] {
            let c = Config::parse_from(["kradod", "--devnet", "--initial-difficulty", low]);
            assert!(c.check_genesis().is_err(), "{low}");
            assert_eq!(c.params(), Network::Devnet.params(), "{low}");
        }
        for (name, net) in [("testnet", Network::Testnet), ("mainnet", Network::Mainnet)] {
            let c =
                Config::parse_from(["kradod", "--network", name, "--initial-difficulty", "65536"]);
            assert!(c.check_genesis().is_err(), "{name}");
            assert_eq!(c.params(), net.params());
        }
        for bad in ["00", "zz", &H[..62]] {
            assert!(
                Config::try_parse_from(["kradod", "--devnet", "--genesis-btc-hash", bad]).is_err(),
                "{bad}"
            );
        }
    }

    /// Audit consensus L3: the mainnet is refused while its parameters are placeholders;
    /// testnet and devnet start.
    #[test]
    fn mainnet_is_refused_until_its_parameters_are_final() {
        let c = Config::parse_from(["kradod", "--network", "mainnet"]);
        if kd_consensus::params::MAINNET_FINAL {
            assert_eq!(c.check_network(), Ok(()));
        } else {
            assert!(c.check_network().is_err_and(|e| e.contains("not launched")));
        }
        for net in ["testnet", "devnet"] {
            let c = Config::parse_from(["kradod", "--network", net]);
            assert_eq!(c.check_network(), Ok(()), "{net}");
        }
    }

    /// D189: the mainnet is the default (as monerod's); `--testnet` and `--devnet` select the
    /// others, alone; before the launch the default is refused with the common message.
    #[test]
    fn mainnet_is_the_default_and_flags_select_the_others() {
        let c = Config::parse_from(["kradod"]);
        assert_eq!(c.network, Network::Mainnet);
        if !kd_consensus::params::MAINNET_FINAL {
            assert_eq!(
                c.check_network(),
                Err(kd_consensus::params::MAINNET_NOT_LAUNCHED.to_string())
            );
        }
        assert_eq!(
            Config::parse_from(["kradod", "--testnet"]).network,
            Network::Testnet
        );
        assert_eq!(
            Config::parse_from(["kradod", "--devnet"]).network,
            Network::Devnet
        );
        for bad in [
            &["kradod", "--testnet", "--devnet"][..],
            &["kradod", "--testnet", "--network", "testnet"],
            &["kradod", "--devnet", "--network", "mainnet"],
        ] {
            assert!(Config::try_parse_from(bad).is_err(), "{bad:?}");
        }
    }

    /// The help of `--miner-pd` names the length `parse_pd` requires (a wide digest).
    #[test]
    fn miner_pd_help_names_the_pd_length() {
        use clap::CommandFactory as _;
        let cmd = Config::command();
        let arg = cmd
            .get_arguments()
            .find(|a| a.get_id() == "miner_pd")
            .expect("--miner-pd");
        let help = arg
            .get_long_help()
            .or(arg.get_help())
            .expect("help")
            .to_string();
        let want = format!("hex, {} bytes", kd_core::field::WIDE_BYTES);
        assert!(help.contains(&want), "{help}");
    }

    /// `kradod --version`: the version and the commit it was built from.
    #[test]
    fn version_names_the_commit() {
        use clap::CommandFactory as _;
        let v = Config::command().render_version();
        let prefix = format!("kradod {} (", env!("CARGO_PKG_VERSION"));
        assert!(v.starts_with(&prefix) && v.trim_end().ends_with(')'), "{v}");
    }

    /// D146/D147: the testnet compiles in its difficulty (anchor `N = 2^22`, minimum `N/16`);
    /// the mainnet has no minimum; the network ids do not depend on either (D129).
    #[test]
    fn testnet_difficulty_is_compiled_in() {
        let t = Network::Testnet.params();
        assert_eq!(t.initial_target, MAX_TARGET >> 22);
        assert_eq!(t.pow_limit, MAX_TARGET >> 18);
        assert_eq!(t.validate(), Ok(()));
        let m = Network::Mainnet.params();
        assert_eq!(m.pow_limit, MAX_TARGET);
        assert_eq!(
            Params {
                genesis_time: m.genesis_time,
                initial_target: m.initial_target,
                pow_limit: m.pow_limit,
                ..t.clone()
            },
            m
        );
        assert_eq!(
            genesis_id(&t, Network::Testnet.genesis_bitcoin_hash()),
            genesis_id(
                &Params {
                    initial_target: m.initial_target,
                    pow_limit: m.pow_limit,
                    ..t
                },
                Network::Testnet.genesis_bitcoin_hash()
            )
        );
    }

    /// D178 (seeds as Monero): only `--exclusive-peer` turns the seeds off; a configured
    /// `--peer` does not, and the removed `--no-seeds` is refused with a pointer to it.
    #[test]
    fn seeds_are_disabled_only_by_exclusive_peers() {
        // The compiled lists are empty until the launch.
        for net in ["mainnet", "testnet", "devnet"] {
            let c = Config::parse_from(["kradod", "--network", net]);
            assert!(c.seeds().is_empty());
        }
        let list = ["127.0.0.1:28480"];
        for args in [
            &["kradod", "--devnet"][..],
            &["kradod", "--devnet", "--peer", "127.0.0.1:1"][..],
        ] {
            let c = Config::parse_from(args);
            assert_eq!(c.seeds_from(&list).len(), 1, "{args:?}");
        }
        let c = Config::parse_from(["kradod", "--devnet", "--no-seeds"]);
        assert!(
            c.check_anonymity()
                .is_err_and(|e| e.contains("--exclusive-peer")),
            "--no-seeds was not refused"
        );
        let c = Config::parse_from(["kradod", "--devnet", "--exclusive-peer", "127.0.0.1:1"]);
        assert!(c.seeds_from(&list).is_empty());
        let n = crate::net::NetConfig::from_config(&c);
        assert_eq!(n.exclusive_peers.len(), 1);
        // Exclusive peers: IP or onion; not together with --peer.
        let onion = format!("{}.onion", "b".repeat(56));
        let c = Config::parse_from(["kradod", "--devnet", "--exclusive-peer", &onion]);
        assert!(matches!(c.exclusive_peers[0], PeerAddr::Anon(_)));
        assert!(
            Config::try_parse_from([
                "kradod",
                "--devnet",
                "--exclusive-peer",
                "127.0.0.1:1",
                "--peer",
                "127.0.0.1:2"
            ])
            .is_err()
        );
        assert!(
            Config::try_parse_from(["kradod", "--devnet", "--exclusive-peer", "x.example:1"])
                .is_err()
        );
    }

    #[test]
    fn archive_outbound_only_keeps_explicit_peers_and_no_listeners() {
        let flags = [
            "kradod",
            "--devnet",
            "--archive",
            "--datadir",
            "stage",
            "--exclusive-peer=127.0.0.1:42",
            "--archive-outbound-only",
        ];
        let c = Config::try_parse_from(flags).expect("archive staging options");
        assert_eq!(c.check_rpc_bind(), Ok(false));
        let n = crate::net::NetConfig::from_config(&c);
        assert!(n.listen.is_none() && n.onion_listen.is_none());
        assert_eq!(n.exclusive_peers, c.exclusive_peers);
        assert!(!n.snapshot_sync);

        let normal = Config::parse_from(&flags[..flags.len() - 1]);
        assert!(crate::net::NetConfig::from_config(&normal).listen.is_some());
        for conflict in [
            "--p2p-bind=127.0.0.1:0",
            "--onion-bind=127.0.0.1:0",
            "--mine",
        ] {
            assert!(Config::try_parse_from(flags.into_iter().chain([conflict])).is_err());
        }
        let missing_peer = flags
            .into_iter()
            .filter(|f| !f.starts_with("--exclusive-peer"));
        assert!(Config::try_parse_from(missing_peer).is_err());
        let external = Config::parse_from(
            flags
                .into_iter()
                .chain(["--rpc-bind=0.0.0.0:0", "--confirm-external-bind"]),
        );
        assert!(external.check_rpc_bind().is_err());
    }

    #[test]
    fn public_rpc_needs_explicit_opt_in() {
        let c = Config::parse_from(["kradod", "--devnet", "--rpc-bind", "0.0.0.0:1234"]);
        assert!(c.check_rpc_bind().is_err());
        let c = Config::parse_from(["kradod", "--devnet", "--rpc-bind", "[::]:1234"]);
        assert!(c.check_rpc_bind().is_err());
        // D176: a trusted RPC beyond loopback needs Monero's explicit confirmation.
        let c = Config::parse_from([
            "kradod",
            "--devnet",
            "--rpc-bind",
            "0.0.0.0:1234",
            "--confirm-external-bind",
        ]);
        assert_eq!(c.check_rpc_bind(), Ok(true));
        assert_eq!(c.needs_clearnet_key(), Ok(true));
        let c = Config::parse_from(["kradod", "--devnet", "--rpc-bind", "[::1]:1234"]);
        assert_eq!(c.check_rpc_bind(), Ok(false));
        assert_eq!(c.needs_clearnet_key(), Ok(false));
        // The removed transport-split flag is refused with a pointer to the listeners.
        let c = Config::parse_from([
            "kradod",
            "--devnet",
            "--rpc-bind",
            "0.0.0.0:1234",
            "--rpc-allow-public",
        ]);
        assert!(
            c.check_rpc_bind()
                .is_err_and(|e| e.contains("--rpc-restricted-bind"))
        );
        // The restricted RPC needs no confirmation (it serves the wallet subset only).
        let c = Config::parse_from([
            "kradod",
            "--devnet",
            "--rpc-restricted-bind",
            "0.0.0.0:1235",
        ]);
        assert_eq!(c.check_rpc_bind(), Ok(false));
        assert_eq!(c.needs_clearnet_key(), Ok(true));
    }

    /// `--public-rpc` (06 §6.8, D136): the endpoint forms and the anonymity rules.
    #[test]
    fn public_rpc_endpoint_rules() {
        let onion = format!("{}.onion:38481", "a".repeat(56));
        assert!(matches!(parse_public_rpc(&onion), Ok(PeerAddr::Anon(_))));
        assert!(matches!(
            parse_public_rpc(&onion.to_ascii_uppercase()),
            Ok(PeerAddr::Anon(_))
        ));
        assert!(matches!(
            parse_public_rpc("203.0.113.5:38481"),
            Ok(PeerAddr::Ipv4 { port: 38_481, .. })
        ));
        assert!(matches!(
            parse_public_rpc("[2001:db8::5]:38481"),
            Ok(PeerAddr::Ipv6 { .. })
        ));
        for bad in [
            "node.example.com:38481",
            "203.0.113.5",
            "203.0.113.5:0",
            &format!("{}.onion", "a".repeat(56)),
            "",
        ] {
            assert!(parse_public_rpc(bad).is_err(), "{bad}");
        }
        // An onion endpoint needs Tor and the onion service's RPC listener (D137: per-circuit
        // limits there, the loopback --rpc-bind stays trusted); the onion host becomes an
        // accepted `Host` of that listener.
        let c = Config::parse_from(["kradod", "--devnet", "--public-rpc", &onion]);
        assert!(c.check_public_rpc().is_err());
        let c = Config::parse_from([
            "kradod",
            "--devnet",
            "--public-rpc",
            &onion,
            "--rpc-onion-bind",
            "127.0.0.1:38483",
        ]);
        assert!(c.check_public_rpc().is_err(), "no Tor");
        let c = Config::parse_from([
            "kradod",
            "--devnet",
            "--public-rpc",
            &onion,
            "--onion-bind",
            "127.0.0.1:38482",
        ]);
        assert!(c.check_public_rpc().is_err(), "no --rpc-onion-bind");
        let c = Config::parse_from([
            "kradod",
            "--devnet",
            "--public-rpc",
            &onion,
            "--onion-bind",
            "127.0.0.1:38482",
            "--rpc-onion-bind",
            "127.0.0.1:38483",
        ]);
        assert_eq!(c.check_public_rpc(), Ok(()));
        assert_eq!(
            c.rpc_onion_hosts(),
            vec![format!("{}.onion", "a".repeat(56))]
        );
        let c = Config::parse_from([
            "kradod",
            "--devnet",
            "--public-rpc",
            &onion,
            "--tor-proxy",
            "127.0.0.1:9050",
            "--rpc-onion-bind",
            "127.0.0.1:38483",
        ]);
        assert_eq!(c.check_public_rpc(), Ok(()));
        // A clearnet endpoint needs a public RPC bind, a public P2P listener and no
        // --tx-proxy-only: a node on Tor only never advertises a clearnet address.
        let base = [
            "kradod",
            "--network",
            "testnet",
            "--public-rpc",
            "203.0.113.5:28481",
        ];
        let with = |extra: &[&str]| {
            let mut v: Vec<&str> = base.to_vec();
            v.extend_from_slice(extra);
            Config::parse_from(v)
        };
        assert!(with(&[]).check_public_rpc().is_err());
        assert!(
            with(&["--rpc-restricted-bind", "0.0.0.0:28481"])
                .check_public_rpc()
                .is_err(),
            "loopback P2P listener"
        );
        let ok = with(&[
            "--rpc-restricted-bind",
            "0.0.0.0:28481",
            "--p2p-bind",
            "0.0.0.0:28480",
        ]);
        assert_eq!(ok.check_public_rpc(), Ok(()));
        assert!(
            with(&[
                "--rpc-restricted-bind",
                "0.0.0.0:28481",
                "--p2p-bind",
                "0.0.0.0:28480",
                "--tor-proxy",
                "127.0.0.1:9050",
                "--tx-proxy-only",
            ])
            .check_public_rpc()
            .is_err()
        );
    }
}
