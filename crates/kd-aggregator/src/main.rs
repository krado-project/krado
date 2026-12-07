//! `krado-aggregator` — proves epochs of a node's chain and submits the epoch proofs.

// The release programs' allocator (mimalloc on musl, D188; nothing elsewhere).
use kd_alloc as _;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use kd_agg_net::engine::{EngineConfig, Mode};
use kd_agg_net::runtime::{OverlayConfig, peer_addr};
use kd_agg_net::{AnonAddress, PeerAddr};
use kd_aggregator::{
    Aggregator, Config, MockAggregator, NodeRpc, PayoutSource, ProofMode, Role, parse_payout,
};
use kd_node::config::Network;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum OverlayRole {
    /// Solo: prove whole epochs alone.
    Off,
    /// Open overlay participant.
    Open,
    /// Closed-group coordinator (assigns tasks, assembles the top).
    Coordinator,
    /// Closed-group helper (proves what the coordinator assigns).
    Helper,
}

#[derive(Debug, Parser)]
#[command(
    name = "krado-aggregator",
    version = env!("KRADO_VERSION"),
    about = "krado epoch aggregator"
)]
struct Args {
    /// Node JSON-RPC URL. Default: the network's local RPC (`http://127.0.0.1:18481`, testnet
    /// `28481`, devnet `38481`).
    #[arg(long)]
    rpc: Option<String>,
    /// Network of the node: `mainnet` (the default, as kradod's), `testnet` or `devnet`;
    /// `--testnet` and `--devnet` are short for the other two. Refused on the mainnet until it
    /// launches (D189).
    #[arg(
        long,
        value_enum,
        default_value = "mainnet",
        default_value_ifs = [("testnet", "true", Some("testnet")), ("devnet", "true", Some("devnet"))]
    )]
    network: Network,
    /// Run on the testnet: the same as `--network testnet`.
    #[arg(long, conflicts_with_all = ["network", "devnet"])]
    testnet: bool,
    /// Run on a devnet: the same as `--network devnet`.
    #[arg(long, conflicts_with = "network")]
    devnet: bool,
    /// Payout destination for every epoch: a 52-byte hex `pd` or a full address (reused: the
    /// payouts of different epochs are linkable; prefer --payout-wallet-rpc).
    #[arg(long, conflicts_with = "payout_wallet_rpc")]
    payout: Option<String>,
    /// Wallet RPC URL: a fresh subaddress (`create_address`) for every epoch (07 §7.8).
    #[arg(long)]
    payout_wallet_rpc: Option<String>,
    /// The wallet RPC's bearer-token file (`<wallet>.rpc-token`, written by `kd-wallet-rpc`);
    /// default: none (a wallet RPC with `--rpc-login` takes `http://user:pass@host:port`).
    #[arg(long, requires = "payout_wallet_rpc")]
    payout_wallet_token_file: Option<std::path::PathBuf>,
    /// Concurrent node proofs (each needs up to ~6 GB of RAM).
    #[arg(long, default_value_t = 1)]
    jobs: usize,
    /// Prover threads per job (0 = all jobs share one pool of all cores).
    #[arg(long, default_value_t = 0)]
    threads_per_job: usize,
    /// Prepared inner relations kept in memory (each ≈ 1–2.5 GB; more avoids rebuilds).
    #[arg(long, default_value_t = kd_epoch::prover::INNER_CACHE)]
    inner_cache: usize,
    /// Start proving an epoch once its last block is this deep.
    #[arg(long, default_value_t = kd_agg_net::consts::MANIFEST_DEPTH)]
    prove_depth: u64,
    /// Most epochs proven at once.
    #[arg(long, default_value_t = 4)]
    window: usize,
    /// Work directory (resumable proving state, key cache).
    #[arg(long, default_value = "./aggregator-work")]
    work_dir: PathBuf,
    /// Seconds between polls of the node.
    #[arg(long, default_value_t = 5)]
    poll: u64,
    /// Largest accepted RPC response in MiB (the witnesses of one block, hex-encoded; the
    /// default covers blocks up to ~3.3·Z weight units).
    #[arg(long, default_value_t = 128)]
    max_response_mib: u32,
    /// Overlay role.
    #[arg(long, value_enum, default_value_t = OverlayRole::Off)]
    overlay: OverlayRole,
    /// Overlay listen address (never the full node's address).
    #[arg(long)]
    overlay_listen: Option<SocketAddr>,
    /// Overlay peers (repeatable).
    #[arg(long)]
    overlay_peer: Vec<SocketAddr>,
    /// Onion overlay peers `<name>.onion:<port>` (repeatable), reached through
    /// `--overlay-proxy` (06 §6.10.1, D138).
    #[arg(long, value_parser = parse_onion_with_port)]
    overlay_onion_peer: Vec<AnonAddress>,
    /// Listen address for the local Tor daemon of our overlay onion service (point its
    /// `HiddenServicePort` here; connections are Tor connections). Use a separate onion
    /// service from the full node's, so the two are not linked.
    #[arg(long)]
    overlay_onion_bind: Option<SocketAddr>,
    /// Tor exports the circuit ids of the overlay onion service (`HiddenServiceExportCircuitID
    /// haproxy`): every connection to `--overlay-onion-bind` starts with Tor's PROXY header,
    /// and limits and bans apply per circuit (D137). Needs a loopback `--overlay-onion-bind`.
    #[arg(long, default_value_t = false, requires = "overlay_onion_bind")]
    overlay_onion_circuit_id: bool,
    /// Our overlay onion address `<name>.onion:<port>`, advertised to overlay peers over Tor
    /// connections only (never over clearnet). Needs `--overlay-onion-circuit-id`.
    #[arg(long, value_parser = parse_onion_with_port)]
    overlay_onion_address: Option<AnonAddress>,
    /// Overlay seed to ask for addresses (repeatable): `host:port` (IP literal) or
    /// `<name>.onion:<port>`; replaces the release list of the network (06 §6.10.1, D185). A
    /// seed is contacted only while a network zone has no peers, asked for addresses and
    /// disconnected (as Monero's `--seed-node`).
    #[arg(long, value_parser = parse_overlay_peer)]
    overlay_seed_node: Vec<PeerAddr>,
    /// Closed group: peer only with the configured endpoints (no seeds, no address exchange).
    #[arg(long, default_value_t = false)]
    overlay_closed: bool,
    /// The coordinator a helper follows: `host:port` (IP literal) or `<name>.onion:<port>`.
    #[arg(long, value_parser = parse_overlay_peer)]
    follow_assignments_from: Option<PeerAddr>,
    /// Tor SOCKS5 proxy for overlay connections (every outbound connection, and the only way
    /// to reach onion peers).
    #[arg(long)]
    overlay_proxy: Option<SocketAddr>,
    /// INSECURE, devnet only: submit the encoded chain statement as the proof (accepted only by
    /// a devnet node run with `--insecure-mock-proofs`).
    #[arg(long, default_value_t = false)]
    insecure_mock_proofs: bool,
}

/// `--rpc`, else the network's local RPC.
fn node_rpc(given: Option<String>, network: Network) -> String {
    given.unwrap_or_else(|| format!("http://127.0.0.1:{}", network.default_rpc_port()))
}

fn exit(msg: &str) -> ! {
    eprintln!("krado-aggregator: {msg}");
    std::process::exit(2)
}

/// An onion address with an explicit port (the overlay has no fixed port).
fn parse_onion_with_port(s: &str) -> Result<AnonAddress, String> {
    let a = AnonAddress::new(s).map_err(|e| e.to_string())?;
    if a.port().is_none() {
        return Err("give the port: <name>.onion:<port>".into());
    }
    Ok(a)
}

/// An overlay endpoint: an IP `host:port` or an onion `<name>.onion:<port>`.
fn parse_overlay_peer(s: &str) -> Result<PeerAddr, String> {
    match s.parse::<SocketAddr>() {
        Ok(a) => Ok(peer_addr(a)),
        Err(_) => parse_onion_with_port(s).map(PeerAddr::Anon),
    }
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let args = Args::parse();
    // The mainnet before its launch (D189), before anything is started.
    if let Err(e) = kd_consensus::params::check_launched(args.network.name()) {
        exit(e);
    }
    let payout = match (&args.payout, &args.payout_wallet_rpc) {
        (_, Some(url)) => PayoutSource::Wallet {
            url: url.clone(),
            token: args.payout_wallet_token_file.as_ref().map(|f| {
                std::fs::read_to_string(f)
                    .map(|t| t.trim().to_string())
                    .unwrap_or_else(|e| {
                        exit(&format!("--payout-wallet-token-file {}: {e}", f.display()))
                    })
            }),
        },
        (Some(p), None) => match parse_payout(p) {
            Ok(pd) => PayoutSource::Fixed(pd),
            Err(e) => exit(&format!("--payout: {e}")),
        },
        (None, None) => exit("--payout or --payout-wallet-rpc is required"),
    };
    let params = args.network.params();
    if args.insecure_mock_proofs && args.network != Network::Devnet {
        exit("--insecure-mock-proofs is only allowed with --network devnet");
    }
    let role = match args.overlay {
        OverlayRole::Off => Role::Solo,
        r => {
            let mut seed = [0u8; 32];
            if getrandom::fill(&mut seed).is_err() {
                exit("no OS randomness for the overlay seed");
            }
            let onion_coordinator = matches!(args.follow_assignments_from, Some(PeerAddr::Anon(_)));
            let onion_seed = args
                .overlay_seed_node
                .iter()
                .any(|a| matches!(a, PeerAddr::Anon(_)));
            if args.overlay_proxy.is_none()
                && (!args.overlay_onion_peer.is_empty() || onion_coordinator || onion_seed)
            {
                exit("onion overlay peers need --overlay-proxy (Tor's SOCKS5 port)");
            }
            // Overlay seeds (D185): `--overlay-seed-node`, else the release list of the network
            // (onion seeds only with the Tor proxy).
            let seeds = if args.overlay_seed_node.is_empty() {
                kd_aggregator::seeds::select(
                    kd_aggregator::seeds::list(args.network),
                    args.overlay_proxy.is_some(),
                    args.network == Network::Devnet,
                )
            } else {
                args.overlay_seed_node.clone()
            };
            if args.overlay_onion_address.is_some() && !args.overlay_onion_circuit_id {
                // Owner decision 2026-11-15, as kradod's `--onion-address` (06 §6.10.1).
                exit(
                    "--overlay-onion-address needs --overlay-onion-circuit-id (torrc: \
                     HiddenServiceExportCircuitID haproxy on the overlay onion service)",
                );
            }
            if args.overlay_onion_circuit_id
                && args
                    .overlay_onion_bind
                    .is_some_and(|a| !a.ip().is_loopback())
            {
                exit("--overlay-onion-circuit-id needs a loopback --overlay-onion-bind");
            }
            if args.overlay_proxy.is_none() {
                tracing::warn!(
                    "the overlay runs on clearnet: peers learn which address proves which \
                     payee positions (use --overlay-proxy with Tor, design §9)"
                );
            }
            let mut peers: Vec<PeerAddr> =
                args.overlay_peer.iter().copied().map(peer_addr).collect();
            peers.extend(args.overlay_onion_peer.iter().cloned().map(PeerAddr::Anon));
            Role::Overlay(Box::new(OverlayConfig {
                // Set from the node's genesis below.
                network_id: [0; 32],
                listen: args.overlay_listen,
                onion_listen: args.overlay_onion_bind,
                onion_circuit_ids: args.overlay_onion_circuit_id,
                onion_address: args.overlay_onion_address.clone(),
                peers,
                seeds,
                coordinator: args.follow_assignments_from.clone(),
                socks5: args.overlay_proxy,
                engine: EngineConfig {
                    seed,
                    mode: match r {
                        OverlayRole::Coordinator => Mode::Coordinator,
                        OverlayRole::Helper => Mode::Follower,
                        _ => Mode::Open,
                    },
                    closed: args.overlay_closed,
                    ..EngineConfig::default()
                },
                ..OverlayConfig::default()
            }))
        }
    };
    let cfg = Config {
        jobs: args.jobs,
        threads_per_job: args.threads_per_job,
        inner_cache: args.inner_cache,
        prove_depth: args.prove_depth,
        window: args.window,
        poll: Duration::from_secs(args.poll.max(1)),
        max_response_bytes: args.max_response_mib.saturating_mul(1 << 20),
        mode: if args.insecure_mock_proofs {
            ProofMode::InsecureMock
        } else {
            ProofMode::Real
        },
        role,
        ..Config::new(
            node_rpc(args.rpc, args.network),
            params,
            payout,
            args.work_dir,
        )
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => exit(&format!("tokio: {e}")),
    };
    let network = args.network;
    rt.block_on(async move {
        let mut cfg = cfg;
        if let Role::Overlay(oc) = &mut cfg.role {
            // The overlay uses the main network's id (06 §6.10.1), which covers the genesis
            // (06 §6.7, D134): that of the node this aggregator follows, devnet overrides
            // included.
            let genesis = match NodeRpc::new(&cfg.rpc_url, cfg.max_response_bytes) {
                Ok(rpc) => match rpc.blocks(0, 1).await {
                    Ok(b) => b.first().map(|b| b.id),
                    Err(e) => exit(&format!("reading the node's genesis: {e}")),
                },
                Err(e) => exit(&e.to_string()),
            };
            let Some(genesis) = genesis else {
                exit("the node has no genesis block")
            };
            oc.network_id = network.network_id_for(&genesis);
            tracing::info!(
                genesis = hex::encode(genesis),
                network_id = hex::encode(oc.network_id),
                "overlay network {}",
                network.name()
            );
        }
        if cfg.mode == ProofMode::InsecureMock {
            let mut m = match MockAggregator::new(&cfg) {
                Ok(m) => m,
                Err(e) => exit(&e.to_string()),
            };
            loop {
                match m.step().await {
                    Ok(Some(s)) => tracing::info!("epoch {}: {:?}", s.epoch, s.outcome),
                    Ok(None) => tokio::time::sleep(cfg.poll).await,
                    Err(e) => {
                        tracing::warn!("{e}");
                        tokio::time::sleep(cfg.poll).await;
                    }
                }
            }
        }
        let mut agg = match Aggregator::start(cfg, None).await {
            Ok(a) => a,
            Err(e) => exit(&e.to_string()),
        };
        agg.run().await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The help of `--payout` names the `pd` length `parse_payout` requires.
    #[test]
    fn payout_help_names_the_pd_length() {
        use clap::CommandFactory as _;
        let cmd = Args::command();
        let arg = cmd
            .get_arguments()
            .find(|a| a.get_id() == "payout")
            .expect("--payout");
        let help = arg.get_help().expect("help").to_string();
        let want = format!("{}-byte hex `pd`", kd_core::field::WIDE_BYTES);
        assert!(help.contains(&want), "{help}");
    }

    /// D189: the mainnet by default (refused before the launch, in `main`), `--testnet` and
    /// `--devnet` for the others, exclusive; the node RPC follows the network.
    #[test]
    fn network_flags_and_node_rpc_default() {
        let base = ["krado-aggregator", "--payout", "00"];
        let a = Args::parse_from(base);
        assert_eq!(a.network, Network::Mainnet);
        assert_eq!(
            kd_consensus::params::check_launched(a.network.name()).is_err(),
            !kd_consensus::params::MAINNET_FINAL
        );
        assert_eq!(node_rpc(None, Network::Mainnet), "http://127.0.0.1:18481");
        for (flag, net, rpc) in [
            ("--testnet", Network::Testnet, "http://127.0.0.1:28481"),
            ("--devnet", Network::Devnet, "http://127.0.0.1:38481"),
        ] {
            let a = Args::parse_from(base.into_iter().chain([flag]));
            assert_eq!(a.network, net);
            assert_eq!(node_rpc(a.rpc, a.network), rpc);
        }
        assert_eq!(
            node_rpc(Some("http://127.0.0.1:1".into()), Network::Testnet),
            "http://127.0.0.1:1"
        );
        for bad in [
            &["--testnet", "--devnet"][..],
            &["--testnet", "--network", "testnet"],
            &["--devnet", "--network", "mainnet"],
        ] {
            assert!(Args::try_parse_from(base.into_iter().chain(bad.iter().copied())).is_err());
        }
    }

    /// `krado-aggregator --version`: the version and the commit it was built from.
    #[test]
    fn version_names_the_commit() {
        use clap::CommandFactory as _;
        let v = Args::command().render_version();
        let prefix = format!("krado-aggregator {} (", env!("CARGO_PKG_VERSION"));
        assert!(v.starts_with(&prefix) && v.trim_end().ends_with(')'), "{v}");
    }
}
