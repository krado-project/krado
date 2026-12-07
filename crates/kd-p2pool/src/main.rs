//! `krado-p2pool` — decentralised pool mining for krado (spec 06 §6.12, 07 §7.12; D164–D171).
//!
//! Runs next to the operator's own `kradod` (loopback JSON-RPC): keeps the share chain, builds
//! templates whose coinbase pays the PPLNS window, serves Stratum to xmrig (`rx/xkd`), and
//! exchanges shares over the Tor-only pool overlay. `krado-p2pool --rx-selftest` (as the only
//! argument) runs the RandomX JIT self-test and exits.

// The release programs' allocator (mimalloc on musl, D188; nothing elsewhere).
use kd_alloc as _;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use kd_p2p::handshake::AnonAddress;
use kd_p2p::message::PeerAddr;
use kd_p2pool::ChainParams;
use kd_p2pool::main_rpc::MainRpc;
use kd_p2pool::net::{NetConfig, peer_addr};
use kd_p2pool::payout::{Payout, Policy};
use kd_p2pool::pool::{Pool, PoolConfig, PoolSource, RandomxPow};
use kd_p2pool::status::{HashrateMeter, Live, StatusApi};
use kd_stratum::vardiff::VardiffConfig;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Network {
    Mainnet,
    Testnet,
    Devnet,
}

impl Network {
    fn name(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
            Self::Devnet => "devnet",
        }
    }

    /// The local RPC of the network's kradod (its default `--rpc-bind`).
    fn default_node_rpc(self) -> &'static str {
        match self {
            Self::Mainnet => "http://127.0.0.1:18481",
            Self::Testnet => "http://127.0.0.1:28481",
            Self::Devnet => "http://127.0.0.1:38481",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum PdPolicy {
    /// A fresh destination per PPLNS window (default, D167).
    Window,
    /// A fresh destination per share.
    Share,
    /// One destination.
    Fixed,
}

/// P2Pool node: share chain, Stratum for miners, Tor-only pool overlay.
#[derive(Debug, Parser)]
#[command(name = "krado-p2pool", version = env!("KRADO_VERSION"))]
struct Args {
    /// The network of the node: `mainnet` (the default, as kradod's), `testnet` or `devnet`;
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
    /// JSON-RPC URL of the own kradod (loopback). Default: the network's local RPC
    /// (`http://127.0.0.1:18481`, testnet `28481`, devnet `38481`).
    #[arg(long)]
    node_rpc: Option<String>,
    /// Share chain (only `main` at launch, D169).
    #[arg(long, default_value = "main")]
    chain: String,
    /// The wallet's mining key (`kdm1…` / `kdmt1…`, 02 §2.7): payout destinations rotate.
    #[arg(long)]
    mining_key: Option<String>,
    /// A fixed payout destination (104 hex digits, a canonical `pd`) instead of a mining key.
    #[arg(long)]
    payout_pd: Option<String>,
    /// Rotation of payout destinations (with --mining-key).
    #[arg(long, value_enum, default_value = "window")]
    pd_policy: PdPolicy,
    /// SOCKS5 proxy of the Tor client (required on mainnet and testnet, D170).
    #[arg(long)]
    proxy: Option<SocketAddr>,
    /// A pool peer: `<name>.onion:<port>` (or `ip:port` on a devnet). Repeatable.
    #[arg(long = "peer", value_parser = parse_peer)]
    peers: Vec<PeerAddr>,
    /// Closed mode: no address exchange, configured peers only.
    #[arg(long)]
    closed: bool,
    /// Clearnet pool listener (devnets only).
    #[arg(long)]
    listen: Option<SocketAddr>,
    /// Listen address of the node's pool onion service (the local Tor daemon forwards to it).
    #[arg(long)]
    onion_bind: Option<SocketAddr>,
    /// The onion service exports Tor circuit ids (`HiddenServiceExportCircuitID haproxy`).
    #[arg(long)]
    onion_circuit_id: bool,
    /// The node's pool onion address `<name>.onion:<port>` (separate from kradod's).
    #[arg(long, value_parser = parse_onion)]
    onion_address: Option<AnonAddress>,
    /// Stratum listen address for miners (repeatable). Default: all interfaces, `[::]:3333`
    /// (IPv6 only, skipped on a host without IPv6) and `0.0.0.0:3333`, as P2Pool; give
    /// `127.0.0.1:3333` for loopback only.
    #[arg(long = "stratum-bind")]
    stratum_bind: Vec<SocketAddr>,
    /// Check the bodies of received live shares with kradod (`validate_block_template`),
    /// fetching missing transactions from the peer; the result is only logged (06 §6.12.3).
    #[arg(long)]
    check_live_shares: bool,
    /// Password miners must give in `login` (or `KD_P2POOL_STRATUM_PASSWORD`).
    #[arg(long)]
    stratum_password: Option<String>,
    /// Start difficulty of a Stratum connection.
    #[arg(long, default_value_t = 10_000)]
    start_diff: u64,
    /// Local status API (JSON-RPC `get_status`; loopback).
    #[arg(long, default_value = "127.0.0.1:3334")]
    status_bind: SocketAddr,
    /// Data directory (share store, payout index).
    #[arg(long)]
    data_dir: PathBuf,
    /// Threads for RandomX light-mode verification.
    #[arg(long, default_value_t = 2)]
    verify_threads: usize,
    /// Shut down cleanly when standard input reaches its end (for a parent process that
    /// holds the other end of a pipe, e.g. krado-lite: the pool stops with it).
    #[arg(long)]
    stop_on_stdin_close: bool,
    /// Serve one additional Stratum session on private inherited pipes. The first stdout
    /// line announces successful startup; standard input ending stops the pool.
    #[arg(long, conflicts_with = "stop_on_stdin_close")]
    stratum_stdio: bool,
}

/// Interval of the peer count and hash-rate samples of the status API.
const LIVE_INTERVAL: Duration = Duration::from_secs(5);
/// Span of the miners' hash rate in the status API.
const HASHRATE_SPAN_MS: u64 = 10 * 60 * 1000;

/// Default Stratum port (as P2Pool's).
const STRATUM_PORT: u16 = 3333;

fn parse_onion(s: &str) -> Result<AnonAddress, String> {
    let a = AnonAddress::new(s).map_err(|e| e.to_string())?;
    if !a.host().ends_with(".onion") || a.port().is_none() {
        return Err("give `<name>.onion:<port>`".into());
    }
    Ok(a)
}

fn parse_peer(s: &str) -> Result<PeerAddr, String> {
    match s.parse::<SocketAddr>() {
        Ok(a) => Ok(peer_addr(a)),
        Err(_) => parse_onion(s).map(PeerAddr::Anon),
    }
}

/// The Stratum listeners `(bind, also_bind, try_bind)` of `--stratum-bind` (07 §7.12, D184):
/// the given addresses, all required; none given: all interfaces as P2Pool
/// (`[::]:3333,0.0.0.0:3333`), the IPv6 one only where the host has IPv6.
fn stratum_binds(given: &[SocketAddr]) -> (SocketAddr, Vec<SocketAddr>, Vec<SocketAddr>) {
    match given.split_first() {
        Some((first, rest)) => (*first, rest.to_vec(), Vec::new()),
        None => (
            SocketAddr::from(([0, 0, 0, 0], STRATUM_PORT)),
            Vec::new(),
            vec![SocketAddr::from(([0u16; 8], STRATUM_PORT))],
        ),
    }
}

fn parse_pd(s: &str) -> Result<kd_p2pool::share::Pd, String> {
    let b = hex::decode(s).map_err(|_| "not hex".to_owned())?;
    let pd = kd_p2pool::share::Pd::try_from(b.as_slice())
        .map_err(|_| format!("not {} bytes", kd_core::field::WIDE_BYTES))?;
    if !kd_core::wire::is_canonical(&pd) {
        return Err("not a canonical wide digest".into());
    }
    Ok(pd)
}

fn payout(a: &Args) -> Result<Payout, String> {
    match (&a.mining_key, &a.payout_pd) {
        (Some(k), None) => {
            let key = kd_p2pool::mining::MiningKeySource::decode(k, a.network == Network::Mainnet)?;
            let policy = match a.pd_policy {
                PdPolicy::Window => Policy::Window,
                PdPolicy::Share => Policy::Share,
                PdPolicy::Fixed => {
                    return Ok(Payout::fixed(key.destination(0)?));
                }
            };
            Payout::rotating(Box::new(key), policy, Some(a.data_dir.join("payout-index")))
        }
        (None, Some(pd)) => Ok(Payout::fixed(
            parse_pd(pd).map_err(|e| format!("--payout-pd: {e}"))?,
        )),
        _ => Err("give exactly one of --mining-key and --payout-pd".into()),
    }
}

fn net_config(a: &Args) -> Result<NetConfig, String> {
    let public = a.network != Network::Devnet;
    // As kradod (owner decision 2026-11-15, 06 §6.8, §6.12.6): a node that publishes its pool
    // onion address bans misbehaving onion clients by their Tor circuit.
    if a.onion_address.is_some() && !a.onion_circuit_id {
        return Err("--onion-address needs --onion-circuit-id (torrc: \
                    HiddenServiceExportCircuitID haproxy) and --onion-bind on loopback"
            .into());
    }
    if public {
        // Tor only (D170).
        if a.proxy.is_none() {
            return Err("mainnet and testnet pool peers are onion services: give --proxy".into());
        }
        if a.listen.is_some() {
            return Err("--listen (clearnet) is for devnets only; use --onion-bind".into());
        }
        if a.peers.iter().any(|p| !matches!(p, PeerAddr::Anon(_))) {
            return Err("mainnet and testnet pool peers must be onion addresses".into());
        }
    }
    Ok(NetConfig {
        listen: a.listen,
        onion_listen: a.onion_bind,
        onion_circuit_ids: a.onion_circuit_id,
        onion_address: a.onion_address.clone(),
        peers: a.peers.clone(),
        // The release seeds (06 §6.12.6, D184); none in closed mode.
        seeds: if a.closed {
            Vec::new()
        } else {
            kd_p2pool::seeds::select(
                kd_p2pool::seeds::list(a.network.name()),
                !public,
                a.proxy.is_some(),
            )
        },
        socks5: a.proxy,
        allow_clearnet: !public,
        closed: a.closed,
        check_live_shares: a.check_live_shares,
        ..NetConfig::default()
    })
}

async fn serve_status(
    status: Arc<StatusApi>,
    bind: SocketAddr,
) -> Result<(SocketAddr, jsonrpsee::server::ServerHandle), String> {
    let server = jsonrpsee::server::Server::builder()
        .build(bind)
        .await
        .map_err(|e| format!("status api {bind}: {e}"))?;
    let mut m = jsonrpsee::RpcModule::new(status);
    m.register_method("get_status", |_, s, _| s.json())
        .map_err(|e| e.to_string())?;
    let address = server.local_addr().map_err(|e| e.to_string())?;
    Ok((address, server.start(m)))
}

/// Resolves when standard input reaches its end (or cannot be read); never without `on`.
fn stdin_closed(on: bool) -> tokio::sync::oneshot::Receiver<()> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    if on {
        let spawned = std::thread::Builder::new()
            .name("stdin-watch".into())
            .spawn(move || {
                use std::io::Read;
                let mut buf = [0u8; 256];
                let mut stdin = std::io::stdin();
                while matches!(stdin.read(&mut buf), Ok(n) if n > 0) {}
                let _ = tx.send(());
            });
        if let Err(e) = spawned {
            tracing::warn!("cannot watch standard input: {e}");
        }
    } else {
        // Never resolves: the sender lives as long as the process.
        std::mem::forget(tx);
    }
    rx
}

/// The managed child reports readiness only after Stratum and the status listener are bound.
/// Keep the marker in sync with the private-pipe reader in krado-lite.
async fn owned_stratum(stratum: &kd_stratum::Stratum, enabled: bool) -> Result<(), String> {
    use tokio::io::AsyncWriteExt as _;

    if !enabled {
        return std::future::pending().await;
    }
    let mut output = tokio::io::stdout();
    let show = |error| format!("private Stratum stream: {error}");
    output
        .write_all(b"krado-stratum-stdio-v1\n")
        .await
        .map_err(show)?;
    output.flush().await.map_err(show)?;
    stratum
        .serve_owned_stream(tokio::io::stdin(), output)
        .await
        .map_err(show)
}

async fn wait_for_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn run(a: Args) -> Result<(), String> {
    if !a.status_bind.ip().is_loopback() {
        return Err("--status-bind must be a loopback address".into());
    }
    let params = match (a.chain.as_str(), a.network) {
        ("main", Network::Devnet) => ChainParams::devnet(),
        ("main", _) => ChainParams::main(),
        (other, _) => return Err(format!("unknown share chain `{other}` (only `main`, D169)")),
    };
    let net = net_config(&a)?;
    let payout = payout(&a)?;
    let node_rpc = a
        .node_rpc
        .as_deref()
        .unwrap_or_else(|| a.network.default_node_rpc());
    let rpc = MainRpc::new(node_rpc, Duration::from_secs(60))?;
    let genesis = rpc.genesis_id().await?;
    let network_id = kd_p2p::network_id(a.network.name(), &genesis);
    let mut cfg = PoolConfig::new(params, network_id);
    cfg.data_dir = Some(a.data_dir.clone());
    let verifier = kd_stratum::verify::ShareVerifier::new(a.verify_threads.clamp(1, 64));
    let pow = Arc::new(RandomxPow(verifier.clone()));
    let pool = Pool::new(cfg, rpc, pow, payout)?;
    tracing::info!(
        consensus_id = hex::encode(pool.consensus_id()),
        network = a.network.name(),
        "share chain `{}`",
        a.chain
    );
    let runner = tokio::spawn(Arc::clone(&pool).run());
    let net_handle = kd_p2pool::net::spawn(Arc::clone(&pool), net)
        .await
        .map_err(|e| format!("pool overlay: {e}"))?;
    if let Some(address) = net_handle.local_addr() {
        tracing::info!("pool listening for direct peers on {address}");
    }
    if let Some(address) = net_handle.onion_addr() {
        tracing::info!("pool listening for the onion service on {address}");
    }
    let mut scfg = kd_stratum::Config::new([0; kd_core::field::WIDE_BYTES]);
    (scfg.bind, scfg.also_bind, scfg.try_bind) = stratum_binds(&a.stratum_bind);
    scfg.vardiff = VardiffConfig {
        start: a.start_diff,
        ..VardiffConfig::default()
    };
    scfg.verify_threads = a.verify_threads.max(1);
    scfg.password = a
        .stratum_password
        .clone()
        .or_else(|| std::env::var("KD_P2POOL_STRATUM_PASSWORD").ok())
        .filter(|p| !p.is_empty());
    let stratum = kd_stratum::Stratum::start_with_source(
        scfg,
        Arc::new(PoolSource(Arc::clone(&pool))),
        verifier,
    )
    .await
    .map_err(|e| format!("stratum: {e}"))?;
    let api = Arc::new(StatusApi::new(Arc::clone(&pool), a.network.name()));
    let (status_address, status) = serve_status(Arc::clone(&api), a.status_bind).await?;
    let listening: Vec<String> = stratum
        .local_addrs()
        .iter()
        .map(ToString::to_string)
        .collect();
    tracing::info!(
        stratum = listening.join(","),
        status = %status_address,
        "krado-p2pool running"
    );
    let stats = stratum.stats_handle();
    let mut meter = HashrateMeter::new(HASHRATE_SPAN_MS);
    let started = tokio::time::Instant::now();
    let mut tick = tokio::time::interval(LIVE_INTERVAL);
    let signal = wait_for_signal();
    tokio::pin!(signal);
    let mut stdin = stdin_closed(a.stop_on_stdin_close);
    let result = {
        let managed = owned_stratum(&stratum, a.stratum_stdio);
        tokio::pin!(managed);
        loop {
            tokio::select! {
                () = &mut signal => break Ok(()),
                _ = &mut stdin => {
                    tracing::info!("standard input closed");
                    break Ok(());
                }
                r = &mut managed => {
                    tracing::info!("private Stratum stream closed");
                    break r;
                }
                _ = tick.tick() => {
                    use kd_stratum::StratumStats as S;
                    let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    meter.push(ms, S::get(&stats.accepted_difficulty));
                    api.set_live(Live {
                        peers: net_handle.peer_count().await,
                        connections: S::get(&stats.connections),
                        accepted: S::get(&stats.accepted),
                        rejected: S::get(&stats.rejected),
                        hashrate: meter.rate(),
                    });
                }
            }
        }
    };
    tracing::info!("shutting down");
    stratum.shutdown();
    let _ = status.stop();
    net_handle.shutdown().await;
    runner.abort();
    result
}

fn main() -> ExitCode {
    kd_pow::run_selftest_if_requested();
    let args = Args::parse();
    // The mainnet before its launch (D189), before anything is started.
    if let Err(e) = kd_consensus::params::check_launched(args.network.name()) {
        eprintln!("krado-p2pool: {e}");
        return ExitCode::FAILURE;
    }
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_writer(std::io::stderr)
        .try_init();
    if kd_pow::probe_jit_self() == kd_pow::JitPolicy::Off {
        tracing::warn!("RandomX JIT self-test failed: using the interpreter");
        kd_pow::force_jit_off();
    }
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("krado-p2pool: tokio runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let managed = args.stratum_stdio;
    let result = rt.block_on(run(args));
    if managed {
        // A pending blocking stdin read cannot be cancelled by Tokio. The pool has already
        // stopped its services; do not wait for the still-open supervising pipe on exit.
        rt.shutdown_background();
    }
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e}");
            eprintln!("krado-p2pool: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The help of `--payout-pd` names the hex length `parse_pd` requires.
    #[test]
    fn payout_pd_help_names_the_pd_length() {
        use clap::CommandFactory as _;
        let cmd = Args::command();
        let arg = cmd
            .get_arguments()
            .find(|a| a.get_id() == "payout_pd")
            .expect("--payout-pd");
        let help = arg.get_help().expect("help").to_string();
        let want = format!("{} hex digits", 2 * kd_core::field::WIDE_BYTES);
        assert!(help.contains(&want), "{help}");
        assert!(parse_pd(&"00".repeat(kd_core::field::WIDE_BYTES)).is_ok());
    }

    /// D184: Stratum on all interfaces by default (as P2Pool), loopback on request.
    #[test]
    fn stratum_listens_on_all_interfaces_by_default() {
        let a = Args::parse_from(["krado-p2pool", "--data-dir", "x", "--payout-pd", "00"]);
        assert!(a.stratum_bind.is_empty());
        let (bind, also, try_bind) = stratum_binds(&a.stratum_bind);
        assert_eq!(bind, "0.0.0.0:3333".parse::<SocketAddr>().expect("addr"));
        assert!(also.is_empty());
        assert_eq!(try_bind, ["[::]:3333".parse::<SocketAddr>().expect("addr")]);
        let a = Args::parse_from([
            "krado-p2pool",
            "--data-dir",
            "x",
            "--stratum-bind",
            "127.0.0.1:3333",
            "--stratum-bind",
            "[::1]:3333",
        ]);
        let (bind, also, try_bind) = stratum_binds(&a.stratum_bind);
        assert_eq!(bind, "127.0.0.1:3333".parse::<SocketAddr>().expect("addr"));
        assert_eq!(also, ["[::1]:3333".parse::<SocketAddr>().expect("addr")]);
        assert!(try_bind.is_empty(), "given addresses are all required");
        assert!(!a.check_live_shares, "off by default, as P2Pool");
    }

    /// Owner decision 2026-11-15 (as kradod): an own pool onion address needs Tor's circuit
    /// ids on the onion listener.
    #[test]
    fn onion_address_requires_circuit_ids() {
        let onion = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion:37889";
        let base = [
            "krado-p2pool",
            "--network",
            "testnet",
            "--data-dir",
            "x",
            "--payout-pd",
            "00",
            "--proxy",
            "127.0.0.1:9050",
            "--onion-bind",
            "127.0.0.1:37890",
            "--onion-address",
            onion,
        ];
        let a = Args::parse_from(base);
        let e = net_config(&a).expect_err("refused without circuit ids");
        assert!(e.contains("--onion-circuit-id"), "{e}");
        let a = Args::parse_from(base.into_iter().chain(["--onion-circuit-id"]));
        let c = net_config(&a).expect("accepted with circuit ids");
        assert!(c.onion_circuit_ids && c.onion_address.is_some());
        // Without an own address, an onion listener without circuit ids stays allowed.
        let a = Args::parse_from(base[..base.len() - 2].iter().copied());
        assert!(net_config(&a).is_ok());
    }

    /// D189: the mainnet by default (refused before the launch, in `main`), `--testnet` and
    /// `--devnet` for the others, exclusive; the node RPC follows the network.
    #[test]
    fn network_flags_and_node_rpc_default() {
        let base = ["krado-p2pool", "--data-dir", "x"];
        let a = Args::parse_from(base);
        assert_eq!(a.network, Network::Mainnet);
        assert_eq!(
            kd_consensus::params::check_launched(a.network.name()).is_err(),
            !kd_consensus::params::MAINNET_FINAL
        );
        for (flag, net, port) in [
            ("--testnet", Network::Testnet, "28481"),
            ("--devnet", Network::Devnet, "38481"),
        ] {
            let a = Args::parse_from(base.into_iter().chain([flag]));
            assert_eq!(a.network, net);
            assert!(a.network.default_node_rpc().ends_with(port));
        }
        for bad in [
            &["--testnet", "--devnet"][..],
            &["--testnet", "--network", "testnet"],
            &["--devnet", "--network", "mainnet"],
        ] {
            assert!(Args::try_parse_from(base.into_iter().chain(bad.iter().copied())).is_err());
        }
    }

    /// `krado-p2pool --version`: the version and the commit it was built from.
    #[test]
    fn version_names_the_commit() {
        use clap::CommandFactory as _;
        let v = Args::command().render_version();
        let prefix = format!("krado-p2pool {} (", env!("CARGO_PKG_VERSION"));
        assert!(v.starts_with(&prefix) && v.trim_end().ends_with(')'), "{v}");
    }
}
