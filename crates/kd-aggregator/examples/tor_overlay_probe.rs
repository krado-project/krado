//! Instrumented real overlay participant for the Tor devnet harness.
//! A coordinator can delegate all task positions while still assembling the chain step.

use std::error::Error;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use clap::{Parser, ValueEnum};
use kd_agg_net::{AnonAddress, EngineConfig, Mode, OverlayConfig, PeerAddr};
use kd_aggregator::{Aggregator, Config, NodeRpc, PayoutSource, parse_payout};
use kd_consensus::params::{Params, target_for_difficulty};
use kd_node::config::Network;
use serde_json::json;

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Role {
    Coordinator,
    Helper,
}

#[derive(Debug, Parser)]
struct Args {
    #[arg(long)]
    rpc: String,
    #[arg(long)]
    genesis_time: i64,
    #[arg(long, default_value_t = 512)]
    initial_difficulty: u64,
    #[arg(long, value_enum)]
    role: Role,
    #[arg(long)]
    listen: SocketAddr,
    #[arg(long)]
    onion: String,
    #[arg(long)]
    peer: String,
    #[arg(long)]
    proxy: SocketAddr,
    #[arg(long)]
    payout: String,
    #[arg(long)]
    work_dir: PathBuf,
    #[arg(long, default_value_t = 1800)]
    seconds: u64,
}

fn onion(s: &str) -> Result<AnonAddress, Box<dyn Error>> {
    let address = AnonAddress::new(s)?;
    if !address.host().ends_with(".onion") || address.port().is_none() {
        return Err("an onion endpoint with an explicit port is required".into());
    }
    Ok(address)
}

async fn run() -> Result<(), Box<dyn Error>> {
    let args = Args::parse();
    if !args.listen.ip().is_loopback() || !args.proxy.ip().is_loopback() {
        return Err("test listeners and the Tor proxy must be loopback".into());
    }
    let rpc = NodeRpc::new(&args.rpc, kd_aggregator::MAX_RESPONSE_BYTES)?;
    let genesis = rpc.blocks(0, 1).await?.first().ok_or("missing genesis")?.id;
    let mut params = Params::devnet();
    params.genesis_time = args.genesis_time;
    params.initial_target =
        target_for_difficulty(args.initial_difficulty).ok_or("invalid initial difficulty")?;
    params.validate()?;
    let peer = PeerAddr::Anon(onion(&args.peer)?);
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)?;
    let coordinator = matches!(args.role, Role::Coordinator);
    let mut config = Config::new(
        &args.rpc,
        params,
        PayoutSource::Fixed(parse_payout(&args.payout)?),
        args.work_dir,
    );
    config.jobs = 1;
    config.inner_cache = 1;
    config.window = 1;
    config.poll = Duration::from_secs(1);
    config.role = kd_aggregator::Role::Overlay(Box::new(OverlayConfig {
        network_id: Network::Devnet.network_id_for(&genesis),
        onion_listen: Some(args.listen),
        onion_circuit_ids: true,
        onion_address: Some(onion(&args.onion)?),
        peers: vec![peer.clone()],
        coordinator: (!coordinator).then_some(peer),
        socks5: Some(args.proxy),
        engine: EngineConfig {
            seed,
            mode: if coordinator {
                Mode::Coordinator
            } else {
                Mode::Follower
            },
            // Local scheduling only: guarantee that a real remote node proof is required.
            max_tasks: if coordinator { 0 } else { 1 },
            closed: true,
            ..EngineConfig::default()
        },
        ..OverlayConfig::default()
    }));
    let mut agg = Aggregator::start(config, None).await?;
    let listen = agg
        .overlay()
        .and_then(|o| o.onion_addr())
        .ok_or("missing onion listener")?;
    println!(
        "{}",
        json!({"kind":"ready", "listen": listen.to_string(), "proof_mode":"real"})
    );
    std::io::stdout().flush()?;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(args.seconds) {
        if let Err(error) = agg.step().await {
            eprintln!("overlay round: {error}");
        }
        if let Some(status) = agg.overlay().ok_or("overlay stopped")?.status().await {
            println!(
                "{}",
                json!({
                    "kind":"status", "elapsed_ms": start.elapsed().as_millis(),
                    "peers":status.peers, "running_jobs":status.running_jobs, "stored":status.stored,
                    "fetches":status.counters.fetches, "fetch_timeouts":status.counters.fetch_timeouts,
                    "penalties":status.counters.penalties, "submitted":status.submitted,
                    "credit_units":status.credits.iter().map(|c| c.units).sum::<u64>(),
                    "epochs_proven":agg.epochs_proven(),
                })
            );
            std::io::stdout().flush()?;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    agg.shutdown().await;
    Ok(())
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    if let Err(error) = run().await {
        eprintln!("tor_overlay_probe: {error}");
        std::process::exit(1);
    }
}
