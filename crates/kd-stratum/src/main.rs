//! `kd-stratum` — solo-mining Stratum bridge for `kradod` (see the library docs and
//! `docs/testnet.md`, "Mining").
//!
//! Startup: `kd-stratum --rx-selftest` (as the only argument) runs just the RandomX JIT
//! self-test and exits. Otherwise parse the options, probe the RandomX JIT by running this
//! executable with `--rx-selftest` in a child process (the interpreter is used if the probe
//! fails), then serve miners until SIGINT / SIGTERM.

// The release programs' allocator (mimalloc on musl, D188; nothing elsewhere).
use kd_alloc as _;

use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use kd_core::field::WIDE_BYTES;
use kd_stratum::vardiff::VardiffConfig;
use kd_stratum::{Config, Stratum};

/// Solo-mining Stratum bridge (Monero/xmrig dialect, algorithm `rx/xkd`) for kradod.
#[derive(Debug, Parser)]
#[command(
    name = "kd-stratum",
    version = env!("KRADO_VERSION"),
    after_help = "Diagnostics: `kd-stratum --rx-selftest` (as the only argument) runs the \
                  RandomX JIT self-test that kd-stratum also runs at startup and exits with \
                  status 0 if it passes."
)]
struct Args {
    /// Payment destination (hex) of every block found; `kd-wallet-cli miner-pd` prints it.
    #[arg(long)]
    miner_pd: String,
    /// Daemon JSON-RPC URL (mainnet 18481, testnet 28481, devnet 38481 by default).
    #[arg(long, default_value = "http://127.0.0.1:18481")]
    daemon_rpc: String,
    /// Stratum listen address. Binding to a non-loopback address lets anyone who can reach it
    /// mine (for you) and spend this machine's CPU on share verification.
    #[arg(long, default_value = "127.0.0.1:18484")]
    bind: SocketAddr,
    /// Maximum miner connections.
    #[arg(long, default_value_t = 256)]
    max_connections: usize,
    /// Maximum miner connections from one IP address.
    #[arg(long, default_value_t = 32)]
    max_connections_per_ip: usize,
    /// Start difficulty of a new connection.
    #[arg(long, default_value_t = 10_000)]
    start_diff: u64,
    /// Lowest vardiff difficulty.
    #[arg(long, default_value_t = 1)]
    min_diff: u64,
    /// Highest vardiff difficulty.
    #[arg(long, default_value_t = u64::MAX)]
    max_diff: u64,
    /// Desired seconds between shares of one connection.
    #[arg(long, default_value_t = 30)]
    share_time: u64,
    /// Vardiff window in seconds.
    #[arg(long, default_value_t = 90)]
    retarget: u64,
    /// Sustained submits per second and connection (bursts of twice that).
    #[arg(long, default_value_t = 10)]
    max_submits_per_sec: u32,
    /// Daemon poll interval in milliseconds (tip changes).
    #[arg(long, default_value_t = 500)]
    poll_ms: u64,
    /// Template refresh interval in seconds (new transactions).
    #[arg(long, default_value_t = 30)]
    refresh: u64,
    /// Threads for share verification (light-mode RandomX).
    #[arg(long)]
    verify_threads: Option<usize>,
    /// Password miners must give in `login` (xmrig `--pass`); recommended with a
    /// non-loopback `--bind`. Without this option it is read from the environment variable
    /// `KD_STRATUM_PASSWORD` (which, unlike arguments, other users cannot see).
    #[arg(long)]
    password: Option<String>,
}

fn parse_pd(s: &str) -> Result<[u8; WIDE_BYTES], String> {
    let bytes = hex::decode(s).map_err(|_| "--miner-pd is not hex".to_owned())?;
    let pd = <[u8; WIDE_BYTES]>::try_from(bytes.as_slice())
        .map_err(|_| format!("--miner-pd must be {WIDE_BYTES} bytes"))?;
    kd_core::crypto::wide_fe(&pd)
        .map_err(|_| "--miner-pd is not a canonical wide digest".to_owned())?;
    Ok(pd)
}

/// Runs the JIT self-test (`kd-stratum --rx-selftest`) in a child process and disables the
/// RandomX JIT unless it succeeds.
fn probe_randomx_jit() {
    if kd_pow::probe_jit_self() == kd_pow::JitPolicy::Off {
        tracing::warn!(
            "RandomX JIT self-test (kd-stratum --rx-selftest) failed: using the interpreter"
        );
        kd_pow::force_jit_off();
    }
}

fn config(a: &Args) -> Result<Config, String> {
    let mut cfg = Config::new(parse_pd(&a.miner_pd)?);
    cfg.bind = a.bind;
    cfg.daemon.clone_from(&a.daemon_rpc);
    cfg.max_connections = a.max_connections;
    cfg.max_connections_per_ip = a.max_connections_per_ip;
    cfg.vardiff = VardiffConfig {
        start: a.start_diff,
        min: a.min_diff,
        max: a.max_diff,
        share_time: Duration::from_secs(a.share_time.max(1)),
        retarget: Duration::from_secs(a.retarget.max(1)),
    };
    cfg.max_submits_per_sec = a.max_submits_per_sec;
    cfg.poll = Duration::from_millis(a.poll_ms.max(50));
    cfg.refresh = Duration::from_secs(a.refresh.max(1));
    if let Some(t) = a.verify_threads {
        cfg.verify_threads = t.max(1);
    }
    cfg.password = a
        .password
        .clone()
        .or_else(|| std::env::var("KD_STRATUM_PASSWORD").ok())
        .filter(|p| !p.is_empty());
    Ok(cfg)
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

fn run(a: &Args) -> Result<(), String> {
    let cfg = config(a)?;
    if !cfg.bind.ip().is_loopback() && cfg.password.is_none() {
        tracing::warn!(
            "stratum bound to the non-loopback address {}: anyone who can reach it can mine \
             to your --miner-pd and use this machine's CPU for share verification (set              --password)",
            cfg.bind
        );
    }
    probe_randomx_jit();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio runtime: {e}"))?;
    rt.block_on(async {
        let s = Stratum::start(cfg)
            .await
            .map_err(|e| format!("stratum: {e}"))?;
        tracing::info!(
            "stratum listening on {} (algo {}), daemon {}",
            s.local_addr(),
            kd_stratum::ALGO,
            a.daemon_rpc
        );
        wait_for_signal().await;
        tracing::info!("shutting down");
        s.shutdown();
        Ok(())
    })
}

fn main() -> ExitCode {
    // `kd-stratum --rx-selftest`: the JIT probe's child process (and a user diagnostic).
    kd_pow::run_selftest_if_requested();
    let args = Args::parse();
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e}");
            eprintln!("kd-stratum: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `kd-stratum --version`: the version and the commit it was built from.
    #[test]
    fn version_names_the_commit() {
        use clap::CommandFactory as _;
        let v = Args::command().render_version();
        let prefix = format!("kd-stratum {} (", env!("CARGO_PKG_VERSION"));
        assert!(v.starts_with(&prefix) && v.trim_end().ends_with(')'), "{v}");
    }
}
