//! `kd-wallet-rpc` daemon: serves a wallet file over JSON-RPC (syncs at start and on `refresh`).
//!
//! The wallet file password comes from `--password`, else `KD_WALLET_PASSWORD`, else a prompt
//! without echo. Clients authenticate with the bearer token written to `<wallet>.rpc-token`
//! (mode 0600), or with `--rpc-login user:pass` (HTTP Basic; required for a non-loopback
//! `--rpc-bind`).
//!
//! The node is reached over post-quantum TLS (`--node https://host:port#kdn1…`, 06 §6.11), or
//! over plain HTTP on this computer. Its key is pinned by the URL's fingerprint or remembered
//! on first use in `<wallet>.nodes.json` (07 §7.11; first uses are logged); a changed key fails
//! every node call with error −46 until the new fingerprint is given in `--node`.

// The release programs' allocator (mimalloc on musl, D188; nothing elsewhere).
use kd_alloc as _;

use std::net::SocketAddr;
use std::path::PathBuf;

use std::sync::Arc;

use clap::Parser;
use kd_wallet::nodekeys::NodeKeyStore;
use kd_wallet::{RpcNode, Wallet, WalletConfig};
use kd_wallet_rpc::RpcAuth;
use zeroize::Zeroizing;

#[derive(Parser, Debug)]
#[command(
    name = "kd-wallet-rpc",
    version = env!("KRADO_VERSION"),
    about = "krado wallet JSON-RPC server"
)]
struct Args {
    /// Wallet file (create it with `kd-wallet-cli create`). Default: `wallet.db` in the
    /// network's directory of the per-user data directory (`~/.krado/<network>/`, on Windows
    /// `%LOCALAPPDATA%\krado\<network>\`; 07 §7.15, D180).
    #[arg(long, short)]
    wallet: Option<PathBuf>,
    /// Network: `mainnet` (the default, as monero-wallet-rpc's), `testnet` or `devnet`;
    /// `--testnet` and `--devnet` are short for the other two. Refused on the mainnet until it
    /// launches (D189).
    #[arg(
        long,
        default_value = "mainnet",
        default_value_ifs = [("testnet", "true", Some("testnet")), ("devnet", "true", Some("devnet"))]
    )]
    network: String,
    /// Use the testnet (as `monero-wallet-rpc --testnet`): the same as `--network testnet`.
    #[arg(long, conflicts_with_all = ["network", "devnet"])]
    testnet: bool,
    /// Use a devnet: the same as `--network devnet`.
    #[arg(long, conflicts_with = "network")]
    devnet: bool,
    /// Node JSON-RPC URL: `https://host:port#kdn1…` (the fingerprint pins the node's key), or
    /// `http://127.0.0.1:port` for a node on this computer (default: the network's local RPC
    /// port).
    #[arg(long)]
    node: Option<String>,
    /// SOCKS5 proxy for the node connection (`socks5://host:port`, e.g. Tor).
    #[arg(long)]
    proxy: Option<String>,
    /// DEVNET ONLY: genesis time (Unix seconds) of a private devnet; must match the daemon's
    /// `--genesis-time`.
    #[arg(long)]
    genesis_time: Option<i64>,
    /// DEVNET ONLY: genesis Bitcoin block hash (64 hex digits) of a private devnet; must match
    /// the daemon's `--genesis-btc-hash`.
    #[arg(long)]
    genesis_btc_hash: Option<String>,
    /// DEVNET ONLY: initial difficulty (expected hashes per block) of a private devnet; must
    /// match the daemon's `--initial-difficulty`.
    #[arg(long)]
    initial_difficulty: Option<u64>,
    /// Wallet file password (prefer `KD_WALLET_PASSWORD` or the prompt: arguments are visible
    /// to other local users).
    #[arg(long)]
    password: Option<String>,
    /// Do not verify the RandomX proof of work of block headers (saves ~256 MiB).
    #[arg(long)]
    no_verify_pow: bool,
    /// Threads for trial-decapsulating first-contact outputs while scanning (default: the
    /// available parallelism, at most 16; `1`: one thread). The scan result does not depend on it.
    #[arg(long)]
    scan_threads: Option<usize>,
    /// DEVNET ONLY, INSECURE: prove with the mock prover (pairs with the daemon's
    /// `--insecure-mock-proofs`; needs a build with the `mock-prover` feature).
    #[arg(long)]
    insecure_mock_proofs: bool,
    /// Listen address (keep it on localhost: the API can spend). A non-loopback address
    /// requires `--rpc-login`.
    #[arg(long, default_value = "127.0.0.1:18490")]
    rpc_bind: SocketAddr,
    /// HTTP Basic credentials `user:pass` instead of the generated bearer token.
    #[arg(long)]
    rpc_login: Option<String>,
}

fn password(arg: Option<String>) -> std::io::Result<Zeroizing<String>> {
    if let Some(p) = arg {
        return Ok(Zeroizing::new(p));
    }
    if let Ok(p) = std::env::var("KD_WALLET_PASSWORD") {
        return Ok(Zeroizing::new(p));
    }
    Ok(Zeroizing::new(rpassword::prompt_password(
        "Wallet password: ",
    )?))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a = Args::parse();
    // The mainnet before its launch (D189), before anything is opened.
    if let Err(e) = kd_consensus::params::check_launched(&a.network) {
        eprintln!("kd-wallet-rpc: {e}");
        std::process::exit(1);
    }
    let (mut cfg, default_url) =
        WalletConfig::preset(&a.network).ok_or("network must be mainnet, testnet or devnet")?;
    cfg.override_genesis(&a.network, a.genesis_time, a.genesis_btc_hash.as_deref())?;
    cfg.override_initial_difficulty(&a.network, a.initial_difficulty)?;
    if a.no_verify_pow {
        cfg.verify_pow = false;
    }
    if let Some(n) = a.scan_threads {
        cfg.scan_threads = n;
    }
    if a.insecure_mock_proofs {
        if a.network != "devnet" {
            return Err("--insecure-mock-proofs is only allowed with --network devnet".into());
        }
        if !cfg!(feature = "mock-prover") {
            return Err(
                "--insecure-mock-proofs needs a build with the `mock-prover` feature".into(),
            );
        }
        cfg.allow_insecure_prover = true;
        eprintln!("warning: proving with the INSECURE mock prover (devnet only)");
    }
    let auth = match a.rpc_login.as_deref() {
        Some(l) => RpcAuth::login(l)?,
        None => RpcAuth::random_token()?,
    };
    kd_wallet_rpc::check_bind(&a.rpc_bind, &auth)?;
    let url = a.node.unwrap_or(default_url);
    let wallet_file = match a.wallet {
        Some(p) => p,
        None => kd_core::datadir::resolve(None, &a.network)?.join(kd_core::datadir::DEFAULT_WALLET),
    };
    let pw = password(a.password)?;
    let keys_file = PathBuf::from(format!("{}.nodes.json", wallet_file.display()));
    let keys = NodeKeyStore::open(&keys_file, &["node_keys"]);
    let node = RpcNode::connect_with(&url, a.proxy.as_deref(), Arc::clone(&keys), false)?;
    let mut wallet = Wallet::open(&wallet_file, &pw, cfg, Box::new(node))?;
    drop(pw);
    if let Err(e) = wallet.sync() {
        eprintln!("initial sync failed: {e}");
    }
    for n in keys.take_notices() {
        eprintln!("note: {n}");
    }
    if matches!(auth, RpcAuth::Token(_)) {
        let token_path = PathBuf::from(format!("{}.rpc-token", wallet_file.display()));
        auth.write_token_file(&token_path)?;
        eprintln!(
            "bearer token written to {} (send `Authorization: Bearer <token>`)",
            token_path.display()
        );
    }
    let (addr, handle) = kd_wallet_rpc::serve(a.rpc_bind, wallet, auth).await?;
    eprintln!("kd-wallet-rpc listening on http://{addr} (call `refresh` to sync)");
    handle.stopped().await;
    Ok(())
}
