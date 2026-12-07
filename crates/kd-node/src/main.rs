//! `kradod` — the krado full node.
//!
//! Startup: `kradod --rx-selftest` (as the only argument) runs just the RandomX JIT
//! self-test and exits. Otherwise parse the configuration, probe the RandomX JIT by running
//! this executable with `--rx-selftest` in a child process (a broken JIT may crash it) and
//! disable the JIT if the probe fails, open
//! `<datadir>/<network>/node.db` (the data directory defaults to `~/.krado`, on Windows
//! `%LOCALAPPDATA%\krado`, 07 §7.15, D180; the network's directory is kept `0700`, the
//! database `0600`), construct the node with Poseidon consensus hashing, the proof verifier and
//! light-mode RandomX verification, then start JSON-RPC, networking and (with `--mine`) the
//! built-in miner. SIGINT / SIGTERM shut everything down in order, within
//! [`SHUTDOWN_TIMEOUT`]; a second signal stops the process at once (the database is crash-safe,
//! every commit is durable).
//!
//! RPC TLS (06 §6.11, D158–D160): a public `--rpc-bind` serves TLS with the clearnet key
//! `<datadir>/<network>/rpc-key-clearnet.p8`, `--rpc-onion-bind` with the onion key
//! `rpc-key-onion.p8`; each is created at the first start that needs it. The start log names
//! the fingerprints and the URL of the advertised endpoint. `--print-rpc-fingerprint` and
//! `--rotate-rpc-key` act on the keys and exit.

// The release programs' allocator (mimalloc on musl, D188; nothing elsewhere).
use kd_alloc as _;

use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::Parser;
use kd_consensus::crypto::PoseidonCrypto;
use kd_core::field::WIDE_BYTES;
use kd_node::backend;
use kd_node::config::{ArchiveAnchor, Config};
use kd_node::miner::{self, MinerConfig};
use kd_node::net::{NetConfig, NetService};
use kd_node::node::NodeCore;
use kd_node::pow::{MiningMode, RandomxVerifier};
use kd_storage::Store;
use kd_tls::server::NodeKey;

/// How long a clean shutdown may take before the process exits anyway (a RandomX dataset
/// build the miner waits for takes tens of seconds).
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(60);

fn main() -> ExitCode {
    // `kradod --rx-selftest`: the JIT probe's child process (and a user diagnostic).
    kd_pow::run_selftest_if_requested();
    let cfg = Config::parse();
    init_logging();
    match run(cfg) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e}");
            eprintln!("kradod: {e}");
            ExitCode::FAILURE
        }
    }
}

fn init_logging() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_writer(std::io::stderr)
        .try_init();
}

/// Runs the JIT self-test (`kradod --rx-selftest`) in a child process and disables the
/// RandomX JIT unless it succeeds.
fn probe_randomx_jit() {
    if kd_pow::probe_jit_self() == kd_pow::JitPolicy::Off {
        tracing::warn!(
            "RandomX JIT self-test (kradod --rx-selftest) failed: using the interpreter"
        );
        kd_pow::force_jit_off();
    } else {
        tracing::info!("RandomX JIT self-test passed");
    }
}

/// `--miner-pd`: 88 hex characters (a canonical wide digest) or a full address, whose `pd` is
/// used.
fn parse_pd(s: &str) -> Result<[u8; WIDE_BYTES], String> {
    let s = s.trim();
    for net in kd_crypto::address::Network::ALL {
        if let Ok(a) = kd_crypto::address::FullAddress::decode(net, s, kd_crypto::poseidon::P) {
            return Ok(a.pd);
        }
    }
    let bytes =
        hex::decode(s).map_err(|_| "--miner-pd is neither hex nor a full address".to_owned())?;
    let pd = <[u8; WIDE_BYTES]>::try_from(bytes.as_slice())
        .map_err(|_| format!("--miner-pd must be {WIDE_BYTES} bytes"))?;
    kd_core::crypto::wide_fe(&pd)
        .map_err(|_| "--miner-pd is not a canonical wide digest".to_owned())?;
    Ok(pd)
}

/// File name of the RPC key of a listener kind (06 §6.11, D159).
fn key_file(kind: &str) -> String {
    format!("rpc-key-{kind}.p8")
}

/// The RPC keys of the configured TLS listeners (06 §6.11): the clearnet key for a public
/// `--rpc-bind`, the onion key for `--rpc-onion-bind`; missing keys are created.
struct RpcKeys {
    clearnet: Option<NodeKey>,
    onion: Option<NodeKey>,
}

impl RpcKeys {
    fn load(cfg: &Config, dir: &std::path::Path) -> Result<Self, String> {
        let load = |kind: &str| -> Result<NodeKey, String> {
            let path = dir.join(key_file(kind));
            let (key, created) = NodeKey::load_or_create(&path).map_err(|e| e.to_string())?;
            if created {
                tracing::info!("created the {kind} RPC key {}", path.display());
            } else if let Some(w) = kd_tls::server::key_file_warning(&path) {
                tracing::warn!("{w}");
                eprintln!("kradod: WARNING: {w}");
            }
            Ok(key)
        };
        let clearnet = if cfg.needs_clearnet_key()? {
            Some(load("clearnet")?)
        } else {
            None
        };
        let onion = match cfg.rpc_onion_bind {
            Some(_) => Some(load("onion")?),
            None => None,
        };
        // 06 §6.11: the two keys MUST differ (one key would link the onion service to the IP
        // address), e.g. not one file copied over the other.
        if let (Some(c), Some(o)) = (&clearnet, &onion)
            && c.fingerprint() == o.fingerprint()
        {
            return Err(format!(
                "{} and {} hold the same key; they must differ (06 §6.11): rotate one with \
                 --rotate-rpc-key",
                key_file("clearnet"),
                key_file("onion")
            ));
        }
        Ok(Self { clearnet, onion })
    }

    /// The key that serves the advertised endpoint `a` (D162): onion endpoints are served by
    /// the onion listener, IP endpoints by the public bind.
    fn for_endpoint(&self, a: &kd_p2p::message::PeerAddr) -> Option<&NodeKey> {
        match a {
            kd_p2p::message::PeerAddr::Anon(_) => self.onion.as_ref(),
            _ => self.clearnet.as_ref(),
        }
    }

    /// One line per key: listener, fingerprint, curl's form; the URL of the advertised endpoint.
    fn describe(&self, cfg: &Config) -> Vec<String> {
        use base64::Engine as _;
        let mut out = Vec::new();
        let trusted = cfg
            .check_rpc_bind()
            .unwrap_or(false)
            .then(|| cfg.rpc_addr());
        for (kind, key, listen) in [
            ("clearnet", &self.clearnet, trusted),
            ("clearnet", &self.clearnet, cfg.rpc_restricted_bind),
            ("onion", &self.onion, cfg.rpc_onion_bind),
        ] {
            if let (Some(k), Some(l)) = (key, listen) {
                let fp = k.fingerprint();
                let curl = base64::engine::general_purpose::STANDARD.encode(fp.as_bytes());
                out.push(format!(
                    "rpc TLS key ({kind}, {l}): {fp} (curl --pinnedpubkey sha256//{curl})"
                ));
            }
        }
        if let Some(a) = &cfg.public_rpc
            && let Some(k) = self.for_endpoint(a)
        {
            out.push(format!(
                "public RPC URL to publish: https://{}#{}",
                kd_node::net::endpoint_string(a),
                k.fingerprint()
            ));
        }
        out
    }
}

/// `--print-rpc-fingerprint` and `--rotate-rpc-key`: act on the RPC keys in `dir` and return
/// true (the node then exits), or false when neither was given.
fn key_commands(cfg: &Config, dir: &std::path::Path) -> Result<bool, String> {
    if let Some(kind) = &cfg.rotate_rpc_key {
        let path = dir.join(key_file(kind));
        let key = NodeKey::rotate(&path).map_err(|e| e.to_string())?;
        println!(
            "new {kind} RPC key {}: {}",
            path.display(),
            key.fingerprint()
        );
        println!(
            "wallets that remember the old key refuse this one until they are given its \
             fingerprint: publish the new URL"
        );
        return Ok(true);
    }
    if cfg.print_rpc_fingerprint {
        let keys = RpcKeys::load(cfg, dir)?;
        let lines = keys.describe(cfg);
        if lines.is_empty() {
            println!(
                "no TLS listener is configured (--rpc-restricted-bind, --rpc-onion-bind, or \
                 --rpc-bind beyond loopback with --confirm-external-bind)"
            );
        }
        for l in lines {
            println!("{l}");
        }
        return Ok(true);
    }
    Ok(false)
}

/// Creates the network's data directory `dir` readable by its owner only (`0700` on Unix:
/// it holds the node's own transactions and keys, audit L8), and tightens an existing one.
fn prepare_dir(dir: &std::path::Path) -> Result<(), String> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        b.mode(0o700);
    }
    b.create(dir)
        .map_err(|e| format!("creating {}: {e}", dir.display()))?;
    #[cfg(unix)]
    owner_only(dir, 0o700)?;
    Ok(())
}

/// Sets the permissions of `path` to `mode` if it grants anything to the group or others.
#[cfg(unix)]
fn owner_only(path: &std::path::Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;
    let Ok(meta) = std::fs::metadata(path) else {
        return Ok(());
    };
    let old = meta.permissions().mode() & 0o777;
    if old & 0o077 != 0 {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| format!("setting the permissions of {}: {e}", path.display()))?;
        tracing::warn!(
            "{} was readable by other users ({old:o}): permissions set to {mode:o}",
            path.display()
        );
    }
    Ok(())
}

/// The data directory default before D180 (relative to the working directory).
const OLD_DEFAULT_DATADIR: &str = "krado-data";

fn archive_sha256(file: &mut dyn std::io::Read) -> std::io::Result<String> {
    use std::io::{BufRead, BufReader};
    let mut digest = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    let mut input = BufReader::with_capacity(256 * 1024, file);
    loop {
        let chunk = input.fill_buf()?;
        if chunk.is_empty() {
            break;
        }
        digest.update(chunk);
        let n = chunk.len();
        input.consume(n);
    }
    Ok(hex::encode(digest.finish().as_ref()))
}

/// Reopen only an explicitly selected, stopped staging database. This checks the stored
/// candidate, not an independent full replay of a database obtained from somebody else.
fn inspect_archive(
    cfg: &Config,
    dir: &std::path::Path,
    anchor: ArchiveAnchor,
) -> Result<(), String> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;

    use kd_core::ids;
    use kd_node::checkpoints::Checkpoints;

    cfg.check_genesis()?;
    cfg.check_network()?;
    let file = dir.join("node.db");
    let meta = std::fs::symlink_metadata(&file)
        .map_err(|error| format!("inspect existing {}: {error}", file.display()))?;
    if !meta.is_file() || meta.len() == 0 {
        return Err("archive inspection needs an existing nonempty regular node.db".into());
    }
    let verifier = backend::daemon_verifier(cfg.network, false).map_err(|e| e.to_string())?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&file)
        .map_err(|e| format!("opening stopped archive: {e}"))?;
    let (finished, digest) = mpsc::channel();
    let checked = Arc::new(AtomicBool::new(false));
    let finalize = Arc::clone(&checked);
    let store = Store::open_existing_for_inspection(file, move |file, flushed| {
        if finalize.load(Ordering::Acquire) {
            let _ = finished.send(flushed.and_then(|()| archive_sha256(file)));
        }
    })
    .map_err(|e| format!("reopening archive: {e}"))?;
    let node = NodeCore::open(
        cfg.params(),
        PoseidonCrypto,
        verifier,
        RandomxVerifier::new(),
        store,
        cfg.genesis_bitcoin_hash(),
    )
    .map_err(|e| format!("reopening archive: {e}"))?;
    let local = |error: kd_node::node::NodeError| format!("checking the stored archive: {error}");
    if node.base().is_some() || !node.serves_history() {
        return Err("stored candidate is not a checked archive without a snapshot base".into());
    }
    if node.main_id_at(anchor.height).map_err(local)? != Some(anchor.id)
        || !node.is_verified(&anchor.id)
    {
        return Err("stored archive does not contain the expected canonical anchor".into());
    }
    let (header, body) = node
        .block_data(&anchor.id)
        .map_err(local)?
        .ok_or("stored archive anchor body is not available")?;
    let witnesses = match node.block_witnesses(&anchor.id).map_err(local)? {
        Some(witnesses) => witnesses,
        None if body.txs.is_empty() => Vec::new(),
        None => return Err("stored archive anchor witnesses are not available".into()),
    };
    if header.height != anchor.height
        || ids::block_id(&header) != anchor.id
        || ids::tx_root(&body) != header.tx_root
        || ids::epoch_root(&body) != header.epoch_root
        || ids::witness_root(&body, &witnesses) != header.witness_root
    {
        return Err("stored anchor data do not match the checked header".into());
    }
    let tip = node.state().tip();
    let work = node
        .cumulative_work(&tip.id)
        .ok_or("stored archive tip work is unavailable")?;
    let checkpoints = Checkpoints::for_network(cfg.network)?;
    for (height, id) in checkpoints
        .iter()
        .take_while(|(height, _)| *height <= tip.height)
    {
        if node.main_id_at(height).map_err(local)? != Some(id) {
            return Err(format!(
                "stored archive contradicts checkpoint at height {height}"
            ));
        }
    }
    if work < checkpoints.min_work() {
        return Err("stored archive chain work is below the release minimum".into());
    }
    let (height, tip_id) = (tip.height, tip.id);
    checked.store(true, Ordering::Release);
    drop(node);
    let sha256 = digest
        .try_recv()
        .map_err(|e| format!("archive close did not produce a digest: {e}"))?
        .map_err(|e| format!("hashing the locked archive: {e}"))?;
    let receipt = serde_json::json!({
        "height": height,
        "tip": hex::encode(tip_id),
        "cumulative_work": work.to_string(),
        "anchor": {"height": anchor.height, "id": hex::encode(anchor.id)},
        "sha256": sha256,
    });
    println!("{receipt}");
    Ok(())
}

fn run(cfg: Config) -> Result<(), String> {
    let dir = cfg.network_dir()?;
    if let Some(anchor) = cfg.inspect_archive_anchor {
        return inspect_archive(&cfg, &dir, anchor);
    }
    if cfg.print_rpc_fingerprint || cfg.rotate_rpc_key.is_some() {
        prepare_dir(&dir)?;
        // Rotating replaces the key a running node serves: refused while a node holds this
        // data directory's database (redb locks it exclusively, audit L11).
        let _lock = match cfg.rotate_rpc_key {
            Some(_) => {
                let db = dir.join("node.db");
                Some(Store::open(&db).map_err(|e| {
                    format!(
                        "opening {}: {e} (stop the node that uses this data directory before \
                         rotating its key)",
                        db.display()
                    )
                })?)
            }
            None => None,
        };
        key_commands(&cfg, &dir)?;
        return Ok(());
    }
    // Refuse to start before touching any state when there is no usable verifier.
    let verifier = backend::daemon_verifier(cfg.network, cfg.insecure_mock_proofs)
        .map_err(|e| e.to_string())?;
    if cfg.insecure_mock_proofs {
        tracing::warn!("INSECURE: mock proofs are accepted (devnet only; anyone can forge)");
    }
    // The mainnet before its launch (D189): refused before the other option checks (after the
    // devnet-only genesis options), so that a plain `kradod` says what to run instead. The key
    // commands above stay available (the RPC key fingerprints of the release's public nodes
    // are published before the launch).
    cfg.check_genesis()?;
    cfg.check_network()?;
    let miner_pd = match (&cfg.mine, &cfg.miner_pd) {
        (true, Some(pd)) => Some(parse_pd(pd)?),
        (true, None) => return Err("--mine requires --miner-pd".into()),
        (false, _) => None,
    };
    cfg.check_anonymity()?;
    if let Some(w) = cfg.onion_bind_warning() {
        tracing::warn!("{w}");
    }
    cfg.check_public_rpc()?;
    if cfg.check_rpc_bind()? {
        tracing::warn!(
            "SECURITY: the TRUSTED RPC is bound to the non-loopback address {} \
             (--confirm-external-bind); it has NO authentication and serves EVERY method to \
             anyone who can reach it: block submission, mining templates, peer statistics \
             (peer addresses and stem relays). Keep it behind a firewall; light wallets belong \
             on --rpc-restricted-bind.",
            cfg.rpc_addr()
        );
        eprintln!(
            "kradod: WARNING: the unauthenticated trusted RPC is exposed on {}",
            cfg.rpc_addr()
        );
    }
    probe_randomx_jit();

    // No silent move of an existing data directory (D180): say where the data is.
    let old = std::path::Path::new(OLD_DEFAULT_DATADIR).join(cfg.network.name());
    if cfg.datadir.is_none() && old.join("node.db").exists() {
        tracing::warn!(
            "{} holds the data of an older kradod (the default data directory was \
             ./{OLD_DEFAULT_DATADIR}); it is not used: move {} to {} or start with --datadir \
             {OLD_DEFAULT_DATADIR}",
            old.display(),
            old.display(),
            dir.display()
        );
    }
    prepare_dir(&dir)?;
    tracing::info!("data directory {}", dir.display());
    eprintln!("kradod: data directory {}", dir.display());
    // The database first: it locks the data directory against a second node.
    let db = dir.join("node.db");
    let store = Store::open(&db).map_err(|e| format!("opening {}: {e}", db.display()))?;
    #[cfg(unix)]
    owner_only(&db, 0o600)?;
    if let Some(v) = store.upgraded_from() {
        tracing::info!(
            "upgraded the database {} from schema version {v} to {}",
            db.display(),
            kd_storage::SCHEMA_VERSION
        );
    }
    // The RPC keys before the node: a malformed key file stops the node here.
    let keys = RpcKeys::load(&cfg, &dir)?;
    for l in keys.describe(&cfg) {
        tracing::info!("{l}");
        eprintln!("kradod: {l}");
    }
    let params = cfg.params();
    let genesis_time = params.genesis_time;
    let btc_hash = cfg.genesis_bitcoin_hash();
    let node = NodeCore::open(
        params,
        PoseidonCrypto,
        verifier,
        RandomxVerifier::new(),
        store,
        btc_hash,
    )
    .map_err(|e| format!("opening the node: {e}"))?;
    let mut node = node;
    // The genesis id identifies the chain: every binary of a network must print the same one
    // (docs/testnet-launch.md).
    let genesis = node
        .main_id_at(0)
        .ok()
        .flatten()
        .map(hex::encode)
        .unwrap_or_default();
    // The P2P network id covers this genesis (06 §6.7, D134).
    if genesis != hex::encode(cfg.genesis_id()) {
        return Err(format!(
            "the node's genesis {genesis} is not the configured genesis {}",
            hex::encode(cfg.genesis_id())
        ));
    }
    tracing::info!(
        network = cfg.network.name(),
        genesis_time,
        genesis_btc_hash = hex::encode(btc_hash),
        network_id = hex::encode(cfg.network_id()),
        "genesis {genesis}"
    );
    eprintln!("kradod: {} genesis {genesis}", cfg.network.name());
    // Witnesses and epoch proofs of claimed epochs are deleted once the claim is PRUNE_DEPTH
    // deep (05 §5.10), unless this is an archival node.
    node.set_pruning(!cfg.archive);
    node.set_state_only(cfg.state_only);
    // Pool capacities follow the long-term median up to this ceiling (D366).
    if let Some(w) = cfg.mempool_max_weight {
        node.set_pool_ceiling(w);
    }
    // The checkpoints and minimum chain work of this release (D179).
    node.set_checkpoints(kd_node::checkpoints::Checkpoints::for_network(cfg.network)?)
        .map_err(|e| format!("checking the stored chain against the checkpoints: {e}"))?;
    tracing::info!(
        network = cfg.network.name(),
        height = node.state().tip().height,
        "node opened"
    );
    let node = Arc::new(Mutex::new(node));

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio runtime: {e}"))?;
    rt.block_on(serve(cfg, node, miner_pd, keys))
}

/// Submit the own transactions kept from before the restart again (they were in the
/// in-memory pools); drop those that are rejected now (spent, anchor too old). Txids are
/// logged at debug level only: a log names no transaction this node originated (audit L8).
async fn resubmit_own_txs(
    node: &kd_node::rpc::Shared<PoseidonCrypto, backend::DaemonVerifier, RandomxVerifier>,
    handle: &kd_node::net::NetHandle,
) {
    let kept = kd_node::fatal::lock(node).kept_own_txs();
    let kept = match kept {
        Ok(k) => k,
        Err(e) => {
            tracing::warn!("reading kept own transactions: {e}");
            return;
        }
    };
    let (mut sent, mut dropped, mut failed) = (0usize, 0usize, 0usize);
    for (tx, w) in kept {
        let txid = kd_core::ids::txid(&tx);
        match handle.submit_own_tx(node, tx, w).await {
            Ok(_) => {
                sent += 1;
                tracing::debug!("own transaction {} submitted again", hex::encode(txid));
            }
            Err(e @ kd_node::node::NodeError::TxRejected(_)) => {
                dropped += 1;
                tracing::debug!("own transaction {} dropped: {e}", hex::encode(txid));
                if let Err(e) = kd_node::fatal::lock(node).forget_own_tx(&txid) {
                    tracing::warn!("forgetting an own transaction: {e}");
                }
            }
            Err(e) => {
                failed += 1;
                tracing::debug!("own transaction {} not submitted: {e}", hex::encode(txid));
            }
        }
    }
    if sent + dropped + failed > 0 {
        tracing::info!(
            "kept own transactions: {sent} submitted again, {dropped} dropped (rejected now), \
             {failed} not submitted"
        );
    }
}

async fn serve(
    cfg: Config,
    node: kd_node::rpc::Shared<PoseidonCrypto, backend::DaemonVerifier, RandomxVerifier>,
    miner_pd: Option<[u8; WIDE_BYTES]>,
    keys: RpcKeys,
) -> Result<(), String> {
    let mut net_cfg = NetConfig::from_config(&cfg);
    if let Some(a) = &cfg.public_rpc {
        // The endpoint travels with the fingerprint of the key that serves it (D162).
        let key = keys
            .for_endpoint(a)
            .ok_or("the public RPC endpoint has no TLS listener to serve it")?;
        net_cfg.public_rpc_fp = key.fingerprint().0;
    }
    let tls_of = |k: &Option<NodeKey>| -> Result<_, String> {
        k.as_ref()
            .map(|k| k.server_config().map_err(|e| e.to_string()))
            .transpose()
    };
    let (clearnet_tls, onion_tls) = (tls_of(&keys.clearnet)?, tls_of(&keys.onion)?);
    let net = NetService::start(net_cfg, Arc::clone(&node))
        .await
        .map_err(|e| format!("network: {e}"))?;
    let handle = net.handle();
    if let Some(a) = handle.local_addr() {
        tracing::info!("p2p listening on {a}");
    }
    if let Some(a) = handle.onion_addr() {
        tracing::info!("p2p listening for the onion service on {a}");
    }
    // The trusted RPC (every method); TLS beyond loopback (`--confirm-external-bind`).
    let external = cfg.check_rpc_bind()?;
    let rpc_opts = kd_node::rpc::RpcOptions {
        extra_hosts: &cfg.rpc_allow_host,
        public: None,
        tor_circuits: false,
        tls: if external { clearnet_tls.clone() } else { None },
    };
    // The networking service's events, with the peers' heights of `get_info` (D176).
    let events: Arc<dyn kd_node::rpc::RpcEvents> =
        Arc::new(kd_node::rpc::NetEvents(handle.clone()));
    let (rpc_addr, rpc) = kd_node::rpc::serve_with_options(
        cfg.rpc_addr(),
        Arc::clone(&node),
        Arc::clone(&events),
        rpc_opts,
    )
    .await
    .map_err(|e| format!("rpc: {e}"))?;
    tracing::info!("rpc (trusted) listening on {rpc_addr}");
    // The restricted RPC for light wallets (D176, as monerod's `--rpc-restricted-bind-port`):
    // the wallet subset with per-client limits, also for clients on this host.
    let rpc_restricted = match cfg.rpc_restricted_bind {
        Some(a) => {
            let opts = kd_node::rpc::RpcOptions {
                extra_hosts: &cfg.rpc_allow_host,
                public: Some(kd_node::rpc::http::PublicLimits::default()),
                tor_circuits: false,
                tls: clearnet_tls,
            };
            let (addr, h) =
                kd_node::rpc::serve_with_options(a, Arc::clone(&node), Arc::clone(&events), opts)
                    .await
                    .map_err(|e| format!("restricted rpc: {e}"))?;
            tracing::info!("rpc (restricted) listening on {addr}");
            Some(h)
        }
        None => None,
    };
    // The onion service's RPC listener (D137): per-circuit limits, `--rpc-bind` stays trusted.
    // It also serves an onion `--public-rpc` endpoint (D136), whose host is an accepted `Host`.
    let rpc_onion = match (cfg.rpc_onion_bind, onion_tls) {
        (Some(a), Some(tls)) => {
            // The onion service's listener belongs to the Tor zone (D177).
            let (onion_addr, h) = kd_node::rpc::serve_onion(
                a,
                Arc::clone(&node),
                Arc::clone(&events),
                &cfg.rpc_onion_hosts(),
                tls,
            )
            .await
            .map_err(|e| format!("rpc onion listener: {e}"))?;
            tracing::info!("rpc listening for the onion service on {onion_addr}");
            Some(h)
        }
        _ => None,
    };
    if let Some(a) = &cfg.public_rpc {
        tracing::info!(
            "advertising the public RPC endpoint {} to peers on its network",
            kd_node::net::endpoint_string(a)
        );
    }
    resubmit_own_txs(&node, &handle).await;

    let miner = match miner_pd {
        Some(pd) => {
            let mode = if cfg.mining_light {
                MiningMode::Light
            } else {
                MiningMode::Fast
            };
            let h = handle.clone();
            let m = miner::spawn(
                Arc::clone(&node),
                MinerConfig {
                    mode,
                    threads: cfg.mining_threads,
                    miner_pd: pd,
                    refresh: Duration::from_secs(10),
                    delay: Duration::from_millis(cfg.mining_delay_ms),
                },
                handle.subscribe_tip(),
                Box::new(move || h.tip_changed()),
            )
            .map_err(|e| format!("miner: {e}"))?;
            Some(m)
        }
        None => None,
    };

    tokio::select! {
        () = wait_for_signal() => {}
        _ = stdin_closed(cfg.stop_on_stdin_close) => tracing::info!("standard input closed"),
    }
    tracing::info!("shutting down (a second signal stops at once)");
    // A second SIGINT / SIGTERM, or a shutdown that hangs, ends the process without the clean
    // shutdown: every database commit is durable and atomic, so this is as safe as a crash.
    tokio::spawn(async {
        wait_for_signal().await;
        tracing::warn!("second signal: stopping at once");
        std::process::exit(130);
    });
    let clean = async move {
        if let Some(m) = miner {
            let _ = tokio::task::spawn_blocking(move || m.stop()).await;
        }
        net.shutdown().await;
        let _ = rpc.stop();
        rpc.stopped().await;
        if let Some(h) = rpc_restricted {
            let _ = h.stop();
            h.stopped().await;
        }
        if let Some(h) = rpc_onion {
            let _ = h.stop();
            h.stopped().await;
        }
        // Last reference: closes the database.
        drop(node);
    };
    if tokio::time::timeout(SHUTDOWN_TIMEOUT, clean).await.is_err() {
        tracing::error!(
            "the shutdown did not finish within {} s: stopping at once",
            SHUTDOWN_TIMEOUT.as_secs()
        );
        std::process::exit(1);
    }
    tracing::info!("stopped");
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::parse_pd;
    use kd_crypto::address::{FullAddress, Network};
    use kd_crypto::kem;
    use kd_crypto::poseidon::P;

    #[test]
    fn miner_pd_takes_hex_or_a_full_address() {
        let pd = [7u8; 52];
        assert_eq!(parse_pd(&hex::encode(pd)), Ok(pd));
        let (_, kem_pk) = kem::keypair_from_seed([1u8; 32]).expect("keygen");
        let a = FullAddress { pd, kem_pk };
        for net in Network::ALL {
            let s = a.encode(net, P).expect("encode");
            assert_eq!(parse_pd(&s), Ok(pd));
            assert_eq!(parse_pd(&format!(" {s}\n")), Ok(pd), "trimmed");
            let mut bad = s.clone();
            bad.pop();
            assert!(parse_pd(&bad).is_err());
        }
        for bad in ["", "zz", "00", &"ff".repeat(32)] {
            assert!(parse_pd(bad).is_err(), "{bad}");
        }
    }
}
