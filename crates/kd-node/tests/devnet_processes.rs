//! Heavy end-to-end devnet of real processes (network formation, daemon/RPC interfaces and bandwidth).
//!
//! Three `kradod` processes on 127.0.0.1 (devnet, real `StarkVerifier`, real RandomX:
//! light-mode mining and light-mode verification, the daemon's default) connected over the
//! PQ TLS transport; nodes 1 and 2 mine with the built-in miner (node 1 pays wallet A, node 2
//! burns). Then, with `kd-wallet-cli` processes and real STARK proofs:
//!
//! 1. A pays B's full address (first contact, 2→2), again on the established contact channel
//!    (2→2), and an amount that needs at least three notes (8→2);
//! 2. `kd-wallet-rpc` serves wallet B over authenticated HTTP JSON-RPC: balance, address,
//!    `transfer` back to A, `refresh`, `get_transfers`;
//! 3. the miners are stopped and restarted without mining (node 2 first, so that node 1 breaks
//!    any tie of their last blocks); all three nodes must report the
//!    same tip and the same state, and both wallets the exact expected balances;
//! 4. `get_net_stats` of every node is printed (bytes per block and per transaction).
//!
//! Ignored by default. Run (release build: the wallet proves with the real prover):
//!
//! ```text
//! cargo build --release -p kd-node -p kd-wallet-cli -p kd-wallet-rpc --bins
//! cargo test --release -p kd-node --test devnet_processes -- --ignored --nocapture
//! ```
//!
//! Environment: `KD_BIN_DIR` (directory of `kd-wallet-cli` / `kd-wallet-rpc`, default: next to
//! `kradod`), `KD_DEVNET_DELAY_MS` (miner pause after each own block, default 0: the
//! devnet difficulty, D118, paces the miners), `KD_DEVNET_REPORT` (write the JSON report
//! there), `KD_DEVNET_KEEP` (keep the data directory). Every child process is killed when the test ends, also on panic.
#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::fs::File;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use jsonrpsee::core::client::ClientT;
use jsonrpsee_http_client::{HeaderMap, HeaderValue, HttpClient, HttpClientBuilder};
use kd_core::types::{BlockBody, Header, Shape, Tx};
use serde_json::{Value, json};

mod ports;

const COIN: u64 = 1_000_000_000_000;
const PASSWORD: &str = "devnet test password";
/// Height the chain must reach before the wallets spend (coinbase maturity 60 plus the
/// anchor depth and a margin).
const START_HEIGHT: u64 = 80;
/// The all-zero wide digest (52 bytes, D369) as `--miner-pd`.
const BURN_PD: &str = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
const _: () = assert!(BURN_PD.len() == 2 * kd_core::field::WIDE_BYTES);

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn log(msg: impl AsRef<str>) {
    eprintln!(
        "[devnet {:>7.1}s] {}",
        started().elapsed().as_secs_f64(),
        msg.as_ref()
    );
}

fn started() -> Instant {
    static T: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    *T.get_or_init(Instant::now)
}

/// A daemon of the devnet.
struct NodeProc {
    name: String,
    /// P2P port; 0 before the first start (the daemon binds port 0 and the port it bound is
    /// read from its log, T10), kept across restarts.
    p2p: u16,
    /// RPC port, as `p2p`.
    rpc: u16,
    datadir: PathBuf,
    log: PathBuf,
    peers: Vec<u16>,
    child: Option<Child>,
}

/// Every child process; killed on drop (normal exit or panic).
struct Devnet {
    dir: tempfile::TempDir,
    bin: PathBuf,
    daemon: PathBuf,
    nodes: Vec<NodeProc>,
    others: Vec<(String, Child)>,
    rt: tokio::runtime::Runtime,
}

impl Drop for Devnet {
    fn drop(&mut self) {
        for n in &mut self.nodes {
            if let Some(mut c) = n.child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
        for (_, c) in &mut self.others {
            let _ = c.kill();
            let _ = c.wait();
        }
        if std::thread::panicking() {
            for n in &self.nodes {
                let text = std::fs::read_to_string(&n.log).unwrap_or_default();
                let tail: Vec<&str> = text.lines().rev().take(40).collect();
                eprintln!("---- last log lines of {} ----", n.name);
                for l in tail.iter().rev() {
                    eprintln!("{l}");
                }
            }
        }
        if std::env::var_os("KD_DEVNET_KEEP").is_some() {
            let p = std::mem::replace(&mut self.dir, tempfile::tempdir().expect("tmp")).keep();
            eprintln!("devnet data kept in {}", p.display());
        }
    }
}

impl Devnet {
    fn new() -> Self {
        let daemon = PathBuf::from(env!("CARGO_BIN_EXE_kradod"));
        let bin = std::env::var_os("KD_BIN_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| daemon.parent().expect("bin dir").to_path_buf());
        for b in ["kd-wallet-cli", "kd-wallet-rpc"] {
            assert!(
                bin.join(b).exists(),
                "{} not found: build it first (cargo build --release -p kd-wallet-cli -p \
                 kd-wallet-rpc --bins) or set KD_BIN_DIR",
                bin.join(b).display()
            );
        }
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        Self {
            dir: tempfile::tempdir().expect("tmp"),
            bin,
            daemon,
            nodes: Vec::new(),
            others: Vec::new(),
            rt,
        }
    }

    fn path(&self, p: &str) -> PathBuf {
        self.dir.path().join(p)
    }

    fn add_node(&mut self, name: &str, peers: Vec<u16>) -> usize {
        let datadir = self.path(name);
        std::fs::create_dir_all(&datadir).expect("datadir");
        self.nodes.push(NodeProc {
            name: name.to_owned(),
            p2p: 0,
            rpc: 0,
            log: self.path(&format!("{name}.log")),
            datadir,
            peers,
            child: None,
        });
        self.nodes.len() - 1
    }

    /// Starts (or restarts) node `i`, mining to `pd` if given, and waits until it listens. A
    /// port of 0 is chosen by the daemon and recorded; a restart binds the recorded ports again
    /// and is retried while one of them is still taken by another program.
    fn start_node(&mut self, i: usize, pd: Option<&str>, delay_ms: u64) {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let from = ports::log_len(&self.nodes[i].log);
            let mut child = self.spawn_node(i, pd, delay_ms);
            match ports::wait_bound(
                &mut child,
                &self.nodes[i].log,
                from,
                &[ports::KRADOD_P2P, ports::KRADOD_RPC],
                ports::LISTEN_TIMEOUT,
            ) {
                Ok(a) => {
                    let n = &mut self.nodes[i];
                    (n.p2p, n.rpc) = (a[0].port(), a[1].port());
                    n.child = Some(child);
                    return;
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let n = &self.nodes[i];
                    if ports::addr_in_use(&n.log, from) && Instant::now() < deadline {
                        log_line(&n.name, "a port is still taken, starting again");
                        std::thread::sleep(Duration::from_millis(500));
                        continue;
                    }
                    panic!("{}: {e}", n.name);
                }
            }
        }
    }

    fn spawn_node(&self, i: usize, pd: Option<&str>, delay_ms: u64) -> Child {
        let n = &self.nodes[i];
        let log = File::options()
            .create(true)
            .append(true)
            .open(&n.log)
            .expect("log");
        let mut c = Command::new(&self.daemon);
        c.args(["--network", "devnet", "--datadir"])
            .arg(&n.datadir)
            .args(["--p2p-bind", &format!("127.0.0.1:{}", n.p2p)])
            .args(["--rpc-bind", &format!("127.0.0.1:{}", n.rpc)]);
        for p in &n.peers {
            c.args(["--peer", &format!("127.0.0.1:{p}")]);
        }
        if let Some(pd) = pd {
            c.args(["--mine", "--mining-light", "--miner-pd", pd])
                .args(["--mining-delay-ms", &delay_ms.to_string()]);
        }
        let child = c
            .env("RUST_LOG", "info")
            .env("NO_COLOR", "1")
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .expect("spawn kradod");
        log_line(
            &n.name,
            &format!(
                "started pid {} (p2p {}, rpc {}, mining: {})",
                child.id(),
                n.p2p,
                n.rpc,
                pd.is_some()
            ),
        );
        child
    }

    /// SIGTERM node `i` and wait for a clean exit.
    fn stop_node(&mut self, i: usize) {
        let mut c = self.nodes[i].child.take().expect("running");
        let st = Command::new("kill")
            .args(["-TERM", &c.id().to_string()])
            .status()
            .expect("kill");
        assert!(st.success());
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(s) = c.try_wait().expect("wait") {
                assert!(s.success(), "{} exited with {s:?}", self.nodes[i].name);
                break;
            }
            if Instant::now() > deadline {
                let _ = c.kill();
                panic!("{} did not stop after SIGTERM", self.nodes[i].name);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn client(url: &str, headers: HeaderMap) -> HttpClient {
        HttpClientBuilder::default()
            .set_headers(headers)
            .request_timeout(Duration::from_secs(120))
            .build(url)
            .expect("client")
    }

    fn call_url(
        &self,
        url: &str,
        headers: HeaderMap,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        let c = Self::client(url, headers);
        self.rt.block_on(async {
            let p = if params.is_null() {
                jsonrpsee::rpc_params![]
            } else {
                jsonrpsee::rpc_params![params]
            };
            c.request::<Value, _>(method, p)
                .await
                .map_err(|e| e.to_string())
        })
    }

    fn rpc(&self, i: usize, method: &str, params: Value) -> Result<Value, String> {
        let url = format!("http://127.0.0.1:{}", self.nodes[i].rpc);
        self.call_url(&url, HeaderMap::new(), method, params)
    }

    fn info(&self, i: usize) -> Option<Value> {
        self.rpc(i, "get_info", Value::Null).ok()
    }

    fn height(&self, i: usize) -> u64 {
        self.info(i).and_then(|v| v["height"].as_u64()).unwrap_or(0)
    }

    /// Main-chain blocks `from..from+count` of node `i`: `(id, header, body)`.
    fn blocks(&self, i: usize, from: u64, count: u64) -> Vec<(String, Header, BlockBody)> {
        let mut out = Vec::new();
        let mut h = from;
        while h < from + count {
            let v = self
                .rpc(
                    i,
                    "get_blocks",
                    json!({"from": h, "count": (from + count - h).min(500)}),
                )
                .expect("get_blocks");
            let arr = v.as_array().expect("array");
            if arr.is_empty() {
                break;
            }
            for b in arr {
                let header =
                    Header::decode(&hex::decode(b["header"].as_str().expect("h")).expect("hex"))
                        .expect("header");
                let body =
                    BlockBody::decode(&hex::decode(b["body"].as_str().expect("b")).expect("hex"))
                        .expect("body");
                out.push((b["id"].as_str().expect("id").to_owned(), header, body));
                h += 1;
            }
        }
        out
    }

    fn block_id_at(&self, i: usize, h: u64) -> Option<String> {
        self.rpc(i, "get_blocks", json!({"from": h, "count": 1}))
            .ok()
            .and_then(|v| v.get(0).and_then(|b| b["id"].as_str().map(str::to_owned)))
    }

    /// Runs `kd-wallet-cli` and parses its JSON output.
    fn wallet(&self, wallet: &str, node: usize, args: &[&str]) -> Value {
        let t = Instant::now();
        let out = Command::new(self.bin.join("kd-wallet-cli"))
            .args(["--network", "devnet", "--wallet"])
            .arg(self.path(wallet))
            .args([
                "--node",
                &format!("http://127.0.0.1:{}", self.nodes[node].rpc),
            ])
            .args(args)
            .env("KD_WALLET_PASSWORD", PASSWORD)
            .stdin(Stdio::null())
            .output()
            .expect("run kd-wallet-cli");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "kd-wallet-cli {wallet} {args:?} failed: {stderr}{stdout}"
        );
        assert!(
            !stderr.contains("INSECURE mock prover"),
            "kd-wallet-cli proved with the mock prover"
        );
        let v: Value = serde_json::from_str(stdout.trim()).expect("wallet JSON");
        // Addresses are ~2.4 kB and the mnemonic is secret: shorten / drop them in the log.
        let mut shown = v.clone();
        if let Some(o) = shown.as_object_mut() {
            o.remove("mnemonic");
            if let Some(a) = o.get_mut("address")
                && let Some(s) = a.as_str()
            {
                *a = Value::String(format!("{}…", s.get(..24).unwrap_or(s)));
            }
        }
        let short: Vec<&str> = args.iter().map(|a| a.get(..24).unwrap_or(a)).collect();
        log(format!(
            "wallet {wallet} {} ({:.1}s): {shown}",
            short.join(" "),
            t.elapsed().as_secs_f64()
        ));
        v
    }

    fn wait<T>(&self, what: &str, timeout: Duration, mut f: impl FnMut(&Self) -> Option<T>) -> T {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(v) = f(self) {
                return v;
            }
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// Checks that no node process died.
    fn check_alive(&mut self) {
        for n in &mut self.nodes {
            if let Some(c) = n.child.as_mut()
                && let Some(s) = c.try_wait().expect("try_wait")
            {
                panic!("{} exited unexpectedly: {s:?}", n.name);
            }
        }
    }

    /// Waits until every node has height ≥ `h` and the nodes agree on the block `depth`
    /// below the lowest tip.
    fn wait_converged(&mut self, h: u64, depth: u64, timeout: Duration) -> u64 {
        let deadline = Instant::now() + timeout;
        loop {
            self.check_alive();
            let hs: Vec<u64> = (0..self.nodes.len()).map(|i| self.height(i)).collect();
            let low = hs.iter().copied().min().unwrap_or(0);
            if low >= h && low >= depth {
                let at = low - depth;
                let ids: Vec<Option<String>> = (0..self.nodes.len())
                    .map(|i| self.block_id_at(i, at))
                    .collect();
                if ids[0].is_some() && ids.iter().all(|x| *x == ids[0]) {
                    return at;
                }
            }
            assert!(
                Instant::now() < deadline,
                "no convergence at height {h}: heights {hs:?}"
            );
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// Height of the main-chain block of node `i` containing `txid`, searching from `from`.
    fn find_tx(&self, i: usize, txid: &str, from: u64) -> Option<(u64, Tx)> {
        let tip = self.height(i);
        for (_, h, b) in self.blocks(i, from, tip + 1 - from.min(tip + 1)) {
            for tx in b.txs {
                if hex::encode(kd_core::ids::txid(&tx)) == txid {
                    return Some((h.height, tx));
                }
            }
        }
        None
    }
}

fn log_line(name: &str, msg: &str) {
    log(format!("{name}: {msg}"));
}

fn amount(v: &Value) -> u128 {
    v.as_str()
        .and_then(|s| s.parse().ok())
        .or_else(|| v.as_u64().map(u128::from))
        .unwrap_or_else(|| panic!("amount: {v}"))
}

/// Message types grouped for the bandwidth report.
fn group(ty: &str) -> &'static str {
    match ty {
        "CompactBlock" | "BlockData" | "GetBlockData" | "Headers" | "GetHeaders" => "blocks",
        // Witnesses of blocks fetched by header-first sync (branches, late blocks).
        "Witness" | "GetWitness" => "witnesses",
        // Transactions missing from the mempool when a compact block arrived.
        "GetBlockTxs" | "BlockTxs" => "block-txs",
        "InvTx" | "GetTx" | "Tx" | "StemTx" => "transactions",
        "Ping" | "Pong" | "GetPeers" | "Peers" => "control",
        _ => "other",
    }
}

#[test]
#[ignore = "heavy: three daemons, real RandomX and real STARK proofs (see docs/testing.md)"]
fn devnet_of_processes_with_wallets() {
    let _ = started();
    let delay = env_u64("KD_DEVNET_DELAY_MS", 0);
    let mut d = Devnet::new();
    log(format!("data directory {}", d.dir.path().display()));

    // Wallets first: node 1 mines to A.
    let n1 = d.add_node("node1", vec![]);
    let n2 = d.add_node("node2", vec![]);
    let n3 = d.add_node("node3", vec![]);
    // The wallets talk to the nodes only when syncing; creation is offline.
    let a = d.wallet("a.wallet", n3, &["create", "--birthday", "0"]);
    let b = d.wallet("b.wallet", n2, &["create", "--birthday", "0"]);
    let addr_a = a["address"].as_str().expect("address").to_owned();
    let addr_b = b["address"].as_str().expect("address").to_owned();
    let pd_a = d.wallet("a.wallet", n3, &["miner-pd"])["pd"]
        .as_str()
        .expect("pd")
        .to_owned();
    assert_eq!(pd_a.len(), 2 * kd_core::field::WIDE_BYTES);

    // Each node binds port 0; the next one is configured with the ports read back (T10).
    d.start_node(n1, Some(&pd_a), delay);
    let p1 = d.nodes[n1].p2p;
    d.nodes[n2].peers = vec![p1];
    d.start_node(n2, Some(BURN_PD), delay);
    let p2 = d.nodes[n2].p2p;
    d.nodes[n3].peers = vec![p1, p2];
    d.start_node(n3, None, 0);
    let t_mine = Instant::now();
    d.wait("RPC of every node", Duration::from_secs(120), |d| {
        (0..3).all(|i| d.info(i).is_some()).then_some(())
    });

    // DoD 1: the three nodes form a network and stay in consensus while two of them mine.
    let at = d.wait_converged(START_HEIGHT, 3, Duration::from_secs(1800));
    log(format!(
        "converged at height {at} after {:.0}s (heights {:?})",
        t_mine.elapsed().as_secs_f64(),
        (0..3).map(|i| d.height(i)).collect::<Vec<_>>()
    ));

    // DoD 2 / 8 through the CLI: first contact, contact channel, 8→2.
    // A needs more than 106 coins of matured coinbase (node 1's share of the blocks varies).
    let deadline = Instant::now() + Duration::from_secs(900);
    loop {
        let bal_a = d.wallet("a.wallet", n3, &["balance"]);
        if amount(&bal_a["spendable"]) > u128::from(110 * COIN) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "wallet A never matured enough: {bal_a}"
        );
        let h = d.height(n3);
        d.wait_converged(h + 5, 1, Duration::from_secs(600));
    }
    // The contact channel is used once its first contact is confirmed (07 §7.3): mine and
    // sync between the payments.
    let mut sends = Vec::new();
    let mut txids: Vec<String> = Vec::new();
    let mut mined = Vec::new();
    for (k, value) in [3 * COIN, 2 * COIN, 100 * COIN].into_iter().enumerate() {
        let h0 = d.height(n3);
        let s = d.wallet("a.wallet", n3, &["send", &addr_b, &value.to_string()]);
        let txid = s["txid"].as_str().expect("txid").to_owned();
        let (h, _) = d.wait(
            &format!("payment {} to be mined", k + 1),
            Duration::from_secs(600),
            |d| d.find_tx(n3, &txid, h0),
        );
        mined.push(h);
        d.wait_converged(h + 2, 1, Duration::from_secs(600));
        d.wallet("a.wallet", n3, &["sync"]);
        sends.push(s);
        txids.push(txid);
    }
    let fees_a: u128 = sends.iter().map(|s| amount(&s["fee"])).sum();
    log(format!("payments mined at heights {mined:?}"));
    let last = mined.iter().copied().max().unwrap_or(0);
    d.wait_converged(last + 12, 1, Duration::from_secs(600));
    let bal_b = d.wallet("b.wallet", n2, &["balance"]);
    assert_eq!(amount(&bal_b["total"]), u128::from(105 * COIN), "{bal_b}");
    assert_eq!(
        amount(&bal_b["spendable"]),
        u128::from(105 * COIN),
        "{bal_b}"
    );
    let tr_b = d.wallet("b.wallet", n2, &["transfers"]);
    assert_eq!(tr_b.as_array().map(Vec::len), Some(3), "{tr_b}");

    // DoD 8: wallet-rpc over authenticated HTTP JSON-RPC, on wallet B.
    let wrpc_log_path = d.path("wallet-rpc.log");
    let wrpc_log = File::create(&wrpc_log_path).expect("log");
    let mut child = Command::new(d.bin.join("kd-wallet-rpc"))
        .args(["--network", "devnet", "--wallet"])
        .arg(d.path("b.wallet"))
        .args(["--node", &format!("http://127.0.0.1:{}", d.nodes[n2].rpc)])
        .args(["--rpc-bind", "127.0.0.1:0"])
        .env("KD_WALLET_PASSWORD", PASSWORD)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(wrpc_log)
        .spawn()
        .expect("spawn kd-wallet-rpc");
    let bound = ports::wait_bound(
        &mut child,
        &wrpc_log_path,
        0,
        &[ports::WALLET_RPC],
        ports::LISTEN_TIMEOUT,
    );
    d.others.push(("wallet-rpc".into(), child));
    let wrpc_addr = bound.unwrap_or_else(|e| panic!("kd-wallet-rpc: {e}"))[0];
    let token_file = PathBuf::from(format!("{}.rpc-token", d.path("b.wallet").display()));
    let wurl = format!("http://{wrpc_addr}");
    let auth = d.wait("kd-wallet-rpc to start", Duration::from_secs(300), |d| {
        let token = std::fs::read_to_string(&token_file).ok()?;
        let mut h = HeaderMap::new();
        h.insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {}", token.trim())).ok()?,
        );
        d.call_url(&wurl, h.clone(), "get_height", Value::Null)
            .ok()?;
        Some(h)
    });
    let wlog = std::fs::read_to_string(d.path("wallet-rpc.log")).unwrap_or_default();
    assert!(
        !wlog.contains("INSECURE mock prover"),
        "kd-wallet-rpc proved with the mock prover"
    );
    let wcall = |d: &Devnet, m: &str, p: Value| {
        d.call_url(&wurl, auth.clone(), m, p)
            .unwrap_or_else(|e| panic!("wallet-rpc {m}: {e}"))
    };
    assert!(
        d.call_url(&wurl, HeaderMap::new(), "get_balance", Value::Null)
            .is_err(),
        "unauthenticated request must be refused"
    );
    let v = wcall(&d, "get_balance", Value::Null);
    assert_eq!(amount(&v["balance"]), u128::from(105 * COIN), "{v}");
    assert_eq!(
        amount(&v["unlocked_balance"]),
        u128::from(105 * COIN),
        "{v}"
    );
    let v = wcall(&d, "get_address", json!({"index": 0}));
    assert_eq!(v["address"], addr_b.as_str());
    let v = wcall(&d, "create_address", Value::Null);
    assert_eq!(v["index"], 1);
    let h1 = d.height(n3);
    let t = Instant::now();
    let v = wcall(
        &d,
        "transfer",
        json!({"destination": addr_a, "amount": COIN}),
    );
    log(format!(
        "wallet-rpc transfer ({:.1}s): {v}",
        t.elapsed().as_secs_f64()
    ));
    let txid_b = v["txid"].as_str().expect("txid").to_owned();
    let fee_b = amount(&v["fee"]);
    let (hb, _) = d.wait(
        "the wallet-rpc payment to be mined",
        Duration::from_secs(600),
        |d| d.find_tx(n3, &txid_b, h1),
    );
    d.wait_converged(hb + 12, 1, Duration::from_secs(600));
    let v = wcall(&d, "refresh", Value::Null);
    assert!(v["height"].as_u64().expect("height") >= hb, "{v}");
    let v = wcall(&d, "get_balance", Value::Null);
    let expect_b = u128::from(104 * COIN) - fee_b;
    assert_eq!(amount(&v["balance"]), expect_b, "{v}");
    let v = wcall(&d, "get_transfers", Value::Null);
    assert_eq!(v["out"].as_array().map(Vec::len), Some(1), "{v}");
    assert_eq!(v["in"].as_array().map(Vec::len), Some(3), "{v}");
    for (name, c) in &mut d.others {
        let _ = c.kill();
        let _ = c.wait();
        log(format!("{name} stopped"));
    }
    d.others.clear();

    // Bandwidth, read before the miners restart (their counters reset).
    let elapsed = t_mine.elapsed().as_secs();
    let stats: Vec<Value> = (0..3)
        .map(|i| {
            d.rpc(i, "get_net_stats", Value::Null)
                .expect("get_net_stats")
        })
        .collect();
    let tcp = tcp_bytes(&d.nodes.iter().map(|n| n.p2p).collect::<Vec<_>>());
    let height_at_stats = d.height(n3);

    // Stop the miners, restart them without mining: every node ends on the same tip and state.
    // Node 2 first: if both miners found a block at the same height just before they stop, the
    // two tips have equal work and nobody would switch. With node 1 mining alone for two more
    // blocks, its chain wins and every node follows it before node 1 stops too.
    d.stop_node(n2);
    d.start_node(n2, None, 0);
    let h2 = d.wait("node 2 to answer", Duration::from_secs(60), |d| {
        d.info(n2).and_then(|v| v["height"].as_u64())
    });
    d.wait(
        "node 1 to extend the chain alone",
        Duration::from_secs(120),
        |d| {
            let (a, b) = (d.info(n1)?, d.info(n2)?);
            (a["height"].as_u64()? >= h2 + 2 && a["tip"] == b["tip"]).then_some(())
        },
    );
    d.stop_node(n1);
    d.start_node(n1, None, 0);
    let fin = d.wait(
        "identical tip and state on all nodes",
        Duration::from_secs(600),
        |d| {
            let infos: Option<Vec<Value>> = (0..3).map(|i| d.info(i)).collect();
            let infos = infos?;
            let key = |v: &Value| {
                json!([
                    v["height"],
                    v["tip"],
                    v["generated"],
                    v["note_count"],
                    v["target"]
                ])
            };
            infos
                .iter()
                .all(|v| key(v) == key(&infos[0]))
                .then(|| infos[0].clone())
        },
    );
    log(format!("final state on all nodes: {fin}"));
    let tip = fin["height"].as_u64().expect("height");

    // Every payment is on the final chain with the expected shape and output kind.
    let chain = d.blocks(n3, 0, tip + 1);
    assert_eq!(chain.len() as u64, tip + 1);
    let find = |txid: &str| -> Tx {
        chain
            .iter()
            .flat_map(|(_, _, b)| b.txs.iter())
            .find(|t| hex::encode(kd_core::ids::txid(t)) == txid)
            .cloned()
            .unwrap_or_else(|| panic!("{txid} not on the final chain"))
    };
    let t1 = find(&txids[0]);
    let t2 = find(&txids[1]);
    let t3 = find(&txids[2]);
    assert_eq!(t1.shape, Shape::TwoToTwo);
    assert!(
        t1.outputs.iter().any(|o| o.kem_ct.is_some()),
        "first contact carries a KEM ciphertext"
    );
    assert_eq!(t2.shape, Shape::TwoToTwo);
    assert!(
        t2.outputs.iter().all(|o| o.kem_ct.is_none()),
        "contact channel: no KEM ciphertext"
    );
    assert_eq!(t3.shape, Shape::EightToTwo);
    assert!(
        t3.outputs.iter().all(|o| o.kem_ct.is_none()),
        "8→2 on the contact channel"
    );
    let _ = find(&txid_b);
    let pd_a_bytes = hex::decode(&pd_a).expect("hex");
    let mined_a: u128 = chain
        .iter()
        .flat_map(|(_, _, b)| b.coinbase.outputs.iter())
        .filter(|o| o.pd.as_slice() == pd_a_bytes.as_slice())
        .map(|o| u128::from(o.value))
        .sum();
    let blocks_a = chain
        .iter()
        .filter(|(_, _, b)| {
            b.coinbase
                .outputs
                .iter()
                .any(|o| o.pd.as_slice() == pd_a_bytes.as_slice())
        })
        .count();
    let bal_a = d.wallet("a.wallet", n1, &["balance"]);
    let expect_a = mined_a + u128::from(COIN) - u128::from(105 * COIN) - fees_a;
    assert_eq!(amount(&bal_a["total"]), expect_a, "{bal_a}");
    let bal_b = d.wallet("b.wallet", n3, &["balance"]);
    assert_eq!(amount(&bal_b["total"]), expect_b, "{bal_b}");
    log(format!(
        "balances: A {} (mined {blocks_a} blocks), B {}",
        bal_a["total"], bal_b["total"]
    ));

    // Bandwidth report.
    let n_txs = 4u64;
    let span = chain
        .get(
            usize::try_from(height_at_stats)
                .unwrap_or(usize::MAX)
                .min(chain.len() - 1),
        )
        .map(|(_, h, _)| h.timestamp)
        .unwrap_or(0)
        .saturating_sub(chain.get(1).map(|(_, h, _)| h.timestamp).unwrap_or(0));
    let mut report = json!({
        "blocks": height_at_stats,
        "transactions": n_txs,
        "mining_seconds": elapsed,
        "chain_timestamp_span": span,
        "miner_delay_ms": delay,
        "tcp": tcp,
        "nodes": [],
    });
    for (i, s) in stats.iter().enumerate() {
        let mut groups: BTreeMap<&str, (u64, u64)> = BTreeMap::new();
        if let Some(m) = s["messages"].as_object() {
            for (ty, c) in m {
                let e = groups.entry(group(ty)).or_default();
                e.0 += c["in_bytes"].as_u64().unwrap_or(0);
                e.1 += c["out_bytes"].as_u64().unwrap_or(0);
            }
        }
        let bin = s["bytes_in"].as_u64().unwrap_or(0);
        let bout = s["bytes_out"].as_u64().unwrap_or(0);
        let blocks = height_at_stats.max(1);
        let g = |k: &str| groups.get(k).copied().unwrap_or((0, 0));
        let (b_in, b_out) = g("blocks");
        let (t_in, t_out) = g("transactions");
        log(format!(
            "node{}: in {bin} B, out {bout} B over {blocks} blocks; block relay in {} / out {} \
             B per block; transaction relay in {} / out {} B per transaction; peers {}",
            i + 1,
            b_in / blocks,
            b_out / blocks,
            t_in / n_txs,
            t_out / n_txs,
            s["peers"].as_array().map_or(0, Vec::len)
        ));
        for (g, (gi, go)) in &groups {
            log(format!("  {g:>12}: in {gi} B, out {go} B"));
        }
        report["nodes"]
            .as_array_mut()
            .expect("array")
            .push(json!({"node": i + 1, "groups": groups, "stats": s}));
    }
    println!("DEVNET_REPORT {report}");
    if let Ok(p) = std::env::var("KD_DEVNET_REPORT") {
        std::fs::write(&p, serde_json::to_string_pretty(&report).expect("json")).expect("report");
    }
    log("done");
}

/// TCP payload bytes (TLS records) of the established connections between the given local
/// ports, from `ss -tin` (Linux); `null` if `ss` is unavailable.
fn tcp_bytes(ports: &[u16]) -> Value {
    let Ok(out) = Command::new("ss")
        .args(["-tinH", "state", "established"])
        .output()
    else {
        return Value::Null;
    };
    if !out.status.success() {
        return Value::Null;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = text.lines().collect();
    let mut sent = 0u64;
    let mut received = 0u64;
    let mut sockets = 0u64;
    // `ss -i` prints each socket on one line followed by an indented info line.
    let mut i = 0;
    while i < lines.len() {
        let l = lines[i];
        let info = lines.get(i + 1).copied().unwrap_or("");
        i += 1;
        let cols: Vec<&str> = l.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let port = |s: &str| s.rsplit(':').next().and_then(|p| p.parse::<u16>().ok());
        let (Some(lp), Some(rp)) = (port(cols[2]), port(cols[3])) else {
            continue;
        };
        if !(ports.contains(&lp) || ports.contains(&rp)) {
            continue;
        }
        i += 1;
        sockets += 1;
        let field = |k: &str| {
            info.split_whitespace()
                .find_map(|f| f.strip_prefix(k))
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0)
        };
        sent += field("bytes_sent:");
        received += field("bytes_received:");
    }
    json!({"sockets": sockets, "bytes_sent": sent, "bytes_received": received})
}
