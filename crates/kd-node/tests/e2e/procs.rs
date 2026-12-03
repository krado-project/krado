//! Child processes of the v1 end-to-end devnet: `kradod` daemons on 127.0.0.1 and
//! `kd-wallet-cli` invocations, a JSON-RPC client, waiting helpers and the drop guard that kills
//! every child process (also when the test panics, printing the last log lines of each node).

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use jsonrpsee::core::client::ClientT;
use jsonrpsee_http_client::{HeaderMap, HttpClient, HttpClientBuilder};
use kd_core::types::{BlockBody, Header, Tx};
use serde_json::{Value, json};

use crate::ports;

/// Password of every wallet file of the test.
pub const PASSWORD: &str = "v1 e2e test password";

/// Seconds since the test started.
pub fn elapsed() -> f64 {
    started().elapsed().as_secs_f64()
}

/// The start of the test.
pub fn started() -> Instant {
    static T: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    *T.get_or_init(Instant::now)
}

/// Logs a line with the test time, to stderr and to the run log (if set).
pub fn log(msg: impl AsRef<str>) {
    let line = format!("[e2e {:>7.1}s] {}", elapsed(), msg.as_ref());
    eprintln!("{line}");
    if let Some(p) = RUN_LOG.get() {
        use std::io::Write;
        if let Ok(mut f) = File::options().create(true).append(true).open(p) {
            let _ = writeln!(f, "{line}");
        }
    }
}

/// The file the test's own log lines are appended to.
pub static RUN_LOG: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// How a daemon runs.
#[derive(Clone, Debug, Default)]
pub struct NodeOpts {
    /// Mine to this `pd` (hex).
    pub mine: Option<String>,
    /// Mining threads.
    pub threads: usize,
    /// `--mining-delay-ms`.
    pub delay_ms: u64,
    /// `--archive`.
    pub archive: bool,
    /// `--state-only`.
    pub state_only: bool,
    /// Restrict outbound connections to `NodeProc::peers` (no discovery or seeds).
    pub exclusive_peers: bool,
}

/// A daemon of the devnet.
pub struct NodeProc {
    /// Name (`node1` …).
    pub name: String,
    /// P2P port; 0 before the first start (the daemon binds port 0 and the port it bound is
    /// read from its log, T10), kept across restarts.
    pub p2p: u16,
    /// RPC port, as `p2p`.
    pub rpc: u16,
    /// Data directory.
    pub datadir: PathBuf,
    /// Log file (stderr of every run, appended).
    pub log: PathBuf,
    /// Configured peers (P2P ports).
    pub peers: Vec<u16>,
    /// Current options.
    pub opts: NodeOpts,
    child: Option<Child>,
}

/// Every child process of the test; killed on drop (normal exit or panic).
pub struct Devnet {
    /// Work directory (temporary unless kept).
    pub dir: PathBuf,
    tmp: Option<tempfile::TempDir>,
    /// Directory of the binaries.
    pub bin: PathBuf,
    daemon: PathBuf,
    /// The daemons.
    pub nodes: Vec<NodeProc>,
    /// Other children (aggregator binary, …).
    pub others: Vec<(String, Child)>,
    /// Called on every poll of [`Devnet::wait`] (background checks).
    pub hooks: Vec<Hook>,
    rt: tokio::runtime::Runtime,
}

/// A background check run on every poll of [`Devnet::wait`].
pub type Hook = Box<dyn FnMut(&Devnet)>;

impl Drop for Devnet {
    fn drop(&mut self) {
        self.kill_all();
        if std::thread::panicking() {
            for n in &self.nodes {
                let text = std::fs::read_to_string(&n.log).unwrap_or_default();
                let tail: Vec<&str> = text.lines().rev().take(60).collect();
                eprintln!(
                    "---- last log lines of {} ({}) ----",
                    n.name,
                    n.log.display()
                );
                for l in tail.iter().rev() {
                    eprintln!("{l}");
                }
            }
        }
        if let Some(t) = self.tmp.take() {
            if std::env::var_os("KD_E2E_KEEP").is_some() {
                let p = t.keep();
                eprintln!("e2e data kept in {}", p.display());
            }
        } else {
            eprintln!("e2e data in {}", self.dir.display());
        }
    }
}

impl Devnet {
    /// A devnet in `KD_E2E_DIR` (kept) or a temporary directory.
    pub fn new(daemon: PathBuf) -> Self {
        let bin = std::env::var_os("KD_BIN_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| daemon.parent().expect("bin dir").to_path_buf());
        assert!(
            bin.join("kd-wallet-cli").exists(),
            "{} not found: build it first (cargo build --release -p kd-node -p \
             kd-wallet-cli --bins) or set KD_BIN_DIR",
            bin.join("kd-wallet-cli").display()
        );
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        let (dir, tmp) = match std::env::var_os("KD_E2E_DIR") {
            Some(d) => {
                let d = PathBuf::from(d);
                assert!(
                    !d.exists()
                        || std::fs::read_dir(&d)
                            .map(|mut r| r.next().is_none())
                            .unwrap_or(false),
                    "KD_E2E_DIR {} must be empty or absent",
                    d.display()
                );
                std::fs::create_dir_all(&d).expect("KD_E2E_DIR");
                (d, None)
            }
            None => {
                let t = tempfile::tempdir().expect("tmp");
                (t.path().to_path_buf(), Some(t))
            }
        };
        Self {
            dir,
            tmp,
            bin,
            daemon,
            nodes: Vec::new(),
            others: Vec::new(),
            hooks: Vec::new(),
            rt,
        }
    }

    /// Kills every child process.
    pub fn kill_all(&mut self) {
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
        self.others.clear();
    }

    /// A path in the work directory.
    pub fn path(&self, p: &str) -> PathBuf {
        self.dir.join(p)
    }

    /// Adds a node (not started).
    pub fn add_node(&mut self, name: &str, peers: Vec<u16>) -> usize {
        let datadir = self.path(name);
        std::fs::create_dir_all(&datadir).expect("datadir");
        self.nodes.push(NodeProc {
            name: name.to_owned(),
            p2p: 0,
            rpc: 0,
            log: self.path(&format!("{name}.log")),
            datadir,
            peers,
            opts: NodeOpts::default(),
            child: None,
        });
        self.nodes.len() - 1
    }

    /// Whether node `i` runs.
    pub fn running(&self, i: usize) -> bool {
        self.nodes[i].child.is_some()
    }

    /// Starts (or restarts) node `i` with `opts` and waits until it listens. A port of 0 is
    /// chosen by the daemon and recorded; a restart binds the recorded ports again and is
    /// retried while one of them is still taken by another program.
    pub fn start_node(&mut self, i: usize, opts: NodeOpts) {
        assert!(
            self.nodes[i].child.is_none(),
            "{} already runs",
            self.nodes[i].name
        );
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let from = ports::log_len(&self.nodes[i].log);
            let mut child = self.spawn_node(i, &opts);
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
                    n.opts = opts;
                    n.child = Some(child);
                    log_line(
                        &n.name,
                        &format!("listening (p2p {}, rpc {})", n.p2p, n.rpc),
                    );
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

    fn spawn_node(&self, i: usize, opts: &NodeOpts) -> Child {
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
            let flag = if opts.exclusive_peers {
                "--exclusive-peer"
            } else {
                "--peer"
            };
            c.args([flag, &format!("127.0.0.1:{p}")]);
        }
        assert!(
            !opts.exclusive_peers || !n.peers.is_empty(),
            "exclusive test nodes need an explicit peer (an owned dummy listener for isolation)"
        );
        if let Some(pd) = &opts.mine {
            c.args(["--mine", "--mining-light", "--miner-pd", pd])
                .args(["--mining-threads", &opts.threads.max(1).to_string()])
                .args(["--mining-delay-ms", &opts.delay_ms.to_string()]);
        }
        if opts.archive {
            c.arg("--archive");
        }
        if opts.state_only {
            c.arg("--state-only");
        }
        // `KD_E2E_NODE_LOG` must keep kradod's info lines: the bound ports are read from them.
        let child = c
            .env(
                "RUST_LOG",
                std::env::var("KD_E2E_NODE_LOG").unwrap_or_else(|_| "info".into()),
            )
            .env("NO_COLOR", "1")
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .expect("spawn kradod");
        log_line(
            &n.name,
            &format!(
                "started pid {} (p2p {}, rpc {}, peers {:?}, {:?})",
                child.id(),
                n.p2p,
                n.rpc,
                n.peers,
                opts
            ),
        );
        child
    }

    /// SIGTERM node `i` and wait for a clean exit.
    pub fn stop_node(&mut self, i: usize) {
        let mut c = self.nodes[i].child.take().expect("running");
        let st = Command::new("kill")
            .args(["-TERM", &c.id().to_string()])
            .status()
            .expect("kill");
        assert!(st.success());
        let deadline = Instant::now() + Duration::from_secs(120);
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
        log_line(&self.nodes[i].name, "stopped");
    }

    /// Restarts node `i` with other options (same ports and peers).
    pub fn restart_node(&mut self, i: usize, opts: NodeOpts) {
        self.stop_node(i);
        self.start_node(i, opts);
        self.wait_rpc(i);
    }

    /// Waits until node `i` answers `get_info`.
    pub fn wait_rpc(&mut self, i: usize) {
        let name = self.nodes[i].name.clone();
        self.wait(&format!("RPC of {name}"), Duration::from_secs(300), |d| {
            d.info(i).map(|_| ())
        });
    }

    fn client(url: &str, headers: HeaderMap) -> HttpClient {
        HttpClientBuilder::default()
            .set_headers(headers)
            .request_timeout(Duration::from_secs(300))
            .max_response_size(512 << 20)
            .max_request_size(64 << 20)
            .build(url)
            .expect("client")
    }

    /// A JSON-RPC call to `url`.
    pub fn call_url(&self, url: &str, method: &str, params: Value) -> Result<Value, String> {
        let c = Self::client(url, HeaderMap::new());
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

    /// The RPC URL of node `i`.
    pub fn url(&self, i: usize) -> String {
        format!("http://127.0.0.1:{}", self.nodes[i].rpc)
    }

    /// A JSON-RPC call to node `i`.
    pub fn rpc(&self, i: usize, method: &str, params: Value) -> Result<Value, String> {
        self.call_url(&self.url(i), method, params)
    }

    /// `get_info` of node `i` (`None` if it does not answer).
    pub fn info(&self, i: usize) -> Option<Value> {
        self.nodes[i].child.as_ref()?;
        self.rpc(i, "get_info", Value::Null).ok()
    }

    /// Height of node `i` (0 if it does not answer).
    pub fn height(&self, i: usize) -> u64 {
        self.info(i).and_then(|v| v["height"].as_u64()).unwrap_or(0)
    }

    /// `get_epoch_info` of node `i`.
    pub fn epoch_info(&self, i: usize, epoch: u64) -> Option<Value> {
        self.rpc(i, "get_epoch_info", json!({ "epoch": epoch }))
            .ok()
    }

    /// Main-chain blocks `from..from+count` of node `i`: `(id, header, body)`.
    pub fn blocks(&self, i: usize, from: u64, count: u64) -> Vec<(String, Header, BlockBody)> {
        let mut out = Vec::new();
        let mut h = from;
        while h < from + count {
            let v = self
                .rpc(
                    i,
                    "get_blocks",
                    json!({"from": h, "count": (from + count - h).min(100)}),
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

    /// The main-chain block id of node `i` at `h`.
    pub fn block_id_at(&self, i: usize, h: u64) -> Option<String> {
        self.rpc(i, "get_blocks", json!({"from": h, "count": 1}))
            .ok()
            .and_then(|v| v.get(0).and_then(|b| b["id"].as_str().map(str::to_owned)))
    }

    /// The header of node `i` at `h`.
    pub fn header_at(&self, i: usize, h: u64) -> Option<Header> {
        let v = self
            .rpc(i, "get_blocks", json!({"from": h, "count": 1}))
            .ok()?;
        let b = v.get(0)?;
        Header::decode(&hex::decode(b["header"].as_str()?).ok()?).ok()
    }

    /// Runs `kd-wallet-cli` on `wallet` against node `node` and parses its JSON output.
    pub fn wallet(&mut self, wallet: &str, node: usize, args: &[&str]) -> Value {
        self.wallet_env(wallet, node, args, &[])
            .unwrap_or_else(|e| panic!("{e}"))
    }

    /// [`Self::wallet`] with extra environment variables; `Err` with the output on failure.
    pub fn wallet_env(
        &mut self,
        wallet: &str,
        node: usize,
        args: &[&str],
        env: &[(&str, &str)],
    ) -> Result<Value, String> {
        let t = Instant::now();
        let mut c = Command::new(self.bin.join("kd-wallet-cli"));
        c.args(["--network", "devnet", "--wallet"])
            .arg(self.path(wallet))
            .args(["--node", &self.url(node)])
            .args(args)
            .env("KD_WALLET_PASSWORD", PASSWORD)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in env {
            c.env(k, v);
        }
        // The background checks keep running while the wallet proves.
        let mut child = c.spawn().expect("run kd-wallet-cli");
        let drain = |r: Option<Box<dyn std::io::Read + Send>>| {
            std::thread::spawn(move || {
                let mut b = Vec::new();
                if let Some(mut r) = r {
                    let _ = r.read_to_end(&mut b);
                }
                b
            })
        };
        let so = drain(
            child
                .stdout
                .take()
                .map(|x| Box::new(x) as Box<dyn std::io::Read + Send>),
        );
        let se = drain(
            child
                .stderr
                .take()
                .map(|x| Box::new(x) as Box<dyn std::io::Read + Send>),
        );
        let status = loop {
            if let Some(st) = child.try_wait().expect("wait kd-wallet-cli") {
                break st;
            }
            self.run_hooks();
            std::thread::sleep(Duration::from_millis(300));
        };
        let out_stdout = so.join().unwrap_or_default();
        let out_stderr = se.join().unwrap_or_default();
        let stdout = String::from_utf8_lossy(&out_stdout);
        let stderr = String::from_utf8_lossy(&out_stderr);
        let short: Vec<&str> = args.iter().map(|a| a.get(..24).unwrap_or(a)).collect();
        if !status.success() {
            return Err(format!(
                "kd-wallet-cli {wallet} {} failed ({:.1}s): {stderr}{stdout}",
                short.join(" "),
                t.elapsed().as_secs_f64()
            ));
        }
        assert!(
            !stderr.contains("INSECURE mock prover"),
            "kd-wallet-cli proved with the mock prover"
        );
        let v: Value = serde_json::from_str(stdout.trim())
            .map_err(|e| format!("wallet JSON ({e}): {stdout}"))?;
        // Addresses are ~2.4 kB and the mnemonic is secret: shorten / drop them in the log.
        let mut shown = v.clone();
        if let Some(o) = shown.as_object_mut() {
            o.remove("mnemonic");
            for k in ["address", "proof"] {
                if let Some(a) = o.get_mut(k)
                    && let Some(s) = a.as_str()
                {
                    *a = Value::String(format!("{}…", s.get(..24).unwrap_or(s)));
                }
            }
        }
        let mut shown = shown.to_string();
        if shown.len() > 600 {
            shown.truncate(600);
            shown.push('…');
        }
        log(format!(
            "wallet {wallet}@{} {} ({:.1}s): {shown}",
            self.nodes[node].name,
            short.join(" "),
            t.elapsed().as_secs_f64()
        ));
        Ok(v)
    }

    /// Polls `f` every 500 ms until it returns `Some`, panicking after `timeout`.
    pub fn wait<T>(
        &mut self,
        what: &str,
        timeout: Duration,
        mut f: impl FnMut(&mut Self) -> Option<T>,
    ) -> T {
        let deadline = Instant::now() + timeout;
        let t = Instant::now();
        loop {
            self.check_alive();
            self.run_hooks();
            if let Some(v) = f(self) {
                return v;
            }
            assert!(
                Instant::now() < deadline,
                "timed out after {:.0}s waiting for {what}; heights {:?}",
                t.elapsed().as_secs_f64(),
                self.heights()
            );
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// Runs the background checks once.
    pub fn run_hooks(&mut self) {
        let mut hooks = std::mem::take(&mut self.hooks);
        for h in &mut hooks {
            h(self);
        }
        hooks.append(&mut self.hooks);
        self.hooks = hooks;
    }

    /// Heights of every node (0 for nodes that do not answer).
    pub fn heights(&self) -> Vec<u64> {
        (0..self.nodes.len()).map(|i| self.height(i)).collect()
    }

    /// Checks that no running node process died.
    pub fn check_alive(&mut self) {
        for n in &mut self.nodes {
            if let Some(c) = n.child.as_mut()
                && let Some(s) = c.try_wait().expect("try_wait")
            {
                panic!(
                    "{} exited unexpectedly: {s:?} (log {})",
                    n.name,
                    n.log.display()
                );
            }
        }
        for (name, c) in &mut self.others {
            if let Some(s) = c.try_wait().expect("try_wait") {
                panic!("{name} exited unexpectedly: {s:?} (log {name}.log in the work directory)");
            }
        }
    }

    /// Indices of the running nodes.
    pub fn live(&self) -> Vec<usize> {
        (0..self.nodes.len()).filter(|&i| self.running(i)).collect()
    }

    /// Waits until every node of `set` has height ≥ `h` and they agree on the block `depth`
    /// below the lowest tip; returns that height.
    pub fn wait_converged_set(
        &mut self,
        set: &[usize],
        h: u64,
        depth: u64,
        timeout: Duration,
    ) -> u64 {
        let set = set.to_vec();
        self.wait(
            &format!("nodes {set:?} to converge at height {h}"),
            timeout,
            |d| {
                let hs: Vec<u64> = set.iter().map(|&i| d.height(i)).collect();
                let low = hs.iter().copied().min().unwrap_or(0);
                if low < h || low < depth {
                    return None;
                }
                let at = low - depth;
                let ids: Vec<Option<String>> = set.iter().map(|&i| d.block_id_at(i, at)).collect();
                (ids[0].is_some() && ids.iter().all(|x| *x == ids[0])).then_some(at)
            },
        )
    }

    /// [`Self::wait_converged_set`] over every running node.
    pub fn wait_converged(&mut self, h: u64, depth: u64, timeout: Duration) -> u64 {
        let set = self.live();
        self.wait_converged_set(&set, h, depth, timeout)
    }

    /// Height of the main-chain block of node `i` containing `txid`, searching from `from`.
    pub fn find_tx(&self, i: usize, txid: &str, from: u64) -> Option<(u64, Tx)> {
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

    /// Lines of node `i`'s log containing `pat`.
    pub fn log_lines(&self, i: usize, pat: &str) -> Vec<String> {
        std::fs::read_to_string(&self.nodes[i].log)
            .unwrap_or_default()
            .lines()
            .filter(|l| l.contains(pat))
            .map(str::to_owned)
            .collect()
    }

    /// Bytes on disk under `p`.
    pub fn du(p: &Path) -> u64 {
        let Ok(rd) = std::fs::read_dir(p) else {
            return std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        };
        rd.flatten()
            .map(|e| {
                let p = e.path();
                if p.is_dir() {
                    Self::du(&p)
                } else {
                    e.metadata().map(|m| m.len()).unwrap_or(0)
                }
            })
            .sum()
    }

    /// Starts another child process (killed with the devnet).
    pub fn spawn_other(&mut self, name: &str, mut c: Command) {
        let file = File::options()
            .create(true)
            .append(true)
            .open(self.path(&format!("{name}.log")))
            .expect("log");
        // Both streams: the aggregator logs to stdout, the daemons to stderr.
        let out = file.try_clone().expect("log");
        let child = c
            .stdin(Stdio::null())
            .stdout(out)
            .stderr(file)
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {name}: {e}"));
        log(format!("{name}: started pid {}", child.id()));
        self.others.push((name.to_owned(), child));
    }

    /// [`Self::spawn_other`] for a server that binds port 0 and prints `marker` followed by the
    /// address it bound (T10): returns that address.
    pub fn spawn_other_listening(
        &mut self,
        name: &str,
        c: Command,
        marker: &str,
    ) -> std::net::SocketAddr {
        let log = self.path(&format!("{name}.log"));
        let from = ports::log_len(&log);
        self.spawn_other(name, c);
        let child = &mut self.others.last_mut().expect("spawned").1;
        ports::wait_bound(child, &log, from, &[marker], ports::LISTEN_TIMEOUT)
            .map(|a| a[0])
            .unwrap_or_else(|e| panic!("{name}: {e}"))
    }

    /// Sends `sig` (`STOP`, `CONT`, …) to the other child `name`.
    pub fn signal_other(&self, name: &str, sig: &str) {
        if let Some((_, c)) = self.others.iter().find(|(n, _)| n == name) {
            let _ = Command::new("kill")
                .args([&format!("-{sig}"), &c.id().to_string()])
                .status();
        }
    }
}

/// Logs a line of a named component.
pub fn log_line(name: &str, msg: &str) {
    log(format!("{name}: {msg}"));
}

/// An amount from a wallet JSON field (string or number).
pub fn amount(v: &Value) -> u128 {
    v.as_str()
        .and_then(|s| s.parse().ok())
        .or_else(|| v.as_u64().map(u128::from))
        .unwrap_or_else(|| panic!("amount: {v}"))
}
