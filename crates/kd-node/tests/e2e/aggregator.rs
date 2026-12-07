//! The epoch aggregator of the v1 end-to-end test, selected by [`aggregator_kind`]:
//!
//! * [`AggKind::Binary`] (default): the S5 `krado-aggregator` binary in real mode
//!   (`ChainTracker` over the node's RPC, `T_E` ahead of time, `C_E` in epoch order, a fresh
//!   payout subaddress per epoch from `kd-wallet-rpc` `create_address`);
//! * [`AggKind::Harness`] (`KD_E2E_AGGREGATOR=harness`): a thread of the test process that
//!   follows the node with [`kd_epoch::native::ChainTracker`] (rewinding to a boundary checkpoint
//!   on reorganisations), proves each epoch with [`kd_epoch::Prover::prove_epoch`] (`C_E` over
//!   its own `C_{E−1}`, one fixed payout `pd`) and submits in epoch order. It records the time of
//!   every epoch proof with the leaf / inner / chain split (the clean per-epoch cost) and can
//!   hold its submissions without pausing its prover.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use jsonrpsee::core::client::ClientT;
use jsonrpsee_http_client::{HttpClient, HttpClientBuilder};
use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::params::Params;
use kd_consensus::state::{ChainState, ProofVerifier};
use kd_core::statement::{ChainStatement, TxStatement};
use kd_core::types::{BlockBody, EpochProof, Header, Proof, decode_witnesses};
use kd_epoch::native::ChainTracker;
use kd_epoch::prover::{NoStore, Progress, Prover};
use kd_epoch::statement::{PD, Pd, bytes_of, elements_n};
use kd_epoch::{Node, ParamSet};
use serde_json::{Value, json};

use super::procs::{Devnet, log};

/// Which aggregator the test runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AggKind {
    /// The in-process harness of this module.
    Harness,
    /// The `krado-aggregator` binary of S5 (in `KD_BIN_DIR`).
    Binary,
}

/// The aggregator of the test: `KD_E2E_AGGREGATOR=harness` or `binary` (default).
pub fn aggregator_kind() -> AggKind {
    match std::env::var("KD_E2E_AGGREGATOR").as_deref() {
        Ok("harness") => AggKind::Harness,
        Ok("binary") | Err(_) => AggKind::Binary,
        Ok(other) => panic!("KD_E2E_AGGREGATOR={other}: expected harness or binary"),
    }
}

/// One proven epoch (harness only).
#[derive(Clone, Debug)]
pub struct EpochRecord {
    /// Epoch.
    pub epoch: u64,
    /// `n(E)`.
    pub n: u64,
    /// `d(n)`.
    pub d: u32,
    /// Payee positions `P(n)`.
    pub payees: usize,
    /// Node proofs made (leaves + inner + the chain step).
    pub nodes: usize,
    /// Wall time of `prove_epoch`.
    pub prove_secs: f64,
    /// Sum of the leaf proving times.
    pub leaf_secs: f64,
    /// Sum of the inner proving times.
    pub inner_secs: f64,
    /// The chain step.
    pub chain_secs: f64,
    /// Chain proof bytes (`EpochProof.proof.bytes`).
    pub chain_bytes: usize,
    /// Largest node proof.
    pub max_node_bytes: usize,
    /// Tracker tip when proving started.
    pub tip_at_start: u64,
    /// 1-minute load average of the machine before and after the proof.
    pub load: (String, String),
}

/// The 1-minute load average (`/proc/loadavg`; empty elsewhere).
pub fn loadavg() -> String {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next().map(str::to_owned))
        .unwrap_or_default()
}

/// `s` without ANSI escape sequences (`ESC [ … letter`).
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\u{1b}' {
            for c in it.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Microseconds since 0001-01-01T00:00:00Z of a tracing UTC timestamp.
/// Accept exactly `YYYY-MM-DDTHH:MM:SS.ffffffZ`, optionally followed by log whitespace/text.
fn micros_of(line: &str) -> Option<u64> {
    let stamp = line.as_bytes().get(..27)?;
    for (at, expected) in [
        (4, b'-'),
        (7, b'-'),
        (10, b'T'),
        (13, b':'),
        (16, b':'),
        (19, b'.'),
        (26, b'Z'),
    ] {
        if stamp[at] != expected {
            return None;
        }
    }
    if line
        .as_bytes()
        .get(27)
        .is_some_and(|b| !b.is_ascii_whitespace())
    {
        return None;
    }
    let number = |range: std::ops::Range<usize>| {
        stamp.get(range)?.iter().try_fold(0_u64, |value, &digit| {
            if !digit.is_ascii_digit() {
                return None;
            }
            value.checked_mul(10)?.checked_add(u64::from(digit - b'0'))
        })
    };
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second, micros) = (
        number(11..13)?,
        number(14..16)?,
        number(17..19)?,
        number(20..26)?,
    );
    if !(1..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let max_day = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1..=max_day).contains(&day) {
        return None;
    }
    let before_month = [0_u64, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let previous_year = year.checked_sub(1)?;
    let days = previous_year
        .checked_mul(365)?
        .checked_add(previous_year / 4)?
        .checked_sub(previous_year / 100)?
        .checked_add(previous_year / 400)?
        .checked_add(*before_month.get(usize::try_from(month.checked_sub(1)?).ok()?)?)?
        .checked_add(u64::from(leap && month > 2))?
        .checked_add(day.checked_sub(1)?)?;
    days.checked_mul(24)?
        .checked_add(hour)?
        .checked_mul(60)?
        .checked_add(minute)?
        .checked_mul(60)?
        .checked_add(second)?
        .checked_mul(1_000_000)?
        .checked_add(micros)
}

/// Per-epoch timeline of the binary from its log: the FIRST start of an epoch's work
/// (`epoch E: n = … leaves`) to each submission (`epoch E: epoch proof of B bytes submitted`),
/// in wall-clock milliseconds (includes the wait for `C_{E−1}`), with the logged sizes.
/// Starts and node counts/time sums remain cumulative per epoch across retries and manifest
/// changes. They are not the cost of one successful attempt. A submission before its first
/// start has an unavailable (`null`) duration and an explicit timing qualification.
pub fn binary_epochs(log: &std::path::Path) -> Vec<Value> {
    let text = std::fs::read_to_string(log).unwrap_or_default();
    let mut start: BTreeMap<u64, (u64, String)> = BTreeMap::new();
    // Per epoch: proven nodes and the summed proving time (ms) of leaves, inner nodes, chain.
    let mut nodes: BTreeMap<u64, (u64, [u64; 3])> = BTreeMap::new();
    let mut out = Vec::new();
    for raw in text.lines() {
        let l = strip_ansi(raw);
        let l = l.as_str();
        let Some(i) = l.find("epoch ") else { continue };
        let rest = &l[i + 6..];
        let Some((e, tail)) = rest.split_once(": ") else {
            continue;
        };
        let Ok(e) = e.parse::<u64>() else { continue };
        let Some(t) = micros_of(l) else { continue };
        if tail.starts_with("n = ") {
            start.entry(e).or_insert((t, tail.to_owned()));
        } else if let Some(node) = tail.strip_prefix("node (")
            && let Some((pos, rest)) = node.split_once(") proven in ")
            && let Some(level) = pos.split(", ").next().and_then(|x| x.parse::<u64>().ok())
            && let Some(ms) = rest.split(' ').next().and_then(millis)
        {
            let k = match level {
                0 => 2,
                1 => 0,
                _ => 1,
            };
            let entry = nodes.entry(e).or_default();
            entry.0 += 1;
            entry.1[k] += ms;
        } else if tail.starts_with("epoch proof of ")
            && let Some((t0, what)) = start.get(&e)
        {
            let ms = t.checked_sub(*t0).map(|micros| micros / 1000);
            let (n, sums) = nodes.get(&e).copied().unwrap_or_default();
            let mut record = json!({
                "epoch": e, "work": what, "start_to_submit_ms": ms, "submitted": tail,
                "nodes_proven": n, "leaf_ms": sums[0], "inner_ms": sums[1], "chain_ms": sums[2],
            });
            if ms.is_none() {
                record["timing_qualification"] = json!(
                    "submission timestamp precedes first-work timestamp; wall-clock duration unavailable"
                );
            }
            out.push(record);
        }
    }
    out
}

/// The manifests the binary started epochs with, from its log
/// (`epoch E: n = … leaves, d = …, task level …, manifest <first 8 bytes hex>`): epoch → the
/// id prefixes (one per branch it proved the epoch on).
pub fn binary_manifests(
    log: &std::path::Path,
) -> BTreeMap<u64, std::collections::BTreeSet<String>> {
    let text = std::fs::read_to_string(log).unwrap_or_default();
    let mut out: BTreeMap<u64, std::collections::BTreeSet<String>> = BTreeMap::new();
    for raw in text.lines() {
        let l = strip_ansi(raw);
        let Some(i) = l.find("epoch ") else { continue };
        let Some((e, tail)) = l[i + 6..].split_once(": ") else {
            continue;
        };
        let (Ok(e), true) = (e.parse::<u64>(), tail.starts_with("n = ")) else {
            continue;
        };
        if let Some((_, m)) = tail.rsplit_once("manifest ") {
            out.entry(e).or_default().insert(m.trim().to_owned());
        }
    }
    out
}

/// Milliseconds of a decimal seconds string (`"3.26"`).
fn millis(s: &str) -> Option<u64> {
    let (int, frac) = s.split_once('.').unwrap_or((s, "0"));
    let int: u64 = int.parse().ok()?;
    let mut f = frac
        .chars()
        .chain(std::iter::repeat('0'))
        .take(3)
        .collect::<String>();
    f.retain(|c| c.is_ascii_digit());
    Some(int * 1000 + f.parse::<u64>().ok()?)
}

/// A submission (harness only).
#[derive(Clone, Debug)]
pub struct Submission {
    /// Epoch.
    pub epoch: u64,
    /// Node height at submission.
    pub height: u64,
    /// Test time.
    pub at: f64,
    /// Outcome.
    pub outcome: String,
}

/// State shared with the harness thread.
#[derive(Debug, Default)]
pub struct Shared {
    /// Key generation time.
    pub keygen_secs: Option<f64>,
    /// Proven epochs.
    pub records: Vec<EpochRecord>,
    /// Submissions.
    pub submissions: Vec<Submission>,
    /// Rewinds `(from, fork, to)`.
    pub rewinds: Vec<(u64, u64, u64)>,
    /// Epochs whose own proof was dropped by a rewind.
    pub dropped: Vec<u64>,
    /// The epoch being proven.
    pub proving: Option<u64>,
    /// Followed tip.
    pub tip: u64,
    /// The thread failed.
    pub error: Option<String>,
    /// Do not submit while set.
    pub hold: bool,
}

/// The running aggregator.
pub struct Aggregator {
    /// Kind.
    pub kind: AggKind,
    shared: Arc<Mutex<Shared>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Aggregator {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // The thread may be in the middle of an epoch proof: do not wait for it.
        drop(self.thread.take());
    }
}

/// Settings of the aggregator.
#[derive(Clone, Debug)]
pub struct AggConfig {
    /// Node RPC URL.
    pub rpc: String,
    /// Consensus parameters of the devnet.
    pub params: Params,
    /// Payout `pd` (32 bytes) of the harness, and of the binary without `payout_rpc`.
    pub payout: [u8; 52],
    /// Wallet RPC URL (with `user:pass@`) giving the binary a fresh payout subaddress per epoch.
    pub payout_rpc: Option<String>,
    /// Concurrent node proofs of the binary (`--jobs`).
    pub jobs: usize,
    /// Prover threads (reported; the harness proves on the test process's global rayon pool,
    /// sized by `RAYON_NUM_THREADS`; the binary gets it in its environment).
    pub threads: usize,
    /// Work directory.
    pub work: PathBuf,
    /// Log file.
    pub log: PathBuf,
}

pub fn lock(m: &Mutex<Shared>) -> std::sync::MutexGuard<'_, Shared> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Aggregator {
    /// Starts the aggregator of `kind`.
    pub fn start(d: &mut Devnet, kind: AggKind, cfg: AggConfig) -> Self {
        let shared = Arc::new(Mutex::new(Shared::default()));
        let stop = Arc::new(AtomicBool::new(false));
        std::fs::create_dir_all(&cfg.work).expect("work dir");
        let thread = match kind {
            AggKind::Harness => {
                let (sh, st) = (Arc::clone(&shared), Arc::clone(&stop));
                Some(
                    std::thread::Builder::new()
                        .name("e2e-aggregator".into())
                        .spawn(move || {
                            let r = harness(&cfg, &sh, &st);
                            if let Err(e) = r {
                                hlog(&cfg, &format!("FAILED: {e}"));
                                lock(&sh).error = Some(e);
                            }
                        })
                        .expect("spawn harness"),
                )
            }
            AggKind::Binary => {
                let mut c = Command::new(d.bin.join("krado-aggregator"));
                c.args(["--network", "devnet", "--rpc", &cfg.rpc]);
                match &cfg.payout_rpc {
                    Some(url) => c.args(["--payout-wallet-rpc", url]),
                    None => c.args(["--payout", &hex::encode(cfg.payout)]),
                };
                c.arg("--work-dir")
                    .arg(&cfg.work)
                    .args(["--jobs", &cfg.jobs.max(1).to_string(), "--poll", "2"])
                    .args(["--prove-depth", &cfg.params.epoch_min_depth.to_string()])
                    .env("RAYON_NUM_THREADS", cfg.threads.to_string())
                    .env("RUST_LOG", "info")
                    .env("NO_COLOR", "1");
                d.spawn_other("aggregator", c);
                None
            }
        };
        Self {
            kind,
            shared,
            stop,
            thread,
        }
    }

    /// Hold (or release) submissions. The binary is paused (`SIGSTOP`) instead.
    pub fn hold(&self, d: &Devnet, on: bool) {
        match self.kind {
            AggKind::Harness => lock(&self.shared).hold = on,
            AggKind::Binary => d.signal_other("aggregator", if on { "STOP" } else { "CONT" }),
        }
    }

    /// Panics if the harness thread failed.
    pub fn check(&self) {
        if let Some(e) = &lock(&self.shared).error {
            panic!("aggregator harness failed: {e}");
        }
    }

    /// The shared state (for background checks).
    pub fn shared(&self) -> Arc<Mutex<Shared>> {
        Arc::clone(&self.shared)
    }

    /// Runs `f` on the shared state.
    pub fn with<T>(&self, f: impl FnOnce(&Shared) -> T) -> T {
        f(&lock(&self.shared))
    }

    /// Whether the harness holds its own proof of `epoch` (always false for the binary).
    pub fn has_proof(&self, epoch: u64) -> bool {
        self.with(|s| s.records.iter().any(|r| r.epoch == epoch) && !s.dropped.contains(&epoch))
    }
}

fn hlog(cfg: &AggConfig, msg: &str) {
    log(format!("aggregator: {msg}"));
    use std::io::Write;
    if let Ok(mut f) = std::fs::File::options()
        .create(true)
        .append(true)
        .open(&cfg.log)
    {
        let _ = writeln!(f, "[{:>7.1}s] {msg}", super::procs::elapsed());
    }
}

/// Accepts every proof (the followed node verified them before the blocks became part of its
/// main chain; the circuits verify every transaction proof again). Only for following the
/// test's own node.
struct NodeTrusted;

impl ProofVerifier for NodeTrusted {
    fn verify_tx(&self, _: &TxStatement, _: &Proof) -> bool {
        true
    }
    fn verify_epoch(&self, _: &ChainStatement, _: &Proof) -> bool {
        true
    }
}

/// A PoW hash below every target (the node checked the PoW of its main chain).
const TRUSTED_POW: [u8; 32] = [0; 32];

struct Rpc {
    rt: tokio::runtime::Runtime,
    c: HttpClient,
}

impl Rpc {
    fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        self.rt.block_on(async {
            let p = if params.is_null() {
                jsonrpsee::rpc_params![]
            } else {
                jsonrpsee::rpc_params![params]
            };
            self.c
                .request::<Value, _>(method, p)
                .await
                .map_err(|e| format!("{method}: {e}"))
        })
    }

    fn blocks(&self, from: u64, count: u64) -> Result<Vec<([u8; 48], Header, BlockBody)>, String> {
        let v = self.call("get_blocks", json!({"from": from, "count": count}))?;
        let mut out = Vec::new();
        for b in v.as_array().ok_or("get_blocks: not an array")? {
            let hx = |k: &str| -> Result<Vec<u8>, String> {
                hex::decode(b[k].as_str().ok_or(format!("get_blocks: {k}"))?)
                    .map_err(|e| e.to_string())
            };
            let id: [u8; 48] = hx("id")?.try_into().map_err(|_| "id length")?;
            let header = Header::decode(&hx("header")?).map_err(|e| e.to_string())?;
            let body = BlockBody::decode(&hx("body")?).map_err(|e| e.to_string())?;
            out.push((id, header, body));
        }
        Ok(out)
    }

    fn id_at(&self, h: u64) -> Result<Option<[u8; 48]>, String> {
        Ok(self.blocks(h, 1)?.pop().map(|b| b.0))
    }
}

/// The harness thread.
#[allow(clippy::too_many_lines)]
fn harness(cfg: &AggConfig, sh: &Mutex<Shared>, stop: &AtomicBool) -> Result<(), String> {
    let rpc = Rpc {
        rt: tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?,
        c: HttpClientBuilder::default()
            .request_timeout(Duration::from_secs(300))
            .max_response_size(512 << 20)
            .max_request_size(64 << 20)
            .build(&cfg.rpc)
            .map_err(|e| e.to_string())?,
    };
    let pd: Pd = elements_n::<PD>(&cfg.payout).ok_or("payout pd is not canonical")?;
    hlog(
        cfg,
        &format!("key generation (ParamSet::V1, {} threads)", cfg.threads),
    );
    let t = Instant::now();
    let prover = Prover::new(ParamSet::V1, &mut |g| {
        hlog(cfg, &format!("keygen {} {:?}", g.id.name(), g.heights));
    })
    .map_err(|e| format!("keygen: {e}"))?;
    let keygen = t.elapsed().as_secs_f64();
    lock(sh).keygen_secs = Some(keygen);
    hlog(cfg, &format!("keys generated and pinned in {keygen:.0} s"));

    let len = cfg.params.epoch_len;
    let min_depth = cfg.params.epoch_min_depth;
    let c = PoseidonCrypto;
    let (gid, gh, gb) = rpc.blocks(0, 1)?.pop().ok_or("no genesis")?;
    let state = ChainState::from_genesis(cfg.params.clone(), &c, &gh, &gb)
        .map_err(|e| format!("genesis: {e}"))?;
    let mut tracker = ChainTracker::from_genesis(state, &gh).map_err(|e| e.to_string())?;
    tracker.set_retain(u64::MAX);
    let genesis = tracker.clone();
    let mut ids: Vec<[u8; 48]> = vec![gid];
    let mut checkpoints: BTreeMap<u64, ChainTracker> = BTreeMap::new();
    let mut own: BTreeMap<u64, (Node, EpochProof)> = BTreeMap::new();

    while !stop.load(Ordering::SeqCst) {
        // 1. Follow the node (rewind on a reorganisation).
        let info = rpc.call("get_info", Value::Null)?;
        let node_h = info["height"].as_u64().ok_or("get_info height")?;
        let my_h = ids.len() as u64 - 1;
        let id_of = |ids: &[[u8; 48]], h: u64| ids.get(usize::try_from(h).ok()?).copied();
        if rpc.id_at(my_h)? != id_of(&ids, my_h) {
            let mut fork = my_h.min(node_h);
            while fork > 0 && rpc.id_at(fork)? != id_of(&ids, fork) {
                fork -= 1;
            }
            tracker = checkpoints
                .range(..=fork)
                .next_back()
                .map_or_else(|| genesis.clone(), |(_, t)| t.clone());
            let to = tracker.state().tip().height;
            ids.truncate(usize::try_from(to + 1).unwrap_or(usize::MAX));
            let _ = checkpoints.split_off(&(to + 1));
            let gone: Vec<u64> = own
                .keys()
                .copied()
                .filter(|e| (e + 1) * len - 1 > fork)
                .collect();
            for e in &gone {
                own.remove(e);
            }
            hlog(
                cfg,
                &format!(
                    "node reorganised: tip {my_h} → fork {fork}, rewound to {to}; own proofs dropped {gone:?}"
                ),
            );
            let mut s = lock(sh);
            s.rewinds.push((my_h, fork, to));
            s.dropped.extend(gone);
        }
        let mut applied = 0u64;
        while (ids.len() as u64) <= node_h && applied < 200 {
            let from = ids.len() as u64;
            let page = rpc.blocks(from, (node_h + 1 - from).min(50))?;
            if page.is_empty() {
                break;
            }
            let mut moved = false;
            for (id, header, body) in page {
                if header.prev_id != *ids.last().ok_or("ids")? {
                    break; // the node switched branches meanwhile: next round rewinds
                }
                let ws = match rpc.call("get_witnesses", json!({"id": hex::encode(id)})) {
                    Ok(v) => {
                        let b = hex::decode(v["witnesses"].as_str().ok_or("witnesses")?)
                            .map_err(|e| e.to_string())?;
                        decode_witnesses(&b, body.txs.len()).map_err(|e| e.to_string())?
                    }
                    Err(_) if body.txs.is_empty() => Vec::new(),
                    Err(e) => return Err(format!("block {}: {e}", header.height)),
                };
                tracker
                    .apply(&c, &NodeTrusted, &header, &body, &ws, &TRUSTED_POW)
                    .map_err(|e| format!("block {} rejected natively: {e}", header.height))?;
                ids.push(id);
                if (header.height + 1).is_multiple_of(len) {
                    checkpoints.insert(header.height, tracker.clone());
                    while checkpoints.len() > 4 {
                        checkpoints.pop_first();
                    }
                }
                applied += 1;
                moved = true;
            }
            if !moved {
                break;
            }
        }
        let tip = ids.len() as u64 - 1;
        lock(sh).tip = tip;

        // 2. Submit own proofs in epoch order.
        if !lock(sh).hold {
            let mut e = info["epochs_proven"].as_u64().ok_or("epochs_proven")?;
            while let Some((_, proof)) = own.get(&e) {
                let ei = rpc.call("get_epoch_info", json!({"epoch": e}))?;
                if ei["claimed"].as_bool() == Some(true) || ei["pending"].as_bool() == Some(true) {
                    e += 1;
                    continue;
                }
                if ei["eligible"].as_bool() != Some(true) {
                    break;
                }
                let r = rpc.call(
                    "submit_epoch_proof",
                    json!({"object": hex::encode(proof.encode())}),
                );
                let outcome = match &r {
                    Ok(v) => v.to_string(),
                    Err(err) => format!("error: {err}"),
                };
                hlog(
                    cfg,
                    &format!(
                        "epoch {e}: submitted {} B at node height {node_h}: {outcome}",
                        proof.proof.bytes.len()
                    ),
                );
                lock(sh).submissions.push(Submission {
                    epoch: e,
                    height: node_h,
                    at: super::procs::elapsed(),
                    outcome,
                });
                if r.is_err() {
                    break;
                }
                e += 1;
            }
        }

        // 3. Prove the next epoch without an own proof once it is `epoch_min_depth` deep.
        let next = (0..).find(|e| !own.contains_key(e)).unwrap_or(0);
        let last = (next + 1) * len - 1;
        if last + min_depth <= tip {
            let data = tracker
                .epoch_data(next)
                .ok_or_else(|| format!("epoch {next}: no epoch data"))?;
            let prev = next
                .checked_sub(1)
                .and_then(|p| own.get(&p))
                .map(|(n, _)| n);
            hlog(cfg, &format!("epoch {next}: proving (tip {tip})"));
            let load0 = loadavg();
            lock(sh).proving = Some(next);
            let t = Instant::now();
            let mut sums = [Duration::ZERO; 3];
            let mut nodes = 0usize;
            let mut max_bytes = 0usize;
            let out = prover
                .prove_epoch(&data, prev, &pd, &mut NoStore, &mut |p| {
                    if let Progress::Node(n) = p {
                        let k = match n.level {
                            0 => 2,
                            1 => 0,
                            _ => 1,
                        };
                        sums[k] += n.prove;
                        nodes += 1;
                        max_bytes = max_bytes.max(n.bytes);
                    }
                })
                .map_err(|e| format!("epoch {next}: prove_epoch: {e}"))?;
            let secs = t.elapsed().as_secs_f64();
            lock(sh).proving = None;
            let payees: Vec<[u8; 52]> = out
                .payees
                .iter()
                .map(|p| {
                    let mut b = [0u8; 52];
                    b.copy_from_slice(&bytes_of(p));
                    b
                })
                .collect();
            let ep = EpochProof {
                epoch: next,
                n_leaves: out.n,
                payees,
                proof: Proof {
                    system_id: 2,
                    bytes: out.chain.bytes.clone(),
                },
            };
            ep.check_form().map_err(|e| format!("epoch {next}: {e}"))?;
            let rec = EpochRecord {
                epoch: next,
                n: out.n,
                d: out.d,
                payees: ep.payees.len(),
                nodes,
                prove_secs: secs,
                leaf_secs: sums[0].as_secs_f64(),
                inner_secs: sums[1].as_secs_f64(),
                chain_secs: sums[2].as_secs_f64(),
                chain_bytes: out.chain.bytes.len(),
                max_node_bytes: max_bytes,
                tip_at_start: tip,
                load: (load0, loadavg()),
            };
            hlog(cfg, &format!("epoch {next}: proven {rec:?}"));
            {
                let mut s = lock(sh);
                s.records.push(rec);
                s.dropped.retain(|&x| x != next);
            }
            own.insert(next, (out.chain, ep));
            continue;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    Ok(())
}

#[cfg(test)]
mod timestamp_tests {
    use super::{binary_epochs, micros_of};
    use serde_json::json;

    #[test]
    fn utc_timestamp_calendar_boundaries() {
        for (start, finish, expected) in [
            (
                "2026-11-23T23:57:38.138811Z",
                "2026-11-24T00:00:00.399430Z",
                142_260_619,
            ),
            (
                "2026-04-30T23:59:59.999999Z",
                "2026-05-01T00:00:00.000000Z",
                1,
            ),
            (
                "2026-12-31T23:59:59.999999Z",
                "2027-01-01T00:00:00.000000Z",
                1,
            ),
            (
                "2000-02-28T23:59:59.999999Z",
                "2000-02-29T00:00:00.000000Z",
                1,
            ),
            (
                "2000-02-29T23:59:59.999999Z",
                "2000-03-01T00:00:00.000000Z",
                1,
            ),
            (
                "1900-02-28T23:59:59.999999Z",
                "1900-03-01T00:00:00.000000Z",
                1,
            ),
        ] {
            assert_eq!(
                micros_of(finish).unwrap() - micros_of(start).unwrap(),
                expected
            );
        }
        assert_eq!(micros_of("0001-01-01T00:00:00.000000Z"), Some(0));
        assert_eq!(
            micros_of("9999-12-31T23:59:59.999999Z"),
            Some(315_537_897_599_999_999)
        );
        assert_eq!(
            micros_of("2026-11-24T00:00:00.399430Z INFO test"),
            micros_of("2026-11-24T00:00:00.399430Z")
        );
    }

    #[test]
    fn utc_timestamp_rejects_malformed_and_out_of_range() {
        for invalid in [
            "",
            "2026-11-24T00:00:00Z",
            "2026-11-24T00:00:00.12345Z",
            "2026-11-24T00:00:00.1234567Z",
            "2026/11-24T00:00:00.123456Z",
            "2026-11-24 00:00:00.123456Z",
            "2026-11-24T00-00:00.123456Z",
            "2026-11-24T00:00:00,123456Z",
            "2026-11-24T00:00:00.123456+00:00",
            "2026-11-24T00:00:00.123456z",
            "2026-11-24T00:00:00.123456Zextra",
            "+026-11-24T00:00:00.123456Z",
            "0000-01-01T00:00:00.000000Z",
            "10000-01-01T00:00:00.000000Z",
            "2026-00-24T00:00:00.123456Z",
            "2026-13-24T00:00:00.123456Z",
            "2026-11-00T00:00:00.123456Z",
            "2026-11-31T00:00:00.123456Z",
            "2026-02-29T00:00:00.123456Z",
            "1900-02-29T00:00:00.123456Z",
            "2026-11-24T24:00:00.123456Z",
            "2026-11-24T00:60:00.123456Z",
            "2026-11-24T00:00:60.123456Z",
            "2026-11-24T00:00:00.12345xZ",
            "２０２６-11-24T00:00:00.123456Z",
        ] {
            assert_eq!(micros_of(invalid), None, "accepted {invalid:?}");
        }
    }

    #[test]
    fn binary_epochs_preserves_cumulative_work_across_midnight_and_retries() {
        let directory = tempfile::tempdir().unwrap();
        let log = directory.path().join("aggregator.log");
        std::fs::write(&log, concat!(
            "2026-11-23T23:57:38.138811Z INFO epoch 19: n = 3 leaves, manifest first\n",
            "2026-11-23T23:58:00.000000Z INFO epoch 19: node (1, 0) proven in 1.250 seconds\n",
            "2026-11-23T23:59:00.000000Z INFO epoch 19: n = 4 leaves, manifest retry\n",
            "2026-11-23T23:59:10.000000Z INFO epoch 19: node (2, 0) proven in 2.500 seconds\n",
            "2026-11-24T00:00:00.399430Z INFO epoch 19: epoch proof of 1578496 bytes submitted: Accepted\n",
            "2026-11-24T00:00:01.000000Z INFO epoch 19: node (0, 0) proven in 0.750 seconds\n",
            "2026-11-24T00:00:02.399430Z INFO epoch 19: epoch proof of 1578496 bytes submitted: Accepted\n",
        )).unwrap();
        let records = binary_epochs(&log);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0]["start_to_submit_ms"], json!(142_260));
        assert_eq!(records[1]["start_to_submit_ms"], json!(144_260));
        for record in &records {
            assert_eq!(record["work"], json!("n = 3 leaves, manifest first"));
            assert_eq!(record["leaf_ms"], json!(1250));
            assert_eq!(record["inner_ms"], json!(2500));
            assert!(record.get("timing_qualification").is_none());
        }
        assert_eq!(records[0]["nodes_proven"], json!(2));
        assert_eq!(records[0]["chain_ms"], json!(0));
        assert_eq!(records[1]["nodes_proven"], json!(3));
        assert_eq!(records[1]["chain_ms"], json!(750));
    }

    #[test]
    fn binary_epochs_marks_backwards_clock_unavailable() {
        let directory = tempfile::tempdir().unwrap();
        let log = directory.path().join("aggregator.log");
        std::fs::write(&log, concat!(
            "2026-11-24T00:00:01.000000Z INFO epoch 1: n = 1 leaves\n",
            "2026-11-24T00:00:00.000000Z INFO epoch 1: epoch proof of 10 bytes submitted: Accepted\n",
            "2026-11-24T00:00:01.000999Z INFO epoch 1: epoch proof of 10 bytes submitted: Accepted\n",
        )).unwrap();
        let records = binary_epochs(&log);
        assert_eq!(records.len(), 2);
        assert!(records[0]["start_to_submit_ms"].is_null());
        assert!(
            records[0]["timing_qualification"]
                .as_str()
                .unwrap()
                .contains("precedes first-work")
        );
        assert_eq!(records[1]["start_to_submit_ms"], json!(0));
        assert!(records[1].get("timing_qualification").is_none());
    }
}
