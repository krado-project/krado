//! Built-in miner thread: block templates from the node, RandomX search with [`Miner::solve`],
//! found blocks submitted to the node and announced.
//!
//! The template is rebuilt whenever the tip changes (watched through the network service's
//! tip channel), every [`MinerConfig::refresh`] (to pick up new mempool transactions), and
//! after every found block. The miner never runs ahead of the wall clock: when the earliest
//! valid timestamp (median-time-past + 1) is in the future it waits instead of producing
//! blocks the node would reject as too far in the future.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use kd_consensus::state::{ConsensusCrypto, ProofVerifier};
use kd_core::types::WideDigest;
use tokio::sync::watch;

use crate::chain::BlockId;
use crate::node::{NodeCore, PowHasher, SubmitOutcome};
use crate::pow::{Miner, MiningMode};
use crate::rpc::Shared;

/// Miner settings.
#[derive(Clone, Debug)]
pub struct MinerConfig {
    /// RandomX mode.
    pub mode: MiningMode,
    /// Hashing threads.
    pub threads: usize,
    /// Payment destination of the miner output.
    pub miner_pd: WideDigest,
    /// Template refresh interval.
    pub refresh: Duration,
    /// Mean pause after each block this miner found before mining the next one (zero: none);
    /// the pause is drawn uniformly from `[0, 2·delay)`, so that two paced miners do not
    /// extend competing branches in lockstep. A local testing aid that slows down devnets
    /// (whose minimum difficulty is low, D118) or test networks with a trivial target; not a
    /// consensus rule.
    pub delay: Duration,
}

/// A running miner.
#[derive(Debug)]
pub struct MinerHandle {
    stop: Arc<AtomicBool>,
    stale: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    watcher: tokio::task::JoinHandle<()>,
}

impl MinerHandle {
    /// Stops the miner and waits for its thread (blocking; call from `spawn_blocking`).
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.stale.store(true, Ordering::SeqCst);
        self.watcher.abort();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Starts the miner. Must be called within a Tokio runtime. `on_block` is called after a
/// found block became the new tip (e.g. to announce it).
pub fn spawn<C, V, P>(
    node: Shared<C, V, P>,
    cfg: MinerConfig,
    mut tip: watch::Receiver<BlockId>,
    on_block: Box<dyn Fn() + Send>,
) -> std::io::Result<MinerHandle>
where
    C: ConsensusCrypto + Send + Sync + 'static,
    V: ProofVerifier + Send + Sync + 'static,
    P: PowHasher + Send + Sync + 'static,
{
    let stop = Arc::new(AtomicBool::new(false));
    let stale = Arc::new(AtomicBool::new(false));
    let current: Arc<Mutex<BlockId>> = Arc::new(Mutex::new([0; kd_core::field::ID_BYTES]));

    let watcher = {
        let stale = Arc::clone(&stale);
        let current = Arc::clone(&current);
        let refresh = cfg.refresh;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    r = tip.changed() => {
                        if r.is_err() {
                            return;
                        }
                        let new = *tip.borrow_and_update();
                        if current.lock().map_or(true, |c| *c != new) {
                            stale.store(true, Ordering::SeqCst);
                        }
                    }
                    () = tokio::time::sleep(refresh) => stale.store(true, Ordering::SeqCst),
                }
            }
        })
    };

    let thread = {
        let stop = Arc::clone(&stop);
        let stale = Arc::clone(&stale);
        std::thread::Builder::new()
            .name("miner".into())
            .spawn(move || mine_loop(&node, &cfg, &stop, &stale, &current, &*on_block))?
    };
    Ok(MinerHandle {
        stop,
        stale,
        thread: Some(thread),
        watcher,
    })
}

fn mine_loop<C, V, P>(
    node: &Arc<Mutex<NodeCore<C, V, P>>>,
    cfg: &MinerConfig,
    stop: &AtomicBool,
    stale: &AtomicBool,
    current: &Mutex<BlockId>,
    on_block: &dyn Fn(),
) where
    C: ConsensusCrypto,
    V: ProofVerifier,
    P: PowHasher,
{
    let miner = Miner::new(cfg.mode, cfg.threads);
    tracing::info!(mode = ?cfg.mode, threads = cfg.threads, "miner started");
    while !stop.load(Ordering::SeqCst) {
        stale.store(false, Ordering::SeqCst);
        let extra = getrandom::u64().unwrap_or(0).to_le_bytes().to_vec();
        let template = {
            let n = crate::fatal::lock(node);
            n.block_template(cfg.miner_pd, now_secs(), extra)
                .map(|(h, b, w)| (h, b, w, kd_pow::rx_key(&n.next_seed_id()), n.next_target()))
        };
        let Ok((header, body, witnesses, seed, target)) = template else {
            tracing::warn!("miner: no block template");
            pause(stop, stale, Duration::from_secs(1));
            continue;
        };
        if let Ok(mut c) = current.lock() {
            *c = header.prev_id;
        }
        let ahead = header.timestamp.saturating_sub(now_secs());
        if ahead > 0 {
            // Median-time-past is ahead of the clock: wait rather than mine a future block.
            pause(stop, stale, Duration::from_secs(ahead));
            continue;
        }
        let Some(solved) = miner.solve(&header, &seed, target, stale, u64::MAX) else {
            continue;
        };
        let height = solved.height;
        let result = crate::fatal::lock(node).submit_block(solved, body, witnesses);
        match result {
            Ok(SubmitOutcome::NewTip { .. }) => {
                tracing::info!(height, "mined a block");
                on_block();
                if !cfg.delay.is_zero() {
                    let mean = u64::try_from(cfg.delay.as_millis()).unwrap_or(u64::MAX);
                    let ms = getrandom::u64().unwrap_or(0) % mean.saturating_mul(2).max(1);
                    pause(stop, &AtomicBool::new(false), Duration::from_millis(ms));
                }
            }
            Ok(SubmitOutcome::SideBranch) => tracing::info!(height, "mined a side block"),
            Err(e) => tracing::warn!(height, "mined block rejected: {e}"),
        }
    }
    tracing::info!("miner stopped");
}

/// Sleeps up to `d`, waking early when `stop` or `stale` is set.
fn pause(stop: &AtomicBool, stale: &AtomicBool, d: Duration) {
    let step = Duration::from_millis(50);
    let mut left = d;
    while !left.is_zero() && !stop.load(Ordering::SeqCst) && !stale.load(Ordering::SeqCst) {
        let s = left.min(step);
        std::thread::sleep(s);
        left = left.saturating_sub(s);
    }
}
