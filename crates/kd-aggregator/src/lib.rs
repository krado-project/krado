//! Epoch aggregator (spec 05 §5.10, 04 §4.5; D65, D70, D76): follows a node over JSON-RPC,
//! proves the transition tree `T_E` and the chain proof `C_E` of its epochs with the real
//! D65/D76 relations of `kd-epoch`, and submits the epoch proofs with their positional payee
//! lists, which the node relays to miners.
//!
//! * [`follow`] keeps the native chain data (`kd_epoch::native::ChainTracker`) next to the
//!   node, following reorganisations.
//! * [`backend`] proves, verifies and stores single nodes (`EpochWork`, `Backend`), and is
//!   the `kd-epoch`-backed implementation of the overlay's `NodeProver`/`NodeVerifier`/
//!   `ChainSource`/`EpochSink` (`kd-agg-net`).
//! * [`solo`] schedules a solo participant's work node by node: `T_E` ahead of time (leaves
//!   once `last(E)` is `prove_depth` deep, inner nodes as their children complete, several
//!   epochs at once), `C_E` as soon as `C_{E−1}` is known.
//! * [`Role::Overlay`] runs the overlay participant of `kd-agg-net` instead (open overlay,
//!   closed-group coordinator or helper) on the same backend.
//! * [`store`] is the resumable work directory (node proofs keyed by `manifest_id`), [`keys`]
//!   the key cache, [`payout`] the per-epoch payout destinations (fresh subaddresses, 07 §7.8),
//!   [`seeds`] the release lists of overlay seeds (06 §6.10.1, D185).
//!
//! Epoch proofs are submitted in epoch order: `C_E` only once the node holds a proof of
//! `E − 1` (pending or claimed), so claims stay in order (05 §5.10). Failing epochs back off
//! exponentially ([`Retry`]) without blocking later ones. Every RPC response is bounded
//! ([`Config::max_response_bytes`]).
//!
//! [`ProofMode::InsecureMock`] is the devnet stand-in for a node run with
//! `--insecure-mock-proofs`: the proof bytes are the encoded chain statement.

pub mod backend;
pub mod follow;
pub mod keys;
pub mod payout;
pub mod rpc;
pub mod seeds;
pub mod solo;
pub mod store;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kd_agg_net::manifest::{Manifest, ManifestSource, RpcManifestSource};
use kd_agg_net::payee::Pd;
use kd_agg_net::proof::{ChainSource, ProveError};
use kd_agg_net::runtime::{Backends, OverlayConfig, OverlayHandle};
use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::params::Params;
use kd_consensus::state::EPOCH_SYSTEM_ID;
use kd_core::statement::ChainStatement;
use kd_core::types::{EpochProof, Proof};
use kd_epoch::ParamSet;
use kd_epoch::prover::Prover;
use tokio::sync::mpsc;

pub use backend::{Backend, EpochWork, NodeEvent};
pub use follow::Follower;
pub use payout::{PayoutSource, parse_payout};
pub use rpc::{BLOCKS_PER_PAGE, MAX_RESPONSE_BYTES, NodeCall, NodeRpc, response_bound};
pub use store::DiskStore;

use crate::rpc::{EpochInfo, Submission};
use crate::solo::{ChainStep, Job, JobOk, SoloEpoch, run_job};

/// Aggregator errors.
#[derive(Debug, thiserror::Error)]
pub enum AggError {
    /// RPC transport or method error.
    #[error("rpc {method}: {reason}")]
    Rpc {
        /// Method.
        method: &'static str,
        /// Reason.
        reason: String,
    },
    /// The node returned something unexpected.
    #[error("unexpected node response: {0}")]
    Response(String),
    /// Proving failed.
    #[error(transparent)]
    Epoch(#[from] kd_epoch::EpochError),
    /// Work directory I/O.
    #[error("work dir: {0}")]
    Io(#[from] std::io::Error),
    /// The overlay could not start.
    #[error("overlay: {0}")]
    Overlay(String),
}

/// Retry policy of failing epochs: the `n`-th consecutive failure of an epoch delays its next
/// attempt by `min(base · 2^(n−1), max)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retry {
    /// Delay after the first failure.
    pub base: Duration,
    /// Largest delay.
    pub max: Duration,
}

impl Default for Retry {
    fn default() -> Self {
        Self {
            base: Duration::from_secs(60),
            max: Duration::from_secs(3600),
        }
    }
}

impl Retry {
    /// Delay after `failures ≥ 1` consecutive failures.
    pub fn delay(&self, failures: u32) -> Duration {
        let shift = failures.saturating_sub(1).min(20);
        self.base.saturating_mul(1u32 << shift).min(self.max)
    }
}

/// Consecutive failures per epoch with their next allowed attempt.
#[derive(Clone, Debug, Default)]
pub struct Backoff {
    retry: Retry,
    failures: BTreeMap<u64, (u32, Instant)>,
}

impl Backoff {
    /// A backoff with policy `retry`.
    pub fn new(retry: Retry) -> Self {
        Self {
            retry,
            failures: BTreeMap::new(),
        }
    }

    /// Records a failure of `epoch`; returns the delay until its next attempt.
    pub fn fail(&mut self, epoch: u64) -> Duration {
        let n = self.failures(epoch).saturating_add(1);
        let d = self.retry.delay(n);
        self.failures.insert(epoch, (n, Instant::now() + d));
        d
    }

    /// Clears the failures of `epoch`.
    pub fn clear(&mut self, epoch: u64) {
        self.failures.remove(&epoch);
    }

    /// Whether `epoch` waits for its retry.
    pub fn waiting(&self, epoch: u64) -> bool {
        self.failures
            .get(&epoch)
            .is_some_and(|f| f.1 > Instant::now())
    }

    /// Consecutive failures of `epoch`.
    pub fn failures(&self, epoch: u64) -> u32 {
        self.failures.get(&epoch).map_or(0, |f| f.0)
    }
}

/// How epoch proofs are produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofMode {
    /// The D65/D76 relations of `kd-epoch`.
    Real,
    /// **Insecure** devnet stand-in: the proof bytes are the encoded chain statement
    /// ([`ChainStatement::encode`]), accepted only by a node's development mock verifier.
    InsecureMock,
}

/// Who schedules the work.
#[derive(Clone, Debug)]
pub enum Role {
    /// This process proves whole epochs alone ([`solo`]).
    Solo,
    /// An overlay participant (`kd-agg-net`): open overlay, closed-group coordinator or helper
    /// (`OverlayConfig::engine.mode`). Its `engine.workers` is set to [`Config::jobs`].
    Overlay(Box<OverlayConfig>),
}

/// Configuration.
#[derive(Clone, Debug)]
pub struct Config {
    /// Node RPC URL (`http://127.0.0.1:<port>`).
    pub rpc_url: String,
    /// Parameters of the node's chain.
    pub params: Params,
    /// Epoch-circuit parameter set (the consensus set except in tests).
    pub set: ParamSet,
    /// Payout destinations (a fresh subaddress per epoch, or one fixed `pd`).
    pub payout: PayoutSource,
    /// Resumable state.
    pub work_dir: PathBuf,
    /// Concurrent node proofs.
    pub jobs: usize,
    /// Rayon threads per job (0: all jobs share the global pool).
    pub threads_per_job: usize,
    /// Prepared inner relations kept resident (each ≈ 1–2.5 GB; `d − 1` of them avoid every
    /// rebuild in an epoch of root level `d`).
    pub inner_cache: usize,
    /// Start proving `T_E` once `last(E)` is this deep (`MANIFEST_DEPTH`).
    pub prove_depth: u64,
    /// Most epochs proven at once.
    pub window: usize,
    /// Bound on every RPC response body ([`MAX_RESPONSE_BYTES`]).
    pub max_response_bytes: u32,
    /// Backoff of failing epochs.
    pub retry: Retry,
    /// Poll interval of the node.
    pub poll: Duration,
    /// How proofs are produced.
    pub mode: ProofMode,
    /// Who schedules.
    pub role: Role,
}

impl Config {
    /// Defaults: the consensus parameter set, one job on the global pool, solo, the overlay's
    /// `MANIFEST_DEPTH`, a window of 4 epochs.
    pub fn new(
        rpc_url: impl Into<String>,
        params: Params,
        payout: PayoutSource,
        work_dir: PathBuf,
    ) -> Self {
        Self {
            rpc_url: rpc_url.into(),
            params,
            set: ParamSet::V1,
            payout,
            work_dir,
            jobs: 1,
            threads_per_job: 0,
            inner_cache: kd_epoch::prover::INNER_CACHE,
            prove_depth: kd_agg_net::consts::MANIFEST_DEPTH,
            window: 4,
            max_response_bytes: MAX_RESPONSE_BYTES,
            retry: Retry::default(),
            poll: Duration::from_secs(5),
            mode: ProofMode::Real,
            role: Role::Solo,
        }
    }
}

/// A submission of this aggregator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Submitted {
    /// Epoch.
    pub epoch: u64,
    /// Proof bytes.
    pub proof_bytes: usize,
    /// The positional payee list.
    pub payees: Vec<[u8; kd_core::field::WIDE_BYTES]>,
    /// The node's answer.
    pub outcome: Submission,
}

type JobResult = (Job, Result<JobOk, ProveError>);

/// The aggregator.
pub struct Aggregator {
    cfg: Config,
    rpc: NodeRpc,
    backend: Arc<Backend>,
    follower: Follower,
    solo: solo::Epochs,
    overlay: Option<OverlayHandle>,
    overlay_epochs: BTreeMap<u64, Arc<EpochWork>>,
    /// Epochs left to others (their proof was pending at the node before ours).
    skipped: BTreeMap<u64, ()>,
    backoff: Backoff,
    jobs_tx: mpsc::Sender<JobResult>,
    jobs_rx: mpsc::Receiver<JobResult>,
    running: usize,
    infos: BTreeMap<u64, EpochInfo>,
    epochs_proven: u64,
    submitted: Vec<Submitted>,
    paused: bool,
}

impl std::fmt::Debug for Aggregator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Aggregator")
            .field("rpc", &self.cfg.rpc_url)
            .field("epochs", &self.active_epochs())
            .finish_non_exhaustive()
    }
}

fn pd_of(b: [u8; kd_core::field::WIDE_BYTES]) -> Result<Pd, AggError> {
    Pd::new(b).ok_or_else(|| AggError::Response("payout pd is not canonical".into()))
}

impl Aggregator {
    /// Connects to the node, loads (or generates, then caches) the relations unless `prover`
    /// is given, starts following the chain and, for [`Role::Overlay`], the overlay
    /// participant. Use [`MockAggregator`] for [`ProofMode::InsecureMock`].
    pub async fn start(cfg: Config, prover: Option<Arc<Prover>>) -> Result<Self, AggError> {
        let rpc = NodeRpc::new(&cfg.rpc_url, cfg.max_response_bytes)?;
        let store = DiskStore::new(&cfg.work_dir);
        let prover = match prover {
            Some(p) => p,
            None => {
                let (set, dir, cache) = (cfg.set, cfg.work_dir.clone(), cfg.inner_cache);
                tokio::task::spawn_blocking(move || keys::load_prover(set, &dir, cache))
                    .await
                    .map_err(|e| AggError::Response(format!("key generation: {e}")))??
            }
        };
        let backend = Arc::new(Backend::new(prover, store, cfg.jobs, cfg.threads_per_job)?);
        backend.set_submitter(backend::Submitter {
            runtime: tokio::runtime::Handle::current(),
            rpc: rpc.clone(),
        });
        let follower = Follower::start(&rpc, cfg.params.clone()).await?;
        let overlay = match &cfg.role {
            Role::Solo => None,
            Role::Overlay(oc) => {
                let mut oc = (**oc).clone();
                oc.engine.workers = cfg.jobs.max(1);
                let backends = Backends {
                    prover: backend.clone(),
                    verifier: backend.clone(),
                    chain: backend.clone(),
                    sink: backend.clone(),
                };
                Some(
                    kd_agg_net::spawn(oc, backends)
                        .await
                        .map_err(|e| AggError::Overlay(e.to_string()))?,
                )
            }
        };
        if matches!(cfg.payout, PayoutSource::Fixed(_)) {
            tracing::warn!(
                "one fixed payout pd for every epoch: payouts of different epochs are linkable \
                 (a wallet RPC gives a fresh subaddress per epoch, 07 §7.8)"
            );
        }
        let (jobs_tx, jobs_rx) = mpsc::channel(1024);
        Ok(Self {
            backoff: Backoff::new(cfg.retry),
            cfg,
            rpc,
            backend,
            follower,
            solo: BTreeMap::new(),
            overlay,
            overlay_epochs: BTreeMap::new(),
            skipped: BTreeMap::new(),
            jobs_tx,
            jobs_rx,
            running: 0,
            infos: BTreeMap::new(),
            epochs_proven: 0,
            submitted: Vec::new(),
            paused: false,
        })
    }

    /// Stops (or resumes) handing out new jobs.
    pub fn pause(&mut self, on: bool) {
        self.paused = on;
    }

    /// Waits until no job is running.
    pub async fn drain(&mut self) {
        while self.running > 0 {
            match self.jobs_rx.recv().await {
                Some(r) => self.on_result(r),
                None => break,
            }
        }
    }

    /// The backend (prover, store, node events).
    pub fn backend(&self) -> &Arc<Backend> {
        &self.backend
    }

    /// The chain follower.
    pub fn follower(&self) -> &Follower {
        &self.follower
    }

    /// The overlay participant, if any.
    pub fn overlay(&self) -> Option<&OverlayHandle> {
        self.overlay.as_ref()
    }

    /// This aggregator's submissions so far.
    pub fn submitted(&self) -> &[Submitted] {
        &self.submitted
    }

    /// `epochs_proven` of the node at the last step.
    pub fn epochs_proven(&self) -> u64 {
        self.epochs_proven
    }

    /// The epochs being proven.
    pub fn active_epochs(&self) -> Vec<u64> {
        self.solo
            .keys()
            .chain(self.overlay_epochs.keys())
            .copied()
            .collect()
    }

    /// The work of an active epoch.
    pub fn work(&self, epoch: u64) -> Option<Arc<EpochWork>> {
        self.solo
            .get(&epoch)
            .map(|s| s.work.clone())
            .or_else(|| self.overlay_epochs.get(&epoch).cloned())
    }

    /// The solo state of an active epoch.
    pub fn solo_epoch(&self, epoch: u64) -> Option<&SoloEpoch> {
        self.solo.get(&epoch)
    }

    /// Jobs running now.
    pub fn running_jobs(&self) -> usize {
        self.running
    }

    /// The backoff state.
    pub fn backoff(&self) -> &Backoff {
        &self.backoff
    }

    fn is_active(&self, e: u64) -> bool {
        self.solo.contains_key(&e) || self.overlay_epochs.contains_key(&e)
    }

    fn node_has(&self, e: u64) -> bool {
        self.infos.get(&e).is_some_and(|i| i.pending || i.claimed)
    }

    /// One round: follow the node, retire claimed epochs, start new ones, submit finished
    /// proofs in order and hand out jobs.
    pub async fn step(&mut self) -> Result<(), AggError> {
        while let Ok(r) = self.jobs_rx.try_recv() {
            self.on_result(r);
        }
        let rep = self.follower.sync(&self.rpc).await?;
        if let Some(h) = rep.rewound_to {
            self.on_reorg(h).await;
        }
        let info = self.rpc.info().await?;
        self.epochs_proven = info.epochs_proven;
        self.retire().await;
        self.refresh().await?;
        self.start_epochs().await;
        self.submit_ready().await;
        self.dispatch();
        Ok(())
    }

    /// Runs forever.
    pub async fn run(&mut self) {
        loop {
            if let Err(e) = self.step().await {
                tracing::warn!("aggregator round failed: {e}");
            }
            self.wait().await;
        }
    }

    /// Runs until `done` holds (checked after every round) or `timeout` passes; returns
    /// whether `done` held.
    pub async fn run_until(
        &mut self,
        mut done: impl FnMut(&Self) -> bool,
        timeout: Duration,
    ) -> bool {
        let end = tokio::time::Instant::now() + timeout;
        loop {
            if let Err(e) = self.step().await {
                tracing::warn!("aggregator round failed: {e}");
            }
            if done(self) {
                return true;
            }
            if tokio::time::Instant::now() >= end {
                return false;
            }
            self.wait().await;
        }
    }

    async fn wait(&mut self) {
        let poll = self.cfg.poll;
        tokio::select! {
            r = self.jobs_rx.recv() => {
                if let Some(r) = r {
                    self.on_result(r);
                }
            }
            () = tokio::time::sleep(poll) => {}
        }
    }

    /// Waits for the running jobs and stops the overlay participant.
    pub async fn shutdown(mut self) {
        while self.running > 0 {
            match self.jobs_rx.recv().await {
                Some(r) => self.on_result(r),
                None => break,
            }
        }
        if let Some(o) = self.overlay.take() {
            o.shutdown().await;
        }
    }

    fn remove_epoch(&mut self, e: u64) {
        if let Some(s) = self.solo.remove(&e) {
            self.backend.remove_work(s.work.id());
        }
        if let Some(w) = self.overlay_epochs.remove(&e) {
            self.backend.remove_work(w.id());
        }
    }

    async fn drop_overlay_epoch(&self, e: u64) {
        if let Some(o) = &self.overlay
            && self.overlay_epochs.contains_key(&e)
        {
            o.drop_epoch(e).await;
        }
    }

    async fn on_reorg(&mut self, h: u64) {
        let first = (h + 1) / self.cfg.params.epoch_len.max(1);
        let gone: Vec<u64> = self
            .active_epochs()
            .into_iter()
            .filter(|&e| e >= first)
            .collect();
        for e in gone {
            tracing::info!("epoch {e}: changed by a reorganisation; its work is dropped");
            self.drop_overlay_epoch(e).await;
            self.remove_epoch(e);
            self.backoff.clear(e);
        }
        self.backend.forget_chains(first, 0);
        let _ = self.infos.split_off(&first);
        let _ = self.skipped.split_off(&first);
    }

    async fn retire(&mut self) {
        let proven = self.epochs_proven;
        let done: Vec<u64> = self
            .active_epochs()
            .into_iter()
            .filter(|&e| e < proven)
            .collect();
        for e in done {
            tracing::info!("epoch {e}: claimed");
            self.drop_overlay_epoch(e).await;
            self.remove_epoch(e);
            self.backoff.clear(e);
        }
        self.skipped = self.skipped.split_off(&proven);
        self.follower.prune_before(proven);
        let keep = proven.saturating_sub(2);
        self.backend.forget_chains(u64::MAX, keep);
        let current: Vec<(u64, kd_agg_net::manifest::ManifestId)> = self
            .active_epochs()
            .into_iter()
            .filter_map(|e| self.work(e).map(|w| (e, *w.id())))
            .collect();
        self.backend.store().gc(keep, &current);
    }

    /// Epoch infos and the chain proofs the next chain steps build on.
    async fn refresh(&mut self) -> Result<(), AggError> {
        let low = self.epochs_proven.saturating_sub(1);
        let high = self
            .active_epochs()
            .into_iter()
            .max()
            .unwrap_or(self.epochs_proven)
            .max(self.epochs_proven);
        for e in low..=high {
            let i = self.rpc.epoch_info(e).await?;
            self.backend.set_chain_known(e, i.pending || i.claimed);
            self.infos.insert(e, i);
        }
        // An epoch left to another prover whose proof the node no longer holds is ours again.
        let infos = &self.infos;
        self.skipped
            .retain(|e, _| infos.get(e).is_none_or(|i| i.pending || i.claimed));
        // C_{E−1} for every active epoch: own, claimed on chain, or pending at the node.
        for e in self.active_epochs() {
            let Some(p) = e.checked_sub(1) else { continue };
            if self.backend.chain(p).is_some() {
                continue;
            }
            if let Some(c) = self.follower.claimed_proof(p) {
                self.backend.set_chain(p, c.proof.bytes.clone());
            } else if self.infos.get(&p).is_some_and(|i| i.pending)
                && let Some(c) = self.rpc.pending_epoch_proof(p).await?
            {
                self.backend.set_chain(p, c.proof.bytes);
            }
        }
        Ok(())
    }

    async fn start_epochs(&mut self) {
        let len = self.cfg.params.epoch_len.max(1);
        let tip = self.follower.tip_height();
        let mut e = self.epochs_proven;
        while self.active_epochs().len() < self.cfg.window.max(1) {
            let last = (e + 1).saturating_mul(len) - 1;
            if last.saturating_add(self.cfg.prove_depth) > tip {
                break;
            }
            if !self.is_active(e) && !self.skipped.contains_key(&e) && !self.backoff.waiting(e) {
                match self.start_epoch(e).await {
                    Ok(true) => {}
                    // The node does not publish the manifest yet (overlay): later epochs wait.
                    Ok(false) => break,
                    Err(err) => {
                        let d = self.backoff.fail(e);
                        tracing::warn!("epoch {e}: cannot start ({err}); next attempt in {d:?}");
                    }
                }
            }
            e += 1;
        }
    }

    /// The node's manifest of epoch `e` (`get_epoch_manifest` over
    /// [`RpcManifestSource`]: re-packed and its id recomputed), `None` while the node does not
    /// publish it (`last(E)` less than `MANIFEST_DEPTH` deep).
    async fn node_manifest(&self, e: u64) -> Result<Option<Manifest>, AggError> {
        let src = RpcManifestSource::new(NodeCall {
            rpc: self.rpc.clone(),
            rt: tokio::runtime::Handle::current(),
        });
        tokio::task::spawn_blocking(move || src.epoch_manifest(e))
            .await
            .map_err(|err| AggError::Response(format!("get_epoch_manifest: {err}")))?
            .map_err(|err| AggError::Response(format!("epoch {e}: the node's manifest: {err}")))
    }

    /// Starts epoch `e`; `false` if it cannot start yet (an overlay participant waits for the
    /// node's manifest).
    async fn start_epoch(&mut self, e: u64) -> Result<bool, AggError> {
        let store = self.backend.store().clone();
        let info = self.rpc.epoch_info(e).await?;
        if (info.pending || info.claimed) && !store.has_epoch(e) {
            tracing::info!("epoch {e}: a proof is pending at the node; left to its prover");
            self.skipped.insert(e, ());
            return Ok(true);
        }
        // Overlay participants work on the node's manifest (06 §6.10.2): published once
        // `last(E)` is MANIFEST_DEPTH deep, checked by re-packing, and equal to the native
        // replay's (the same branch and state).
        let node_manifest = match &self.overlay {
            Some(_) => match self.node_manifest(e).await? {
                Some(m) => Some(m),
                None => return Ok(false),
            },
            None => None,
        };
        let data = self
            .follower
            .epoch_data(e)
            .ok_or_else(|| AggError::Response(format!("epoch {e}: native data unavailable")))?;
        let pd = pd_of(self.cfg.payout.pd_for(e, &store).await?)?;
        let work = Arc::new(tokio::task::block_in_place(|| EpochWork::new(data, pd))?);
        if let Some(m) = &node_manifest
            && m.id() != work.id()
        {
            return Err(AggError::Response(format!(
                "epoch {e}: the node's manifest {} differs from the native replay's {} \
                 (another branch, or a bug)",
                hex::encode(&m.id()[..8]),
                hex::encode(&work.id()[..8])
            )));
        }
        tracing::info!(
            "epoch {e}: n = {} leaves, d = {}, task level {}, manifest {}",
            work.n,
            work.d,
            work.k_task,
            hex::encode(&work.id()[..8])
        );
        // Work of another branch of this epoch is never used again.
        store.gc(0, &[(e, *work.id())]);
        self.backend.add_work(work.clone());
        match &self.overlay {
            Some(o) => {
                o.add_epoch(work.manifest.clone(), pd).await;
                self.overlay_epochs.insert(e, work);
            }
            None => {
                let s = SoloEpoch::new(work, self.backend.store());
                if let ChainStep::Proven(p) = &s.chain {
                    self.backend.set_chain(e, p.proof.bytes.clone());
                }
                self.solo.insert(e, s);
            }
        }
        Ok(true)
    }

    async fn submit_ready(&mut self) {
        let epochs: Vec<u64> = self.solo.keys().copied().collect();
        for e in epochs {
            let in_order =
                e == self.epochs_proven || e.checked_sub(1).is_some_and(|p| self.node_has(p));
            let node_has = self.node_has(e);
            let waiting = self.backoff.waiting(e);
            let Some(s) = self.solo.get_mut(&e) else {
                continue;
            };
            match &s.chain {
                ChainStep::Proven(p) if in_order && !waiting => {
                    let p = (**p).clone();
                    let outcome = match self.rpc.submit(&p).await {
                        Ok(o) => o,
                        Err(err) => {
                            tracing::warn!("epoch {e}: submission failed: {err}");
                            continue;
                        }
                    };
                    tracing::info!(
                        "epoch {e}: epoch proof of {} bytes submitted: {outcome:?}",
                        p.proof.bytes.len()
                    );
                    self.submitted.push(Submitted {
                        epoch: e,
                        proof_bytes: p.proof.bytes.len(),
                        payees: p.payees.clone(),
                        outcome: outcome.clone(),
                    });
                    match outcome {
                        Submission::Accepted | Submission::AlreadyPending => {
                            s.chain = ChainStep::Submitted;
                            self.backend.mark_chain_known(e);
                            self.backoff.clear(e);
                        }
                        Submission::Rejected(r) => {
                            if r.contains("invalid epoch proof") {
                                self.backend.store().remove_chain(e, s.work.id());
                                s.chain = ChainStep::Todo;
                            }
                            let d = self.backoff.fail(e);
                            tracing::warn!("epoch {e}: proof rejected ({r}); retry in {d:?}");
                        }
                    }
                }
                ChainStep::Submitted if !node_has => {
                    // The node lost it (restart, reorganisation): submit the stored one again.
                    s.chain = match self.backend.store().load_chain(e, s.work.id()) {
                        Some(p) => ChainStep::Proven(Box::new(p)),
                        None => ChainStep::Todo,
                    };
                }
                ChainStep::Todo if node_has && !s.root_done() => {
                    // Someone else's proof is pending: ours would be redundant.
                    tracing::info!("epoch {e}: another proof is pending; dropping our work");
                    self.skipped.insert(e, ());
                    self.remove_epoch(e);
                }
                _ => {}
            }
        }
    }

    fn pick_job(&mut self) -> Option<(Job, Arc<EpochWork>)> {
        let backend = &self.backend;
        for (e, s) in &mut self.solo {
            if s.chain == ChainStep::Todo
                && s.root_done()
                && !backend.chain_known(*e)
                && !self.backoff.waiting(*e)
                && backend.prev_chain(*e).is_some()
            {
                s.chain = ChainStep::Running;
                return Some((Job::Chain { epoch: *e }, s.work.clone()));
            }
        }
        for (e, s) in &mut self.solo {
            if self.backoff.waiting(*e) {
                continue;
            }
            if let Some(j) = s.next_node() {
                return Some((j, s.work.clone()));
            }
        }
        None
    }

    fn dispatch(&mut self) {
        while !self.paused && self.running < self.cfg.jobs.max(1) {
            let Some((job, work)) = self.pick_job() else {
                break;
            };
            self.running += 1;
            let backend = self.backend.clone();
            let tx = self.jobs_tx.clone();
            tokio::task::spawn_blocking(move || {
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run_job(&backend, &work, job)
                }))
                .unwrap_or_else(|_| Err(ProveError::Backend("prover panicked".into())));
                let _ = tx.blocking_send((job, r));
            });
        }
    }

    fn on_result(&mut self, (job, r): JobResult) {
        self.running = self.running.saturating_sub(1);
        let e = job.epoch();
        let Some(s) = self.solo.get_mut(&e) else {
            return;
        };
        match (job, r) {
            (Job::Leaf { index, .. }, Ok(_)) => s.complete(1, index),
            (Job::Inner { level, index, .. }, Ok(_)) => s.complete(level, index),
            (Job::Chain { .. }, Ok(JobOk::Chain(p))) => s.chain = ChainStep::Proven(p),
            (Job::Chain { .. }, Ok(JobOk::Node)) => s.chain = ChainStep::Todo,
            (job, Err(err)) => {
                let bad_inputs = matches!(err, ProveError::Input(_));
                s.failed(&job, bad_inputs);
                if bad_inputs {
                    tracing::warn!(
                        "epoch {e}: {job:?}: inputs invalid ({err}); proving them again"
                    );
                } else {
                    let d = self.backoff.fail(e);
                    tracing::warn!("epoch {e}: {job:?} failed ({err}); retry in {d:?}");
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------- mock mode

/// The **insecure** devnet aggregator of [`ProofMode::InsecureMock`]: submits the encoded chain
/// statement (with its own `pd` at every payee position) for the next eligible epoch.
#[derive(Debug)]
pub struct MockAggregator {
    rpc: NodeRpc,
    payout: PayoutSource,
    store: DiskStore,
    backoff: Backoff,
}

impl MockAggregator {
    /// A mock aggregator.
    pub fn new(cfg: &Config) -> Result<Self, AggError> {
        Ok(Self {
            rpc: NodeRpc::new(&cfg.rpc_url, cfg.max_response_bytes)?,
            payout: cfg.payout.clone(),
            store: DiskStore::new(&cfg.work_dir),
            backoff: Backoff::new(cfg.retry),
        })
    }

    /// The mock proof of `epoch` for `info` with `pd` at every position.
    pub fn mock_proof(
        epoch: u64,
        info: &EpochInfo,
        pd: [u8; kd_core::field::WIDE_BYTES],
    ) -> Option<EpochProof> {
        let (state_root, accumulator) = info.commitment?;
        let n = info.n_leaves?;
        let payees = vec![pd; kd_consensus::payee::payee_count(n)];
        let y = kd_consensus::payee::payee_digest(&PoseidonCrypto, n, &payees)?;
        let st = ChainStatement {
            epoch,
            state_root,
            accumulator,
            vk: info.vk?,
            payees: y,
            n_leaves: n,
        };
        Some(EpochProof {
            epoch,
            n_leaves: n,
            payees,
            proof: Proof {
                system_id: EPOCH_SYSTEM_ID,
                bytes: st.encode(),
            },
        })
    }

    /// The backoff state.
    pub fn backoff(&self) -> &Backoff {
        &self.backoff
    }

    /// Submits the next eligible epoch without a pending proof, if any.
    pub async fn step(&mut self) -> Result<Option<Submitted>, AggError> {
        let info = self.rpc.info().await?;
        let mut e = info.epochs_proven;
        loop {
            let i = self.rpc.epoch_info(e).await?;
            if !i.complete {
                return Ok(None);
            }
            if i.eligible && !i.pending && !self.backoff.waiting(e) {
                let pd = self.payout.pd_for(e, &self.store).await?;
                let p = Self::mock_proof(e, &i, pd)
                    .ok_or_else(|| AggError::Response(format!("epoch {e}: no commitment")))?;
                let outcome = self.rpc.submit(&p).await?;
                if outcome == Submission::Accepted {
                    self.backoff.clear(e);
                } else {
                    self.backoff.fail(e);
                }
                return Ok(Some(Submitted {
                    epoch: e,
                    proof_bytes: p.proof.bytes.len(),
                    payees: p.payees,
                    outcome,
                }));
            }
            if !i.eligible && !i.pending {
                return Ok(None);
            }
            e += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_doubles_up_to_the_cap() {
        let r = Retry {
            base: Duration::from_secs(60),
            max: Duration::from_secs(3600),
        };
        assert_eq!(r.delay(1), Duration::from_secs(60));
        assert_eq!(r.delay(2), Duration::from_secs(120));
        assert_eq!(r.delay(6), Duration::from_secs(1920));
        assert_eq!(r.delay(7), Duration::from_secs(3600));
        assert_eq!(r.delay(u32::MAX), Duration::from_secs(3600));
    }

    #[test]
    fn backoff_is_per_epoch() {
        let mut b = Backoff::new(Retry {
            base: Duration::from_secs(60),
            max: Duration::from_secs(600),
        });
        assert!(!b.waiting(3));
        assert_eq!(b.fail(3), Duration::from_secs(60));
        assert_eq!(b.fail(3), Duration::from_secs(120));
        assert!(b.waiting(3));
        assert!(!b.waiting(4));
        assert_eq!(b.failures(3), 2);
        b.clear(3);
        assert!(!b.waiting(3));
        assert_eq!(b.failures(3), 0);
    }

    #[test]
    fn response_bound_covers_the_largest_needed_response() {
        // Witnesses of a block at the launch weight limit 2·Z, hex-encoded, plus JSON framing.
        let p = kd_consensus::params::Params::mainnet();
        let launch = response_bound(&p, 2 * p.full_reward_zone);
        assert!(launch <= MAX_RESPONSE_BYTES, "{launch}");
        assert!(launch > 75 << 20);
        assert!(response_bound(&p, 4 * p.full_reward_zone) > MAX_RESPONSE_BYTES);
        assert_eq!(response_bound(&p, u64::MAX), u32::MAX);
        let page = BLOCKS_PER_PAGE * 2 * (2 * p.full_reward_zone / p.perm_mult + 4096);
        assert!(page <= u64::from(MAX_RESPONSE_BYTES));
    }
}
