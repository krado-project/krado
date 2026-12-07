//! Follows the local node's main chain block by block and keeps the native data the epoch
//! circuits are proven from ([`kd_epoch::native::ChainTracker`]): the state at every epoch
//! boundary, the header records, the anchor states and the blocks (with their transaction
//! proofs) of the epochs not proven yet.
//!
//! **Trust.** The aggregator runs next to its own full node (design §2): it takes the node's
//! PoW check and its verification of transaction and epoch proofs for granted (it recomputes
//! the whole state transition natively, so a wrong block makes the tracker stop, never a wrong
//! proof: the circuits verify every transaction proof again). See [`NodeTrusted`].
//!
//! **Pruned epoch proofs.** A claim at least `PRUNE_DEPTH` deep comes without its epoch
//! proofs (05 §5.10, D93); the follower applies such a block without them, as the node did
//! (`Validation::FullProofsOptional`), and records no claimed proof for it. The chain step of
//! the next epoch needs only the newest claimed proof, which the node keeps.
//!
//! **Reorganisations.** Before extending, the follower checks that its tip is still on the
//! node's main chain; if not, it finds the fork point, rewinds to the newest checkpoint at or
//! below it (a copy of the tracker at an epoch boundary; genesis as the last resort) and
//! re-applies the node's blocks from there. [`SyncReport::rewound_to`] tells the caller which
//! epochs changed.

use std::collections::BTreeMap;

use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::params::Params;
use kd_consensus::state::{ChainState, ProofVerifier};
use kd_core::statement::{ChainStatement, TxStatement};
use kd_core::types::{EpochProof, Proof};
use kd_epoch::native::{ChainTracker, EpochData};

use crate::AggError;
use crate::rpc::{BLOCKS_PER_PAGE, NodeRpc, RpcBlock};

/// Accepts every transaction and epoch proof (the local node verified them before the block
/// became part of its main chain). Only for following the aggregator's own node.
#[derive(Clone, Copy, Debug, Default)]
pub struct NodeTrusted;

impl ProofVerifier for NodeTrusted {
    fn verify_tx(&self, _: &TxStatement, _: &Proof) -> bool {
        true
    }
    fn verify_epoch(&self, _: &ChainStatement, _: &Proof) -> bool {
        true
    }
}

/// A PoW hash below every target: the node checked the PoW of its main chain.
const TRUSTED_POW: [u8; 32] = [0; 32];

/// Default number of boundary checkpoints kept for rewinds (besides genesis).
pub const DEFAULT_CHECKPOINTS: usize = 2;

/// Most blocks applied by one [`Follower::sync`] call.
pub const SYNC_BATCH: u64 = 2_000;

/// What a [`Follower::sync`] call did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Blocks applied.
    pub applied: u64,
    /// The follower rewound to this height (its tip) because the node reorganised: every
    /// epoch containing a height above it may have changed.
    pub rewound_to: Option<u64>,
    /// The node has more blocks than one call applies.
    pub behind: bool,
}

/// Follows the node's main chain.
pub struct Follower {
    params: Params,
    genesis: ChainTracker,
    tracker: ChainTracker,
    /// Main-chain block ids `0 ..= tip` as applied.
    ids: Vec<[u8; kd_core::field::ID_BYTES]>,
    /// Tracker copies at epoch boundaries (`s(E) − 1`), by height.
    checkpoints: BTreeMap<u64, ChainTracker>,
    max_checkpoints: usize,
    /// Epoch proofs claimed on the followed chain: epoch → (height of the claiming block, proof).
    claimed: BTreeMap<u64, (u64, EpochProof)>,
    /// Blocks whose witnesses were unavailable (their epochs cannot be proven from here).
    without_witnesses: BTreeMap<u64, ()>,
}

impl std::fmt::Debug for Follower {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Follower")
            .field("tip", &self.tip_height())
            .field("checkpoints", &self.checkpoints.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl Follower {
    /// Starts at the node's genesis block (which must be the genesis of `params`' chain).
    pub async fn start(rpc: &NodeRpc, params: Params) -> Result<Self, AggError> {
        let g = rpc
            .blocks(0, 1)
            .await?
            .pop()
            .ok_or_else(|| AggError::Response("node has no genesis block".into()))?;
        let c = PoseidonCrypto;
        let state = ChainState::from_genesis(params.clone(), &c, &g.header, &g.body)
            .map_err(|e| AggError::Response(format!("genesis: {e}")))?;
        let mut tracker = ChainTracker::from_genesis(state, &g.header)
            .map_err(|e| AggError::Response(format!("genesis: {e}")))?;
        tracker.set_retain(u64::MAX);
        Ok(Self {
            params,
            genesis: tracker.clone(),
            tracker,
            ids: vec![g.id],
            checkpoints: BTreeMap::new(),
            max_checkpoints: DEFAULT_CHECKPOINTS,
            claimed: BTreeMap::new(),
            without_witnesses: BTreeMap::new(),
        })
    }

    /// Keep `n` boundary checkpoints (memory versus rewind depth; genesis is always kept).
    pub fn set_checkpoints(&mut self, n: usize) {
        self.max_checkpoints = n;
        self.trim_checkpoints();
    }

    /// Chain parameters.
    pub fn params(&self) -> &Params {
        &self.params
    }

    /// Height of the followed tip.
    pub fn tip_height(&self) -> u64 {
        self.ids.len().saturating_sub(1) as u64
    }

    /// Id of the followed block at `h`.
    pub fn id_at(&self, h: u64) -> Option<[u8; kd_core::field::ID_BYTES]> {
        self.ids.get(usize::try_from(h).ok()?).copied()
    }

    /// The consensus state at the followed tip.
    pub fn state(&self) -> &ChainState {
        self.tracker.state()
    }

    /// The data of a complete epoch, while it is retained; `None` also when a block of it was
    /// applied without witnesses.
    pub fn epoch_data(&self, epoch: u64) -> Option<EpochData> {
        let len = self.params.epoch_len;
        let first = epoch.checked_mul(len)?;
        let last = first.checked_add(len - 1)?;
        if self.without_witnesses.range(first..=last).next().is_some() {
            return None;
        }
        self.tracker.epoch_data(epoch)
    }

    /// The chain proof claimed for `epoch` on the followed chain, if any.
    pub fn claimed_proof(&self, epoch: u64) -> Option<&EpochProof> {
        self.claimed.get(&epoch).map(|(_, e)| e)
    }

    /// Drop the data of every epoch below `epoch`.
    pub fn prune_before(&mut self, epoch: u64) {
        if epoch > self.tracker.oldest_epoch() {
            self.tracker.prune_before(epoch);
        }
        let keep = epoch.saturating_sub(2);
        self.claimed = self.claimed.split_off(&keep);
        let low = keep.saturating_mul(self.params.epoch_len);
        self.without_witnesses = self.without_witnesses.split_off(&low);
    }

    fn trim_checkpoints(&mut self) {
        while self.checkpoints.len() > self.max_checkpoints {
            self.checkpoints.pop_first();
        }
    }

    /// Rewinds to the newest checkpoint at or below `fork` (the highest height both chains
    /// share), or to genesis. Returns the new tip height.
    fn rewind(&mut self, fork: u64) -> u64 {
        self.tracker = self
            .checkpoints
            .range(..=fork)
            .next_back()
            .map_or_else(|| self.genesis.clone(), |(_, t)| t.clone());
        let h = self.tracker.state().tip().height;
        self.ids
            .truncate(usize::try_from(h + 1).unwrap_or(usize::MAX));
        let _ = self.checkpoints.split_off(&(h + 1));
        self.claimed.retain(|_, (ch, _)| *ch <= h);
        let _ = self.without_witnesses.split_off(&(h + 1));
        h
    }

    /// The highest height at which the node's main chain still has the followed block.
    async fn fork_point(&self, rpc: &NodeRpc) -> Result<u64, AggError> {
        let mut h = self.tip_height();
        loop {
            if h == 0 {
                return Ok(0);
            }
            if rpc.block_id_at(h).await? == self.id_at(h) {
                return Ok(h);
            }
            h -= 1;
        }
    }

    fn apply(
        &mut self,
        b: &RpcBlock,
        witnesses: Option<&[kd_core::types::Witness]>,
    ) -> Result<(), AggError> {
        let c = PoseidonCrypto;
        // The node prunes the epoch proofs of a claim once it is PRUNE_DEPTH deep (except
        // those of the highest claimed epoch, 05 §5.10, D93) and serves the body without them:
        // the claim was verified by the node, and the aggregator needs only the newest claimed
        // proof (`C_{E−1}` of the next epoch), which the node keeps.
        let pruned_proofs =
            b.body.epoch_proofs.is_empty() && b.header.epochs_proven > self.state().epochs_proven();
        let r = match witnesses {
            Some(w) if pruned_proofs => self.tracker.apply_proofs_optional(
                &c,
                &NodeTrusted,
                &b.header,
                &b.body,
                w,
                &TRUSTED_POW,
            ),
            Some(w) => self
                .tracker
                .apply(&c, &NodeTrusted, &b.header, &b.body, w, &TRUSTED_POW),
            None => self.tracker.apply_without_witnesses(
                &c,
                &NodeTrusted,
                &b.header,
                &b.body,
                &TRUSTED_POW,
            ),
        };
        r.map_err(|e| AggError::Response(format!("block {} rejected natively: {e}", b.height)))?;
        if witnesses.is_none() && !b.body.txs.is_empty() {
            self.without_witnesses.insert(b.height, ());
        }
        for e in &b.body.epoch_proofs {
            self.claimed.insert(e.epoch, (b.height, e.clone()));
        }
        self.ids.push(b.id);
        let len = self.params.epoch_len.max(1);
        if (b.height + 1).is_multiple_of(len) {
            self.checkpoints.insert(b.height, self.tracker.clone());
            self.trim_checkpoints();
        }
        Ok(())
    }

    /// Catches up with the node (at most [`SYNC_BATCH`] blocks), following reorganisations.
    pub async fn sync(&mut self, rpc: &NodeRpc) -> Result<SyncReport, AggError> {
        let mut report = SyncReport::default();
        let info = rpc.info().await?;
        let tip = self.tip_height();
        if info.height == tip && Some(info.tip) == self.id_at(tip) {
            return Ok(report);
        }
        if rpc.block_id_at(tip).await? != self.id_at(tip) {
            let fork = self.fork_point(rpc).await?;
            let h = self.rewind(fork);
            tracing::info!("node reorganised below height {tip}: rewound to {h} (fork at {fork})");
            report.rewound_to = Some(h);
        }
        let target = info.height.min(self.tip_height() + SYNC_BATCH);
        while self.tip_height() < target {
            let from = self.tip_height() + 1;
            let page = rpc
                .blocks(from, (target - from + 1).min(BLOCKS_PER_PAGE))
                .await?;
            if page.is_empty() {
                break;
            }
            for b in &page {
                if b.header.prev_id
                    != self
                        .id_at(b.height - 1)
                        .unwrap_or([0; kd_core::field::ID_BYTES])
                {
                    // The node switched branches while we were fetching: next call rewinds.
                    return Ok(report);
                }
                let ws = rpc.witnesses(&b.id, b.body.txs.len()).await?;
                if ws.is_none() {
                    tracing::debug!("block {}: witnesses unavailable (pruned)", b.height);
                }
                tokio::task::block_in_place(|| self.apply(b, ws.as_deref()))?;
                report.applied += 1;
            }
        }
        report.behind = self.tip_height() < info.height;
        Ok(report)
    }
}
