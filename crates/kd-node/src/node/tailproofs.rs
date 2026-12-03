//! Epoch proofs of the tail (05 §5.10 step 4, 06 §6.9, D115).
//!
//! After a snapshot sync, a block above the base that claims an epoch covered by the base's
//! chain proof may be accepted without its epoch proofs (every peer had pruned them). The node
//! remembers such blocks and fetches their proofs later in the background
//! ([`NodeCore::tail_proofs_wanted`], the network side asks its peers with `GetBlockData`).
//! Proofs that arrive are bound to the block by its header's `epoch_root` and checked with
//! the rules skipped when the block was accepted ([`NodeCore::prepare_tail_proofs`], then the
//! proof verification off the node lock); if they hold they are stored with the body and
//! served like any block's ([`NodeCore::commit_tail_proofs`]), and if they fail the block is
//! invalid: the node rebuilds its state below it and follows the best chain without it.
//!
//! Only blocks whose proofs this node's pruning rule would still keep are wanted (the claim
//! is less than `prune_depth` deep or claims the highest claimed epoch; every block for a
//! node that does not prune). Before asking peers, the node tries the epoch proofs it holds
//! itself (the chain proof it verified at the sync is the proof of `E*` in the block claiming
//! it).

use kd_consensus::state::{BlockError, ConsensusCrypto, ProofVerifier};
use kd_core::ids;
use kd_core::statement::ChainStatement;
use kd_core::types::{BlockBody, EpochProof};
use kd_storage::{Snapshot, WriteBatch};

use super::{Base, META_PRUNED_PROOFS, NodeCore, NodeError, PowHasher};
use crate::chain::BlockId;

const PENDING_TAIL_REJECTION: &str = "pending-tail-rejection";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TailRejection {
    pub(super) height: u64,
    pub(super) id: BlockId,
}

impl TailRejection {
    fn encode(self) -> [u8; 40] {
        let mut bytes = [0; 40];
        bytes[..8].copy_from_slice(&self.height.to_le_bytes());
        bytes[8..].copy_from_slice(&self.id);
        bytes
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            height: u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?),
            id: bytes.get(8..)?.try_into().ok()?,
        })
    }

    fn check(self, rows: &Snapshot, base: Option<Base>, tip: u64) -> Result<(), NodeError> {
        if self.height == 0
            || self.height > tip
            || base.is_some_and(|b| self.height <= b.height)
            || rows.main_at(self.height)? != Some(self.id)
        {
            return Err(NodeError::Corrupt);
        }
        Ok(())
    }
}

/// Discharge an intent only in the transaction that removes its exact block.
/// An earlier HISTORY rejection can also remove that block (D254).
pub(super) fn clear_tail_rejection(
    rows: &Snapshot,
    batch: &WriteBatch,
    height: u64,
    tip: u64,
    id: &BlockId,
) -> Result<(), NodeError> {
    if let Some(bytes) = rows.meta_value(PENDING_TAIL_REJECTION)? {
        let intent = TailRejection::decode(&bytes).ok_or(NodeError::Corrupt)?;
        if intent.height < height
            || intent.height > tip
            || (intent.height == height && intent.id != *id)
            || rows.main_at(intent.height)? != Some(intent.id)
        {
            return Err(NodeError::Corrupt);
        }
        if intent.height > height {
            batch.put_meta_value(&super::history::rejected_key(&intent.id), &[1])?;
        }
        batch.delete_meta_value(PENDING_TAIL_REJECTION)?;
    }
    Ok(())
}

/// Why fetched epoch proofs are not used.
#[derive(Debug, thiserror::Error)]
pub enum TailProofError {
    /// The block is not (or no longer) one whose proofs the node wants.
    #[error("epoch proofs not wanted")]
    NotWanted,
    /// The reply carries no epoch proofs (the peer does not have them either).
    #[error("no epoch proofs in the reply")]
    NotHeld,
    /// The reply does not match the block's header (`tx_root`, `epoch_root`): the peer's
    /// data is wrong.
    #[error("reply does not match the block's header")]
    BadData,
    /// The proofs match the header but break a rule: the block is invalid.
    #[error("invalid epoch proofs: {0}")]
    Invalid(BlockError),
    /// Storage.
    #[error("node: {0}")]
    Node(#[from] NodeError),
}

/// Epoch proofs of a tail block, checked except for the proof verification.
#[derive(Clone, Debug)]
pub struct TailProofs {
    id: BlockId,
    height: u64,
    base: Option<Base>,
    body: BlockBody,
    statements: Vec<ChainStatement>,
}

impl TailProofs {
    /// Verifies every proof against its statement (run without the node lock).
    pub fn verify(&self, v: &impl ProofVerifier) -> bool {
        self.body
            .epoch_proofs
            .iter()
            .zip(&self.statements)
            .all(|(e, st)| v.verify_epoch(st, &e.proof))
    }
}

impl<C: ConsensusCrypto, V: ProofVerifier, P: PowHasher> NodeCore<C, V, P> {
    /// Inspect the latest claim once after a rollback, including rebuilds following an
    /// invalid tail/history block. Storage errors are local and must not mask the result of
    /// the already committed chain change.
    pub(super) fn note_rolled_back_proofs(&mut self, previous_epochs: u64) {
        if self.state.epochs_proven() < previous_epochs
            && let Err(error) = self.note_latest_missing_proof()
        {
            tracing::warn!("looking for a latest chain proof pruned before rollback: {error}");
        }
    }

    /// Records a main-chain tail block connected without its own epoch proofs.
    pub(super) fn note_missing_proofs(&mut self, height: u64, id: BlockId) {
        if self
            .base
            .or(self.prefix_proof)
            .is_some_and(|b| height > b.height)
        {
            self.missing_proofs.insert(height, (id, false));
        }
    }

    /// Startup: main-chain claims above the applicable base or retained prefix certificate
    /// whose stored body has no epoch proofs.
    pub(super) fn scan_missing_proofs(&mut self) -> Result<(), NodeError> {
        self.missing_proofs.clear();
        let floor = match self.base {
            Some(base) => base.height,
            // A newer retained certificate need not be the first one used on this chain.
            None if self.prefix_proof.is_some() => 0,
            None => return self.note_latest_missing_proof(),
        };
        let heights: std::collections::BTreeSet<u64> = self
            .claim_heights
            .values()
            .copied()
            .filter(|h| *h > floor)
            .collect();
        let r = self.store.read()?;
        for h in heights {
            let Some(id) = r.main_at(h)? else { continue };
            let Some(bytes) = r.block_data(&id)? else {
                continue;
            };
            let body = BlockBody::decode(&bytes).map_err(|_| NodeError::Corrupt)?;
            if body.epoch_proofs.is_empty() {
                self.missing_proofs.insert(h, (id, false));
            }
        }
        drop(r);
        self.note_latest_missing_proof()
    }

    /// A rollback can make a previously pruned proof the newest claimed one again (D200).
    /// Inspect just that claiming block, including on a node with no snapshot base. The
    /// existing D115 fetcher obtains its proofs from peers and verifies them before use.
    pub(super) fn note_latest_missing_proof(&mut self) -> Result<(), NodeError> {
        let Some(epoch) = self.state.epochs_proven().checked_sub(1) else {
            return Ok(());
        };
        let Some(height) = self.claim_heights.get(&epoch).copied() else {
            return Ok(());
        };
        // D115 validates tail claims only. A snapshot's chain proof does not attest to
        // the validity of every old epoch proof, and an invalid old proof must never send
        // tail_block_invalid below this node's proven base.
        if self.base.is_some_and(|base| height <= base.height) {
            return Ok(());
        }
        let Some(id) = self.main_id_at(height)? else {
            return Ok(());
        };
        // A freshly installed snapshot can cover the latest locally claimed block while
        // its permanent body has not arrived through HISTORY yet. Missing bodies are not
        // corrupt data and must not prevent this node from reopening its store.
        let Some(bytes) = self.store.read()?.block_data(&id)? else {
            return Ok(());
        };
        let body = BlockBody::decode(&bytes).map_err(|_| NodeError::Corrupt)?;
        if body.epoch_proofs.is_empty() {
            self.missing_proofs.insert(height, (id, false));
        }
        Ok(())
    }

    /// The epochs a main-chain block claims: `[parent.epochs_proven, epochs_proven)`.
    fn claimed_range(&self, id: &BlockId) -> Result<Option<(u64, u64)>, NodeError> {
        let rows = self.store.read()?;
        let view = self.headers_in(&rows);
        let Some(header) = view.header(id)? else {
            return Ok(None);
        };
        let from = view
            .header(&header.prev_id)?
            .map_or(0, |parent| parent.epochs_proven);
        Ok((header.epochs_proven > from).then_some((from, header.epochs_proven)))
    }

    /// Whether this node's pruning rule keeps the epoch proofs of the claim at `height`
    /// claiming `[from, to)` (05 §5.10).
    fn keeps_proofs(&self, height: u64, (from, to): (u64, u64)) -> bool {
        let tip = self.state.tip().height;
        let highest = self.state.epochs_proven().checked_sub(1);
        !self.prune
            || height.saturating_add(self.state.params().prune_depth) > tip
            || highest.is_some_and(|e| from <= e && e < to)
    }

    /// The tail blocks whose epoch proofs the node still wants, lowest first (at most `max`).
    /// Drops entries that left the main chain or that the pruning rule no longer keeps.
    /// Neither a local copy nor a retained job removes a block from this list.
    pub fn tail_proofs_wanted(&mut self, max: usize) -> Result<Vec<BlockId>, NodeError> {
        Ok(self
            .tail_proof_candidates(max)?
            .into_iter()
            .map(|(id, _)| id)
            .collect())
    }

    /// The pending ids with a flag indicating a local check has not yet been attempted.
    pub(crate) fn tail_proof_candidates(
        &mut self,
        max: usize,
    ) -> Result<Vec<(BlockId, bool)>, NodeError> {
        if self.missing_proofs.is_empty() {
            return Ok(Vec::new());
        }
        let entries: Vec<_> = self
            .missing_proofs
            .iter()
            .map(|(h, (id, tried))| (*h, *id, !tried))
            .collect();
        let mut out = Vec::new();
        for (h, id, try_cached) in entries {
            let on_main = self.main_id_at(h)? == Some(id);
            let keep = on_main
                && self
                    .claimed_range(&id)?
                    .is_some_and(|r| self.keeps_proofs(h, r));
            if !keep {
                self.missing_proofs.remove(&h);
                continue;
            }
            if out.len() < max {
                out.push((id, try_cached));
            }
        }
        Ok(out)
    }

    /// The tail blocks still waiting for their epoch proofs (lowest first).
    pub fn tail_proofs_missing(&self) -> Vec<BlockId> {
        self.missing_proofs.values().map(|(id, _)| *id).collect()
    }

    /// Prepare a local copy once for this pending block. The epoch index supplies bytes,
    /// not proof-verification provenance for the current statement (D253).
    pub fn prepare_cached_tail_proofs(
        &mut self,
        id: &BlockId,
    ) -> Result<Option<TailProofs>, TailProofError> {
        let Some(height) = self.tree.get(id).map(|facts| facts.height) else {
            return Ok(None);
        };
        let Some((wanted, tried)) = self.missing_proofs.get_mut(&height) else {
            return Ok(None);
        };
        if *wanted != *id || *tried {
            return Ok(None);
        }
        *tried = true;
        let Some((from, to)) = self.claimed_range(id)? else {
            return Ok(None);
        };
        let mut proofs = Vec::new();
        {
            let r = self.store.read().map_err(NodeError::from)?;
            for e in from..to {
                let Some((_, bytes)) = r.epoch_proof(e).map_err(NodeError::from)? else {
                    return Ok(None);
                };
                let Ok(p) = EpochProof::decode(&bytes) else {
                    return Ok(None);
                };
                proofs.push(p);
            }
        }
        let body = BlockBody {
            epoch_proofs: proofs,
            ..self.stored_body(id)?
        };
        match self.prepare_tail_proofs(id, body) {
            Ok(prepared) => Ok(Some(prepared)),
            // The cache did not supply a usable copy for the current context.
            Err(
                TailProofError::BadData | TailProofError::Invalid(_) | TailProofError::NotWanted,
            ) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn stored_body(&self, id: &BlockId) -> Result<BlockBody, NodeError> {
        let bytes = self
            .store
            .read()?
            .block_data(id)?
            .ok_or(NodeError::Corrupt)?;
        BlockBody::decode(&bytes).map_err(|_| NodeError::Corrupt)
    }

    /// Checks fetched epoch proofs of tail block `id` (`body` as received in `BlockData`)
    /// with every rule skipped when the block was accepted, except the proof verification
    /// ([`TailProofs::verify`]).
    pub fn prepare_tail_proofs(
        &self,
        id: &BlockId,
        body: BlockBody,
    ) -> Result<TailProofs, TailProofError> {
        let rows = self.store.read().map_err(NodeError::from)?;
        let headers = self.headers_in(&rows);
        let header = headers.header(id)?.ok_or(TailProofError::NotWanted)?;
        if self
            .missing_proofs
            .get(&header.height)
            .is_none_or(|(x, _)| x != id)
            || self.base.is_some_and(|base| header.height <= base.height)
            || rows.main_at(header.height).map_err(NodeError::from)? != Some(*id)
        {
            return Err(TailProofError::NotWanted);
        }
        let from = headers
            .header(&header.prev_id)?
            .ok_or(NodeError::Corrupt)?
            .epochs_proven;
        if from >= header.epochs_proven
            || !self.keeps_proofs(header.height, (from, header.epochs_proven))
        {
            return Err(TailProofError::NotWanted);
        }
        if body.epoch_proofs.is_empty() {
            return Err(TailProofError::NotHeld);
        }
        if ids::tx_root(&body) != header.tx_root {
            return Err(TailProofError::BadData);
        }
        // Bind the current local body independently, before treating any matching
        // proofs as evidence that the committed block itself is invalid.
        let stored = rows
            .block_data(id)
            .map_err(NodeError::from)?
            .ok_or(NodeError::Corrupt)?;
        let stored = super::history::decode_bound_body(&header, &stored)?;
        if !stored.epoch_proofs.is_empty() {
            return Err(TailProofError::NotWanted);
        }
        let full = BlockBody {
            epoch_proofs: body.epoch_proofs,
            ..stored
        };
        if ids::epoch_root(&full) != header.epoch_root {
            return Err(TailProofError::BadData);
        }
        let statements = self
            .state
            .late_epoch_proof_statements(&*self.crypto, from, &header, &full)
            .map_err(TailProofError::Invalid)?;
        Ok(TailProofs {
            id: *id,
            height: header.height,
            base: self.base,
            body: full,
            statements,
        })
    }

    /// Checks a reply from a peer. Apply a bound rule failure in this same locked view;
    /// an id alone is not sufficient authority to reject later on a different view.
    pub fn prepare_received_tail_proofs(
        &mut self,
        id: &BlockId,
        body: BlockBody,
    ) -> Result<TailProofs, TailProofError> {
        match self.prepare_tail_proofs(id, body) {
            Err(TailProofError::Invalid(error)) => {
                let h = self.tree.get(id).ok_or(NodeError::Corrupt)?.height;
                self.tail_block_invalid(h, id)?;
                Err(TailProofError::Invalid(error))
            }
            result => result,
        }
    }

    fn store_tail_proofs(&mut self, t: &TailProofs) -> Result<(), NodeError> {
        let b = self.store.batch()?;
        b.put_block_data(&t.id, &t.body.encode())?;
        for e in &t.body.epoch_proofs {
            b.put_epoch_proof(e.epoch, &t.id, &e.encode())?;
        }
        // The old prefix mark may include this formerly pruned claim. Invalidating that
        // optimization in the same transaction makes restored proofs eligible for ordinary
        // pruning again after the latest claimed epoch advances, including after restart.
        b.delete_meta_value(META_PRUNED_PROOFS)?;
        b.commit()?;
        if let Some(facts) = self.tree.get(&t.id) {
            self.pruned_proofs.remove(&facts.height);
        }
        self.missing_proofs.retain(|_, (x, _)| *x != t.id);
        Ok(())
    }

    /// Apply a proof result only to the same still-wanted local context (D230).
    pub fn commit_tail_proofs(&mut self, t: TailProofs, verified: bool) -> Result<(), NodeError> {
        if self.base != t.base {
            return Ok(());
        }
        // Re-read the committed body and statements under the lock. The input is owned:
        // do not create another copy of the fetched proof bytes for the recheck.
        let current = match self.prepare_tail_proofs(&t.id, t.body) {
            Ok(current) => current,
            Err(TailProofError::Node(error)) => return Err(error),
            Err(_) => return Ok(()), // No deferred verdict can authorize this changed view.
        };
        if current.height != t.height || current.statements != t.statements {
            return Ok(());
        }
        if verified {
            self.store_tail_proofs(&current)?;
            tracing::info!(
                height = current.height,
                "fetched the epoch proofs of a tail block"
            );
            return Ok(());
        }
        self.tail_block_invalid(current.height, &current.id)
    }

    /// Before startup rebuilds the tip, validate the intent's main-chain binding and floor.
    pub(super) fn pending_tail_rejection(
        &self,
        tip: u64,
    ) -> Result<Option<TailRejection>, NodeError> {
        let rows = self.store.read()?;
        let Some(bytes) = rows.meta_value(PENDING_TAIL_REJECTION)? else {
            return Ok(None);
        };
        let intent = TailRejection::decode(&bytes).ok_or(NodeError::Corrupt)?;
        intent.check(&rows, self.base, tip)?;
        Ok(Some(intent))
    }

    fn record_tail_rejection(&self, intent: TailRejection) -> Result<(), NodeError> {
        let tip = self.state.tip().height;
        if let Some(saved) = self.pending_tail_rejection(tip)? {
            return if saved == intent {
                Ok(())
            } else {
                Err(NodeError::Corrupt)
            };
        }
        intent.check(&self.store.read()?, self.base, tip)?;
        let batch = self.store.batch()?;
        batch.put_meta_value(PENDING_TAIL_REJECTION, &intent.encode())?;
        batch.commit()?;
        Ok(())
    }

    /// Apply a definitive late-proof verdict. The daemon stops under the core lock on a
    /// local correction failure; only a committed intent can be replayed after restart.
    pub(super) fn tail_block_invalid(&mut self, h: u64, id: &BlockId) -> Result<(), NodeError> {
        tracing::error!(
            height = h,
            "the epoch proofs of a block accepted without them are invalid: block invalid"
        );
        let rewind = (|| {
            let prefix = h.checked_sub(1).ok_or(NodeError::Corrupt)?;
            self.record_tail_rejection(TailRejection { height: h, id: *id })?;
            self.mark_block_invalid(id);
            self.rebuild_to_recording_history_rejection(prefix, Some(id), None)
        })();
        rewind.map_err(|source| NodeError::TailCorrection {
            height: h,
            source: Box::new(source),
        })?;
        self.missing_proofs.retain(|x, _| *x < h);
        if let Err(e) = self.reorg_to_best() {
            tracing::warn!("after a block with invalid epoch proofs: {e}");
        }
        Ok(())
    }

    /// [`NodeCore::prepare_tail_proofs`], the verification and [`NodeCore::commit_tail_proofs`]
    /// in one call (in-process use and tests). Returns whether the proofs were stored.
    pub fn put_tail_proofs(
        &mut self,
        id: &BlockId,
        body: BlockBody,
    ) -> Result<bool, TailProofError> {
        let t = self.prepare_received_tail_proofs(id, body)?;
        let ok = t.verify(&*self.verifier);
        self.commit_tail_proofs(t, ok)?;
        Ok(ok)
    }
}
