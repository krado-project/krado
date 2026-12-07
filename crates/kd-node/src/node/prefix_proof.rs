//! Proof coverage for an already checked prefix (D232). This certificate extends the
//! branch-bound D115 exception, not the snapshot base, live state, or rollback floor.

use kd_consensus::econ::last_of;
use kd_consensus::state::{ConsensusCrypto, EPOCH_SYSTEM_ID, ProofVerifier};
use kd_core::statement::ChainStatement;
use kd_core::types::{EpochProof, Header};

use super::{Base, NodeCore, NodeError, PowHasher};
use crate::chain::BlockId;

pub(super) const META_PREFIX_PROOF: &str = "prefix_proof";

#[derive(Clone, Copy, Debug)]
pub(super) struct ProofDebt {
    pub(super) id: BlockId,
    pub(super) parent: BlockId,
    pub(super) height: u64,
    pub(super) claimed: u64,
}

impl<C: ConsensusCrypto, V: ProofVerifier, P: PowHasher> NodeCore<C, V, P> {
    /// Call only for a bound next block that passed header checks and lacks claim proofs.
    pub(super) fn note_proof_debt(&mut self, id: BlockId, header: &Header) {
        if header.prev_id == self.state.tip().id
            && self.state.tip().height.checked_add(1) == Some(header.height)
        {
            self.proof_debt = Some(ProofDebt {
                id,
                parent: header.prev_id,
                height: header.height,
                claimed: header.epochs_proven,
            });
        }
    }

    /// Either certificate applies only to a branch through its exact committed boundary.
    /// Ignore older certificates before walking ancestry on an ordinary claiming block.
    pub(super) fn covered_epoch_for(&self, parent: &BlockId, min_epoch: u64) -> Option<u64> {
        [self.base, self.prefix_proof]
            .into_iter()
            .flatten()
            .filter(|b| b.epoch >= min_epoch && self.tree.ancestor(parent, b.height) == Some(b.id))
            .map(|b| b.epoch)
            .max()
    }

    /// Use the actual local count, accumulator and state commitment of this epoch.
    pub(super) fn local_prefix_statement(
        &self,
        proof: &EpochProof,
    ) -> Result<ChainStatement, NodeError> {
        proof.check_form().map_err(NodeError::Snapshot)?;
        if proof.proof.system_id != EPOCH_SYSTEM_ID
            || self.state.leaf_count(proof.epoch) != Some(proof.n_leaves)
        {
            return Err(NodeError::Snapshot(
                "prefix proof disagrees with local leaf count or system",
            ));
        }
        self.state
            .epoch_statement(&*self.crypto, proof)
            .ok_or(NodeError::Snapshot(
                "prefix proof epoch is not locally complete",
            ))
    }

    pub(super) fn publish_prefix_proof(
        &mut self,
        boundary: Base,
        proof: &EpochProof,
        statement: &ChainStatement,
    ) -> Result<(), NodeError> {
        if !self.verifier.verify_epoch(statement, &proof.proof) {
            return Err(NodeError::Snapshot("invalid prefix proof"));
        }
        let mut encoded = boundary.encode();
        encoded.extend(proof.encode());
        let batch = self.store.batch()?;
        batch.put_meta_value(META_PREFIX_PROOF, &encoded)?;
        batch.commit()?;
        self.prefix_proof = Some(boundary);
        self.proof_debt = None;
        Ok(())
    }

    /// Recheck the one retained certificate before allowing further proofless claims.
    /// If its branch left the local chain, the stored certificate has no authority here.
    pub(super) fn restore_prefix_proof(&mut self) -> Result<(), NodeError> {
        let rows = self.store.read()?;
        let Some(encoded) = rows.meta_value(META_PREFIX_PROOF)? else {
            return Ok(());
        };
        let boundary = encoded
            .get(..Base::LEN)
            .and_then(Base::decode)
            .ok_or(NodeError::Corrupt)?;
        if rows.main_at(boundary.height)? != Some(boundary.id)
            || self.base.is_some_and(|base| base.epoch >= boundary.epoch)
        {
            return Ok(());
        }
        let proof = EpochProof::decode(encoded.get(Base::LEN..).ok_or(NodeError::Corrupt)?)
            .map_err(|_| NodeError::Corrupt)?;
        if proof.epoch != boundary.epoch
            || last_of(self.state.params(), proof.epoch) != Some(boundary.height)
            || self.known_invalid(&rows, &boundary.id)?
        {
            return Err(NodeError::Corrupt);
        }
        let statement = self
            .local_prefix_statement(&proof)
            .map_err(|_| NodeError::Corrupt)?;
        if !self.verifier.verify_epoch(&statement, &proof.proof) {
            return Err(NodeError::Corrupt);
        }
        self.prefix_proof = Some(boundary);
        Ok(())
    }
}
