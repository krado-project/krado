//! Temporary reconstruction of a claimed snapshot lost to retention before a rollback of
//! catch-up claims (D200). Driven by the background HISTORY tick, never by peer requests.

use kd_consensus::econ::last_of;
use kd_consensus::state::{
    BlockInput, ChainState, ConsensusCrypto, POW_CHECKED, ProofVerifier, Validation,
};
use kd_core::types::BlockBody;

use super::boundary::Record;
use super::{NodeCore, NodeError, PowHasher, Trusted};
use crate::chain::BlockId;

/// At most one replay state, also used as the immutable chunk source once complete.
#[derive(Debug, Default)]
pub(super) struct SnapshotRebuild {
    target: Option<(u64, BlockId)>,
    state: Option<ChainState>,
    ready: Option<Record>,
    /// Do not repeatedly replay a corrupt local history for the same target.
    failed: bool,
}

impl<C: ConsensusCrypto, V: ProofVerifier, P: PowHasher> NodeCore<C, V, P> {
    /// Local scheduling policy, not a protocol parameter. Check the time budget between
    /// blocks; a single block is indivisible, as on the live validation path.
    pub(super) fn snapshot_rebuild_tick(&mut self, max: usize) -> Result<(), NodeError> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(25);
        for _ in 0..max.min(64) {
            if self.snapshot_rebuild_step(1)? == 0 || std::time::Instant::now() >= deadline {
                break;
            }
        }
        Ok(())
    }

    /// The only eligible reconstruction target: the newest claimed boundary whose normal
    /// snapshot is absent. Every permanent body must already have passed HISTORY replay.
    fn snapshot_rebuild_target(&self) -> Option<(u64, BlockId)> {
        if !self.serves_history() || self.needs_resync() {
            return None;
        }
        let epoch = self.state.epochs_proven().checked_sub(1)?;
        let height = last_of(self.state.params(), epoch)?;
        if self.boundaries.contains_key(&height) {
            return None;
        }
        Some((height, self.main_id_at(height).ok()??))
    }

    /// Advance a missing-snapshot reconstruction by at most `max` blocks. The background
    /// history tick applies its own time and block budgets. A changed target or replayed
    /// branch discards all partial work; completed snapshots stay immutable. Nothing is
    /// written to the live state or
    /// database. On corrupt local history, stop until the target changes.
    pub fn snapshot_rebuild_step(&mut self, max: usize) -> Result<usize, NodeError> {
        if max == 0 {
            return Ok(0);
        }
        let target = self.snapshot_rebuild_target();
        let same_branch = self.snapshot_rebuild.state.as_ref().is_none_or(|state| {
            self.main_id_at(state.tip().height).ok().flatten() == Some(state.tip().id)
        });
        if self.snapshot_rebuild.target != target || !same_branch {
            self.snapshot_rebuild = SnapshotRebuild {
                target,
                ..SnapshotRebuild::default()
            };
        }
        let Some((height, _)) = target else {
            return Ok(0);
        };
        if self.snapshot_rebuild.ready.is_some() || self.snapshot_rebuild.failed {
            return Ok(0);
        }
        let result = self.advance_snapshot_rebuild(height, max);
        if let Err(ref error) = result {
            tracing::warn!(height, "reconstructing a missing claimed snapshot: {error}");
            self.snapshot_rebuild.state = None;
            self.snapshot_rebuild.failed = true;
        }
        result
    }

    fn advance_snapshot_rebuild(&mut self, height: u64, max: usize) -> Result<usize, NodeError> {
        if self.snapshot_rebuild.state.is_none() {
            let gid = self.tree.genesis();
            let gh = self.header(&gid)?.ok_or(NodeError::Corrupt)?;
            let bytes = self
                .store
                .read()?
                .block_data(&gid)?
                .ok_or(NodeError::Corrupt)?;
            let gb = BlockBody::decode(&bytes).map_err(|_| NodeError::Corrupt)?;
            self.snapshot_rebuild.state = Some(
                ChainState::from_genesis(self.state.params().clone(), &*self.crypto, &gh, &gb)
                    .map_err(NodeError::BadHeader)?,
            );
        }
        let mut n = 0;
        while self
            .snapshot_rebuild
            .state
            .as_ref()
            .ok_or(NodeError::Corrupt)?
            .tip()
            .height
            < height
            && n < max
        {
            let h = self
                .snapshot_rebuild
                .state
                .as_ref()
                .ok_or(NodeError::Corrupt)?
                .tip()
                .height
                .checked_add(1)
                .ok_or(NodeError::Corrupt)?;
            let rows = self.store.read()?;
            let id = rows.main_at(h)?.ok_or(NodeError::Corrupt)?;
            let header = self
                .headers_in(&rows)
                .header(&id)?
                .ok_or(NodeError::Corrupt)?;
            let bytes = rows.block_data(&id)?.ok_or(NodeError::Corrupt)?;
            let body = BlockBody::decode(&bytes).map_err(|_| NodeError::Corrupt)?;
            drop(rows);
            let state = self
                .snapshot_rebuild
                .state
                .as_mut()
                .ok_or(NodeError::Corrupt)?;
            state.apply_block_with(
                &*self.crypto,
                &Trusted,
                BlockInput {
                    header: &header,
                    body: &body,
                    witnesses: &[],
                    pow_hash: &POW_CHECKED,
                },
                Validation::History,
            )?;
            n += 1;
        }
        let state = self
            .snapshot_rebuild
            .state
            .as_mut()
            .ok_or(NodeError::Corrupt)?;
        if state.tip().height == height {
            self.snapshot_rebuild.ready = Some(Record::of_tip(state, &*self.crypto));
            tracing::info!(
                height,
                "reconstructed missing claimed snapshot from HISTORY"
            );
        }
        Ok(n)
    }

    /// A reconstructed record is usable only on its original, still-claimed main chain.
    pub(super) fn rebuilt_snapshot(&self, epoch: u64) -> Option<(&Record, &ChainState)> {
        if self.state.epochs_proven().checked_sub(1) != Some(epoch)
            || self.snapshot_rebuild.target != self.snapshot_rebuild_target()
        {
            return None;
        }
        let rec = self.snapshot_rebuild.ready.as_ref()?;
        let state = self.snapshot_rebuild.state.as_ref()?;
        (self.main_id_at(rec.height).ok().flatten() == Some(rec.id)).then_some((rec, state))
    }
}
