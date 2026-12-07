//! Local derived work and resumable main-prefix backfill; never graph membership.

use kd_consensus::asert;
use kd_consensus::params::Params;
use kd_consensus::state::{ConsensusCrypto, ProofVerifier};
use kd_core::ids;
use kd_core::types::Header;
use kd_storage::{Snapshot, Store, WorkCursor, WorkFact, WorkIndexState, WorkPoint};
use ruint::aliases::U256;

use super::{META_PARAMS, NodeCore, NodeError, PowHasher};
use crate::chain::BlockId;

// A local migration transaction/temporary-row budget, not a protocol/retention parameter.
const MIGRATION_BATCH: usize = 128;

fn point(header: &Header) -> WorkPoint {
    WorkPoint {
        height: header.height,
        id: ids::block_id(header),
    }
}

pub(super) fn fact(header: &Header, work: U256) -> WorkFact {
    WorkFact {
        height: header.height,
        parent: header.prev_id,
        cumulative_work: work.to_be_bytes(),
    }
}

fn cursor(header: &Header, work: U256) -> WorkCursor {
    WorkCursor {
        point: point(header),
        cumulative_work: work.to_be_bytes(),
    }
}

pub(super) fn chain_facts(
    params: &Params,
    genesis: &BlockId,
    chain: &[Header],
    mut visit: impl FnMut(&Header, &WorkFact) -> Result<(), NodeError>,
) -> Result<WorkCursor, NodeError> {
    let mut previous: Option<(&Header, U256)> = None;
    for header in chain {
        let work = match previous {
            None => {
                if header.height != 0
                    || ids::block_id(header) != *genesis
                    || header.prev_id != [0; kd_core::field::ID_BYTES]
                {
                    return Err(NodeError::Corrupt);
                }
                asert::work(params.initial_target)
            }
            Some((parent, work)) => {
                if header.prev_id != ids::block_id(parent)
                    || parent.height.checked_add(1) != Some(header.height)
                {
                    return Err(NodeError::Corrupt);
                }
                work.saturating_add(asert::work(asert::target_after(
                    params,
                    parent.height,
                    parent.timestamp,
                )))
            }
        };
        visit(header, &fact(header, work))?;
        previous = Some((header, work));
    }
    let (header, work) = previous.ok_or(NodeError::Corrupt)?;
    Ok(cursor(header, work))
}

pub(super) fn fresh(params: &[u8], genesis: &Header, work: U256) -> WorkIndexState {
    WorkIndexState {
        genesis: ids::block_id(genesis),
        params: params.to_vec(),
        tip: point(genesis),
        cursor: Some(cursor(genesis, work)),
        ready: true,
    }
}

fn current_tip(rows: &Snapshot) -> Result<WorkPoint, NodeError> {
    let height = rows.main_tip_height()?.ok_or(NodeError::Corrupt)?;
    let id = rows.main_at(height)?.ok_or(NodeError::Corrupt)?;
    Ok(WorkPoint { height, id })
}

fn environment(
    rows: &Snapshot,
    state: &WorkIndexState,
    genesis: &BlockId,
    params: &[u8],
) -> Result<(), NodeError> {
    if state.genesis != *genesis
        || state.params != params
        || rows.meta_value(META_PARAMS)?.as_deref() != Some(params)
        || rows.main_at(0)? != Some(*genesis)
        || current_tip(rows)? != state.tip
    {
        return Err(NodeError::Corrupt);
    }
    Ok(())
}

/// Stream a main prefix and commit only bounded fact/cursor batches. A test-only budget
/// permits clean interruption after a committed chunk; production always finishes opening.
fn migrate(
    store: &Store,
    params: &Params,
    genesis: &BlockId,
    max_batches: Option<usize>,
) -> Result<bool, NodeError> {
    let params_bytes = format!("{params:?}").into_bytes();
    let mut state = {
        let rows = store.read()?;
        match rows.work_index()? {
            Some(state) => state,
            None => {
                if rows.has_work_facts()? {
                    return Err(NodeError::Corrupt);
                }
                let state = WorkIndexState {
                    genesis: *genesis,
                    params: params_bytes.clone(),
                    tip: current_tip(&rows)?,
                    cursor: None,
                    ready: false,
                };
                environment(&rows, &state, genesis, &params_bytes)?;
                drop(rows);
                let batch = store.batch()?;
                batch.put_work_index(&state)?;
                batch.commit()?;
                state
            }
        }
    };
    let initial_cursor = state.cursor.clone();
    let was_ready = state.ready;
    let mut previous: Option<(Header, U256)> = None;
    let mut height = 0u64;
    let mut batches = 0usize;
    loop {
        let rows = store.read()?;
        environment(&rows, &state, genesis, &params_bytes)?;
        if let Some((header, _)) = &previous
            && rows.main_at(header.height)? != Some(ids::block_id(header))
        {
            return Err(NodeError::Corrupt);
        }
        let mut pending = Vec::new();
        let mut last = None;
        for _ in 0..MIGRATION_BATCH {
            let id = rows.main_at(height)?.ok_or(NodeError::Corrupt)?;
            let header = Header::decode(&rows.header(&id)?.ok_or(NodeError::Corrupt)?)
                .map_err(|_| NodeError::Corrupt)?;
            if header.height != height || ids::block_id(&header) != id {
                return Err(NodeError::Corrupt);
            }
            let work = match &previous {
                None => {
                    if height != 0
                        || id != *genesis
                        || header.prev_id != [0; kd_core::field::ID_BYTES]
                    {
                        return Err(NodeError::Corrupt);
                    }
                    asert::work(params.initial_target)
                }
                Some((parent, parent_work)) => {
                    if header.prev_id != ids::block_id(parent)
                        || parent.height.checked_add(1) != Some(height)
                    {
                        return Err(NodeError::Corrupt);
                    }
                    parent_work.saturating_add(asert::work(asert::target_after(
                        params,
                        parent.height,
                        parent.timestamp,
                    )))
                }
            };
            let expected = fact(&header, work);
            let covered = was_ready
                || initial_cursor
                    .as_ref()
                    .is_some_and(|c| height <= c.point.height);
            if covered {
                if rows.work_fact(&id)?.as_ref() != Some(&expected) {
                    return Err(NodeError::Corrupt);
                }
            } else {
                if rows
                    .work_fact(&id)?
                    .is_some_and(|existing| existing != expected)
                {
                    return Err(NodeError::Corrupt);
                }
                pending.push((id, expected));
            }
            let here = cursor(&header, work);
            if initial_cursor
                .as_ref()
                .is_some_and(|c| c.point.height == height && *c != here)
            {
                return Err(NodeError::Corrupt);
            }
            last = Some(here);
            previous = Some((header, work));
            if height == state.tip.height {
                break;
            }
            height = height.checked_add(1).ok_or(NodeError::Corrupt)?;
        }
        let last = last.ok_or(NodeError::Corrupt)?;
        let done = last.point == state.tip;
        // A new snapshot immediately before writing rejects a changed canonical selection.
        // NodeCore::open is single-writer and has not exposed this Store to the network.
        let check = store.read()?;
        environment(&check, &state, genesis, &params_bytes)?;
        if check.main_at(last.point.height)? != Some(last.point.id) {
            return Err(NodeError::Corrupt);
        }
        drop((check, rows));
        if !was_ready && (!pending.is_empty() || done) {
            state.cursor = Some(last.clone());
            state.ready = done;
            let batch = store.batch()?;
            for (id, fact) in &pending {
                batch.put_work_fact(id, fact)?;
            }
            batch.put_work_index(&state)?;
            batch.commit()?;
            batches += 1;
            if !done && max_batches.is_some_and(|limit| batches >= limit) {
                return Ok(false);
            }
        }
        if done {
            if state.cursor.as_ref() != Some(&last) || !state.ready {
                return Err(NodeError::Corrupt);
            }
            return Ok(true);
        }
        height = last.point.height.checked_add(1).ok_or(NodeError::Corrupt)?;
    }
}

impl<C: ConsensusCrypto, V: ProofVerifier, P: PowHasher> NodeCore<C, V, P> {
    pub(super) fn open_work_index(&self) -> Result<(), NodeError> {
        if !migrate(&self.store, self.state.params(), &self.tree.genesis(), None)? {
            return Err(NodeError::Corrupt);
        }
        Ok(())
    }

    /// The existing live graph is still the reference while the durable index is introduced.
    pub(super) fn checked_work_fact(
        &self,
        rows: &Snapshot,
        id: &BlockId,
    ) -> Result<WorkFact, NodeError> {
        let node = self.tree.get(id).ok_or(NodeError::Corrupt)?;
        let expected = WorkFact {
            height: node.height,
            parent: node.parent,
            cumulative_work: node.cumulative_work.to_be_bytes(),
        };
        if rows.work_fact(id)?.as_ref() != Some(&expected) {
            return Err(NodeError::Corrupt);
        }
        Ok(expected)
    }

    pub(super) fn ready_work_index(&self, rows: &Snapshot) -> Result<WorkIndexState, NodeError> {
        let state = rows.work_index()?.ok_or(NodeError::Corrupt)?;
        environment(
            rows,
            &state,
            &self.tree.genesis(),
            format!("{:?}", self.state.params()).as_bytes(),
        )?;
        let at = state.cursor.as_ref().ok_or(NodeError::Corrupt)?;
        if !state.ready
            || at.point != state.tip
            || self.checked_work_fact(rows, &at.point.id)?.cumulative_work != at.cumulative_work
        {
            return Err(NodeError::Corrupt);
        }
        Ok(state)
    }

    /// Preflight the old ready state and prepare its replacement before an atomic main write.
    pub(super) fn work_index_at(
        &self,
        rows: &Snapshot,
        at: WorkCursor,
    ) -> Result<WorkIndexState, NodeError> {
        let mut state = self.ready_work_index(rows)?;
        state.tip = at.point.clone();
        state.cursor = Some(at);
        Ok(state)
    }

    pub(super) fn work_cursor(
        &self,
        rows: &Snapshot,
        id: &BlockId,
    ) -> Result<WorkCursor, NodeError> {
        let fact = self.checked_work_fact(rows, id)?;
        Ok(WorkCursor {
            point: WorkPoint {
                height: fact.height,
                id: *id,
            },
            cumulative_work: fact.cumulative_work,
        })
    }

    /// Stored mathematical work, not graph membership, validity, or fork eligibility.
    /// Local read/corruption errors stay explicit; a swept live side ancestor may be absent.
    pub fn stored_cumulative_work(&self, id: &BlockId) -> Result<Option<U256>, NodeError> {
        let rows = self.store.read()?;
        self.ready_work_index(&rows)?;
        let Some(fact) = rows.work_fact(id)? else {
            if let Some(node) = self.tree.get(id)
                && rows.main_at(node.height)? == Some(*id)
            {
                return Err(NodeError::Corrupt);
            }
            return Ok(None);
        };
        let header = Header::decode(&rows.header(id)?.ok_or(NodeError::Corrupt)?)
            .map_err(|_| NodeError::Corrupt)?;
        if ids::block_id(&header) != *id
            || header.height != fact.height
            || header.prev_id != fact.parent
        {
            return Err(NodeError::Corrupt);
        }
        if self.tree.get(id).is_some() {
            self.checked_work_fact(&rows, id)?;
        }
        Ok(Some(U256::from_be_bytes(fact.cumulative_work)))
    }
}

#[cfg(test)]
mod tests;
