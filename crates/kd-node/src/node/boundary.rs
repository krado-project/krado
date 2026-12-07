//! Boundary snapshots (05 §5.10, 06 §6.9): the stored record of every kept epoch boundary
//! `b = last(E)`, the state rebuilt from it, and the snapshot data a `SNAPSHOT` node serves
//! (manifest pages, nullifier chunks, chain proofs, state vectors).
//!
//! A record holds `σ_b`, the note frontier, the coinbase queue in its snapshot form and the
//! nullifier chunk roots (the level-16 nodes of the tree at `b`). The leaves of the nullifier
//! tree at `b` are the first `nf_count(b)` leaves of the live tree (leaf values never change;
//! leaves are only appended) with the `next` fields logged when a later block changed them
//! (`kd_storage::WriteBatch::log_next`).

use std::borrow::Borrow;

use kd_consensus::cbq::{CoinbaseQueue, LISTS, STALE};
use kd_consensus::econ::{Econ, EconUndo, last_of};
use kd_consensus::imt::{CHUNK_LEAVES, NfLeaf, NullifierTree, chunk_len};
use kd_consensus::params::MTP_WINDOW;
use kd_consensus::sigma::{SIGMA_BYTES, StateVector};
use kd_consensus::state::{Boundary, ChainState, ConsensusCrypto, ProofVerifier, SnapshotParts};
use kd_core::tree::Frontier;
use kd_core::types::{EpochProof, WideDigest};
use kd_core::wire::{Reader, Writer};
use kd_p2p::snapshot::{
    MAX_CHUNK_ROOTS_PER_PAGE, Sigma, SnapshotChunk, SnapshotManifest, SnapshotState,
};
use std::collections::{HashMap, VecDeque};

use super::{NodeCore, NodeError, PowHasher};
use crate::chain::BlockId;

/// A stored boundary record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// Height `b`.
    pub height: u64,
    /// Id of block `b`.
    pub id: BlockId,
    /// Timestamp of block `b`.
    pub timestamp: u64,
    /// The snapshot form of the state after `b`.
    pub parts: SnapshotParts,
    /// The leaf counts `n(E)` the state at `b` holds (ascending epochs; none for a base
    /// installed from a snapshot), so that claims after a restart from `b` are checked.
    pub leaf_counts: Vec<(u64, u64)>,
}

impl Record {
    /// The record of the state's tip.
    pub fn of_tip(state: &ChainState, crypto: &impl ConsensusCrypto) -> Self {
        let t = state.tip();
        Self {
            height: t.height,
            id: t.id,
            timestamp: t.timestamp,
            parts: state.snapshot_parts(crypto),
            leaf_counts: state.leaf_counts().iter().map(|(e, n)| (*e, *n)).collect(),
        }
    }

    /// Storage encoding.
    pub fn encode(&self) -> Vec<u8> {
        let p = &self.parts;
        let mut w = Writer::new();
        w.u64_le(self.height);
        w.bytes(&self.id);
        w.u64_le(self.timestamp);
        w.bytes(&p.sigma.encode());
        w.varint(p.frontier.len() as u64);
        for f in &p.frontier {
            w.bytes(f);
        }
        for q in &p.stale {
            w.bytes(q);
        }
        for list in &p.lists {
            w.varint(list.len() as u64);
            for cm in list {
                w.bytes(cm);
            }
        }
        w.varint(p.chunk_roots.len() as u64);
        for r in &p.chunk_roots {
            w.bytes(r);
        }
        w.varint(self.leaf_counts.len() as u64);
        for (e, n) in &self.leaf_counts {
            w.varint(*e);
            w.varint(*n);
        }
        w.into_bytes()
    }

    /// Decode a stored record.
    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Reader::new(b);
        let height = r.u64_le().ok()?;
        let id: BlockId = r.array().ok()?;
        let timestamp = r.u64_le().ok()?;
        let sigma = StateVector::decode(r.bytes(SIGMA_BYTES).ok()?).ok()?;
        let n_f = r.varint_max("frontier", 32).ok()?;
        let mut frontier = Vec::new();
        for _ in 0..n_f {
            frontier.push(r.canonical::<52>().ok()?);
        }
        let mut stale = [[0u8; 52]; STALE];
        for q in &mut stale {
            *q = r.canonical::<52>().ok()?;
        }
        let mut lists: [Vec<WideDigest>; LISTS] = core::array::from_fn(|_| Vec::new());
        for list in &mut lists {
            let n = r.varint_max("queue list", 1024).ok()?;
            for _ in 0..n {
                list.push(r.canonical::<52>().ok()?);
            }
        }
        let n = r.varint_max("chunk roots", 1 << 24).ok()?;
        let mut chunk_roots = Vec::new();
        for _ in 0..n {
            chunk_roots.push(r.canonical::<52>().ok()?);
        }
        let n = r.varint_max("leaf counts", 1 << 40).ok()?;
        let mut leaf_counts = Vec::new();
        for _ in 0..n {
            leaf_counts.push((r.varint().ok()?, r.varint().ok()?));
        }
        r.finish().ok()?;
        Some(Self {
            height,
            id,
            timestamp,
            parts: SnapshotParts {
                sigma,
                frontier,
                stale,
                lists,
                chunk_roots,
            },
            leaf_counts,
        })
    }
}

/// `σ` in its wire type.
pub(crate) fn wire_sigma(s: &StateVector) -> Option<Sigma> {
    Sigma::from_bytes(s.encode()).ok()
}

impl<C: ConsensusCrypto, V: ProofVerifier, P: PowHasher> NodeCore<C, V, P> {
    /// The stored record of boundary `b`.
    pub(crate) fn boundary_record(&self, b: u64) -> Result<Record, NodeError> {
        let bytes = self.store.read()?.boundary(b)?.ok_or(NodeError::Corrupt)?;
        Record::decode(&bytes).ok_or(NodeError::Corrupt)
    }

    /// The nullifier leaves `lo .. hi` (`hi ≤ nf_count(b)`) as they were at boundary `b`.
    fn boundary_leaves(&self, b: u64, lo: u64, hi: u64) -> Result<Vec<NfLeaf>, NodeError> {
        let r = self.store.read()?;
        let raw = r.nf_leaves(lo, hi.saturating_sub(lo))?;
        if raw.len() as u64 != hi.saturating_sub(lo) {
            return Err(NodeError::Corrupt);
        }
        let mut leaves: Vec<NfLeaf> = raw
            .iter()
            .map(|x| NfLeaf::decode(x).ok_or(NodeError::Corrupt))
            .collect::<Result<_, _>>()?;
        for (i, next) in r.logged_next(b, lo, hi)? {
            let k = usize::try_from(i - lo).map_err(|_| NodeError::Corrupt)?;
            if let Some(l) = leaves.get_mut(k) {
                l.next = next;
            }
        }
        Ok(leaves)
    }

    /// The chain state at stored boundary `b`, from its record, the nullifier tree as it was
    /// at `b`, and the headers and state vectors of the main chain up to
    /// `b`; with the header-state undo records of the last `undo_horizon` blocks up to `b`.
    pub(crate) fn boundary_state(
        &self,
        b: u64,
    ) -> Result<(ChainState, HashMap<BlockId, EconUndo>), NodeError> {
        let rec = self.boundary_record(b)?;
        let leaves = self.boundary_leaves(b, 0, rec.parts.sigma.nf_count)?;
        self.state_from_record(&rec, leaves)
    }

    /// The chain state of a boundary record `rec` of the main chain with the nullifier
    /// leaves the tree had there, checked against the main chain's headers (σ, state root);
    /// with the header-state undo records of the last `undo_horizon` blocks up to it.
    pub(crate) fn state_from_record(
        &self,
        rec: &Record,
        leaves: Vec<NfLeaf>,
    ) -> Result<(ChainState, HashMap<BlockId, EconUndo>), NodeError> {
        let b = rec.height;
        let p = &rec.parts;
        let nf = NullifierTree::from_leaves(&*self.crypto, leaves).ok_or(NodeError::Corrupt)?;
        let frontier = Frontier::from_left_siblings(p.sigma.note_count, &p.frontier)
            .ok_or(NodeError::Corrupt)?;
        let cbq = CoinbaseQueue::from_snapshot(&*self.crypto, b, &p.stale, &p.lists)
            .ok_or(NodeError::Corrupt)?;
        let (econ, timestamps, undo) = self.main_header_state(b)?;
        let sigmas = self.main_sigmas(b)?;
        let state = ChainState::from_boundary(
            self.state.params().clone(),
            &*self.crypto,
            econ,
            timestamps,
            sigmas,
            Boundary {
                height: b,
                id: rec.id,
                timestamp: rec.timestamp,
                sigma: p.sigma,
                frontier,
                nf,
                cbq,
                leaf_counts: rec.leaf_counts.iter().copied().collect(),
            },
        )
        .map_err(|e| {
            tracing::error!("boundary {b}: {e}");
            NodeError::Corrupt
        })?;
        Ok((state, undo))
    }

    /// The header-derived state and the last timestamps of the main chain up to height `b`,
    /// with the undo records of the header state for the last `undo_horizon` blocks (so that
    /// header chains forking there can be checked, [`NodeCore::header_jobs`]).
    #[allow(clippy::type_complexity)]
    pub(crate) fn main_header_state(
        &self,
        b: u64,
    ) -> Result<(Econ, Vec<u64>, HashMap<BlockId, EconUndo>), NodeError> {
        let r = self.store.read()?;
        // Both lookup passes observe one storage snapshot and immutable node borrow.
        // Preflight preserves lookup-error precedence without retaining a cloned prefix.
        indexed_header_state(
            self.state.params(),
            &*self.crypto,
            b,
            self.undo_horizon,
            |h| {
                self.headers_in(&r)
                    .main(h)?
                    .map(|(_, header)| header)
                    .ok_or(NodeError::Corrupt)
            },
        )
    }

    /// `σ_h` of the main-chain blocks `b − ANCHOR_WINDOW … b` (as far as stored, ending at `b`).
    fn main_sigmas(&self, b: u64) -> Result<Vec<(u64, StateVector)>, NodeError> {
        let r = self.store.read()?;
        let mut out = Vec::new();
        for h in (b.saturating_sub(self.state.params().anchor_window)..=b).rev() {
            match r.sigma(h)? {
                Some(s) => out.push((h, StateVector::decode(&s).map_err(|_| NodeError::Corrupt)?)),
                None => break,
            }
        }
        out.reverse();
        Ok(out)
    }

    /// The boundary of claimed epoch `epoch` on the main chain, if its record is kept.
    fn served_boundary(&self, epoch: u64) -> Option<Record> {
        if epoch >= self.state.epochs_proven() {
            return None;
        }
        let b = last_of(self.state.params(), epoch)?;
        if !self.boundaries.contains_key(&b) {
            return None;
        }
        let rec = self.boundary_record(b).ok()?;
        (self.main_id_at(b).ok().flatten() == Some(rec.id)).then_some(rec)
    }

    /// Heights of the stored boundary records.
    pub fn boundary_heights(&self) -> Vec<u64> {
        self.boundaries.keys().copied().collect()
    }

    /// A manifest page of the snapshot of claimed epoch `epoch` (06 §6.7): chunk roots from
    /// `start`; the state part on the first page. The unavailable reply if the node does not
    /// keep that snapshot (or `start` is past the last chunk).
    pub fn snapshot_manifest(&self, epoch: u64, start: u32) -> SnapshotManifest {
        let none = SnapshotManifest::unavailable(epoch, start);
        if !self.has_valid_tip() {
            return none;
        }
        let Some(rec) = self
            .served_boundary(epoch)
            .or_else(|| self.rebuilt_snapshot(epoch).map(|(rec, _)| rec.clone()))
        else {
            return none;
        };
        let p = rec.parts;
        let Ok(n_chunks) = u32::try_from(p.chunk_roots.len()) else {
            return none;
        };
        if n_chunks == 0 || start > n_chunks {
            return none;
        }
        let state = if start == 0 {
            let Some(sigma) = wire_sigma(&p.sigma) else {
                return none;
            };
            Some(Box::new(SnapshotState {
                sigma,
                frontier: p.frontier,
                stale: p.stale,
                queue: p.lists,
            }))
        } else {
            None
        };
        let from = usize::try_from(start).unwrap_or(usize::MAX);
        let roots: Vec<WideDigest> = p
            .chunk_roots
            .iter()
            .skip(from)
            .take(MAX_CHUNK_ROOTS_PER_PAGE)
            .copied()
            .collect();
        SnapshotManifest {
            epoch,
            block_id: rec.id,
            start,
            n_chunks,
            state,
            chunk_roots: roots,
        }
    }

    /// Nullifier chunk `index` of the snapshot of claimed epoch `epoch` (06 §6.7): no leaves
    /// if unavailable.
    pub fn snapshot_chunk(&self, epoch: u64, index: u32) -> SnapshotChunk {
        let mut out = SnapshotChunk {
            epoch,
            index,
            leaves: Vec::new(),
        };
        if !self.has_valid_tip() {
            return out;
        }
        let stored = self.served_boundary(epoch);
        let rebuilt = self.rebuilt_snapshot(epoch);
        let Some(rec) = stored.as_ref().or_else(|| rebuilt.map(|(rec, _)| rec)) else {
            return out;
        };
        let count = rec.parts.sigma.nf_count;
        let Some(n) = chunk_len(count, u64::from(index)) else {
            return out;
        };
        let lo = u64::from(index) * CHUNK_LEAVES;
        let leaves = if stored.is_some() {
            self.boundary_leaves(rec.height, lo, lo + n)
        } else if let Some((_, state)) = rebuilt {
            (lo..lo + n)
                .map(|i| state.nullifier_tree().leaf(i).ok_or(NodeError::Corrupt))
                .collect()
        } else {
            return out;
        };
        if let Ok(leaves) = leaves {
            out.leaves = leaves
                .into_iter()
                .map(|l| kd_p2p::snapshot::NfLeaf {
                    value: l.value,
                    next: l.next,
                })
                .collect();
        }
        out
    }

    /// The epoch proof of claimed epoch `epoch` on the main chain, if the node still has it
    /// (06 §6.9: every node keeps the latest one and those claimed within the undo horizon).
    pub fn chain_proof(&self, epoch: u64) -> Option<EpochProof> {
        if !self.has_valid_tip() || epoch >= self.state.epochs_proven() {
            return None;
        }
        let claim = *self.claim_heights.get(&epoch)?;
        let (block, bytes) = self.store.read().ok()?.epoch_proof(epoch).ok()??;
        if self.main_id_at(claim).ok().flatten() != Some(block)
            && block != [0; kd_core::field::ID_BYTES]
        {
            return None;
        }
        let e = EpochProof::decode(&bytes).ok()?;
        (e.epoch == epoch).then_some(e)
    }

    /// `σ_h` of up to `n` consecutive main-chain blocks from `block_id` on (06 §6.7
    /// `StateFields`; empty if `block_id` is not on the main chain).
    pub fn state_fields(
        &self,
        block_id: &BlockId,
        n: usize,
    ) -> Result<Vec<StateVector>, NodeError> {
        let mut out = Vec::new();
        let rows = self.store.read()?;
        let view = self.headers_in(&rows);
        if !view.is_main(block_id)? {
            return Ok(out);
        }
        let height = view.header(block_id)?.ok_or(NodeError::Corrupt)?.height;
        for h in height..height.saturating_add(n as u64) {
            match rows.sigma(h)? {
                Some(bytes) => {
                    out.push(StateVector::decode(&bytes).map_err(|_| NodeError::Corrupt)?)
                }
                None => break,
            }
        }
        Ok(out)
    }
}

/// Preserve the eager caller's lookup-error precedence: validate every indexed/header
/// lookup before any economic derivation, then stream the same immutable input snapshot.
/// No prefix is retained; errors found by preflight keep their eager precedence over
/// an earlier invalid genesis or economic header.
#[allow(clippy::type_complexity)]
pub(crate) fn indexed_header_state<H: Borrow<kd_core::types::Header>>(
    params: &kd_consensus::params::Params,
    crypto: &impl ConsensusCrypto,
    last: u64,
    horizon: u64,
    mut header_at: impl FnMut(u64) -> Result<H, NodeError>,
) -> Result<(Econ, Vec<u64>, HashMap<BlockId, EconUndo>), NodeError> {
    for height in 0..=last {
        header_at(height)?;
    }
    header_state(params, crypto, (0..=last).map(header_at), horizon)
}

/// The header state after a fallible stream (genesis first, then consecutive headers),
/// the last timestamps and the undo records of only the last `horizon` headers.
#[allow(clippy::type_complexity)]
pub(crate) fn header_state<H: Borrow<kd_core::types::Header>>(
    params: &kd_consensus::params::Params,
    crypto: &impl ConsensusCrypto,
    headers: impl IntoIterator<Item = Result<H, NodeError>>,
    horizon: u64,
) -> Result<(Econ, Vec<u64>, HashMap<BlockId, EconUndo>), NodeError> {
    let mut headers = headers.into_iter();
    let first = headers.next().ok_or(NodeError::Corrupt)??;
    let first = first.borrow();
    let keep = usize::try_from(horizon).unwrap_or(usize::MAX);
    let bad = |(h, e): (u64, kd_consensus::state::BlockError)| {
        tracing::error!("stored header {h} fails a header rule: {e}");
        NodeError::Corrupt
    };
    let mut econ = Econ::genesis(params, crypto, first, &kd_core::ids::block_id(first))
        .map_err(|e| bad((0, e)))?;
    let mut undo = VecDeque::new();
    let mut timestamps = VecDeque::from([first.timestamp]);
    for header in headers {
        let header = header?;
        let header = header.borrow();
        let record = econ
            .advance(params, crypto, header)
            .map_err(|e| bad((header.height, e)))?;
        if keep > 0 {
            if undo.len() == keep {
                undo.pop_front();
            }
            undo.push_back((kd_core::ids::block_id(header), record));
        }
        if timestamps.len() == MTP_WINDOW {
            timestamps.pop_front();
        }
        timestamps.push_back(header.timestamp);
    }
    Ok((
        econ,
        timestamps.into_iter().collect(),
        undo.into_iter().collect(),
    ))
}

/// The snapshot form a manifest's state part describes, with the nullifier chunk roots.
pub fn parts_of(state: &SnapshotState, roots: Vec<WideDigest>) -> Option<SnapshotParts> {
    Some(SnapshotParts {
        sigma: StateVector::decode(state.sigma.as_bytes()).ok()?,
        frontier: state.frontier.clone(),
        stale: state.stale,
        lists: state.queue.clone(),
        chunk_roots: roots,
    })
}
