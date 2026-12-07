//! The state at an epoch boundary (05 §5.10, 06 §6.9): built from a verified snapshot (sync)
//! or from a stored boundary record (restart, rebuild), and the snapshot form of the tip state.

use std::collections::{BTreeMap, VecDeque};

use kd_core::tree::{Frontier, empty_roots};
use kd_core::types::{ProofDigest, WideDigest};

use super::{ChainState, ConsensusCrypto, Tip};
use crate::cbq::{CoinbaseQueue, LISTS, STALE};
use crate::econ::Econ;
use crate::imt::NullifierTree;
use crate::packing::Packer;
use crate::params::{MTP_WINDOW, Params};
use crate::payee::valid_leaf_count;
use crate::sigma::StateVector;

/// The proven state after the last block `b = last(E)` of an epoch, with what a node needs to
/// continue from it.
#[derive(Clone, Debug)]
pub struct Boundary {
    /// Height `b`.
    pub height: u64,
    /// Id of block `b`.
    pub id: kd_core::ids::Id,
    /// Timestamp of block `b`.
    pub timestamp: u64,
    /// `σ_b`.
    pub sigma: StateVector,
    /// The note-tree frontier after `b`.
    pub frontier: Frontier,
    /// The nullifier tree after `b`.
    pub nf: NullifierTree,
    /// The coinbase-maturity queue after `b`.
    pub cbq: CoinbaseQueue,
    /// The leaf counts `n(E)` (05 §5.10) the state at `b` holds, of epochs `≤ E`: all of them
    /// for a node that connected their bodies (a restart or rebuild), none from a snapshot
    /// (its bodies are below the base; a claim of such an epoch is then checked without
    /// `n(E)`, 05 §5.10 step 4, D93).
    pub leaf_counts: BTreeMap<u64, u64>,
}

/// The snapshot form of the state after the tip (06 §6.7, §6.9): what a `SnapshotManifest`
/// carries besides its header fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotParts {
    /// `σ`.
    pub sigma: StateVector,
    /// Note frontier (one entry per set bit of `note_count`, ascending).
    pub frontier: Vec<WideDigest>,
    /// Stale queue digests of blocks `b − 63 … b − 60`.
    pub stale: [ProofDigest; STALE],
    /// Coinbase commitments of blocks `b − 59 … b`.
    pub lists: [Vec<WideDigest>; LISTS],
    /// Nullifier chunk roots.
    pub chunk_roots: Vec<WideDigest>,
}

impl ChainState {
    /// The state after boundary `b`: the header-derived part `econ` (from the headers `0 … b`
    /// of this chain, [`Econ::from_headers`]), the last timestamps up to `b` (oldest first, at
    /// most `MTP_WINDOW`), `σ_h` of the blocks `b − ANCHOR_WINDOW … b` (ascending, consecutive;
    /// fewer near genesis) and the boundary itself. Checks that `b` ends an epoch, that the
    /// parts of the state give `σ_b`, and that `σ_b` hashes to the state root that `econ`
    /// records for `last(E)` (the header's `state_root`).
    pub fn from_boundary(
        params: Params,
        crypto: &impl ConsensusCrypto,
        econ: Econ,
        timestamps: Vec<u64>,
        sigmas: Vec<(u64, StateVector)>,
        b: Boundary,
    ) -> Result<Self, &'static str> {
        params.validate()?;
        let h = b.height;
        let len = params.epoch_len;
        if !(h + 1).is_multiple_of(len) {
            return Err("boundary is not the last block of an epoch");
        }
        if econ.tip_height() != h {
            return Err("header state does not end at the boundary");
        }
        let epoch = h / len;
        match econ.epoch_commitment(epoch) {
            Some((r, _)) if r == b.sigma.root(crypto, h) => {}
            _ => return Err("σ does not hash to the boundary's state root"),
        }
        let empty = empty_roots(crypto);
        let s = &b.sigma;
        if b.frontier.size() != s.note_count || b.frontier.root(crypto, &empty) != s.note_root {
            return Err("note frontier does not match σ");
        }
        if b.nf.count() != s.nf_count || b.nf.root() != s.nf_root {
            return Err("nullifier tree does not match σ");
        }
        if b.cbq.root() != s.cbq_root {
            return Err("coinbase queue does not match σ");
        }
        if b.leaf_counts
            .iter()
            .any(|(e, n)| *e > epoch || !valid_leaf_count(*n))
        {
            return Err("leaf count of an epoch after the boundary or outside 1..=2^23");
        }
        if timestamps.is_empty()
            || timestamps.len() > MTP_WINDOW
            || timestamps.last() != Some(&b.timestamp)
        {
            return Err("timestamps do not end at the boundary");
        }
        let keep = usize::try_from(params.anchor_window).unwrap_or(usize::MAX) + 1;
        let mut window: VecDeque<(u64, StateVector)> = sigmas.into_iter().collect();
        while window.len() > keep {
            window.pop_front();
        }
        if window.back() != Some(&(h, b.sigma)) {
            return Err("state window does not end with σ_b");
        }
        let first = window.front().map_or(h, |x| x.0);
        if window
            .iter()
            .enumerate()
            .any(|(i, (x, _))| *x != first + i as u64)
        {
            return Err("state window is not consecutive");
        }
        Ok(Self {
            empty,
            tip: Tip {
                id: b.id,
                height: h,
                timestamp: b.timestamp,
            },
            timestamps: timestamps.into_iter().collect(),
            econ,
            frontier: b.frontier,
            nf: b.nf,
            cbq: b.cbq,
            sigmas: window,
            epoch_leaves: (epoch, 0),
            // The next block starts epoch `E + 1`: a fresh packing.
            packer: Packer::new(),
            leaf_counts: b.leaf_counts,
            params,
        })
    }

    /// The snapshot form of the state after the tip.
    pub fn snapshot_parts(&self, crypto: &impl ConsensusCrypto) -> SnapshotParts {
        let (stale, lists) = self.cbq.snapshot_parts(self.tip.height);
        SnapshotParts {
            sigma: self.sigma(),
            frontier: self.frontier.left_siblings(),
            stale,
            lists,
            chunk_roots: self.nf.chunk_roots(crypto),
        }
    }
}
