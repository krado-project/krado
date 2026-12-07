//! The epoch manifest of the aggregator overlay (06 §6.10.2, node RPC `get_epoch_manifest`):
//! packing v1 of an epoch's permanent bodies, the running-state digests `D_0 … D_n` at its leaf
//! boundaries and `manifest_id`, which binds `block_id(last(E))` and so the branch.
//!
//! **One implementation** for the node and the aggregator ([`manifest_of`]): the epoch is
//! executed by the native model of the transition relations (`kd_epoch::native::model::check`:
//! every transition rule; transaction proofs are not needed), its blocks are packed by
//! `kd_agg_net::manifest::Manifest::build` (packing v1 of `kd_consensus::packing`), and the
//! overlay's packing is checked against the circuits' (leaf count, templates, root and task
//! level).
//!
//! The node builds the input from its own data ([`NodeCore::manifest_input`], under the node
//! lock): the state at `last(E − 1)` from its stored boundary record (genesis for `E = 0`), the
//! header records of `first(E) − ANCHOR_WINDOW … last(E − 1)` recomputed from the main-chain
//! headers, and the permanent bodies of `E`. [`ManifestInput::build`] replays the epoch on top
//! of it without the lock. Witnesses are not needed, so the manifest of an epoch whose
//! witnesses were pruned can still be built while its start boundary is kept (06 §6.9: every
//! boundary from the highest claimed one on, which covers every unclaimed epoch).
//!
//! The replay uses the Poseidon hashing of the circuits: a node built over another
//! [`ConsensusCrypto`] (test mocks) gets an error, never a wrong manifest (every `state_root`
//! is checked against the headers on the way).

use std::borrow::Borrow;

use kd_agg_net::manifest::{Digest12, EpochInput, Manifest, manifest_to_json};
use kd_agg_net::packing::{BlockDesc, TxShape, Unit};
use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::econ::{Econ, EconState, last_of};
use kd_consensus::params::Params;
use kd_consensus::state::{ChainState, ConsensusCrypto, ProofVerifier};
use kd_core::ids;
use kd_core::statement::{ChainStatement, TxStatement};
use kd_core::types::{BlockBody, Header, Proof};
use kd_epoch::native::{ChainTracker, EpochData, Record};
use kd_epoch::statement::{Digest, digest_bytes, root_level, task_level_of};
use serde_json::Value;

use super::{NodeCore, NodeError, PowHasher};
use crate::chain::BlockId;

/// Depth of `last(E)` at which the manifest of `E` is published (06 §6.10.2).
pub const MANIFEST_DEPTH: u64 = kd_agg_net::consts::MANIFEST_DEPTH;

/// A manifest with the per-block data it was packed from (the `blocks` of the RPC result).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochManifest {
    /// The manifest (packing, `D_j`, `manifest_id`).
    pub manifest: Manifest,
    /// The blocks `s(E) … last(E)`: maturing commitments, transaction shapes, coinbase outputs.
    pub blocks: Vec<BlockDesc>,
    /// `n(E)`.
    pub n: u64,
    /// The root level `d(n)`.
    pub d: u32,
}

impl EpochManifest {
    /// The JSON result of `get_epoch_manifest` (06 §6.10.2).
    pub fn to_json(&self) -> Value {
        manifest_to_json(&self.manifest, &self.blocks)
    }
}

/// [`EpochInput`] over a native replay.
struct ReplayInput {
    epoch: u64,
    last_block_id: [u8; kd_core::field::ID_BYTES],
    p_e: Digest12,
    blocks: Vec<BlockDesc>,
    boundaries: Vec<Digest12>,
}

impl EpochInput for ReplayInput {
    fn epoch(&self) -> u64 {
        self.epoch
    }
    fn last_block_id(&self) -> [u8; kd_core::field::ID_BYTES] {
        self.last_block_id
    }
    fn p_e(&self) -> Digest12 {
        self.p_e
    }
    fn blocks(&self) -> &[BlockDesc] {
        &self.blocks
    }
    fn boundary_digests(&self, _units: &[Unit], cuts: &[u32]) -> Result<Vec<Digest12>, String> {
        if cuts.len() != self.boundaries.len() {
            return Err(format!(
                "packing differs: {} cuts, {} native boundaries",
                cuts.len(),
                self.boundaries.len()
            ));
        }
        Ok(self.boundaries.clone())
    }
}

fn d12(d: &Digest) -> Result<Digest12, String> {
    Digest12::new(digest_bytes(d)).ok_or_else(|| "non-canonical digest".to_owned())
}

/// The manifest of an epoch from its native data: replays the epoch (every transition rule of
/// the circuits), packs it with packing v1 and checks that the overlay's packing and positions
/// agree with the circuits' (a mismatch is a bug and an error).
pub fn manifest_of(data: &EpochData) -> Result<EpochManifest, String> {
    let e = data.epoch;
    let r = kd_epoch::native::model::check(data)
        .map_err(|err| format!("epoch {e}: native replay: {err}"))?;
    let last = data.last();
    let last_block_id = data
        .records
        .get(&last)
        .map(|r| r.block_id)
        .ok_or_else(|| format!("epoch {e}: no record of last(E)"))?;
    let blocks: Vec<BlockDesc> = data
        .blocks
        .iter()
        .map(|b| BlockDesc {
            height: b.height,
            n_matured: u32::try_from(kd_epoch::native::model::maturing_count(data, b.height))
                .unwrap_or(u32::MAX),
            txs: b
                .txs
                .iter()
                .map(|t| {
                    if t.statement.nullifiers.len() == 8 {
                        TxShape::EightToTwo
                    } else {
                        TxShape::TwoToTwo
                    }
                })
                .collect(),
            n_coinbase_out: u32::try_from(b.coinbase.len()).unwrap_or(u32::MAX),
        })
        .collect();
    let input = ReplayInput {
        epoch: e,
        last_block_id,
        p_e: d12(&r.p)?,
        blocks,
        boundaries: r.boundaries.iter().map(d12).collect::<Result<_, _>>()?,
    };
    let manifest = Manifest::build(&input).map_err(|err| format!("epoch {e}: {err}"))?;
    let n = r.n;
    let d = root_level(n);
    let templates: Vec<u8> = manifest
        .leaves()
        .iter()
        .map(|l| l.template.as_u8())
        .collect();
    let native: Vec<u8> = r
        .templates
        .iter()
        .map(|&t| kd_epoch::native::packing::pack_template(t).as_u8())
        .collect();
    if u64::from(manifest.n_leaves()) != n
        || u32::from(manifest.tree().depth()) != d
        || u32::from(manifest.task_level()) != task_level_of(d)
        || templates != native
    {
        return Err(format!(
            "epoch {e}: overlay packing differs from the circuits' (bug)"
        ));
    }
    Ok(EpochManifest {
        manifest,
        blocks: input.blocks,
        n,
        d,
    })
}

/// Accepts every transaction and epoch proof: the replay of a manifest re-executes main-chain
/// blocks this node validated already.
struct Validated;

impl ProofVerifier for Validated {
    fn verify_tx(&self, _: &TxStatement, _: &Proof) -> bool {
        true
    }
    fn verify_epoch(&self, _: &ChainStatement, _: &Proof) -> bool {
        true
    }
}

/// A proof-of-work hash below every target (the node checked the PoW of its main chain).
const VALIDATED_POW: [u8; 32] = [0; 32];

/// What a manifest is built from (collected under the node lock by
/// [`NodeCore::manifest_input`]).
#[derive(Clone, Debug)]
pub struct ManifestInput {
    /// Epoch `E`.
    pub epoch: u64,
    /// `block_id(last(E))` on the node's main chain.
    pub last_id: BlockId,
    /// The state at `s(E) − 1` (`last(E − 1)`, or genesis for `E = 0`).
    start: ChainState,
    /// The genesis header (`E = 0` only).
    genesis: Option<Header>,
    /// The header records of `max(0, first(E) − ANCHOR_WINDOW) … s(E) − 1` (`E ≥ 1`).
    records: Vec<Record>,
    /// The blocks `s(E) … last(E)`.
    blocks: Vec<(Header, BlockBody)>,
}

impl ManifestInput {
    /// Replays the epoch on top of the start state (no witnesses: every rule except the
    /// witness checks, as for pruned blocks) and builds its manifest.
    pub fn build(self) -> Result<EpochManifest, String> {
        let c = PoseidonCrypto;
        let e = self.epoch;
        let mut tracker = match &self.genesis {
            Some(g) => ChainTracker::from_genesis(self.start, g),
            None => ChainTracker::new(self.start, self.records),
        }
        .map_err(|err| format!("epoch {e}: start state: {err}"))?;
        for (header, body) in &self.blocks {
            tracker
                .apply_without_witnesses(&c, &Validated, header, body, &VALIDATED_POW)
                .map_err(|err| format!("epoch {e}: block {}: {err}", header.height))?;
        }
        if tracker.state().tip().id != self.last_id {
            return Err(format!("epoch {e}: replay ended on another block"));
        }
        let data = tracker
            .epoch_data(e)
            .ok_or_else(|| format!("epoch {e}: epoch data incomplete"))?;
        manifest_of(&data)
    }
}

/// Header records at heights `lo..` from a fallible stream (genesis first, consecutive),
/// recomputed with the header-derived economics (05 §5.7–5.8) from genesis.
pub(crate) fn header_records<H: Borrow<Header>>(
    params: &Params,
    crypto: &impl ConsensusCrypto,
    headers: impl IntoIterator<Item = Result<H, NodeError>>,
    lo: u64,
) -> Result<Vec<Record>, NodeError> {
    let mut headers = headers.into_iter();
    let g = headers.next().ok_or(NodeError::Corrupt)??;
    let g = g.borrow();
    let gid = ids::block_id(g);
    let bad = |h: u64, e: kd_consensus::state::BlockError| {
        tracing::error!("stored header {h} fails a header rule: {e}");
        NodeError::Corrupt
    };
    let mut econ = Econ::genesis(params, crypto, g, &gid).map_err(|e| bad(0, e))?;
    let mut out = Vec::new();
    if lo == 0 {
        // The genesis record as `Econ::genesis` commits it (no fees, no coinbase, no claims).
        let (_, e) = EconState::genesis(params, g).map_err(|e| bad(0, e))?;
        out.push(Record {
            height: 0,
            block_id: gid,
            state_root: g.state_root,
            f_min: e.f_min,
            w_prime: e.w_prime,
            fees: 0,
            cb_total: 0,
            payouts: Vec::new(),
        });
    }
    for header in headers {
        let h = header?;
        let h = h.borrow();
        let d = econ
            .derive(params, crypto, h, &ids::block_id(h))
            .map_err(|e| bad(h.height, e))?;
        if h.height >= lo {
            out.push(Record::from_econ(h, &d));
        }
        econ.commit(params, crypto, h, &d);
    }
    Ok(out)
}

/// The error of a manifest whose start state the node does not keep.
const BOUNDARY_NOT_KEPT: &str =
    "the state at last(E − 1) is not kept (boundary pruned or below the base)";

impl<C: ConsensusCrypto, V: ProofVerifier, P: PowHasher> NodeCore<C, V, P> {
    /// True if the boundary record at height `b` is kept and is the one of main-chain block
    /// `b_id`.
    fn boundary_kept_on_main(&self, b: u64, b_id: &BlockId) -> bool {
        self.boundaries.contains_key(&b)
            && self.boundary_record(b).ok().map(|rec| rec.id) == Some(*b_id)
    }

    /// `block_id(last(epoch))` on the main chain once it is [`MANIFEST_DEPTH`] deep (the
    /// manifest of `epoch` is published then), else `None`.
    pub fn manifest_last_id(&self, epoch: u64) -> Result<Option<BlockId>, NodeError> {
        let last =
            last_of(self.state.params(), epoch).ok_or(NodeError::Manifest("epoch out of range"))?;
        if last.saturating_add(MANIFEST_DEPTH) > self.state.tip().height {
            return Ok(None);
        }
        self.main_id_at(last)
    }

    /// How many manifest inputs were collected ([`NodeCore::manifest_input`], each a walk of
    /// the main chain under the node lock).
    pub fn manifest_walks(&self) -> u64 {
        self.manifest_walks
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The input of the manifest of `epoch` (06 §6.10.2), `None` while `last(epoch)` is not
    /// [`MANIFEST_DEPTH`] deep. [`NodeError::Manifest`] if the node does not keep the state at
    /// `last(epoch − 1)` (a boundary older than the ones it keeps, or below its snapshot base)
    /// or a body of the epoch.
    pub fn manifest_input(&self, epoch: u64) -> Result<Option<ManifestInput>, NodeError> {
        let Some(last_id) = self.manifest_last_id(epoch)? else {
            return Ok(None);
        };
        self.manifest_walks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = self.state.params().clone();
        let first = epoch
            .checked_mul(p.epoch_len)
            .ok_or(NodeError::Manifest("epoch out of range"))?;
        let last = last_of(&p, epoch).ok_or(NodeError::Manifest("epoch out of range"))?;
        // The kept boundary state is checked before the chain is walked, so that an epoch the
        // node cannot serve costs a few lookups (the caller holds the node lock; the RPC may
        // be public).
        if epoch > 0 {
            let b = first - 1;
            let b_id = self.main_id_at(b)?.ok_or(NodeError::Corrupt)?;
            if !self.boundary_kept_on_main(b, &b_id) {
                return Err(NodeError::Manifest(BOUNDARY_NOT_KEPT));
            }
        }
        let s = first.max(1);
        // Retain the preflight completeness/error ordering without retaining every id.
        // All later indexed lookups use this same read transaction and immutable node
        // borrow, so the extra pass cannot mix branches while derivation is streamed.
        let r = self.store.read()?;
        for h in 0..=last {
            r.main_at(h)?.ok_or(NodeError::Corrupt)?;
        }
        let id_at =
            |h: u64| -> Result<BlockId, NodeError> { r.main_at(h)?.ok_or(NodeError::Corrupt) };
        let header = |h: u64| -> Result<Header, NodeError> {
            self.headers_in(&r)
                .header(&id_at(h)?)?
                .ok_or(NodeError::Corrupt)
        };
        let body = |h: u64, what: &'static str| -> Result<BlockBody, NodeError> {
            let bytes = r.block_data(&id_at(h)?)?.ok_or(NodeError::Manifest(what))?;
            BlockBody::decode(&bytes).map_err(|_| NodeError::Corrupt)
        };
        let mut blocks = Vec::new();
        for h in s..=last {
            blocks.push((
                header(h)?.clone(),
                body(h, "a body of the epoch is not held")?,
            ));
        }
        if epoch == 0 {
            let g = header(0)?.clone();
            let gb = body(0, "the genesis body is not held")?;
            drop(r);
            let start = ChainState::from_genesis(p, &*self.crypto, &g, &gb)
                .map_err(|_| NodeError::Corrupt)?;
            return Ok(Some(ManifestInput {
                epoch,
                last_id,
                start,
                genesis: Some(g),
                records: Vec::new(),
                blocks,
            }));
        }
        // The state at b = last(E − 1) from its boundary record, if kept on the main chain.
        let b = first - 1;
        let b_id = id_at(b)?;
        if !self.boundary_kept_on_main(b, &b_id) {
            return Err(NodeError::Manifest(BOUNDARY_NOT_KEPT));
        }
        let records = header_records(
            &p,
            &*self.crypto,
            (0..=b).map(header),
            first.saturating_sub(p.anchor_window),
        )?;
        drop(r);
        let (start, _) = self.boundary_state(b)?;
        Ok(Some(ManifestInput {
            epoch,
            last_id,
            start,
            genesis: None,
            records,
            blocks,
        }))
    }
}
