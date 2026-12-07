//! The epoch manifest (design §3.3, 06 §6.10): the canonical packing of one epoch with the
//! running-state digests at its leaf boundaries, bound to one branch by `manifest_id`.
//!
//! ```text
//! manifest_id = SHA3-256("krado/v1/agg-manifest" ‖ u8(packing_version) ‖ varint(E)
//!                        ‖ block_id(last(E)) ‖ P_E ‖ varint(n) ‖ n × u8(template) ‖ (n+1) × D_j)
//! ```
//!
//! `P_E` and `D_j` are 12 field elements, 4 bytes LE each. The manifest is built natively from
//! an [`EpochInput`] (implemented by the node once the D65 state code exists) or received from
//! the node with the RPC `get_epoch_manifest` ([`manifest_from_json`], [`ManifestSource`]).

use std::fmt;

use kd_core::field::ID_BYTES;
use kd_core::wire::{self, Writer};
use serde_json::{Value, json};
use sha3::{Digest, Sha3_256};

use crate::consts::{MAX_LEAVES, PACKING_VERSION, S_MAX};
use crate::packing::{self, BlockDesc, LeafDesc, PackingError, Template, TxShape, Unit};
use crate::position::{Pos, Tree};

/// Bytes of a 12-element digest (`P_E`, `D_j`, `R_h`).
pub const DIGEST12_BYTES: usize = 52;

/// A digest of 12 canonical field elements.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Digest12([u8; DIGEST12_BYTES]);

impl Digest12 {
    /// A digest from bytes, if every element is canonical.
    pub fn new(bytes: [u8; DIGEST12_BYTES]) -> Option<Self> {
        wire::is_canonical(&bytes).then_some(Self(bytes))
    }

    /// The bytes.
    pub fn bytes(&self) -> &[u8; DIGEST12_BYTES] {
        &self.0
    }
}

impl fmt::Debug for Digest12 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "D12({}…)", hex::encode(&self.0[..6]))
    }
}

/// 32-byte manifest id.
pub type ManifestId = [u8; 32];

/// The chain data a manifest is computed from. The node implements it natively (its state at
/// `last(E − 1)` and the permanent bodies of `E`); no witness is needed.
pub trait EpochInput {
    /// Epoch number `E`.
    fn epoch(&self) -> u64;
    /// `block_id(last(E))` on the branch the manifest is for.
    fn last_block_id(&self) -> [u8; ID_BYTES];
    /// `P_E` (04 §4.5.1).
    fn p_e(&self) -> Digest12;
    /// The blocks `s(E) … last(E)` in order.
    fn blocks(&self) -> &[BlockDesc];
    /// The running-state digests `D(ρ)` (04 §4.5.3) after `cuts[j]` units of `units` were
    /// applied, for every cut (`cuts[0] = 0` gives `R_{s(E)−1}`, the last cut is the whole
    /// stream and gives `R_{last(E)}`).
    fn boundary_digests(&self, units: &[Unit], cuts: &[u32]) -> Result<Vec<Digest12>, String>;
}

/// Manifest errors.
#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    /// Packing failed.
    #[error("packing: {0}")]
    Packing(#[from] PackingError),
    /// The epoch input failed.
    #[error("epoch input: {0}")]
    Input(String),
    /// The structure is inconsistent.
    #[error("invalid manifest: {0}")]
    Invalid(&'static str),
    /// The id does not match the content.
    #[error("manifest id mismatch")]
    IdMismatch,
    /// RPC failure of a [`ManifestSource`].
    #[error("rpc: {0}")]
    Rpc(String),
}

/// The manifest of one epoch, with the derived task structure.
#[derive(Clone, PartialEq, Eq)]
pub struct Manifest {
    epoch: u64,
    packing_version: u8,
    last_block_id: [u8; ID_BYTES],
    p_e: Digest12,
    leaves: Vec<LeafDesc>,
    boundaries: Vec<Digest12>,
    id: ManifestId,
    tree: Tree,
    k_task: u8,
}

impl fmt::Debug for Manifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Manifest")
            .field("epoch", &self.epoch)
            .field("id", &hex::encode(&self.id[..8]))
            .field("leaves", &self.leaves.len())
            .field("depth", &self.tree.depth())
            .field("k_task", &self.k_task)
            .finish_non_exhaustive()
    }
}

/// The statement prefix of a node position: everything except the payee digest `Y`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatementPrefix {
    /// Epoch `E`.
    pub epoch: u64,
    /// `D_in`.
    pub d_in: Digest12,
    /// `D_out`.
    pub d_out: Digest12,
    /// `P = P_E`.
    pub p: Digest12,
    /// `c`: the number of leaves under the node (04 §4.5.3, D83).
    pub leaves: u32,
    /// `d`: the root level of the epoch's tree.
    pub depth: u8,
}

fn compute_id(
    packing_version: u8,
    epoch: u64,
    last_block_id: &[u8; ID_BYTES],
    p_e: &Digest12,
    leaves: &[LeafDesc],
    boundaries: &[Digest12],
) -> ManifestId {
    let mut h = Sha3_256::new();
    Digest::update(&mut h, b"krado/v1/agg-manifest");
    let mut w = Writer::new();
    w.u8(packing_version);
    w.varint(epoch);
    w.bytes(last_block_id);
    w.bytes(&p_e.0);
    w.varint(leaves.len() as u64);
    Digest::update(&mut h, w.into_bytes());
    let templates: Vec<u8> = leaves.iter().map(|l| l.template.as_u8()).collect();
    Digest::update(&mut h, &templates);
    for d in boundaries {
        Digest::update(&mut h, d.0);
    }
    h.finalize().into()
}

impl Manifest {
    /// Builds the manifest natively from chain data.
    pub fn build(input: &dyn EpochInput) -> Result<Self, ManifestError> {
        let units = packing::unit_stream(input.blocks())?;
        let leaves = packing::pack(&units)?;
        let cuts = packing::cut_points(&leaves);
        let boundaries = input
            .boundary_digests(&units, &cuts)
            .map_err(ManifestError::Input)?;
        Self::from_parts(
            PACKING_VERSION,
            input.epoch(),
            input.last_block_id(),
            input.p_e(),
            leaves,
            boundaries,
        )
    }

    /// Assembles a manifest from its parts (checks the structure, computes the id).
    pub fn from_parts(
        packing_version: u8,
        epoch: u64,
        last_block_id: [u8; ID_BYTES],
        p_e: Digest12,
        leaves: Vec<LeafDesc>,
        boundaries: Vec<Digest12>,
    ) -> Result<Self, ManifestError> {
        if packing_version != PACKING_VERSION {
            return Err(ManifestError::Invalid("unknown packing version"));
        }
        let n = u32::try_from(leaves.len()).map_err(|_| ManifestError::Invalid("leaves"))?;
        if n == 0 || n > MAX_LEAVES {
            return Err(ManifestError::Invalid("leaf count"));
        }
        if boundaries.len() != leaves.len() + 1 {
            return Err(ManifestError::Invalid("boundary count"));
        }
        let mut next = 0u32;
        for l in &leaves {
            if l.first_unit != next || l.n_units == 0 {
                return Err(ManifestError::Invalid("leaf unit ranges"));
            }
            next = next
                .checked_add(l.n_units)
                .ok_or(ManifestError::Invalid("leaf unit ranges"))?;
        }
        let tree = Tree::new(n).ok_or(ManifestError::Invalid("leaf count"))?;
        let id = compute_id(
            packing_version,
            epoch,
            &last_block_id,
            &p_e,
            &leaves,
            &boundaries,
        );
        Ok(Self {
            epoch,
            packing_version,
            last_block_id,
            p_e,
            leaves,
            boundaries,
            id,
            k_task: tree.task_level(S_MAX),
            tree,
        })
    }

    /// Epoch `E`.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Packing version.
    pub fn packing_version(&self) -> u8 {
        self.packing_version
    }

    /// `block_id(last(E))`.
    pub fn last_block_id(&self) -> &[u8; ID_BYTES] {
        &self.last_block_id
    }

    /// `P_E`.
    pub fn p_e(&self) -> &Digest12 {
        &self.p_e
    }

    /// The leaves.
    pub fn leaves(&self) -> &[LeafDesc] {
        &self.leaves
    }

    /// `D_0 … D_n`.
    pub fn boundaries(&self) -> &[Digest12] {
        &self.boundaries
    }

    /// `manifest_id`.
    pub fn id(&self) -> &ManifestId {
        &self.id
    }

    /// The tree shape.
    pub fn tree(&self) -> &Tree {
        &self.tree
    }

    /// Number of leaves `n`.
    pub fn n_leaves(&self) -> u32 {
        self.tree.leaves()
    }

    /// `k_task`.
    pub fn task_level(&self) -> u8 {
        self.k_task
    }

    /// `k_ev`.
    pub fn checkpoint_level(&self) -> u8 {
        Tree::checkpoint_level(self.k_task)
    }

    /// Number of tasks `S`.
    pub fn n_tasks(&self) -> u32 {
        self.tree.count_at(self.k_task)
    }

    /// Task position `i`.
    pub fn task(&self, i: u32) -> Pos {
        Pos::node(self.k_task, i)
    }

    /// The task containing a node at or below the task level.
    pub fn task_of(&self, pos: Pos) -> Option<u32> {
        let (level, index) = pos.as_node()?;
        if level > self.k_task || !self.tree.exists(level, index) {
            return None;
        }
        Tree::ancestor(level, index, self.k_task)
            .as_node()
            .map(|(_, i)| i)
    }

    /// The checkpoint positions of task `i`, left to right (the task itself if `k_ev = k_task`).
    pub fn checkpoints(&self, i: u32) -> Vec<Pos> {
        self.tree
            .descendants_at(self.k_task, i, self.checkpoint_level())
    }

    /// `true` for the positions a claim may name: tasks, positions above them, the chain step.
    pub fn is_claimable(&self, pos: Pos) -> bool {
        match pos {
            Pos::Chain => true,
            Pos::Node { level, index } => level >= self.k_task && self.tree.exists(level, index),
        }
    }

    /// `true` for the positions that are announced: the payee positions (tasks and everything
    /// above). Proofs below the task level are never published (D83: whoever holds the two
    /// children of a task position could prove it under another `pd`).
    pub fn is_announced(&self, pos: Pos) -> bool {
        match pos {
            Pos::Chain => false,
            Pos::Node { level, index } => level >= self.k_task && self.tree.exists(level, index),
        }
    }

    /// The statement prefix of an existing node position.
    pub fn statement(&self, pos: Pos) -> Option<StatementPrefix> {
        let (level, index) = pos.as_node()?;
        if !self.tree.exists(level, index) {
            return None;
        }
        let (lo, hi) = self.tree.leaf_range(level, index);
        Some(StatementPrefix {
            epoch: self.epoch,
            d_in: *self.boundaries.get(usize::try_from(lo).ok()?)?,
            d_out: *self.boundaries.get(usize::try_from(hi).ok()?)?,
            p: self.p_e,
            leaves: hi - lo,
            depth: self.tree.depth(),
        })
    }

    /// Canonical units of a position (`U(k, i)`, or the epoch total for the chain step).
    pub fn units(&self, pos: Pos) -> u64 {
        self.tree.units_of(pos)
    }

    /// The template of leaf `i`.
    pub fn leaf_template(&self, i: u32) -> Option<Template> {
        self.leaves
            .get(usize::try_from(i).ok()?)
            .map(|l| l.template)
    }
}

// ---------------------------------------------------------------------------------------------
// RPC `get_epoch_manifest` (06 §6.10)
// ---------------------------------------------------------------------------------------------

/// Most blocks of one epoch in a manifest response (`REC_SLOTS`, 04 §4.5.1, bounds every epoch).
pub const MAX_MANIFEST_BLOCKS: usize = 1024;

/// Most transactions of one block in a manifest response (`MAX_TXS`, 06 §6.7).
pub const MAX_MANIFEST_BLOCK_TXS: usize = 1_000_000;

fn shapes_string(txs: &[TxShape]) -> String {
    txs.iter()
        .map(|s| match s {
            TxShape::TwoToTwo => '2',
            TxShape::EightToTwo => '8',
        })
        .collect()
}

/// The JSON result of `get_epoch_manifest` for a manifest and the blocks it was built from.
pub fn manifest_to_json(m: &Manifest, blocks: &[BlockDesc]) -> Value {
    json!({
        "epoch": m.epoch,
        "packing_version": m.packing_version,
        "last_block_id": hex::encode(m.last_block_id),
        "p_e": hex::encode(m.p_e.0),
        "blocks": blocks.iter().map(|b| json!({
            "height": b.height,
            "matured": b.n_matured,
            "txs": shapes_string(&b.txs),
            "coinbase_outputs": b.n_coinbase_out,
        })).collect::<Vec<_>>(),
        "leaves": m.leaves.iter().map(|l| json!({
            "template": l.template.as_u8(),
            "first_unit": l.first_unit,
            "units": l.n_units,
        })).collect::<Vec<_>>(),
        "boundaries": m.boundaries.iter().map(|d| hex::encode(d.0)).collect::<Vec<_>>(),
        "manifest_id": hex::encode(m.id),
    })
}

fn field<'a>(v: &'a Value, name: &'static str) -> Result<&'a Value, ManifestError> {
    v.get(name).ok_or(ManifestError::Invalid(name))
}

fn uint(v: &Value, name: &'static str) -> Result<u64, ManifestError> {
    field(v, name)?.as_u64().ok_or(ManifestError::Invalid(name))
}

fn uint32(v: &Value, name: &'static str) -> Result<u32, ManifestError> {
    u32::try_from(uint(v, name)?).map_err(|_| ManifestError::Invalid(name))
}

fn hex_array<const N: usize>(v: &Value, what: &'static str) -> Result<[u8; N], ManifestError> {
    let s = v.as_str().ok_or(ManifestError::Invalid(what))?;
    if s.len() != 2 * N {
        return Err(ManifestError::Invalid(what));
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(s, &mut out).map_err(|_| ManifestError::Invalid(what))?;
    Ok(out)
}

fn digest12(v: &Value, what: &'static str) -> Result<Digest12, ManifestError> {
    Digest12::new(hex_array::<DIGEST12_BYTES>(v, what)?).ok_or(ManifestError::Invalid(what))
}

fn array<'a>(
    v: &'a Value,
    name: &'static str,
    max: usize,
) -> Result<&'a Vec<Value>, ManifestError> {
    let a = field(v, name)?
        .as_array()
        .ok_or(ManifestError::Invalid(name))?;
    if a.len() > max {
        return Err(ManifestError::Invalid(name));
    }
    Ok(a)
}

/// Parses and checks a `get_epoch_manifest` result: the blocks are re-packed with packing v1
/// and must give exactly the listed leaves; the digests must be canonical; the id must match.
/// Returns the manifest and the blocks.
pub fn manifest_from_json(v: &Value) -> Result<(Manifest, Vec<BlockDesc>), ManifestError> {
    let epoch = uint(v, "epoch")?;
    let packing_version =
        u8::try_from(uint(v, "packing_version")?).map_err(|_| ManifestError::Invalid("version"))?;
    let last_block_id = hex_array::<ID_BYTES>(field(v, "last_block_id")?, "last_block_id")?;
    let p_e = digest12(field(v, "p_e")?, "p_e")?;
    let mut blocks = Vec::new();
    for b in array(v, "blocks", MAX_MANIFEST_BLOCKS)? {
        let txs = field(b, "txs")?
            .as_str()
            .ok_or(ManifestError::Invalid("txs"))?;
        if txs.len() > MAX_MANIFEST_BLOCK_TXS {
            return Err(ManifestError::Invalid("txs"));
        }
        let txs = txs
            .bytes()
            .map(|c| match c {
                b'2' => Ok(TxShape::TwoToTwo),
                b'8' => Ok(TxShape::EightToTwo),
                _ => Err(ManifestError::Invalid("txs")),
            })
            .collect::<Result<Vec<_>, _>>()?;
        blocks.push(BlockDesc {
            height: uint(b, "height")?,
            n_matured: uint32(b, "matured")?,
            txs,
            n_coinbase_out: uint32(b, "coinbase_outputs")?,
        });
    }
    let max_leaves = usize::try_from(MAX_LEAVES).unwrap_or(usize::MAX);
    let mut leaves = Vec::new();
    for l in array(v, "leaves", max_leaves)? {
        let t =
            u8::try_from(uint(l, "template")?).map_err(|_| ManifestError::Invalid("template"))?;
        leaves.push(LeafDesc {
            template: Template::from_u8(t).ok_or(ManifestError::Invalid("template"))?,
            first_unit: uint32(l, "first_unit")?,
            n_units: uint32(l, "units")?,
        });
    }
    let mut boundaries = Vec::new();
    for d in array(v, "boundaries", max_leaves + 1)? {
        boundaries.push(digest12(d, "boundary")?);
    }
    let id = hex_array::<32>(field(v, "manifest_id")?, "manifest_id")?;
    // Re-pack: the leaves must be exactly packing v1 of the blocks.
    let units = packing::unit_stream(&blocks)?;
    let expected = packing::pack(&units)?;
    if expected != leaves {
        return Err(ManifestError::Invalid(
            "leaves differ from packing v1 of the blocks",
        ));
    }
    let m = Manifest::from_parts(
        packing_version,
        epoch,
        last_block_id,
        p_e,
        leaves,
        boundaries,
    )?;
    if m.id != id {
        return Err(ManifestError::IdMismatch);
    }
    Ok((m, blocks))
}

/// A synchronous JSON-RPC call (`method`, positional `params`) to the local node. The
/// aggregator implements it over its HTTP client; tests use an in-memory node.
pub trait JsonRpcCall: Send + Sync {
    /// Calls `method` and returns its `result`.
    fn call(&self, method: &str, params: Value) -> Result<Value, String>;
}

/// Where a participant gets manifests from.
pub trait ManifestSource: Send + Sync {
    /// The manifest of `epoch`, or `None` while `last(E)` is not `MANIFEST_DEPTH` deep.
    fn epoch_manifest(&self, epoch: u64) -> Result<Option<Manifest>, ManifestError>;
}

/// [`ManifestSource`] over the node RPC `get_epoch_manifest(E)`. The node answers JSON `null`
/// while the manifest is not available yet.
#[derive(Debug)]
pub struct RpcManifestSource<C> {
    rpc: C,
}

impl<C: JsonRpcCall> RpcManifestSource<C> {
    /// A source over `rpc`.
    pub fn new(rpc: C) -> Self {
        Self { rpc }
    }
}

impl<C: JsonRpcCall> ManifestSource for RpcManifestSource<C> {
    fn epoch_manifest(&self, epoch: u64) -> Result<Option<Manifest>, ManifestError> {
        let v = self
            .rpc
            .call("get_epoch_manifest", json!([epoch]))
            .map_err(ManifestError::Rpc)?;
        if v.is_null() {
            return Ok(None);
        }
        let (m, _) = manifest_from_json(&v)?;
        if m.epoch() != epoch {
            return Err(ManifestError::Invalid("epoch differs from the request"));
        }
        Ok(Some(m))
    }
}

// ---------------------------------------------------------------------------------------------
// Synthetic epochs (tests, simulations, devnet mock backends)
// ---------------------------------------------------------------------------------------------

/// An [`EpochInput`] with made-up digests: `D_j` is a hash of the epoch, a seed and the cut
/// point. Only for tests and mock backends; real manifests come from the node.
#[derive(Clone, Debug)]
pub struct SyntheticEpoch {
    /// Epoch number.
    pub epoch: u64,
    /// Seed of the branch (changes every digest and the block id).
    pub seed: u64,
    /// Blocks of the epoch.
    pub blocks: Vec<BlockDesc>,
}

/// A canonical 12-element digest derived from a label and integers (test helper).
pub fn synthetic_digest(label: &str, parts: &[u64]) -> Digest12 {
    let mut out = [0u8; DIGEST12_BYTES];
    for (k, chunk) in out.chunks_mut(32).enumerate() {
        let mut h = Sha3_256::new();
        Digest::update(&mut h, b"krado/test/synthetic-digest");
        Digest::update(&mut h, label.as_bytes());
        Digest::update(&mut h, (k as u64).to_le_bytes());
        for p in parts {
            Digest::update(&mut h, p.to_le_bytes());
        }
        let d: [u8; 32] = h.finalize().into();
        chunk.copy_from_slice(&d[..chunk.len()]);
    }
    // Keep every element below 2^30 < p (canonical).
    for e in out.chunks_mut(4) {
        e[3] &= 0x3F;
    }
    Digest12(out)
}

impl SyntheticEpoch {
    /// An epoch of `n_blocks` blocks starting at `first_height` with `txs_per_block` 2→2
    /// transactions each (every `eight_every`-th one 8→2, 0 = none).
    pub fn uniform(
        epoch: u64,
        seed: u64,
        first_height: u64,
        n_blocks: u64,
        txs_per_block: usize,
        eight_every: usize,
    ) -> Self {
        let blocks = (0..n_blocks)
            .map(|j| BlockDesc {
                height: first_height + j,
                n_matured: 1,
                txs: (0..txs_per_block)
                    .map(|t| {
                        if eight_every > 0 && t % eight_every == eight_every - 1 {
                            TxShape::EightToTwo
                        } else {
                            TxShape::TwoToTwo
                        }
                    })
                    .collect(),
                n_coinbase_out: 1,
            })
            .collect();
        Self {
            epoch,
            seed,
            blocks,
        }
    }
}

impl EpochInput for SyntheticEpoch {
    fn epoch(&self) -> u64 {
        self.epoch
    }

    fn last_block_id(&self) -> [u8; ID_BYTES] {
        let mut id = [0u8; ID_BYTES];
        id.copy_from_slice(&synthetic_digest("block", &[self.epoch, self.seed]).0[..ID_BYTES]);
        id
    }

    fn p_e(&self) -> Digest12 {
        synthetic_digest("p_e", &[self.epoch, self.seed])
    }

    fn blocks(&self) -> &[BlockDesc] {
        &self.blocks
    }

    fn boundary_digests(&self, _units: &[Unit], cuts: &[u32]) -> Result<Vec<Digest12>, String> {
        Ok(cuts
            .iter()
            .map(|&c| synthetic_digest("d", &[self.epoch, self.seed, u64::from(c)]))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn sample(seed: u64) -> SyntheticEpoch {
        SyntheticEpoch::uniform(3, seed, 2160, 720, 3, 7)
    }

    #[test]
    fn deterministic_and_branch_bound() {
        let a = Manifest::build(&sample(1)).unwrap();
        let b = Manifest::build(&sample(1)).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.id(), b.id());
        let c = Manifest::build(&sample(2)).unwrap();
        assert_ne!(a.id(), c.id());
        // One extra transaction changes the packing and the id.
        let mut e = sample(1);
        e.blocks[5].txs.push(TxShape::TwoToTwo);
        assert_ne!(Manifest::build(&e).unwrap().id(), a.id());
    }

    #[test]
    fn task_structure() {
        let m = Manifest::build(&sample(1)).unwrap();
        let n = m.n_leaves();
        assert!(m.n_tasks() <= 64);
        let mut covered = 0;
        for i in 0..m.n_tasks() {
            let cps = m.checkpoints(i);
            assert!(!cps.is_empty() && cps.len() <= 8);
            for cp in &cps {
                assert_eq!(m.task_of(*cp), Some(i));
                assert_eq!(
                    m.is_announced(*cp),
                    cp.as_node().map(|(l, _)| l) == Some(m.task_level())
                );
                assert!(m.is_announced(m.task(i)));
                let (l, x) = cp.as_node().unwrap();
                let (lo, hi) = m.tree().leaf_range(l, x);
                covered += hi - lo;
            }
            assert!(m.is_claimable(m.task(i)));
        }
        assert_eq!(covered, n);
        let root = m.tree().root();
        let st = m.statement(root).unwrap();
        assert_eq!(st.d_in, m.boundaries()[0]);
        assert_eq!(st.d_out, *m.boundaries().last().unwrap());
    }

    #[test]
    fn json_round_trip_and_checks() {
        let e = sample(1);
        let m = Manifest::build(&e).unwrap();
        let v = manifest_to_json(&m, &e.blocks);
        let (m2, blocks) = manifest_from_json(&v).unwrap();
        assert_eq!(m2, m);
        assert_eq!(blocks, e.blocks);
        // Tampered id.
        let mut bad = v.clone();
        bad["manifest_id"] = json!(hex::encode([0u8; 32]));
        assert!(matches!(
            manifest_from_json(&bad),
            Err(ManifestError::IdMismatch)
        ));
        // Leaves that are not packing v1 of the blocks.
        let mut bad = v.clone();
        bad["blocks"][0]["txs"] = json!("2222");
        assert!(manifest_from_json(&bad).is_err());
        // Non-canonical digest.
        let mut bad = v.clone();
        bad["boundaries"][0] = json!("ff".repeat(52));
        assert!(manifest_from_json(&bad).is_err());
        // Wrong lengths.
        let mut bad = v;
        bad["p_e"] = json!("00");
        assert!(manifest_from_json(&bad).is_err());
    }

    #[derive(Debug)]
    struct FakeNode(Value);

    impl JsonRpcCall for FakeNode {
        fn call(&self, method: &str, params: Value) -> Result<Value, String> {
            assert_eq!(method, "get_epoch_manifest");
            if params[0] == json!(3) {
                Ok(self.0.clone())
            } else {
                Ok(Value::Null)
            }
        }
    }

    #[test]
    fn rpc_source() {
        let e = sample(1);
        let m = Manifest::build(&e).unwrap();
        let src = RpcManifestSource::new(FakeNode(manifest_to_json(&m, &e.blocks)));
        assert_eq!(src.epoch_manifest(3).unwrap().unwrap(), m);
        assert!(src.epoch_manifest(4).unwrap().is_none());
    }
}
