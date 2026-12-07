//! Node proofs as the overlay sees them, and the per-node prover/verifier interface.
//!
//! The overlay never looks inside an artifact: it identifies a proof by
//!
//! ```text
//! proof_id = SHA3-256("krado/v1/agg-node" ‖ varint(E) ‖ u8(level) ‖ varint(index) ‖ u8(rel)
//!                     ‖ payees ‖ varint(len) ‖ artifact)
//! ```
//!
//! (the label followed by the `AggNode` body, 06 §6.10) and checks it with a [`NodeVerifier`]
//! against the statement the manifest fixes for its position. [`NodeProver`] is the stage-0
//! per-node API of the design (§12): one leaf, one inner node or one chain step per call. The
//! real implementation comes with the D65/D76 epoch circuits in `kd-epoch`; [`MockProver`] is a
//! hash-based stand-in that carries the statement and the positional payee list.

use std::time::Duration;

use kd_core::wire::{self, Reader, Writer};
use sha3::{Digest, Sha3_256};

use crate::consts::{MAX_EPOCH_PROOF_BYTES, REL_INNER};
use crate::manifest::{DIGEST12_BYTES, Manifest, StatementPrefix};
use crate::payee::{PayeeError, Payees, Pd, compose, payee_positions, root_pd};
use crate::position::Pos;

/// 32-byte proof id.
pub type ProofId = [u8; 32];

/// A node proof of the transition tree with its positional payees.
#[derive(Clone, PartialEq, Eq)]
pub struct NodeProof {
    /// Epoch `E`.
    pub epoch: u64,
    /// Level (1 = leaf).
    pub level: u8,
    /// Index within the level.
    pub index: u32,
    /// Relation: 0–3 leaf template, 4 = `I_level`.
    pub rel: u8,
    /// Positional payees of the subtree (empty below the task level).
    pub payees: Payees,
    /// The proof artifact (≤ `MAX_EPOCH_PROOF_BYTES`).
    pub artifact: Vec<u8>,
}

impl std::fmt::Debug for NodeProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeProof")
            .field("epoch", &self.epoch)
            .field("level", &self.level)
            .field("index", &self.index)
            .field("rel", &self.rel)
            .field("payees", &self.payees)
            .field("artifact_len", &self.artifact.len())
            .finish()
    }
}

impl NodeProof {
    /// Its position.
    pub fn pos(&self) -> Pos {
        Pos::node(self.level, self.index)
    }

    /// Appends the `AggNode` body.
    pub fn write(&self, w: &mut Writer) {
        w.varint(self.epoch);
        w.u8(self.level);
        w.varint(u64::from(self.index));
        w.u8(self.rel);
        self.payees.write(w);
        w.var_bytes(&self.artifact);
    }

    /// The `AggNode` body.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.write(&mut w);
        w.into_bytes()
    }

    /// Reads an `AggNode` body (structure only; the position is checked against a manifest by
    /// [`verify_node`]).
    pub fn read(r: &mut Reader<'_>) -> wire::Result<Self> {
        let epoch = r.varint()?;
        let level = r.u8()?;
        if !(1..=crate::consts::MAX_DEPTH).contains(&level) {
            return Err(wire::DecodeError::Invalid("node level"));
        }
        let index = read_index(r)?;
        let rel = r.u8()?;
        if !rel_valid(level, rel) {
            return Err(wire::DecodeError::Invalid("node relation"));
        }
        let payees = Payees::read(r)?;
        let artifact = r
            .var_bytes("node artifact", MAX_EPOCH_PROOF_BYTES)?
            .to_vec();
        Ok(Self {
            epoch,
            level,
            index,
            rel,
            payees,
            artifact,
        })
    }

    /// `proof_id`.
    pub fn proof_id(&self) -> ProofId {
        let mut h = Sha3_256::new();
        Digest::update(&mut h, b"krado/v1/agg-node");
        Digest::update(&mut h, self.encode());
        h.finalize().into()
    }

    /// Size estimate in bytes (for budgets).
    pub fn encoded_len(&self) -> usize {
        self.artifact.len() + crate::payee::PD_BYTES * self.payees.len() + 32
    }
}

/// Bound on node indexes on the wire: `< 2^23` (leaves at level 1).
pub const MAX_NODE_INDEX: u64 = (1 << 23) - 1;

/// Reads a node index (`≤ MAX_NODE_INDEX`).
pub fn read_index(r: &mut Reader<'_>) -> wire::Result<u32> {
    let i = r.varint_max("node index", MAX_NODE_INDEX)?;
    u32::try_from(i).map_err(|_| wire::DecodeError::Invalid("node index"))
}

/// `true` if `rel` is a relation of `level`: a leaf template at level 1, `I_k` above.
pub fn rel_valid(level: u8, rel: u8) -> bool {
    if level == 1 {
        rel <= 3
    } else {
        rel == REL_INNER
    }
}

/// The chain proof `C_E` with the epoch's positional payee list (the payload of an
/// `EpochProof`).
#[derive(Clone, PartialEq, Eq)]
pub struct ChainProof {
    /// Epoch `E`.
    pub epoch: u64,
    /// One `pd` per payee position of the epoch, in canonical position order.
    pub payees: Payees,
    /// The proof artifact.
    pub artifact: Vec<u8>,
}

impl std::fmt::Debug for ChainProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainProof")
            .field("epoch", &self.epoch)
            .field("payees", &self.payees.len())
            .field("artifact_len", &self.artifact.len())
            .finish()
    }
}

/// The previous chain proof `C_{E−1}` (or nothing for `E = 0`, where `B` is proven).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrevChain {
    /// `E − 1`, or `None` for the base relation.
    pub epoch: Option<u64>,
    /// Its artifact.
    pub artifact: Vec<u8>,
}

/// Prover failures.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProveError {
    /// The payee lists of the inputs do not fit the position.
    #[error("unprovable: {0}")]
    Unprovable(PayeeError),
    /// The inputs do not fit the position (wrong children, statements that do not chain).
    #[error("bad inputs: {0}")]
    Input(String),
    /// The backend failed (witness fetch, prover error, previous chain proof missing).
    #[error("backend: {0}")]
    Backend(String),
}

/// Verification failures.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    /// The proof does not fit the manifest (epoch, position, relation).
    #[error("structure: {0}")]
    Structure(&'static str),
    /// The payee list does not have one `pd` per payee position of the subtree.
    #[error("payee list does not fit the position")]
    Payees,
    /// The artifact does not verify.
    #[error("artifact: {0}")]
    Artifact(String),
    /// The verifier could not check the proof for a local reason (e.g. it does not hold the
    /// manifest's epoch any more): says nothing about the proof or its sender.
    #[error("not verified: {0}")]
    Unavailable(&'static str),
}

/// Stage-0 per-node prover API (design §12): one node at a time, under the given `pd` (bound
/// only at payee positions: tasks and upper positions; the chain step binds the root's `pd`,
/// D145).
pub trait NodeProver: Send + Sync {
    /// Proves leaf `index` of the manifest's packing (the backend fetches its items).
    fn prove_leaf(&self, manifest: &Manifest, index: u32, pd: Pd) -> Result<NodeProof, ProveError>;

    /// Proves inner node `(level, index)` from its children (`right = None`: padded).
    fn prove_inner(
        &self,
        manifest: &Manifest,
        level: u8,
        index: u32,
        left: &NodeProof,
        right: Option<&NodeProof>,
        pd: Pd,
    ) -> Result<NodeProof, ProveError>;

    /// Proves the chain step from `C_{E−1}` and the root of `T_E`, under the root's `pd` (the
    /// last entry of its list): the chain step is not a payee position, and its proof carries
    /// the root's list unchanged (04 §4.5.4, D145).
    fn prove_chain(
        &self,
        manifest: &Manifest,
        prev: &PrevChain,
        root: &NodeProof,
    ) -> Result<ChainProof, ProveError>;
}

/// Verifies node-proof artifacts.
pub trait NodeVerifier: Send + Sync {
    /// Verifies `artifact` of relation `rel` at `pos` against the statement the manifest fixes
    /// and the positional payee list (the verifier computes the positional digest `Y` from the
    /// list and [`payee_positions`] of `pos`).
    fn verify_artifact(
        &self,
        manifest: &Manifest,
        pos: Pos,
        rel: u8,
        payees: &Payees,
        artifact: &[u8],
    ) -> Result<(), VerifyError>;
}

/// The local node's view of chain proofs (its pending pool and chain, RPC
/// `get_pending_epoch_proof`).
pub trait ChainSource: Send + Sync {
    /// `C_{E−1}` for proving epoch `epoch`, if known.
    fn prev_chain(&self, epoch: u64) -> Option<PrevChain>;
    /// `true` once some chain proof of `epoch` is pending or claimed (the chain step of `epoch`
    /// is then not needed any more).
    fn has_chain(&self, epoch: u64) -> bool;
}

/// Where finished chain proofs go (`submit_epoch_proof` of the local node).
pub trait EpochSink: Send + Sync {
    /// Submits a finished epoch proof.
    fn submit(&self, proof: &ChainProof) -> Result<(), String>;
}

/// Full check of a received node proof against a manifest (design §5.1): epoch, position,
/// relation, one `pd` per payee position of the subtree, then the artifact.
pub fn verify_node(
    verifier: &dyn NodeVerifier,
    manifest: &Manifest,
    proof: &NodeProof,
) -> Result<(), VerifyError> {
    if proof.epoch != manifest.epoch() {
        return Err(VerifyError::Structure("epoch"));
    }
    if !manifest.tree().exists(proof.level, proof.index) {
        return Err(VerifyError::Structure("position"));
    }
    if !rel_valid(proof.level, proof.rel) {
        return Err(VerifyError::Structure("relation"));
    }
    if proof.artifact.len() > MAX_EPOCH_PROOF_BYTES {
        return Err(VerifyError::Structure("artifact size"));
    }
    let want = payee_positions(manifest.tree(), manifest.task_level(), proof.pos()).len();
    if proof.payees.len() != want {
        return Err(VerifyError::Payees);
    }
    verifier.verify_artifact(
        manifest,
        proof.pos(),
        proof.rel,
        &proof.payees,
        &proof.artifact,
    )
}

/// Proves the whole subtree of `(level, index)` under `pd`, bottom-up, one node per call.
pub fn prove_subtree(
    prover: &dyn NodeProver,
    manifest: &Manifest,
    level: u8,
    index: u32,
    pd: Pd,
) -> Result<NodeProof, ProveError> {
    if !manifest.tree().exists(level, index) {
        return Err(ProveError::Input("position does not exist".into()));
    }
    if level == 1 {
        return prover.prove_leaf(manifest, index, pd);
    }
    let l = index.saturating_mul(2);
    let left = prove_subtree(prover, manifest, level - 1, l, pd)?;
    let right = if manifest.tree().exists(level - 1, l.saturating_add(1)) {
        Some(prove_subtree(
            prover,
            manifest,
            level - 1,
            l.saturating_add(1),
            pd,
        )?)
    } else {
        None
    };
    prover.prove_inner(manifest, level, index, &left, right.as_ref(), pd)
}

// ---------------------------------------------------------------------------------------------
// Mock backend
// ---------------------------------------------------------------------------------------------

/// Hash-based stand-in for the epoch prover (tests and devnet mock backend only; it proves
/// nothing). An artifact is `statement prefix ‖ padding ‖ tag`, where the tag is
/// `SHA3-256("krado/test/mock-node" ‖ key ‖ statement ‖ level ‖ index ‖ rel ‖ Y_mock ‖
/// padding length)` and `Y_mock` hashes the `(position, pd)` pairs of the positional payee list.
/// The mock prover checks what the real circuits check about the inputs (children positions and
/// statements chain, children's payee lists fit); the mock verifier checks the statement, the
/// list and the tag.
#[derive(Clone, Debug)]
pub struct MockProver {
    key: [u8; 32],
    /// Extra artifact bytes (to exercise transfer sizes).
    pub padding: usize,
    /// Simulated time per leaf.
    pub leaf_delay: Duration,
    /// Simulated time per inner node or chain step.
    pub inner_delay: Duration,
}

const MOCK_TAG_LEN: usize = 32;

impl MockProver {
    /// A mock backend with a key shared by all participants of a test.
    pub fn new(key: [u8; 32]) -> Self {
        Self {
            key,
            padding: 0,
            leaf_delay: Duration::ZERO,
            inner_delay: Duration::ZERO,
        }
    }

    fn statement_bytes(st: &StatementPrefix) -> Vec<u8> {
        let mut v = Vec::with_capacity(3 * DIGEST12_BYTES + 13);
        v.extend_from_slice(st.d_in.bytes());
        v.extend_from_slice(st.d_out.bytes());
        v.extend_from_slice(st.p.bytes());
        v.extend_from_slice(&st.epoch.to_le_bytes());
        v.extend_from_slice(&st.leaves.to_le_bytes());
        v.push(st.depth);
        v
    }

    /// Mock stand-in of the positional payee digest.
    fn payee_digest(manifest: &Manifest, pos: Pos, payees: &Payees) -> [u8; 32] {
        let mut h = Sha3_256::new();
        Digest::update(&mut h, b"krado/test/mock-payees");
        let positions = payee_positions(manifest.tree(), manifest.task_level(), pos);
        for (p, pd) in positions.iter().zip(payees.pds()) {
            Digest::update(&mut h, [p.level_byte()]);
            let index = p.as_node().map_or(0, |(_, i)| i);
            Digest::update(&mut h, index.to_le_bytes());
            Digest::update(&mut h, pd.bytes());
        }
        h.finalize().into()
    }

    fn tag(&self, st: &[u8], pos: Pos, rel: u8, y: &[u8; 32], pad: usize) -> [u8; 32] {
        let mut h = Sha3_256::new();
        Digest::update(&mut h, b"krado/test/mock-node");
        Digest::update(&mut h, self.key);
        Digest::update(&mut h, st);
        Digest::update(&mut h, [pos.level_byte()]);
        let index = pos.as_node().map_or(u32::MAX, |(_, i)| i);
        Digest::update(&mut h, index.to_le_bytes());
        Digest::update(&mut h, [rel]);
        Digest::update(&mut h, y);
        Digest::update(&mut h, (pad as u64).to_le_bytes());
        h.finalize().into()
    }

    fn artifact(&self, st: &StatementPrefix, pos: Pos, rel: u8, y: &[u8; 32]) -> Vec<u8> {
        let stb = Self::statement_bytes(st);
        let tag = self.tag(&stb, pos, rel, y, self.padding);
        let mut a = stb;
        a.resize(a.len() + self.padding, 0xA5);
        a.extend_from_slice(&tag);
        a
    }

    fn sleep(d: Duration) {
        if !d.is_zero() {
            std::thread::sleep(d);
        }
    }

    fn check_child(
        &self,
        manifest: &Manifest,
        child: &NodeProof,
        level: u8,
        index: u32,
    ) -> Result<(), ProveError> {
        if child.level != level || child.index != index {
            return Err(ProveError::Input("child at the wrong position".into()));
        }
        verify_node(self, manifest, child).map_err(|e| ProveError::Input(e.to_string()))
    }

    fn node(
        &self,
        manifest: &Manifest,
        pos: Pos,
        rel: u8,
        payees: Payees,
    ) -> Result<NodeProof, ProveError> {
        let (level, index) = pos
            .as_node()
            .ok_or_else(|| ProveError::Input("not a node".into()))?;
        let st = manifest
            .statement(pos)
            .ok_or_else(|| ProveError::Input("no such position".into()))?;
        let y = Self::payee_digest(manifest, pos, &payees);
        Ok(NodeProof {
            epoch: manifest.epoch(),
            level,
            index,
            rel,
            artifact: self.artifact(&st, pos, rel, &y),
            payees,
        })
    }
}

impl NodeProver for MockProver {
    fn prove_leaf(&self, manifest: &Manifest, index: u32, pd: Pd) -> Result<NodeProof, ProveError> {
        let template = manifest
            .leaf_template(index)
            .ok_or_else(|| ProveError::Input("no such leaf".into()))?;
        let pos = Pos::node(1, index);
        let payees = compose(manifest.tree(), manifest.task_level(), pos, None, None, pd)
            .map_err(ProveError::Unprovable)?;
        Self::sleep(self.leaf_delay);
        self.node(manifest, pos, template.as_u8(), payees)
    }

    fn prove_inner(
        &self,
        manifest: &Manifest,
        level: u8,
        index: u32,
        left: &NodeProof,
        right: Option<&NodeProof>,
        pd: Pd,
    ) -> Result<NodeProof, ProveError> {
        let (l, r) = manifest
            .tree()
            .children(level, index)
            .ok_or_else(|| ProveError::Input("no such inner position".into()))?;
        let (ll, li) = l.as_node().unwrap_or((0, 0));
        self.check_child(manifest, left, ll, li)?;
        match (r, right) {
            (Some(rp), Some(right)) => {
                let (rl, ri) = rp.as_node().unwrap_or((0, 0));
                self.check_child(manifest, right, rl, ri)?;
            }
            (None, None) => {}
            _ => return Err(ProveError::Input("padding flag does not match".into())),
        }
        let pos = Pos::node(level, index);
        let payees = compose(
            manifest.tree(),
            manifest.task_level(),
            pos,
            Some(&left.payees),
            right.map(|r| &r.payees),
            pd,
        )
        .map_err(ProveError::Unprovable)?;
        Self::sleep(self.inner_delay);
        self.node(manifest, pos, REL_INNER, payees)
    }

    fn prove_chain(
        &self,
        manifest: &Manifest,
        prev: &PrevChain,
        root: &NodeProof,
    ) -> Result<ChainProof, ProveError> {
        let rp = manifest.tree().root();
        let (rl, ri) = rp.as_node().unwrap_or((0, 0));
        self.check_child(manifest, root, rl, ri)?;
        let expected_prev = manifest.epoch().checked_sub(1);
        if prev.epoch != expected_prev {
            return Err(ProveError::Input(
                "previous chain proof of the wrong epoch".into(),
            ));
        }
        let pd = root_pd(&root.payees)
            .ok_or_else(|| ProveError::Input("root without a payee list".into()))?;
        let payees = compose(
            manifest.tree(),
            manifest.task_level(),
            Pos::Chain,
            Some(&root.payees),
            None,
            pd,
        )
        .map_err(ProveError::Unprovable)?;
        Self::sleep(self.inner_delay);
        let mut h = Sha3_256::new();
        Digest::update(&mut h, b"krado/test/mock-chain");
        Digest::update(&mut h, self.key);
        Digest::update(&mut h, manifest.epoch().to_le_bytes());
        Digest::update(&mut h, root.proof_id());
        Digest::update(&mut h, &prev.artifact);
        Digest::update(&mut h, Self::payee_digest(manifest, Pos::Chain, &payees));
        let tag: [u8; 32] = h.finalize().into();
        Ok(ChainProof {
            epoch: manifest.epoch(),
            payees,
            artifact: tag.to_vec(),
        })
    }
}

impl NodeVerifier for MockProver {
    fn verify_artifact(
        &self,
        manifest: &Manifest,
        pos: Pos,
        rel: u8,
        payees: &Payees,
        artifact: &[u8],
    ) -> Result<(), VerifyError> {
        let st = manifest
            .statement(pos)
            .ok_or(VerifyError::Structure("position"))?;
        let stb = Self::statement_bytes(&st);
        if artifact.len() < stb.len() + MOCK_TAG_LEN {
            return Err(VerifyError::Artifact("too short".into()));
        }
        if artifact[..stb.len()] != stb[..] {
            return Err(VerifyError::Artifact("statement mismatch".into()));
        }
        let pad = artifact.len() - stb.len() - MOCK_TAG_LEN;
        let y = Self::payee_digest(manifest, pos, payees);
        let tag = self.tag(&stb, pos, rel, &y, pad);
        if artifact[artifact.len() - MOCK_TAG_LEN..] != tag[..] {
            return Err(VerifyError::Artifact("bad tag".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::manifest::SyntheticEpoch;
    use crate::payee::credit_by_pd;

    fn pd(i: u8) -> Pd {
        let mut b = [0u8; 52];
        b[0] = i;
        Pd::new(b).unwrap()
    }

    #[test]
    fn mock_subtree_root_verifies_and_credits_everything() {
        let m = Manifest::build(&SyntheticEpoch::uniform(1, 9, 720, 60, 2, 0)).unwrap();
        let p = MockProver::new([1; 32]);
        let root = m.tree().root();
        let (l, i) = root.as_node().unwrap();
        let proof = prove_subtree(&p, &m, l, i, pd(1)).unwrap();
        verify_node(&p, &m, &proof).unwrap();
        // Codec round trip and proof id.
        let enc = proof.encode();
        let mut r = Reader::new(&enc);
        let back = NodeProof::read(&mut r).unwrap();
        r.finish().unwrap();
        assert_eq!(back, proof);
        assert_eq!(back.proof_id(), proof.proof_id());
        // Tampering is detected.
        let mut bad = proof.clone();
        let mut pds = bad.payees.pds().to_vec();
        pds[0] = pd(2);
        bad.payees = Payees::from_vec(pds).unwrap();
        assert!(verify_node(&p, &m, &bad).is_err());
        let mut bad = proof.clone();
        bad.payees = Payees::none();
        assert_eq!(verify_node(&p, &m, &bad), Err(VerifyError::Payees));
        let mut bad = proof.clone();
        bad.index = 1;
        assert!(verify_node(&p, &m, &bad).is_err());
        // Another key does not verify.
        assert!(verify_node(&MockProver::new([2; 32]), &m, &proof).is_err());
        // Chain step: every unit of the epoch is credited, the chain step's to the root's pd
        // (D145).
        let prev = PrevChain {
            epoch: Some(0),
            artifact: vec![1, 2, 3],
        };
        let c = p.prove_chain(&m, &prev, &proof).unwrap();
        assert_eq!(c.payees, proof.payees);
        let credit = credit_by_pd(m.tree(), m.task_level(), Pos::Chain, &c.payees).unwrap();
        assert_eq!(credit.values().sum::<u64>(), m.units(Pos::Chain));
        assert_eq!(credit.len(), 1);
    }

    #[test]
    fn inner_rejects_wrong_children() {
        let m = Manifest::build(&SyntheticEpoch::uniform(1, 9, 720, 60, 2, 0)).unwrap();
        let p = MockProver::new([1; 32]);
        let a = p.prove_leaf(&m, 0, pd(1)).unwrap();
        let b = p.prove_leaf(&m, 2, pd(1)).unwrap();
        assert!(p.prove_inner(&m, 2, 0, &a, Some(&b), pd(1)).is_err());
        let b = p.prove_leaf(&m, 1, pd(2)).unwrap();
        assert!(p.prove_inner(&m, 2, 0, &a, Some(&b), pd(3)).is_ok());
        assert!(p.prove_inner(&m, 2, 0, &a, None, pd(3)).is_err());
    }
}
