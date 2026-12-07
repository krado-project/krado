//! The relation system of one parameter set: the 29 relations of the epoch circuit (spec 04
//! §4.5.5) — the leaves `L2, L8, BL, CL`, the inner relations `I_2 … I_24`, the base relation
//! `B` and the chain relation `C` — their identifiers, canonical verifier keys and key hashes.

use p3_recursion::artifact::ArtifactLimits;
use p3_recursion::artifact::custom_q128 as custom;

use kd_circuit::ProofParams;

use crate::config::{F, NodeParams};
use crate::error::EpochError;
use crate::leaf::Template;
use crate::node::{NodeProof, NodeVerifier};
use crate::profile::Profile;

/// Deepest inner relation (`I_24`, `2^23` leaves).
pub const MAX_DEPTH: usize = 24;
const MAX_DEPTH_U8: u8 = 24;
const _: () = assert!(MAX_DEPTH_U8 as usize == MAX_DEPTH);
/// Application tag of node verifier keys and proofs in the artifact frame.
pub const ARTIFACT_TAG: u16 = 0xBC01;

/// A complete parameter set of the epoch circuit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParamSet {
    /// Name (part of the key descriptor).
    pub name: &'static str,
    /// Node-proof parameters.
    pub node: NodeParams,
    /// Transaction-proof parameters of the children.
    pub tx: ProofParams,
    /// Profile of the leaf relations.
    pub leaf: Profile,
    /// Profile of the inner-profile relations (`I_k`, `B`, `C`).
    pub inner: Profile,
}

/// Fixed heights of the leaf relations (04 §4.5.5).
/// Measured on the transaction proofs without the signature slot (D390; trace heights 2^10 /
/// 2^12, D384 parameters) with `epoch-tool shapes --set v1-leaf-natural`: natural heights L2
/// [14, 11, 18, 17, 11], L8 [16, 11, 18, 16, 11], BL/CL [6, 5, 17, 14, 0]. Every height leaves
/// ≥ 3 % headroom over the largest of the four (D386): CONST 47 572 (L8) of 2^16 (27.4 %),
/// PUBLIC 1 282 (L2) of 2^11 (37.4 %), ALU 226 084 rows (L2; 1 022 437 operations) of 2^18
/// (13.8 %), Poseidon1 66 727 (L2) of 2^17 (49.1 %), recompose 1 989 (L2) of 2^12 (51.4 %;
/// 2^11 would leave 2.9 %).
const LEAF_V1: Profile = Profile::fixed([16, 11, 18, 17, 12]);
/// Fixed heights of the inner-profile relations (04 §4.5.5; CONST 2^12 since D193: the
/// in-circuit verifiers materialise the 2 379 distinct constants of the Poseidon1 table's
/// constraints).
/// Measured at lb3 / 162 queries (D386; `epoch-tool keygen --set v1-lb3q162-i20 --levels 3`):
/// the largest relations `I03` and `C` use 933 512 / ≈ 933 640 of the 2^20 ALU rows (11.0 %
/// headroom; 4 198 015 / 4 198 589 ALU ops) and 418 902 / 418 954 of the 2^19 Poseidon rows
/// (20.1 %); natural heights of I02/I03 are these, B [12, 8, 19, 18, 13]. Under the D390
/// leaf profile (`epoch-tool keygen --set v1 --levels 3`) `I02`, which verifies leaf
/// children, uses 910 253 ALU rows (4 104 978 ops, 13.2 %) and 416 316 Poseidon rows
/// (20.6 %); `I03`, `B` and `C` are unchanged.
const INNER_V1: Profile = Profile::fixed([12, 9, 20, 19, 14]);

impl ParamSet {
    /// Consensus parameters (v1).
    pub const V1: Self = Self {
        name: "v1",
        node: NodeParams::V1,
        tx: kd_circuit::q128::PARAMS,
        leaf: LEAF_V1,
        inner: INNER_V1,
    };

    /// Fast, **insecure** node parameters for functional tests (children are real Q128
    /// transaction proofs; the consensus leaf profile, a small inner profile that fits the
    /// 2-query in-circuit verifiers).
    pub const TEST: Self = Self {
        name: "test",
        node: NodeParams::TEST,
        tx: kd_circuit::q128::PARAMS,
        leaf: LEAF_V1,
        inner: Profile::fixed([12, 10, 15, 15, 14]),
    };

    /// The verifier-key descriptor: everything the relations depend on besides the circuits.
    pub fn descriptor(&self) -> Vec<u8> {
        let mut v = b"krado/v1/epoch-node/".to_vec();
        v.extend_from_slice(self.name.as_bytes());
        v.push(0);
        let n = &self.node;
        for x in [
            n.log_blowup,
            n.num_queries,
            n.query_pow_bits,
            n.batch_pow_bits,
            n.commit_pow_bits,
            n.max_log_arity,
            n.log_final_poly_len,
            n.lookup_pow_bits,
        ] {
            v.extend_from_slice(&u32::try_from(x).unwrap_or(u32::MAX).to_le_bytes());
        }
        let t = &self.tx;
        for x in [
            t.log_blowup,
            t.num_queries,
            t.query_pow_bits,
            t.batch_pow_bits,
            t.commit_pow_bits,
            t.ood_pow_bits,
            t.max_log_arity,
            t.log_final_poly_len[0],
            t.log_final_poly_len[1],
            t.cap_height,
        ] {
            v.extend_from_slice(&u32::try_from(x).unwrap_or(u32::MAX).to_le_bytes());
        }
        v.extend(self.leaf.to_bytes());
        v.extend(self.inner.to_bytes());
        v
    }
}

/// Identifier of one of the 29 relations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RelationId {
    /// A leaf relation.
    Leaf(Template),
    /// The inner relation `I_k`, `2 ≤ k ≤ MAX_DEPTH`.
    Inner(u8),
    /// The base relation `B` (epoch 0).
    Base,
    /// The chain relation `C` (epochs ≥ 1).
    Chain,
}

impl RelationId {
    /// All 29 relations in key order: `L2, L8, BL, CL, I02 … I24, B, C`.
    pub fn all() -> Vec<Self> {
        let mut v: Vec<Self> = Template::ALL.iter().map(|&t| Self::Leaf(t)).collect();
        v.extend((2..=MAX_DEPTH_U8).map(Self::Inner));
        v.push(Self::Base);
        v.push(Self::Chain);
        v
    }

    /// Name: `L2`, `L8`, `BL`, `CL`, `I02` … `I24`, `B`, `C`.
    pub fn name(&self) -> String {
        match self {
            Self::Leaf(t) => t.name().to_string(),
            Self::Inner(k) => format!("I{k:02}"),
            Self::Base => "B".into(),
            Self::Chain => "C".into(),
        }
    }

    /// Level in the transition tree (leaves 1, `I_k` → `k`; `None` for `B` and `C`).
    pub fn level(&self) -> Option<usize> {
        match self {
            Self::Leaf(_) => Some(1),
            Self::Inner(k) => Some(usize::from(*k)),
            Self::Base | Self::Chain => None,
        }
    }

    /// Index in [`RelationId::all`].
    pub fn index(&self) -> usize {
        match self {
            Self::Leaf(t) => t.index(),
            Self::Inner(k) => 4 + usize::from(*k) - 2,
            Self::Base => 4 + MAX_DEPTH - 1,
            Self::Chain => 4 + MAX_DEPTH,
        }
    }
}

/// Artifact limits for keys and proofs (proofs are bounded by `MAX_EPOCH_PROOF_BYTES`).
pub fn limits() -> ArtifactLimits {
    let bound = usize::try_from(kd_core::types::MAX_EPOCH_PROOF_BYTES).unwrap_or(usize::MAX);
    ArtifactLimits {
        max_verifier_bytes: 1 << 20,
        max_proof_bytes: bound,
        max_decoded_bytes: 4 * bound,
        ..ArtifactLimits::default()
    }
}

/// `SHA3-256("krado/v1/vkey" ‖ key)` (label `vkey`, D108).
pub fn key_hash(key: &[u8]) -> [u8; 32] {
    let mut v = b"krado/v1/vkey".to_vec();
    v.extend_from_slice(key);
    kd_crypto::kdf::sha3_256(&v)
}

/// A relation's verifier together with its canonical key.
#[derive(Clone)]
pub struct Relation {
    /// Which relation.
    pub id: RelationId,
    /// Trusted verifier.
    pub verifier: NodeVerifier,
    /// Canonical verifier key.
    pub key: Vec<u8>,
}

impl core::fmt::Debug for Relation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Relation")
            .field("name", &self.name())
            .field("hash", &hex_bytes(&self.hash()))
            .finish_non_exhaustive()
    }
}

fn hex_bytes(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl Relation {
    /// The relation of a committed verifier.
    pub fn new(id: RelationId, verifier: NodeVerifier, set: &ParamSet) -> Result<Self, EpochError> {
        let key = custom::encode_verifier_key(&verifier, ARTIFACT_TAG, &set.descriptor(), limits())
            .map_err(|e| EpochError::Relation(format!("encode key: {e}")))?;
        Ok(Self { id, verifier, key })
    }

    /// Reconstructs a relation from a key (authenticate the key first, e.g. by its hash).
    pub fn from_key(id: RelationId, key: &[u8], set: &ParamSet) -> Result<Self, EpochError> {
        let verifier = custom::decode_verifier_key(
            set.node.config(),
            key,
            ARTIFACT_TAG,
            &set.descriptor(),
            limits(),
        )
        .map_err(|e| EpochError::Relation(format!("decode key: {e}")))?;
        Ok(Self {
            id,
            verifier,
            key: key.to_vec(),
        })
    }

    /// Name.
    pub fn name(&self) -> String {
        self.id.name()
    }

    /// Key hash.
    pub fn hash(&self) -> [u8; 32] {
        key_hash(&self.key)
    }

    /// Canonical encoding of a proof of this relation.
    pub fn encode_proof(&self, proof: &NodeProof) -> Result<Vec<u8>, EpochError> {
        custom::encode_proof(&self.verifier, proof, ARTIFACT_TAG, limits())
            .map_err(|e| EpochError::Malformed(format!("encode: {e}")))
    }

    /// Bounded, canonical decoding of a proof of this relation (not verified).
    pub fn decode_proof(&self, bytes: &[u8]) -> Result<NodeProof, EpochError> {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            custom::decode_proof(&self.verifier, bytes, ARTIFACT_TAG, limits())
        }))
        .map_err(|_| EpochError::Panicked("proof decoder"))?
        .map_err(|e| EpochError::Malformed(e.to_string()))
    }

    /// Native verification against an expected statement (panics of the verifier are
    /// rejections).
    pub fn verify(&self, proof: &NodeProof, statement: &[F]) -> Result<(), EpochError> {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.verifier.verify(proof, statement)
        }))
        .map_err(|_| EpochError::Panicked("node verifier"))?
        .map_err(|e| EpochError::Rejected(e.to_string()))
    }
}
