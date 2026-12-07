//! Proof-system configuration of the aggregation layer (spec 04 §4.1, §4.5; D45, D47).
//!
//! Node proofs are non-ZK batch-STARKs (the epoch circuit's witness is public, 04 §4.1) over
//! KoalaBear with the degree-16 challenge field `X^16 − 3`, on the Q128 geometry of the
//! transaction proofs (`kd_circuit::q128`) without salts: Merkle leaves
//! `RateSqueezeSponge<π, 24, 11, 13>`, nodes `CompressionFunctionFromHasher<_, 2, 13>`, a rate-11
//! duplex challenger. The patched Plonky3-recursion D=1 width-24 table verifies this geometry
//! in-circuit (vendored patches 0013–0017, `docs/design/pq128-epoch.md`).
//!
//! `π` is the protocol permutation of spec 01 §1.2 (Poseidon1, the Poseidon authors' reference
//! instance for KoalaBear, D191) everywhere: the native statement hashes, the native replay of
//! transaction proofs, the node proofs' commitments and challenger, and the recursion's
//! in-circuit width-24 Poseidon1 table (vendored patches 0001/0007/0008), D36.

use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::Field;
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_merkle_tree::MerkleTreeMmcs;
use p3_recursion::pcs::fri::FriVerifierParams;
use p3_recursion::pcs::rate_squeeze::MmcsHashGeometry;
use p3_uni_stark::StarkConfig;

pub use kd_circuit::q128::{Challenge, EXT_DEGREE, Perm, RATE as SPONGE_RATE};

/// Elements of a statement-level digest (node statements, `H` outputs of 13 elements: the
/// proof digest of D370). Equal to, but not the same notion as, the Merkle digest of node
/// proofs ([`NODE_DIGEST`]).
pub const DIGEST: usize = kd_crypto::poseidon::PROOF_DIGEST_LEN;
/// Elements of a Merkle digest of node proofs (Q128 rate-squeeze, 13).
pub const NODE_DIGEST: usize = kd_circuit::q128::DIGEST;
pub use kd_circuit::poseidon::{F, WIDTH};

use crate::geometry::PERM_CONFIG;

/// Merkle leaf hash of node proofs (the Q128 transaction proofs' `RateSqueezeSponge`).
pub type NodeMerkleHash = kd_circuit::q128::MerkleHash;
/// Merkle node compression of node proofs (the Q128 transaction proofs' compression).
pub type NodeMerkleCompress = kd_circuit::q128::MerkleCompress;
/// Fiat–Shamir challenger of node proofs.
pub type NodeChallenger = DuplexChallenger<F, Perm, WIDTH, SPONGE_RATE>;

/// Merkle commitment of node proofs (no salts: node proofs are not zero-knowledge).
pub type NodeMmcs = MerkleTreeMmcs<
    <F as Field>::Packing,
    <F as Field>::Packing,
    NodeMerkleHash,
    NodeMerkleCompress,
    2,
    NODE_DIGEST,
>;
/// Commitment to extension-field matrices (FRI layers).
pub type NodeChallengeMmcs = ExtensionMmcs<F, Challenge, NodeMmcs>;
/// Polynomial commitment scheme of node proofs.
pub type NodePcs = TwoAdicFriPcs<F, Radix2DitParallel<F>, NodeMmcs, NodeChallengeMmcs>;
/// STARK configuration of node proofs. The vendored recursion names this exact type
/// (`artifact::custom_q128::KoalaBearD16W24Q128Config`, patch 0016) for its key and proof codecs.
pub type NodeConfig = StarkConfig<NodePcs, Challenge, NodeChallenger>;
const _: fn(
    NodeConfig,
) -> p3_recursion::artifact::custom_q128::KoalaBearD16W24Q128Config<
    Perm,
    NodeMerkleHash,
    NodeMerkleCompress,
> = |c| c;

/// The protocol permutation `π` (spec 01 §1.2; Poseidon1, D191).
#[must_use]
pub fn perm() -> Perm {
    kd_crypto::poseidon::new_permutation()
}

/// Bits of proof of work before the LogUp challenges of every node proof (D192): with them
/// the LogUp term of every relation exceeds 128 bits also under Plonky3's own count
/// `N · (W + 2) / |K|` (inner relations: 127.82 bits without grinding), and stays above the FRI
/// batching term if the tallest table doubled (`docs/benchmarks/epoch-params.md`).
pub const LOOKUP_POW_BITS_V1: usize = 4;

/// FRI and grinding parameters of node proofs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NodeParams {
    /// `log2` of the FRI blowup.
    pub log_blowup: usize,
    /// FRI queries.
    pub num_queries: usize,
    /// Grinding before the query phase.
    pub query_pow_bits: usize,
    /// Grinding before the FRI batching challenge (vendored batch-PoW patch).
    pub batch_pow_bits: usize,
    /// Grinding before every FRI folding challenge.
    pub commit_pow_bits: usize,
    /// `log2` of the maximal FRI folding arity.
    pub max_log_arity: usize,
    /// `log2` of the final polynomial length.
    pub log_final_poly_len: usize,
    /// Grinding before the LogUp challenges of the batch-STARK (`StarkConfig`'s lookup
    /// proof-of-work; checked natively and in-circuit, vendored patch 0010).
    pub lookup_pow_bits: usize,
}

impl NodeParams {
    /// Consensus parameters of the epoch circuit, system 1 = Q128 (`docs/design/pq128-epoch.md`
    /// §1, D386): rate 1/8, 162 queries in the Johnson regime with `m = 20` (BCIKS20; quantum
    /// work-normalised ≥ 128.6 bits by `refimpl/soundness/fri_soundness.py --regime johnson
    /// --m 20 --objective quantum` on every node shape 2^17–2^22; 161 queries give 127.9; at
    /// `m = 3` 185 queries would be needed, which overflow the 2^20 ALU table of `I03…I24`, `C`),
    /// 20 bits of query grinding, 8 bits before the batching challenge, 4 bits per fold, folding
    /// arity 8, constant final polynomial, 4 bits before the LogUp challenges (D192).
    pub const V1: Self = Self {
        log_blowup: 3,
        num_queries: 162,
        query_pow_bits: 20,
        batch_pow_bits: 8,
        commit_pow_bits: 4,
        max_log_arity: 3,
        log_final_poly_len: 0,
        lookup_pow_bits: LOOKUP_POW_BITS_V1,
    };

    /// Fast, **insecure** parameters for functional tests (2 queries, no grinding; the lookup
    /// grind is exercised by `tests/patches.rs`).
    pub const TEST: Self = Self {
        log_blowup: 2,
        num_queries: 2,
        query_pow_bits: 0,
        batch_pow_bits: 0,
        commit_pow_bits: 0,
        max_log_arity: 3,
        log_final_poly_len: 0,
        lookup_pow_bits: 0,
    };

    /// Node-proof Merkle commitment.
    #[must_use]
    pub fn mmcs() -> NodeMmcs {
        let hash = NodeMerkleHash::new(perm());
        NodeMmcs::new(hash.clone(), NodeMerkleCompress::new(hash), 0)
    }

    /// FRI parameters.
    #[must_use]
    pub fn fri_params(&self) -> FriParameters<NodeChallengeMmcs> {
        FriParameters {
            log_blowup: self.log_blowup,
            log_final_poly_len: self.log_final_poly_len,
            max_log_arity: self.max_log_arity,
            num_queries: self.num_queries,
            batch_proof_of_work_bits: self.batch_pow_bits,
            commit_proof_of_work_bits: self.commit_pow_bits,
            query_proof_of_work_bits: self.query_pow_bits,
            mmcs: NodeChallengeMmcs::new(Self::mmcs()),
        }
    }

    /// STARK configuration.
    #[must_use]
    pub fn config(&self) -> NodeConfig {
        let pcs = NodePcs::new(
            Radix2DitParallel::default(),
            Self::mmcs(),
            self.fri_params(),
        );
        NodeConfig::new(pcs, NodeChallenger::new(perm()))
            .with_lookup_proof_of_work_bits(self.lookup_pow_bits)
    }

    /// The in-circuit FRI verifier parameters for proofs made under `self`.
    #[must_use]
    pub fn fri_verifier_params(&self) -> FriVerifierParams {
        FriVerifierParams::with_mmcs(
            self.log_blowup,
            self.log_final_poly_len,
            self.max_log_arity,
            self.commit_pow_bits,
            self.query_pow_bits,
            self.num_queries,
            PERM_CONFIG,
        )
        .with_batch_pow_bits(self.batch_pow_bits)
        .with_mmcs_hash_geometry(MmcsHashGeometry::RateSqueeze)
    }
}
