//! Proof-system configuration of the aggregation layer itself (non-ZK: its witness is public).

use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::Field;
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_merkle_tree::MerkleTreeMmcs;
use p3_uni_stark::StarkConfig;
use plonky3_tx::config::{Challenger, MerkleCompress, MerkleHash};

use crate::geometry::{PCS_DIGEST, pcs_perm};
use crate::{Challenge, F};

pub type OuterMmcs = MerkleTreeMmcs<
    <F as Field>::Packing,
    <F as Field>::Packing,
    MerkleHash,
    MerkleCompress,
    2,
    PCS_DIGEST,
>;
pub type OuterChallengeMmcs = ExtensionMmcs<F, Challenge, OuterMmcs>;
pub type OuterPcs = TwoAdicFriPcs<F, Radix2DitParallel<F>, OuterMmcs, OuterChallengeMmcs>;
pub type OuterConfig = StarkConfig<OuterPcs, Challenge, Challenger>;

/// FRI parameters of the aggregation layer.
#[derive(Clone, Copy, Debug)]
pub struct OuterParams {
    pub log_blowup: usize,
    pub num_queries: usize,
    pub query_pow_bits: usize,
    /// Grinding before the FRI batching challenge (needs the vendored batch-PoW patch).
    pub batch_pow_bits: usize,
    pub commit_pow_bits: usize,
    pub max_log_arity: usize,
    pub log_final_poly_len: usize,
}

impl OuterParams {
    /// Fast, insecure parameters for functional tests only.
    pub const TEST: Self = Self {
        log_blowup: 2,
        num_queries: 2,
        query_pow_bits: 0,
        batch_pow_bits: 0,
        commit_pow_bits: 0,
        max_log_arity: 3,
        log_final_poly_len: 0,
    };

    /// Named parameter sets. `A*` reach >= 128 proven bits (unique decoding, BCIKS20) under
    /// `refimpl/soundness/fri_soundness.py` for the measured node shapes (see
    /// `docs/benchmarks/epoch-aggregation.md`): 20 bits of query grinding, 8 bits before the
    /// batching challenge, 4 bits per fold.
    pub fn named(name: &str) -> Self {
        let base = Self {
            log_blowup: 0,
            num_queries: 0,
            query_pow_bits: 20,
            batch_pow_bits: 8,
            commit_pow_bits: 4,
            max_log_arity: 3,
            log_final_poly_len: 0,
        };
        match name {
            "T" => Self::TEST,
            // Functional test of the grinding sites (insecure).
            "TG" => Self {
                log_blowup: 2,
                num_queries: 2,
                query_pow_bits: 3,
                batch_pow_bits: 3,
                commit_pow_bits: 2,
                ..base
            },
            "A1" => Self {
                log_blowup: 1,
                num_queries: 263,
                ..base
            },
            "A2" => Self {
                log_blowup: 2,
                num_queries: 161,
                ..base
            },
            "A3" => Self {
                log_blowup: 3,
                num_queries: 132,
                ..base
            },
            "A4" => Self {
                log_blowup: 4,
                num_queries: 120,
                max_log_arity: 2,
                ..base
            },
            _ => panic!("unknown outer set {name}"),
        }
    }

    pub fn mmcs() -> OuterMmcs {
        OuterMmcs::new(
            MerkleHash::new(pcs_perm()),
            MerkleCompress::new(pcs_perm()),
            0,
        )
    }

    pub fn fri_params(&self) -> FriParameters<OuterChallengeMmcs> {
        FriParameters {
            log_blowup: self.log_blowup,
            log_final_poly_len: self.log_final_poly_len,
            max_log_arity: self.max_log_arity,
            num_queries: self.num_queries,
            batch_proof_of_work_bits: self.batch_pow_bits,
            commit_proof_of_work_bits: self.commit_pow_bits,
            query_proof_of_work_bits: self.query_pow_bits,
            mmcs: OuterChallengeMmcs::new(Self::mmcs()),
        }
    }

    pub fn config(&self) -> OuterConfig {
        let pcs = OuterPcs::new(
            Radix2DitParallel::default(),
            Self::mmcs(),
            self.fri_params(),
        );
        OuterConfig::new(pcs, Challenger::new(pcs_perm()))
    }
}
