//! Guard for the unbackported upstream Plonky3 #2471 (capped Merkle commitments bind every
//! matrix; review note `docs/reviews/plonky3-post-rc2-review.md`): every Merkle commitment the
//! aggregation layer produces or verifies is a single root (cap height 0), where no matrix is
//! injected above the cap. A cap height above 0 would require fixing both the native
//! p3-merkle-tree and the in-circuit Merkle verifier of the vendored recursion
//! (`vendor/plonky3-recursion/recursion/src/pcs/mmcs.rs`). The transaction side is
//! `kd-circuit/tests/p3_fixes.rs::transaction_commitments_have_cap_height_zero`.

use kd_circuit::ProofParams;
use kd_epoch::config::{Challenge, F, NodeParams};
use kd_epoch::system::ParamSet;
use p3_commit::Mmcs;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use p3_recursion::profile::HashProfile;

const _: () = assert!(ProofParams::V1.cap_height == 0);
const _: () = assert!(ParamSet::V1.tx.cap_height == 0);
const _: () = assert!(ParamSet::TEST.tx.cap_height == 0);

#[test]
fn node_commitments_have_cap_height_zero() {
    // The node-proof input MMCS (trace, quotient and preprocessed commitments).
    let mmcs = NodeParams::mmcs();
    assert_eq!(mmcs.cap_height(), 0);
    let (commit, _) = mmcs.commit_matrix(RowMajorMatrix::new(
        (0..128u32).map(F::from_u32).collect(),
        2,
    ));
    assert_eq!(commit.num_roots(), 1);

    // The FRI-layer MMCS of both parameter sets.
    for params in [NodeParams::V1, NodeParams::TEST] {
        let fri = params.fri_params();
        let (commit, _) = fri
            .mmcs
            .commit_matrix(RowMajorMatrix::new(vec![Challenge::ONE; 64], 2));
        assert_eq!(commit.num_roots(), 1);
    }
}

#[test]
fn transaction_children_and_recursion_profile_have_cap_height_zero() {
    // The leaf relations replay transaction proofs with these parameters (`leaf.rs`); the
    // in-circuit commitment targets take their cap size from the sample proofs made under them.
    for set in [ParamSet::V1, ParamSet::TEST] {
        assert_eq!(set.tx.cap_height, 0, "{}", set.name);
    }
    // The vendored recursion's own layer profile (not instantiated by the epoch circuit, which
    // builds its verifiers from the sample proofs) defaults to single-root commitments too.
    assert_eq!(HashProfile::default().cap_height, 0);
}
