//! `EpochVerifier::verify` with the pinned v1 keys (statement checks, bounded canonical
//! decoding of a chain proof under the key of `B` and of `C`, attached-statement check and
//! batch-STARK verification) on arbitrary proof bytes for the fixed chain statements
//! `kd_fuzz::chain_statements` (epochs 0 and 1, `vk = VK_C`): no panic escapes, and nothing
//! verifies. The corpus may hold a real chain proof of another statement
//! (`gen_seeds --epoch`). The block rules around epoch proofs (with a mock verifier) are
//! exercised by `consensus_block`.
#![no_main]

use std::sync::OnceLock;

use kd_consensus::state::EPOCH_SYSTEM_ID;
use kd_core::types::Proof;
use kd_epoch::EpochVerifier;
use libfuzzer_sys::fuzz_target;

fn verifier() -> &'static EpochVerifier {
    static V: OnceLock<EpochVerifier> = OnceLock::new();
    V.get_or_init(|| {
        kd_fuzz::allow_caught_panics();
        EpochVerifier::v1()
    })
}

fuzz_target!(|data: &[u8]| {
    let proof = Proof {
        system_id: EPOCH_SYSTEM_ID,
        bytes: data.to_vec(),
    };
    for s in kd_fuzz::chain_statements() {
        assert!(
            verifier().verify(s, &proof).is_err(),
            "a chain proof verified for a fixed statement"
        );
    }
});
