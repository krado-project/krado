//! The transaction proof codec (`kd_circuit::codec::decode_as::<q128::Q128Proof>`, D199, D350)
//! against bincode 1.3.3 as the oracle on arbitrary bytes: the same accept/reject decision, the
//! same value (the same encoding) and the same error class (`kd_fuzz::codec_diff::check_proof`). Seeds: the proof
//! vectors of `crates/kd-circuit/tests/vectors/` and real proofs (`gen_seeds`).
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    kd_fuzz::codec_diff::check_proof(data);
});
