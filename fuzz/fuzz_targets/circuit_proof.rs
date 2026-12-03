//! `StarkVerifier::verify_bytes` (proof decoding and STARK verification) on arbitrary bytes for
//! the fixed 2→2 and 8→2 statements of `kd_fuzz::tx_statements`: no panic escapes, and nothing
//! verifies. The corpus holds real proofs of *other* statements (`gen_seeds`), so mutations
//! reach the FRI and constraint checks; any input that verifies is a forgery.
#![no_main]

use std::sync::OnceLock;

use kd_circuit::StarkVerifier;
use libfuzzer_sys::fuzz_target;

fn verifier() -> &'static StarkVerifier {
    static V: OnceLock<StarkVerifier> = OnceLock::new();
    V.get_or_init(|| {
        kd_fuzz::allow_caught_panics();
        StarkVerifier::new()
    })
}

fuzz_target!(|data: &[u8]| {
    let v = verifier();
    for s in kd_fuzz::tx_statements() {
        assert!(
            v.verify_bytes(s, data).is_err(),
            "a proof verified for the fixed statement"
        );
    }
});
