//! `EpochProof::decode`: no panics; a successful decode re-encodes to the input and satisfies
//! the form rules of 05 §5.10 (`check_form`: leaf count, positional payee list length,
//! canonical `pd`, proof size).
#![no_main]

use kd_core::types::EpochProof;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(e) = EpochProof::decode(data) {
        kd_fuzz::assert_roundtrip("EpochProof", data, &e.encode());
        assert_eq!(e.check_form(), Ok(()));
        let _ = kd_core::ids::epoch_proof_id(&e);
    }
});
