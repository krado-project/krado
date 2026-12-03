//! `BlockBody::decode`: no panics; a successful decode re-encodes to the input; the body roots
//! and the coinbase payee section are computable.
#![no_main]

use kd_core::types::BlockBody;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(b) = BlockBody::decode(data) {
        kd_fuzz::assert_roundtrip("BlockBody", data, &b.encode());
        let _ = kd_core::ids::tx_root(&b);
        let _ = kd_core::ids::epoch_root(&b);
        let _ = kd_core::ids::witness_root(&b, &[]);
        let _ = b.coinbase.payee_section_len();
        let _ = b.coinbase.n_payees();
    }
});
