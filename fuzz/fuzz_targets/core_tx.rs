//! `Tx::decode`: no panics; a successful decode re-encodes to the input.
#![no_main]

use kd_core::types::Tx;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(tx) = Tx::decode(data) {
        kd_fuzz::assert_roundtrip("Tx", data, &tx.encode());
        let _ = kd_core::ids::txid(&tx);
        let _ = tx.kind();
    }
});
