//! `Header::decode`: no panics; a successful decode re-encodes to the input.
#![no_main]

use kd_core::types::Header;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(h) = Header::decode(data) {
        kd_fuzz::assert_roundtrip("Header", data, &h.encode());
        let _ = kd_core::ids::block_id(&h);
    }
});
