//! `Witness::decode` and `decode_witnesses` (first byte: witness count): no panics; successful
//! decodes re-encode to the input.
#![no_main]

use kd_core::types::{Witness, decode_witnesses, encode_witnesses};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(w) = Witness::decode(data) {
        kd_fuzz::assert_roundtrip("Witness", data, &w.encode());
    }
    if let Some((&n, rest)) = data.split_first()
        && let Ok(ws) = decode_witnesses(rest, usize::from(n))
    {
        assert_eq!(ws.len(), usize::from(n));
        kd_fuzz::assert_roundtrip("witness body", rest, &encode_witnesses(&ws));
    }
});
