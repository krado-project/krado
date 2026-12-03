//! The proof wire format (`kd_circuit::codec::wire`, D199) against bincode 1.3.3 as the oracle
//! on arbitrary bytes, for a structure with every part of the serde data model the format
//! supports and a few smaller types (`kd_fuzz::codec_diff::check_wire`). Seeds: encodings of
//! `kd_fuzz::codec_diff::samples` (`gen_seeds`).
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    kd_fuzz::codec_diff::check_wire(data);
});
