//! The remaining byte decoders of `kd-core` and `kd-consensus` (node and wallet storage records,
//! statement lists): no panics; successful decodes re-encode to the input. The first byte
//! selects the decoder.
#![no_main]

use kd_consensus::imt::NfLeaf;
use kd_consensus::sigma::StateVector;
use kd_core::statement::TxStatement;
use kd_core::tree::{Frontier, NotePath};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, b)) = data.split_first() else {
        return;
    };
    match sel % 5 {
        0 => {
            if let Ok(f) = Frontier::decode(b) {
                kd_fuzz::assert_roundtrip("Frontier", b, &f.encode());
            }
        }
        1 => {
            if let Ok(p) = NotePath::decode(b) {
                kd_fuzz::assert_roundtrip("NotePath", b, &p.encode());
            }
        }
        2 => {
            if let Ok(l) = TxStatement::decode_list(b) {
                kd_fuzz::assert_roundtrip("TxStatement list", b, &TxStatement::encode_list(&l));
            }
        }
        3 => {
            if let Ok(s) = StateVector::decode(b) {
                kd_fuzz::assert_roundtrip("StateVector", b, &s.encode());
            }
        }
        _ => {
            if let Some(l) = NfLeaf::decode(b) {
                kd_fuzz::assert_roundtrip("NfLeaf", b, &l.encode());
            }
        }
    }
});
