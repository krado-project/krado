//! Header rules and full block validation of fuzzed blocks against the fixed small chain of
//! `kd_fuzz::Chain` (real Poseidon hashing, mock proofs): no panics. Input layout:
//! `header ‖ u32le(len(body)) ‖ body ‖ witness body` (`kd_fuzz::encode_block_input`); an input
//! that is only a header gets the header rules alone.
#![no_main]

use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::state::BlockInput;
use kd_core::types::Header;
use kd_fuzz::{Chain, MockVerifier};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let c = Chain::get();
    let c_crypto = PoseidonCrypto;
    if let Ok(h) = Header::decode(data) {
        let _ = c.state.check_header(&c_crypto, &h, &[0; 32]);
        let _ = c.state.check_header(&c_crypto, &h, &[0xff; 32]);
        return;
    }
    let Some(blk) = kd_fuzz::decode_block_input(data) else {
        return;
    };
    let (h, b, w) = &blk;
    let _ = c.state.check_header(&c_crypto, h, &[0; 32]);
    let input = BlockInput {
        header: h,
        body: b,
        witnesses: w,
        pow_hash: &[0; 32],
    };
    let mut s = c.state.clone();
    if let Ok(undo) = s.apply_block(&c_crypto, &MockVerifier, input) {
        // A connected block disconnects to the exact previous state.
        s.undo_block(&c_crypto, undo);
        assert!(s == c.state, "undo_block does not restore the state");
    }
    let mut s = c.state.clone();
    let _ = s.apply_block_without_witnesses(&c_crypto, &MockVerifier, input);
});
