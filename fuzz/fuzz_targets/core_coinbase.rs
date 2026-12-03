//! `Coinbase::read` over a complete input: no panics; a successful decode re-encodes to the
//! input.
#![no_main]

use kd_core::types::Coinbase;
use kd_core::wire::Reader;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut r = Reader::new(data);
    if let Ok(cb) = Coinbase::read(&mut r)
        && r.finish().is_ok()
    {
        kd_fuzz::assert_roundtrip("Coinbase", data, &cb.encode());
        let _ = cb.payee_section_len();
        let _ = cb.n_payees();
    }
});
