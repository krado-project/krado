//! `kd_crypto::authsig::Signature::from_bytes` (the type-1 authorization signature a signer
//! returns, 02 §2.8, D152) and `verify` against the fixture keys
//! (`kd_fuzz::AuthSigFixture`). No panics; an accepted encoding re-encodes to the input byte for
//! byte, has the length of its height and a leaf index below `2^h`; a signature that verifies
//! under a fixture key is that key's honest signature of its leaf (Winternitz with `w = 2` and
//! its checksum admits exactly one signature per leaf and message: anything else is a forgery).
#![no_main]

use kd_crypto::authsig::{H_MAX, N_CHAINS, Signature, verify};
use kd_crypto::poseidon::Fe;
use kd_fuzz::{AUTHSIG_TXID, AuthSigFixture};
use libfuzzer_sys::fuzz_target;

fn fixture() -> &'static AuthSigFixture {
    AuthSigFixture::get()
}

fuzz_target!(init: { fixture(); }, |data: &[u8]| {
    let Ok(sig) = Signature::from_bytes(data) else {
        return;
    };
    kd_fuzz::assert_roundtrip("authsig::Signature", data, &sig.to_bytes());
    assert!(sig.h <= H_MAX, "height {}", sig.h);
    assert_eq!(data.len(), Signature::encoded_len(sig.h));
    assert_eq!(u64::from(sig.q) >> sig.h, 0, "leaf index outside the tree");
    assert_eq!(sig.chains.len(), N_CHAINS);
    assert!(sig.path[sig.h..].iter().all(|p| *p == [Fe::ZERO; 8]));
    for (auth, honest) in &fixture().keys {
        if verify(auth, &AUTHSIG_TXID, &sig) {
            let q = usize::try_from(sig.q).unwrap_or(usize::MAX);
            assert_eq!(
                honest.get(q),
                Some(&sig),
                "a signature other than the honest one verified"
            );
        }
    }
});
