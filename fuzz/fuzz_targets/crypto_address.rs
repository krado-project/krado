//! Address and key strings (bech32m, F4Jumble; full, deposit, IVK, FVK, mining key): no
//! panics; a decoded string re-encodes to itself (up to case); the typed parsers of `kd-crypto`
//! and `kd-core` agree with the generic decoder. Raw bytes also go through `F4Jumble⁻¹`.
#![no_main]

use kd_core::keys::{DepositAddress, Fvk, Ivk, MiningKey};
use kd_crypto::address::{self, AddressKind, FullAddress};
use kd_crypto::poseidon::P;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(x) = address::f4jumble_inv(data) {
        assert_eq!(x.len(), data.len());
        assert_eq!(address::f4jumble(&x).ok().as_deref(), Some(data));
    }
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(d) = address::decode(s, P) else {
        return;
    };
    assert_eq!(d.payload.len(), d.kind.payload_len());
    let enc =
        address::encode(d.kind, d.network, &d.payload, P).expect("decoded payload re-encodes");
    assert!(enc.eq_ignore_ascii_case(s), "{s} re-encodes to {enc}");
    let net = d.network;
    match d.kind {
        AddressKind::Full => {
            if let Ok(a) = FullAddress::decode(net, s, P) {
                assert_eq!(a.encode(net, P).ok().as_deref(), Some(enc.as_str()));
            }
        }
        AddressKind::Deposit => {
            if let Ok(a) = DepositAddress::decode(net, s) {
                assert_eq!(a.encode(net).ok().as_deref(), Some(enc.as_str()));
            }
        }
        AddressKind::IncomingViewingKey => {
            if let Ok(k) = Ivk::decode(net, s) {
                assert_eq!(k.encode(net).ok().as_deref(), Some(enc.as_str()));
                let _ = k.diversifier(0);
            }
        }
        AddressKind::FullViewingKey => {
            if let Ok(k) = Fvk::decode(net, s) {
                assert_eq!(k.encode(net).ok().as_deref(), Some(enc.as_str()));
            }
        }
        AddressKind::MiningKey => {
            if let Ok(k) = MiningKey::decode(net, s) {
                assert_eq!(k.encode(net).ok().as_deref(), Some(enc.as_str()));
                let _ = k.pd(0);
            }
        }
    }
    // Decoding as another kind or network fails cleanly.
    for kind in AddressKind::ALL {
        for n in address::Network::ALL {
            let r = address::decode_as(kind, n, s, P);
            assert_eq!(r.is_ok(), kind == d.kind && n == net);
        }
    }
});
