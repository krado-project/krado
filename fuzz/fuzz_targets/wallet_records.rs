//! The record decoders of the wallet store (`kd_wallet::records`), payment proofs and the
//! record cipher: no panics; successful decodes re-encode to the input; sealed records under a
//! key the input does not know never open. The first byte selects the decoder.
#![no_main]

use std::sync::OnceLock;

use kd_wallet::crypt::Cipher;
use kd_wallet::proofs::PaymentProof;
use kd_wallet::records::{
    BlockRec, CbRec, ChannelRec, NoteRec, OutChannelRec, SentRec, decode_tag_list, decode_u32,
    decode_u64, decode_wide_list, encode_tag_list, encode_u32, encode_wide_list,
};
use libfuzzer_sys::fuzz_target;

fn cipher() -> &'static Cipher {
    static C: OnceLock<Cipher> = OnceLock::new();
    C.get_or_init(|| Cipher::random().expect("cipher"))
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, b)) = data.split_first() else {
        return;
    };
    let rt = kd_fuzz::assert_roundtrip;
    match sel % 12 {
        0 => {
            if let Ok(r) = NoteRec::decode(b) {
                rt("NoteRec", b, &r.encode());
                let _ = r.is_change();
            }
        }
        1 => {
            if let Ok(r) = ChannelRec::decode(b) {
                rt("ChannelRec", b, &r.encode());
            }
        }
        2 => {
            if let Ok(r) = OutChannelRec::decode(b) {
                rt("OutChannelRec", b, &r.encode());
            }
        }
        3 => {
            if let Ok(l) = decode_tag_list(b) {
                rt("tag list", b, &encode_tag_list(&l));
            }
        }
        4 => {
            if let Ok(r) = BlockRec::decode(b) {
                rt("BlockRec", b, &r.encode());
            }
        }
        5 => {
            if let Ok(r) = CbRec::decode(b) {
                rt("CbRec", b, &r.encode());
            }
        }
        6 => {
            if let Ok(l) = decode_wide_list(b) {
                rt("wide list", b, &encode_wide_list(&l));
            }
        }
        7 => {
            if let Ok(r) = SentRec::decode(b) {
                rt("SentRec", b, &r.encode());
                let _ = r.holds_reservation();
            }
        }
        8 => {
            if let Ok(v) = decode_u32(b) {
                rt("u32", b, &encode_u32(v));
            }
            let _ = decode_u64(b);
        }
        9 => {
            if let Ok(p) = PaymentProof::decode(b) {
                rt("PaymentProof", b, &p.encode());
                assert!(PaymentProof::from_hex(&p.to_hex()).ok() == Some(p));
            }
            if let Ok(s) = std::str::from_utf8(b) {
                let _ = PaymentProof::from_hex(s);
            }
        }
        _ => {
            // table ‖ key length ‖ key ‖ sealed value
            if let [table, klen, rest @ ..] = b {
                let k = usize::from(*klen).min(rest.len());
                let (key, sealed) = rest.split_at(k);
                assert!(cipher().open_record(*table, key, sealed).is_err());
            }
        }
    }
});
