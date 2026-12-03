//! X-Wing against the official test vectors of `draft-connolly-cfrg-xwing-kem-11`
//! (Appendix C; unchanged since draft-06).

#![allow(clippy::unwrap_used)]

use kd_crypto::kem::{self, XWingCiphertext, XWingPublicKey, XWingSecretKey};

const VECTORS: &str = include_str!("vectors/xwing-draft-11.json");

fn hex_field(v: &serde_json::Value, k: &str) -> Vec<u8> {
    hex::decode(v[k].as_str().unwrap()).unwrap()
}

#[test]
fn draft_vectors() {
    let doc: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
    let vectors = doc["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 3);
    for tv in vectors {
        let seed: [u8; 32] = hex_field(tv, "seed").try_into().unwrap();
        let pk_bytes = hex_field(tv, "pk");
        let eseed: [u8; 64] = hex_field(tv, "eseed").try_into().unwrap();
        let ct_bytes = hex_field(tv, "ct");
        let ss = hex_field(tv, "ss");
        assert_eq!(pk_bytes.len(), kem::PUBLIC_KEY_LEN);
        assert_eq!(ct_bytes.len(), kem::CIPHERTEXT_LEN);
        // The seed-form secret key is the seed.
        assert_eq!(hex_field(tv, "sk"), seed);

        let (sk, pk) = kem::keypair_from_seed(seed).unwrap();
        assert_eq!(sk.seed(), &seed);
        assert_eq!(pk.as_bytes().as_slice(), pk_bytes.as_slice());

        let pk_decoded = XWingPublicKey::from_bytes(&pk_bytes).unwrap();
        assert_eq!(pk_decoded, pk);
        let (ct, ss_enc) = pk_decoded.encapsulate_derand(&eseed).unwrap();
        assert_eq!(ct.as_bytes().as_slice(), ct_bytes.as_slice());
        assert_eq!(ss_enc.as_bytes().as_slice(), ss.as_slice());

        let ct_decoded = XWingCiphertext::from_bytes(&ct_bytes).unwrap();
        let ss_dec = XWingSecretKey::from_seed(seed)
            .decapsulate(&ct_decoded)
            .unwrap();
        assert_eq!(ss_dec.as_bytes().as_slice(), ss.as_slice());
    }
}
