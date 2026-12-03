//! Authorization-signature vectors (`tests/vectors/authsig.json`, spec 01 §1.2, 02 §2.8, D151,
//! D152): the single-permutation hashes, the digest encoding, complete small keys with their
//! leaves, roots and auth roots, signatures (valid and tampered), and authorized accounts
//! derived from a master secret. Checked independently by
//! `refimpl/independent/check_authsig_vectors.py`.
//!
//! * `cargo test -p kd-core --test authsig_vectors -- --ignored generate_vectors` regenerates
//!   the file; `committed_vectors_match` checks it against the current code.
//!
//! Conventions: field elements are JSON integers; digests are lists of integers; byte strings
//! (transaction ids, master secrets, encoded signatures) are lowercase hex.

#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

use kd_core::keys::{
    Fvk, SpendingKey, authorized_owner_key, authorized_secrets, payment_destination,
};
use kd_crypto::address::Network;
use kd_crypto::authsig::{self, D8, Signature, SigningKey};
use kd_crypto::kdf;
use kd_crypto::poseidon::{self, DS_NK, Fe, P};
use serde_json::{Value, json};

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/authsig.json");

fn els(e: &[Fe]) -> Value {
    Value::Array(e.iter().map(|x| json!(x.value())).collect())
}

fn rand_fe(label: &str, tag: u32, n: usize) -> Vec<Fe> {
    kdf::kdf_field("test-vector", &[label.as_bytes(), &tag.to_le_bytes()], n, P)
        .unwrap()
        .into_iter()
        .map(|x| Fe::new(x).unwrap())
        .collect()
}

fn d8(label: &str, tag: u32) -> D8 {
    rand_fe(label, tag, 8).try_into().unwrap()
}

fn bytes32(label: &str, tag: u32) -> [u8; 32] {
    kdf::kdf_array::<32>("test-vector", &[label.as_bytes(), &tag.to_le_bytes()]).unwrap()
}

fn bits(b: &[bool]) -> String {
    b.iter().map(|&x| if x { '1' } else { '0' }).collect()
}

fn gen_hashes() -> Value {
    let steps: Vec<Value> = [0usize, 1, 77, 151]
        .iter()
        .map(|&k| {
            let x = d8("authsig-step", k as u32);
            json!({"k": k, "x": els(&x), "out": els(&authsig::chain_step(k, &x))})
        })
        .collect();
    let nodes: Vec<Value> = [0usize, 5, 19]
        .iter()
        .map(|&l| {
            let a = d8("authsig-node-a", l as u32);
            let b = d8("authsig-node-b", l as u32);
            json!({"l": l, "a": els(&a), "b": els(&b), "out": els(&authsig::node(l, &a, &b))})
        })
        .collect();
    let roots: Vec<Value> = [0usize, 3, 20]
        .iter()
        .map(|&h| {
            let r = d8("authsig-root", h as u32);
            json!({"h": h, "root": els(&r), "out": els(&authsig::auth_root(&r, h))})
        })
        .collect();
    let ends: [D8; authsig::N_CHAINS] = core::array::from_fn(|k| d8("authsig-end", k as u32));
    let leaf = json!({
        "ends": Value::Array(ends.iter().map(|e| els(e)).collect()),
        "out": els(&authsig::leaf(&ends)),
    });
    let digests: Vec<Value> = (0..3u32)
        .map(|t| {
            let txid = bytes32("authsig-txid", t);
            let rho: [Fe; 4] = rand_fe("authsig-rho", t, 4).try_into().unwrap();
            let q = 1000 * t;
            let mu = authsig::digest(q, &rho, &authsig::txid_elems(&txid));
            json!({
                "q": q,
                "rho": els(&rho),
                "txid": hex::encode(txid),
                "mu": els(&mu),
                "bits": authsig::encode(&mu).map(|b| bits(&b)),
            })
        })
        .collect();
    // Encodings at the edges: zero bits, all-one bits, and a rejected quotient (q_e = 127).
    let enc: Vec<Value> = [
        [0u32, 0, 0, 0, 0, 0],
        [
            0xFF_FFFF,
            0xFF_FFFF,
            0xFF_FFFF,
            0xFF_FFFF,
            0xFF_FFFF,
            (126 << 24) | 0xFF_FFFF,
        ],
        [5, 6, 7, 127 << 24, 0, 0],
    ]
    .iter()
    .map(|m| {
        let mu: [Fe; 6] = m.map(Fe::reduce_u32);
        json!({"mu": els(&mu), "bits": authsig::encode(&mu).map(|b| bits(&b))})
    })
    .collect();
    json!({
        "chain_step": steps,
        "node": nodes,
        "auth_root": roots,
        "leaf": leaf,
        "digest": digests,
        "encode": enc,
    })
}

fn gen_keys() -> Value {
    let mut out = Vec::new();
    for (t, h) in [(0u32, 0usize), (1, 1), (2, 3)] {
        let ss = d8("authsig-seed", t);
        let mut key = SigningKey::generate(ss, h).unwrap();
        let leaves: Vec<Value> = (0..1u32 << h)
            .map(|q| els(&authsig::leaf_of(&ss, q)))
            .collect();
        let auth = key.auth_root();
        let mut sigs = Vec::new();
        let mut first = None;
        for m in 0..(1u32 << h).min(3) {
            let txid = bytes32("authsig-sign", 10 * t + m);
            let sig = key.sign(&txid).unwrap();
            assert!(authsig::verify(&auth, &txid, &sig));
            first.get_or_insert_with(|| sig.clone());
            sigs.push(json!({
                "txid": hex::encode(txid),
                "q": sig.q,
                "signature": hex::encode(sig.to_bytes()),
                "valid": true,
            }));
            // The same signature on another txid, a changed chain value, a changed leaf index.
            let other = bytes32("authsig-other", 10 * t + m);
            sigs.push(json!({
                "txid": hex::encode(other),
                "q": sig.q,
                "signature": hex::encode(sig.to_bytes()),
                "valid": authsig::verify(&auth, &other, &sig),
            }));
            let mut bad: Signature = sig.clone();
            bad.chains[(7 * m as usize + 3) % authsig::N_CHAINS][2] += Fe::ONE;
            sigs.push(json!({
                "txid": hex::encode(txid),
                "q": bad.q,
                "signature": hex::encode(bad.to_bytes()),
                "valid": authsig::verify(&auth, &txid, &bad),
            }));
        }
        let txid = bytes32("authsig-dummy", t);
        let dummy = authsig::dummy_signature(ss, &txid);
        out.push(json!({
            "seed": els(&ss),
            "h": h,
            "leaves": leaves,
            "root": els(&key.root()),
            "auth_root": els(&auth),
            "signatures": sigs,
            "malformed": malformed(first.as_ref().unwrap()),
            "dummy": {"txid": hex::encode(txid), "signature": hex::encode(dummy.to_bytes())},
        }));
    }
    Value::Array(out)
}

/// Encodings of a valid signature that every decoder must reject (01 §1.2: `h > 20`,
/// `q ≥ 2^h`, a wrong length, an element `≥ p`). The trailing byte and the non-canonical
/// element would verify under a decoder that ignored the length or reduced modulo `p`.
fn malformed(sig: &Signature) -> Value {
    let good = sig.to_bytes();
    let h = sig.h;
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut b = good.clone();
    b.push(0);
    cases.push(("trailing byte", b));
    cases.push(("truncated", good[..good.len() - 1].to_vec()));
    let mut b = good.clone();
    b[4] = u8::try_from(authsig::H_MAX + 1).unwrap();
    b.resize(Signature::encoded_len(authsig::H_MAX + 1), 0);
    cases.push(("height above H_MAX", b));
    let mut b = good.clone();
    b[..4].copy_from_slice(&(1u32 << h).to_le_bytes());
    cases.push(("leaf index outside 2^h", b));
    let mut b = good.clone();
    let rho0 = u32::from_le_bytes([b[5], b[6], b[7], b[8]]);
    b[5..9].copy_from_slice(&(rho0 + P).to_le_bytes());
    cases.push(("non-canonical element", b));
    Value::Array(
        cases
            .into_iter()
            .map(|(case, b)| {
                assert!(Signature::from_bytes(&b).is_err(), "{case} decodes");
                json!({"case": case, "signature": hex::encode(b)})
            })
            .collect(),
    )
}

fn gen_accounts() -> Value {
    let mut out = Vec::new();
    for t in 0..2u32 {
        let mut master = [0u8; 64];
        master[..32].copy_from_slice(&bytes32("authsig-master-lo", t));
        master[32..].copy_from_slice(&bytes32("authsig-master-hi", t));
        for account in [0u32, 7] {
            let (nsk, ss) = authorized_secrets(&master, account).unwrap();
            let nk = poseidon::sponge_digest(DS_NK, &nsk[..]).unwrap();
            let key = SigningKey::generate(*ss, 2).unwrap();
            let a = key.auth_root();
            let ok = authorized_owner_key(&a, &nk).unwrap();
            let d: [Fe; 4] = rand_fe("authsig-div", t, 4).try_into().unwrap();
            // D172: the account's full viewing key (owner type 1, `X = A`).
            let sk = SpendingKey::from_master(&master, account).unwrap();
            let fvk = Fvk::from_parts_authorized(*sk.fvk().ivk().view(), *sk.fvk().out(), a, nk)
                .unwrap()
                .encode(Network::Mainnet)
                .unwrap();
            out.push(json!({
                "master": hex::encode(master),
                "account": account,
                "nsk": els(&nsk[..]),
                "sign_seed": els(&ss[..]),
                "nk": els(&nk),
                "h": 2,
                "auth_root": els(&a),
                "ok": els(&ok),
                "d": els(&d),
                "pd": els(&payment_destination(&ok, &d).unwrap()),
                "fvk": fvk,
            }));
        }
    }
    Value::Array(out)
}

fn generate() -> Value {
    json!({
        "hashes": gen_hashes(),
        "keys": gen_keys(),
        "accounts": gen_accounts(),
    })
}

fn load() -> Value {
    serde_json::from_str(&std::fs::read_to_string(PATH).unwrap()).unwrap()
}

#[test]
#[ignore = "regenerates tests/vectors/authsig.json"]
fn generate_vectors() {
    let mut s = serde_json::to_string_pretty(&generate()).unwrap();
    s.push('\n');
    std::fs::write(PATH, s).unwrap();
}

#[test]
fn committed_vectors_match() {
    assert_eq!(
        load(),
        generate(),
        "authsig.json is stale: run `cargo test -p kd-core --test authsig_vectors -- --ignored \
         generate_vectors`"
    );
}
