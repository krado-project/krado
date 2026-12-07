//! M1b test vectors (`tests/vectors/m1b.json`): the permutation `π` (Poseidon1, D191), `H` (the
//! protocol sponge), `H2`, `Sponge12`, key hierarchy, notes, channels, coinbase, statement
//! hashes/roots, empty note-tree roots.
//!
//! * `cargo test -p kd-core --test vectors -- --ignored generate_vectors` regenerates the file.
//! * `committed_vectors_match` checks the committed file against the current code;
//!   `committed_vectors_decode` checks the decoding direction of the encoded keys/addresses.
//!
//! Conventions of the file: field elements are JSON integers (canonical, `< p`); digests are
//! lists of 9 (wide: 11, proof: 12) integers; other byte strings are lowercase hex (statement
//! hashes and roots are 52-byte proof digests, D46, D370); addresses and keys are bech32m strings.
//! KDF integer inputs are u32 little-endian.

#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

use kd_core::channel;
use kd_core::crypto::{self as fc, digest_bytes, proof_digest_bytes, wide_bytes};
use kd_core::keys::{DepositAddress, Fvk, Ivk, SpendingKey};
use kd_core::note::{self, Note};
use kd_core::statement::TxStatement;
use kd_core::tree::{Compress, empty_roots};
use kd_core::types::{ProofDigest, WideDigest};
use kd_crypto::address::{FullAddress, Network};
use kd_crypto::kdf;
use kd_crypto::poseidon::{self, DigestFe, Fe, P, WIDTH, WideFe};
use kd_crypto::seed::Seed;
use serde_json::{Value, json};

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/m1b.json");

/// Byte-form `H2` for the tree helpers (the same function as `PoseidonCrypto` in
/// `kd-consensus`, which `kd-core` cannot depend on).
struct C;
impl Compress for C {
    fn h2(&self, a: &WideDigest, b: &WideDigest) -> WideDigest {
        fc::h2(a, b).unwrap()
    }
}

fn h(b: &[u8]) -> String {
    hex::encode(b)
}

fn els(e: &[Fe]) -> Value {
    Value::Array(e.iter().map(|x| json!(x.value())).collect())
}

/// Deterministic pseudo-random field elements (`KDF_F("test-vector", [label, tag], n)`).
fn rand_fe(label: &str, tag: u32, n: usize) -> Vec<Fe> {
    kdf::kdf_field("test-vector", &[label.as_bytes(), &tag.to_le_bytes()], n, P)
        .unwrap()
        .into_iter()
        .map(|x| Fe::new(x).unwrap())
        .collect()
}

fn rand_digest(label: &str, tag: u32) -> DigestFe {
    rand_fe(label, tag, 9).try_into().unwrap()
}

fn rand_wide(label: &str, tag: u32) -> WideFe {
    rand_fe(label, tag, poseidon::WIDE_LEN).try_into().unwrap()
}

fn rand_bytes<const N: usize>(label: &str, tag: u32) -> [u8; N] {
    kdf::kdf_array("test-vector", &[label.as_bytes(), &tag.to_le_bytes()]).unwrap()
}

fn gen_permutation() -> Value {
    let mut states: Vec<(&str, [Fe; WIDTH])> = vec![("zero", [Fe::ZERO; WIDTH])];
    let plonky3: [u32; 24] = [
        886409618, 1327899896, 1902407911, 591953491, 648428576, 1844789031, 1198336108, 355597330,
        1799586834, 59617783, 790334801, 1968791836, 559272107, 31054313, 1042221543, 474748436,
        135686258, 263665994, 1962340735, 1741539604, 2026927696, 449439011, 1131357108, 50869465,
    ];
    states.push(("plonky3", plonky3.map(|x| Fe::new(x).unwrap())));
    states.push(("p-1", [Fe::new(P - 1).unwrap(); WIDTH]));
    for t in 0..3 {
        states.push(("random", rand_fe("perm", t, WIDTH).try_into().unwrap()));
    }
    Value::Array(
        states
            .into_iter()
            .map(|(name, s)| json!({"name": name, "input": els(&s), "output": els(&poseidon::permuted(s))}))
            .collect(),
    )
}

/// Domain constants of the `sponge` section.
const SPONGE_DS: [u32; 5] = [0, 1, 5, 16, 18];
/// Input lengths of the `sponge` section (around the rate-11 chunk boundaries of `[ds, len] ‖ x`,
/// D368).
const SPONGE_LENS: [u32; 12] = [0, 1, 8, 9, 10, 19, 20, 21, 26, 30, 31, 35];

fn gen_sponge() -> Value {
    let mut out = Vec::new();
    for ds in SPONGE_DS {
        for len in SPONGE_LENS {
            let input = rand_fe("sponge", ds * 100 + len, len as usize);
            for k in [9usize, 13] {
                out.push(json!({
                    "ds": ds,
                    "input": els(&input),
                    "out_len": k,
                    "output": els(&poseidon::sponge(ds, &input, k).unwrap()),
                }));
            }
        }
    }
    Value::Array(out)
}

/// The MD2 tree node `node(a, b)` (01 §1.2, D371).
fn gen_node() -> Value {
    let mut pairs = vec![(fc::ZERO_WIDE, fc::ZERO_WIDE)];
    for t in 0..3 {
        pairs.push((rand_wide("node-a", t), rand_wide("node-b", t)));
    }
    let a = rand_wide("node-a", 0);
    pairs.push((a, a));
    Value::Array(
        pairs
            .into_iter()
            .map(|(a, b)| json!({"a": els(&a), "b": els(&b), "out": els(&poseidon::node(&a, &b))}))
            .collect(),
    )
}

/// The nullifier-tree leaf `f(v ‖ [DS_NFLEAF] ‖ u ‖ 0^5)` (05 §5.3, D371).
fn gen_nf_leaf() -> Value {
    let mut pairs = vec![([Fe::ZERO; 9], [Fe::ZERO; 9])];
    for t in 0..3 {
        pairs.push((rand_digest("nfleaf-v", t), rand_digest("nfleaf-u", t)));
    }
    Value::Array(
        pairs
            .into_iter()
            .map(|(v, u)| json!({"v": els(&v), "u": els(&u), "out": els(&poseidon::nf_leaf(&v, &u))}))
            .collect(),
    )
}

const SPONGE12_LENGTHS: [u32; 10] = [0, 1, 11, 12, 13, 23, 24, 25, 37, 62];

fn gen_sponge12() -> Value {
    Value::Array(
        SPONGE12_LENGTHS
            .into_iter()
            .map(|len| {
                let input = rand_fe("sponge12", len, len as usize);
                json!({"input": els(&input), "output": els(&poseidon::sponge12(&input))})
            })
            .collect(),
    )
}

fn gen_account(master: &[u8; 64], a: u32) -> Value {
    let sk = SpendingKey::from_master(master, a).unwrap();
    let fvk = sk.fvk();
    let ivk = sk.ivk();
    let subaddresses: Vec<Value> = [0u32, 1]
        .into_iter()
        .map(|i| {
            let fa = ivk.full_address(i).unwrap();
            json!({
                "i": i,
                "d": els(&ivk.diversifier(i).unwrap()),
                "kemseed": h(&ivk.kem_seed(i).unwrap()),
                "xwing_pk": h(fa.kem_pk.as_bytes()),
                "pd": els(&ivk.subaddress_pd(i).unwrap()),
                "full_address_bytes": h(&fa.to_bytes()),
                "full_address": fa.encode(Network::Mainnet, P).unwrap(),
                "full_address_testnet": fa.encode(Network::Testnet, P).unwrap(),
            })
        })
        .collect();
    let deposits: Vec<Value> = [0u32, 1]
        .into_iter()
        .map(|j| {
            let dep = ivk.deposit_address(j).unwrap();
            json!({
                "j": j,
                "dep": h(ivk.deposit_secret(j).unwrap().as_bytes()),
                "ddiv": els(&ivk.deposit_diversifier(j).unwrap()),
                "pd": els(&ivk.deposit_pd(j).unwrap()),
                "deposit_address_bytes": h(&dep.to_bytes()),
                "deposit_address": dep.encode(Network::Mainnet).unwrap(),
            })
        })
        .collect();
    json!({
        "account": a,
        "sk": els(sk.sk()),
        "ak": els(sk.ak()),
        "nk": els(sk.nk()),
        "ok": els(sk.ok()),
        "view": h(ivk.view()),
        "out": h(fvk.out()),
        "self": h(fvk.self_secret().unwrap().as_bytes()),
        "d_int": els(&fvk.internal_diversifier().unwrap()),
        "pd_int": els(&fvk.internal_pd().unwrap()),
        "ivk_bytes": h(&ivk.to_bytes()),
        "ivk": ivk.encode(Network::Mainnet).unwrap(),
        "fvk_bytes": h(&fvk.to_bytes()),
        "fvk": fvk.encode(Network::Mainnet).unwrap(),
        "subaddresses": subaddresses,
        "deposits": deposits,
    })
}

fn seeds() -> Vec<(Seed, &'static str)> {
    let s1 = Seed::new(rand_bytes::<32>("seed", 1), 0, 0).unwrap();
    let s2 = Seed::new(rand_bytes::<32>("seed", 2), 517, 0).unwrap();
    vec![(s1, ""), (s2, "correct horse")]
}

fn gen_keys() -> Value {
    Value::Array(
        seeds()
            .into_iter()
            .map(|(seed, pass)| {
                let master = seed.master(pass).unwrap();
                json!({
                    "entropy": h(seed.entropy()),
                    "birthday": seed.birthday(),
                    "phrase": seed.to_phrase(),
                    "passphrase": pass,
                    "master": h(master.as_bytes()),
                    "accounts": [gen_account(master.as_bytes(), 0), gen_account(master.as_bytes(), 1)],
                })
            })
            .collect(),
    )
}

fn account(seed: usize, a: u32) -> SpendingKey {
    let (s, pass) = &seeds()[seed];
    SpendingKey::from_master(s.master(pass).unwrap().as_bytes(), a).unwrap()
}

fn gen_notes() -> Value {
    let owner = account(0, 0);
    let pd = owner.ivk().subaddress_pd(0).unwrap();
    let mut out = Vec::new();
    for (t, v) in [0u64, 1, 35_000_000_000_000, u64::MAX]
        .into_iter()
        .enumerate()
    {
        let n = Note {
            pd,
            v,
            rho: rand_digest("note-rho", t as u32),
            rcm: rand_digest("note-rcm", t as u32),
        };
        out.push(json!({
            "pd": els(&n.pd),
            "v": v.to_string(),
            "rho": els(&n.rho),
            "rcm": els(&n.rcm),
            "cm": els(&n.commitment().unwrap()),
            "nk": els(owner.nk()),
            "nf": els(&n.nullifier(owner.nk()).unwrap()),
        }));
    }
    let rhos: Vec<Value> = (0..2)
        .map(|t| {
            let nf0 = rand_digest("nf0", t);
            json!({
                "nf0": els(&nf0),
                "rho_0": els(&note::output_rho(&nf0, 0).unwrap()),
                "rho_1": els(&note::output_rho(&nf0, 1).unwrap()),
            })
        })
        .collect();
    json!({"notes": out, "output_rho": rhos})
}

fn gen_channels() -> Value {
    let payer = account(0, 0);
    let recipient = account(1, 0);
    let mut kinds: Vec<(&str, channel::ChannelKey, WideFe)> = vec![
        (
            "deposit",
            recipient.ivk().deposit_secret(0).unwrap(),
            recipient.ivk().deposit_pd(0).unwrap(),
        ),
        (
            "self",
            payer.fvk().self_secret().unwrap(),
            payer.fvk().internal_pd().unwrap(),
        ),
    ];
    // First contact from `payer` to subaddress 0 of `recipient`.
    let addr: FullAddress = recipient.ivk().full_address(0).unwrap();
    let nf0 = rand_digest("fc-nf0", 0);
    let r = rand_bytes::<32>("fc-r", 0);
    let j = 1;
    let fc_ = channel::first_contact_derand(payer.fvk().out(), &nf0, j, &addr, &r).unwrap();
    let (rsk, _) = recipient.ivk().kem_keypair(0).unwrap();
    let ss = rsk.decapsulate(&fc_.ct).unwrap();
    assert_eq!(channel::contact_key(&ss).unwrap(), fc_.key);
    let first_contact = json!({
        "out_a": h(payer.fvk().out()),
        "nf0": els(&nf0),
        "j": j,
        "full_address_bytes": h(&addr.to_bytes()),
        "full_address_sha3": h(&kdf::sha3_256(&addr.to_bytes())),
        "r": h(&r),
        "eseed": h(&fc_.eseed),
        "ct": h(fc_.ct.as_bytes()),
        "ss": h(ss.as_bytes()),
        "K": h(fc_.key.as_bytes()),
        "tag_0": h(&channel::tag(&fc_.key, 0).unwrap()),
    });
    kinds.insert(
        0,
        (
            "contact",
            fc_.key.clone(),
            recipient.ivk().subaddress_pd(0).unwrap(),
        ),
    );

    let mut outputs = Vec::new();
    for (t, (kind, k, pd)) in kinds.into_iter().enumerate() {
        for (u, n) in [0u32, 1, u32::MAX].into_iter().enumerate() {
            let rho = rand_digest("ch-rho", (t * 3 + u) as u32);
            let v = 1_000_000_007u64.wrapping_mul((t * 3 + u + 1) as u64);
            let o = channel::channel_output(&k, n, &pd, v, &rho).unwrap();
            outputs.push(json!({
                "kind": kind,
                "K": h(k.as_bytes()),
                "n": n,
                "pd": els(&pd),
                "v": v.to_string(),
                "rho": els(&rho),
                "tag": h(&o.tag),
                "mask": h(&channel::mask(&k, n, &rho).unwrap()),
                "rcm": els(&o.note.rcm),
                "enc_v": h(&o.enc_v),
                "cm": els(&o.note.commitment().unwrap()),
            }));
        }
    }
    json!({"first_contact": first_contact, "outputs": outputs})
}

fn gen_coinbase() -> Value {
    let pd = account(0, 0).ivk().subaddress_pd(0).unwrap();
    let mut out = Vec::new();
    for (hgt, k, v) in [
        (0u64, 0u32, 0u64),
        (1, 0, 35_000_000_000_000),
        (1, 1, 1),
        (1 << 32, 1023, u64::MAX),
        (u64::MAX, 7, 12345),
    ] {
        let n = note::coinbase_note(&pd, v, hgt, k).unwrap();
        out.push(json!({
            "pd": els(&pd),
            "pd_bytes": h(&wide_bytes(&pd)),
            "v": v.to_string(),
            "height": hgt.to_string(),
            "k": k,
            "rho": els(&n.rho),
            "rcm": els(&n.rcm),
            "cm": els(&n.commitment().unwrap()),
            "cm_bytes": h(&wide_bytes(&n.commitment().unwrap())),
        }));
    }
    Value::Array(out)
}

fn statements() -> Vec<TxStatement> {
    (0u32..5)
        .map(|t| {
            let n_in = if t % 2 == 0 { 2 } else { 8 };
            TxStatement {
                pool_id: 1,
                root: wide_bytes(&rand_wide("st-root", t)),
                nullifiers: (0..n_in)
                    .map(|i| digest_bytes(&rand_digest("st-nf", t * 10 + i)))
                    .collect(),
                cm_out: [
                    wide_bytes(&rand_wide("st-cm", t * 2)),
                    wide_bytes(&rand_wide("st-cm", t * 2 + 1)),
                ],
                fee: 1_000_000u64 * u64::from(t + 1) + 0xABCD_0000_0000,
                txid: rand_bytes::<48>("st-txid", t),
            }
        })
        .collect()
}

fn gen_statements() -> Value {
    let st = statements();
    let hashes: Vec<ProofDigest> = st
        .iter()
        .map(|s| proof_digest_bytes(&fc::statement_hash(s).unwrap()))
        .collect();
    let list: Vec<Value> = st
        .iter()
        .zip(&hashes)
        .map(|(s, hs)| {
            json!({
                "pool_id": s.pool_id,
                "root": h(&s.root),
                "nullifiers": s.nullifiers.iter().map(|n| h(n)).collect::<Vec<_>>(),
                "cm_out": s.cm_out.iter().map(|c| h(c)).collect::<Vec<_>>(),
                "fee": s.fee.to_string(),
                "txid": h(&s.txid),
                "elements": s.to_elements(),
                "hash": h(hs),
            })
        })
        .collect();
    let roots: Vec<Value> = [0usize, 1, 2, 3, 5]
        .into_iter()
        .map(|m| {
            json!({
                "m": m,
                "merkle_root": h(&proof_digest_bytes(&fc::statement_merkle_root(&hashes[..m]).unwrap())),
                "statement_root": h(&proof_digest_bytes(&fc::statement_root(&hashes[..m]).unwrap())),
            })
        })
        .collect();
    json!({"statements": list, "roots": roots})
}

fn gen_empty_roots() -> Value {
    Value::Array(empty_roots(&C).iter().map(|e| json!(h(e))).collect())
}

fn generate() -> Value {
    json!({
        "description": "krado M1b vectors (spec 01 §1.2, 02, 03, 04 §4.5); KoalaBear p = 2130706433, Poseidon1 width 24 (D191; constants: crates/kd-crypto/tests/vectors/poseidon1_koalabear_w24_constants.json)",
        "p": P,
        "permutation": gen_permutation(),
        "sponge": gen_sponge(),
        "node": gen_node(),
        "nf_leaf": gen_nf_leaf(),
        "sponge12": gen_sponge12(),
        "keys": gen_keys(),
        "notes": gen_notes(),
        "channels": gen_channels(),
        "coinbase": gen_coinbase(),
        "statements": gen_statements(),
        "empty_roots": gen_empty_roots(),
    })
}

fn load() -> Value {
    serde_json::from_str(&std::fs::read_to_string(PATH).unwrap()).unwrap()
}

#[test]
#[ignore = "regenerates tests/vectors/m1b.json"]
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
        "m1b.json is stale: run `cargo test -p kd-core --test vectors -- --ignored generate_vectors`"
    );
}

#[test]
fn committed_vectors_decode() {
    let v = load();
    for seed in v["keys"].as_array().unwrap() {
        for acc in seed["accounts"].as_array().unwrap() {
            let ivk = Ivk::decode(Network::Mainnet, acc["ivk"].as_str().unwrap()).unwrap();
            assert_eq!(h(&ivk.to_bytes()), acc["ivk_bytes"].as_str().unwrap());
            let fvk = Fvk::decode(Network::Mainnet, acc["fvk"].as_str().unwrap()).unwrap();
            assert_eq!(h(&fvk.to_bytes()), acc["fvk_bytes"].as_str().unwrap());
            assert_eq!(fvk.ivk(), &ivk);
            for sub in acc["subaddresses"].as_array().unwrap() {
                let fa =
                    FullAddress::decode(Network::Mainnet, sub["full_address"].as_str().unwrap(), P)
                        .unwrap();
                assert_eq!(
                    h(&fa.to_bytes()),
                    sub["full_address_bytes"].as_str().unwrap()
                );
            }
            for dep in acc["deposits"].as_array().unwrap() {
                let d = DepositAddress::decode(
                    Network::Mainnet,
                    dep["deposit_address"].as_str().unwrap(),
                )
                .unwrap();
                assert_eq!(
                    h(&d.to_bytes()),
                    dep["deposit_address_bytes"].as_str().unwrap()
                );
            }
        }
    }
    let e = v["empty_roots"].as_array().unwrap();
    assert_eq!(e.len(), 33);
    assert_eq!(e[0], json!(h(&[0u8; 52])));
}
