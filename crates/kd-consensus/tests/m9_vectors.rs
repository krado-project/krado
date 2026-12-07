//! M9 conformance vectors (`tests/vectors/m9.json`): wire encodings of transactions, witnesses,
//! coinbases, headers, epoch proofs and block bodies (valid and non-canonical), txid / wtxid /
//! block id / epoch proof id, the SHA3 header roots, implied fees, anchor
//! resolution, genesis, median time past, the PoW target check, reward split, supply update,
//! the note tree, and a short chain run through `ChainState` (D65 state roots with delayed
//! coinbase insertion, header economics, epoch claims with payee lists, fees, emission).
//! Checked independently by `refimpl/check_m9_vectors.py`.
//!
//! * `cargo test -p kd-consensus --test m9_vectors -- --ignored generate` rewrites the file.
//! * `committed_vectors_match` checks that the committed file equals the current output (which
//!   also re-asserts that every `*_invalid` entry is rejected by the Rust decoders).
//!
//! Conventions: bytes are lowercase hex; u64 values are JSON integers; u128 values are decimal
//! strings. The JSON schema is described in `docs/testing.md`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation
)]

use kd_consensus::asert;
use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::econ::block_weight;
use kd_consensus::params::{COINBASE_MATURITY, MAX_COINBASE_OUTPUTS, MTP_WINDOW, Params};
use kd_consensus::payee::{MAX_LEAF_COUNT, payee_count, split};
use kd_consensus::reward::{base, base_full, next_generated, reward_split};
use kd_consensus::sigma::StateVector;
use kd_consensus::state::{
    BlockInput, ChainState, ConsensusCrypto, EPOCH_SYSTEM_ID, ProofVerifier, TX_SYSTEM_ID,
    genesis_block,
};
use kd_consensus::time::{check_timestamp, median_time_past};
use kd_consensus::weight::{implied_fee, nominal_weight};
use kd_core::field::P;
use kd_core::ids;
use kd_core::keys::SpendingKey;
use kd_core::statement::{ChainStatement, TxStatement};
use kd_core::tree::{DEPTH, Frontier, auth_path, empty_roots, root_from_path};
use kd_core::types::{
    BlockBody, Coinbase, CoinbaseOutput, Digest, EpochProof, Header, KEM_CT_BYTES, Output, Proof,
    ProofDigest, Shape, Tx, WideDigest, Witness, decode_witnesses, encode_witnesses,
};
use kd_core::wire::Reader;
use kd_crypto::kdf::{self, Sha3Label, sha3_labeled};
use kd_crypto::merkle::leaf;
use kd_crypto::seed::Seed;
use ruint::aliases::U256;
use serde_json::{Value, json};

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/m9.json");

// ------------------------------------------------------------------ deterministic inputs

fn h(b: &[u8]) -> String {
    hex::encode(b)
}

fn rand_bytes(label: &str, tag: u32, n: usize) -> Vec<u8> {
    kdf::kdf("test-vector", &[label.as_bytes(), &tag.to_le_bytes()], n).unwrap()
}

/// `n` bytes of canonical field elements (`n` a multiple of 4).
fn canon(label: &str, tag: u32, n: usize) -> Vec<u8> {
    kdf::kdf_field(
        "test-vector",
        &[label.as_bytes(), &tag.to_le_bytes()],
        n / 4,
        P,
    )
    .unwrap()
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect()
}

fn digest(label: &str, tag: u32) -> Digest {
    canon(label, tag, 36).try_into().unwrap()
}

fn wide(label: &str, tag: u32) -> WideDigest {
    canon(label, tag, 52).try_into().unwrap()
}

fn pdigest(label: &str, tag: u32) -> ProofDigest {
    canon(label, tag, 52).try_into().unwrap()
}

/// A positional payee list for a tree of `n_leaves` leaves (05 §5.10, D83): `P(n_leaves)`
/// destinations, `distinct` of them cycling (repeats allowed).
fn payees(label: &str, tag: u32, n_leaves: u64, distinct: u32) -> Vec<WideDigest> {
    (0..payee_count(n_leaves) as u32)
        .map(|i| wide(label, tag * 1000 + i % distinct))
        .collect()
}

fn arr32(label: &str, tag: u32) -> [u8; 32] {
    rand_bytes(label, tag, 32).try_into().unwrap()
}

/// A 48-byte id or SHA3 root (D340).
fn id48(label: &str, tag: u32) -> [u8; 48] {
    rand_bytes(label, tag, 48).try_into().unwrap()
}

fn account(tag: u32) -> SpendingKey {
    let entropy: [u8; 32] = rand_bytes("m9-seed", tag, 32).try_into().unwrap();
    let seed = Seed::new(entropy, 0, 0).unwrap();
    SpendingKey::from_master(seed.master("").unwrap().as_bytes(), 0).unwrap()
}

fn shape_name(s: Shape) -> &'static str {
    match s {
        Shape::TwoToTwo => "2to2",
        Shape::EightToTwo => "8to2",
    }
}

fn shape_index(s: Shape) -> usize {
    match s {
        Shape::TwoToTwo => 0,
        Shape::EightToTwo => 1,
    }
}

fn output(tag: u32, fc: bool) -> Output {
    Output {
        cm: wide("out-cm", tag),
        tag: rand_bytes("out-tag", tag, 8).try_into().unwrap(),
        enc_v: rand_bytes("out-encv", tag, 8).try_into().unwrap(),
        kem_ct: fc.then(|| Box::new(rand_bytes("out-ct", tag, KEM_CT_BYTES).try_into().unwrap())),
    }
}

fn make_tx(tag: u32, shape: Shape, fc: [bool; 2], tier: u8, anchor: u8) -> Tx {
    Tx {
        shape,
        fee_tier: tier,
        anchor,
        nullifiers: (0..shape.inputs())
            .map(|i| digest("tx-nf", tag * 16 + i as u32))
            .collect(),
        outputs: [output(tag * 2, fc[0]), output(tag * 2 + 1, fc[1])],
    }
}

fn proof(system_id: u8, len: usize, tag: u32) -> Proof {
    Proof {
        system_id,
        bytes: rand_bytes("proof", tag, len),
    }
}

/// Sets the 4-byte field element at `off` to a non-canonical value.
fn break_elem(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

// ------------------------------------------------------------------ decoders

fn coinbase_decode(b: &[u8]) -> Option<Coinbase> {
    let mut r = Reader::new(b);
    let c = Coinbase::read(&mut r).ok()?;
    r.finish().ok()?;
    Some(c)
}

fn epoch_proof_decode(b: &[u8]) -> Option<EpochProof> {
    let mut r = Reader::new(b);
    let e = EpochProof::read(&mut r).ok()?;
    r.finish().ok()?;
    Some(e)
}

fn witness_v1_format(w: &Witness) -> bool {
    w.proofs.len() == 1 && w.proofs[0].system_id == TX_SYSTEM_ID
}

// ------------------------------------------------------------------ JSON views

fn tx_json(name: &str, tx: &Tx) -> Value {
    let b = tx.encode();
    assert_eq!(Tx::decode(&b).as_ref(), Ok(tx));
    json!({
        "name": name,
        "hex": h(&b),
        "len": b.len(),
        "txid": h(&ids::txid(tx)),
        "version": 1,
        "kind": tx.kind(),
        "shape": shape_name(tx.shape),
        "first_contact": [tx.outputs[0].kem_ct.is_some(), tx.outputs[1].kem_ct.is_some()],
        "fee_tier": tx.fee_tier,
        "anchor": tx.anchor,
        "nullifiers": tx.nullifiers.iter().map(|n| h(n)).collect::<Vec<_>>(),
        "outputs": tx.outputs.iter().map(|o| json!({
            "cm": h(&o.cm),
            "tag": h(&o.tag),
            "enc_v": h(&o.enc_v),
            "kem_ct": o.kem_ct.as_ref().map(|c| h(&c[..])),
        })).collect::<Vec<_>>(),
    })
}

fn witness_json(name: &str, w: &Witness) -> Value {
    let b = w.encode();
    assert_eq!(Witness::decode(&b).as_ref(), Ok(w));
    json!({
        "name": name,
        "hex": h(&b),
        "proofs": w.proofs.iter().map(|p| json!({"system_id": p.system_id, "bytes": h(&p.bytes)})).collect::<Vec<_>>(),
        "v1_format": witness_v1_format(w),
    })
}

fn coinbase_json(name: &str, c: &Coinbase) -> Value {
    let b = c.encode();
    assert_eq!(coinbase_decode(&b).as_ref(), Some(c));
    let hash = sha3_labeled(Sha3Label::Coinbase, &b);
    json!({
        "name": name,
        "hex": h(&b),
        "version": 1,
        "height": c.height,
        "outputs": c.outputs.iter().map(|o| json!({"pd": h(&o.pd), "v": o.value})).collect::<Vec<_>>(),
        "claims": c.claims,
        "extra_nonce": h(&c.extra_nonce),
        "payee_section_size": c.payee_section_len(),
        "hash": h(&hash),
        "leaf": h(&leaf(&hash)),
    })
}

fn header_json(name: &str, hd: &Header) -> Value {
    let b = hd.encode();
    assert_eq!(Header::decode(&b).as_ref(), Ok(hd));
    json!({
        "name": name,
        "hex": h(&b),
        "version": 1,
        "height": hd.height,
        "timestamp": hd.timestamp,
        "prev_id": h(&hd.prev_id),
        "tx_root": h(&hd.tx_root),
        "witness_root": h(&hd.witness_root),
        "state_root": h(&hd.state_root),
        "epoch_root": h(&hd.epoch_root),
        "weight": hd.weight,
        "fees": hd.fees.to_string(),
        "generated": hd.generated.to_string(),
        "epochs_proven": hd.epochs_proven,
        "nonce": hd.nonce,
        "size": b.len(),
        "block_id": h(&ids::block_id(hd)),
    })
}

fn epoch_proof_json(name: &str, e: &EpochProof) -> Value {
    let b = e.encode();
    assert_eq!(epoch_proof_decode(&b).as_ref(), Some(e));
    json!({
        "name": name,
        "hex": h(&b),
        "epoch": e.epoch,
        "n_leaves": e.n_leaves,
        "payees": e.payees.iter().map(|pd| h(pd)).collect::<Vec<_>>(),
        "system_id": e.proof.system_id,
        "proof": h(&e.proof.bytes),
        "id": h(&ids::epoch_proof_id(e)),
    })
}

fn invalid(name: &str, b: &[u8], layer: &str) -> Value {
    json!({"name": name, "hex": h(b), "layer": layer})
}

// ------------------------------------------------------------------ sections

fn params_json(p: &Params) -> Value {
    json!({
        "perm_mult": p.perm_mult,
        "witness_discount": p.witness_discount,
        "witness_max": p.witness_max,
        "z": p.full_reward_zone,
        "fee_num": p.fee_num,
        "fee_den": p.fee_den,
        "fee_tiers": p.fee_tiers,
        "short_term_cap": p.short_term_cap,
        "anchor_window": p.anchor_window,
        "coinbase_maturity": COINBASE_MATURITY,
        "min_coinbase_output": p.min_coinbase_output,
        "max_coinbase_outputs": MAX_COINBASE_OUTPUTS,
        "max_epoch_proofs_per_block": p.max_epoch_proofs_per_block,
        "max_epoch_payees": kd_core::types::MAX_EPOCH_PAYEES,
        "max_epoch_proof_bytes": kd_core::types::MAX_EPOCH_PROOF_BYTES,
        "epoch_proof_weight": p.epoch_proof_weight,
        "max_epoch_leaves": p.max_epoch_leaves,
        "epoch_len": p.epoch_len,
        "epoch_min_depth": p.epoch_min_depth,
        "slow_start": p.slow_start,
        "note_tree_depth": DEPTH,
        "mtp_window": MTP_WINDOW,
    })
}

/// Every combination of shape × first-contact flags.
fn all_kinds() -> Vec<Tx> {
    let mut out = Vec::new();
    let mut t = 0u32;
    for shape in [Shape::TwoToTwo, Shape::EightToTwo] {
        for fc0 in [false, true] {
            for fc1 in [false, true] {
                let anchor = [0u8, 1, 127, 128, 255][t as usize % 5];
                out.push(make_tx(t, shape, [fc0, fc1], (t % 4) as u8, anchor));
                t += 1;
            }
        }
    }
    out
}

fn gen_tx() -> Value {
    Value::Array(
        all_kinds()
            .iter()
            .map(|tx| {
                let name = format!(
                    "{} fc={}{} tier={}",
                    shape_name(tx.shape),
                    u8::from(tx.outputs[0].kem_ct.is_some()),
                    u8::from(tx.outputs[1].kem_ct.is_some()),
                    tx.fee_tier
                );
                tx_json(&name, tx)
            })
            .collect(),
    )
}

fn gen_tx_invalid() -> Value {
    let plain = make_tx(100, Shape::TwoToTwo, [false, false], 0, 5).encode();
    let fc = make_tx(101, Shape::TwoToTwo, [true, false], 1, 5).encode();
    let eight = make_tx(102, Shape::EightToTwo, [false, false], 2, 5).encode();
    let big = make_tx(103, Shape::EightToTwo, [true, true], 3, 5).encode();
    let mut v: Vec<(String, Vec<u8>, &str)> = vec![("empty".into(), vec![], "decode")];
    for ver in [0u8, 2, 255] {
        let mut b = plain.clone();
        b[0] = ver;
        v.push((format!("version {ver}"), b, "decode"));
    }
    // Bit 3 was the registry-record flag (removed by D132); it is reserved like bits 6–7.
    for bit in [3u8, 6, 7] {
        let mut b = plain.clone();
        b[1] |= 1 << bit;
        v.push((format!("reserved kind bit {bit}"), b, "decode"));
    }
    for (name, base) in [
        ("2to2 plain", &plain),
        ("2to2 first contact", &fc),
        ("8to2 plain", &eight),
        ("8to2 fc+fc", &big),
    ] {
        v.push((
            format!("{name}: truncated by one byte"),
            base[..base.len() - 1].to_vec(),
            "decode",
        ));
        let mut b = base.clone();
        b.push(0);
        v.push((format!("{name}: one trailing byte"), b, "decode"));
    }
    v.push((
        "only version, kind, anchor".into(),
        plain[..3].to_vec(),
        "decode",
    ));
    let mut b = plain.clone();
    b[1] |= 1; // claims 8→2 with only two nullifiers
    v.push(("shape bit set on a 2to2 body".into(), b, "decode"));
    let mut b = plain.clone();
    b[1] |= 0b10; // claims a ciphertext on output 0
    v.push(("first-contact bit without ciphertext".into(), b, "decode"));
    let mut b = plain.clone();
    b[1] |= 0b1000;
    b.extend_from_slice(&[0x11; 1248]);
    v.push((
        "reserved kind bit 3 with 1248 bytes appended (former registry record)".into(),
        b,
        "decode",
    ));
    let mut b = fc.clone();
    b[1] &= !0b10; // ciphertext present but not announced: the bytes no longer parse exactly
    v.push(("ciphertext not announced in kind".into(), b, "decode"));
    let mut b = plain.clone();
    break_elem(&mut b, 3, P);
    v.push(("nullifier 0, element 0 = p".into(), b, "decode"));
    let mut b = plain.clone();
    break_elem(&mut b, 3 + 36 + 32, u32::MAX);
    v.push(("nullifier 1, element 8 = 2^32-1".into(), b, "decode"));
    let mut b = eight.clone();
    break_elem(&mut b, 3 + 7 * 36 + 32, P + 1);
    v.push(("8to2 nullifier 7, element 8 = p+1".into(), b, "decode"));
    let mut b = plain.clone();
    break_elem(&mut b, 3 + 72 + 48, P);
    v.push(("output 0 cm, element 12 = p".into(), b, "decode"));
    let mut b = fc.clone();
    break_elem(&mut b, 3 + 72 + 68 + 1120, 0x8000_0000);
    v.push((
        "output 1 cm (after a ciphertext), element 0 = 2^31".into(),
        b,
        "decode",
    ));

    Value::Array(
        v.into_iter()
            .map(|(name, b, layer)| {
                assert!(Tx::decode(&b).is_err(), "{name}");
                invalid(&name, &b, layer)
            })
            .collect(),
    )
}

fn witnesses() -> Vec<(String, Witness)> {
    let mut v = Vec::new();
    for (k, len) in [0usize, 1, 127, 128, 300, 16_384].into_iter().enumerate() {
        v.push((
            format!("one v1 proof of {len} bytes"),
            Witness {
                proofs: vec![proof(1, len, k as u32)],
            },
        ));
    }
    v.push((
        "one proof with system_id 2".into(),
        Witness {
            proofs: vec![proof(2, 40, 10)],
        },
    ));
    v.push((
        "one proof with system_id 0".into(),
        Witness {
            proofs: vec![proof(0, 3, 11)],
        },
    ));
    v.push((
        "two proofs".into(),
        Witness {
            proofs: vec![proof(1, 20, 12), proof(2, 21, 13)],
        },
    ));
    v.push((
        "four proofs (decoding bound)".into(),
        Witness {
            proofs: (0..4).map(|i| proof(1, 5 + i, 14 + i as u32)).collect(),
        },
    ));
    v
}

fn gen_witness() -> Value {
    Value::Array(
        witnesses()
            .iter()
            .map(|(n, w)| witness_json(n, w))
            .collect(),
    )
}

fn gen_witness_invalid() -> Value {
    let one = Witness {
        proofs: vec![proof(1, 10, 20)],
    }
    .encode();
    let mut v: Vec<(String, Vec<u8>, &str)> = vec![
        ("empty".into(), vec![], "decode"),
        ("n_proofs = 0".into(), vec![0], "v1"),
        (
            "truncated proof bytes".into(),
            one[..one.len() - 1].to_vec(),
            "decode",
        ),
        (
            "trailing byte".into(),
            [one.clone(), vec![0]].concat(),
            "decode",
        ),
        ("n_proofs = 1, missing proof".into(), vec![1], "decode"),
        ("n_proofs = 1, system id only".into(), vec![1, 1], "decode"),
        (
            "overlong varint length 0x80 0x00".into(),
            vec![1, 1, 0x80, 0x00],
            "decode",
        ),
        (
            "overlong varint length 0x81 0x00 + 1 byte".into(),
            vec![1, 1, 0x81, 0x00, 7],
            "decode",
        ),
        (
            "length varint over u64".into(),
            [vec![1, 1], vec![0xff; 9], vec![0x02]].concat(),
            "decode",
        ),
        (
            "length varint of 11 bytes".into(),
            [vec![1, 1], vec![0x80; 10], vec![0x00]].concat(),
            "decode",
        ),
    ];
    // Proof length 1 MiB + 1 (decoding bound 1 MiB since D385, 06 §6.7), with no data following.
    let mut b = vec![1, 1];
    kd_crypto::encoding::write_varint(&mut b, 1024 * 1024 + 1);
    v.push(("proof length 1 MiB + 1".into(), b, "decode"));
    // Five proofs (decoding bound 4).
    let mut b = vec![5];
    for i in 0..5 {
        b.extend_from_slice(&[1, 1, i]);
    }
    v.push(("five proofs".into(), b, "decode"));
    let mut b = vec![255];
    b.extend_from_slice(&[1, 0]);
    v.push(("n_proofs = 255".into(), b, "decode"));
    v.push((
        "system_id 2".into(),
        Witness {
            proofs: vec![proof(2, 8, 21)],
        }
        .encode(),
        "v1",
    ));
    v.push((
        "two v1 proofs".into(),
        Witness {
            proofs: vec![proof(1, 8, 22), proof(1, 8, 23)],
        }
        .encode(),
        "v1",
    ));
    Value::Array(
        v.into_iter()
            .map(|(name, b, layer)| {
                match layer {
                    "decode" => assert!(Witness::decode(&b).is_err(), "{name}"),
                    _ => assert!(
                        Witness::decode(&b).map_or(true, |w| !witness_v1_format(&w)),
                        "{name}"
                    ),
                }
                invalid(&name, &b, layer)
            })
            .collect(),
    )
}

fn gen_wtxid() -> Value {
    let txs = all_kinds();
    let ws = witnesses();
    let mut out = Vec::new();
    for (ti, wi) in [
        (0usize, 0usize),
        (0, 1),
        (1, 4),
        (5, 2),
        (6, 6),
        (7, 9),
        (7, 3),
    ] {
        out.push(json!({"tx": ti, "witness": wi, "wtxid": h(&ids::wtxid(&txs[ti], &ws[wi].1))}));
    }
    Value::Array(out)
}

fn coinbases() -> Vec<(String, Coinbase)> {
    let pd = |t| wide("cb-pd", t);
    vec![
        (
            "genesis-like: height 0, no outputs, 32-byte extra nonce".into(),
            Coinbase {
                height: 0,
                outputs: vec![],
                claims: vec![],
                extra_nonce: arr32("btc", 0).to_vec(),
            },
        ),
        (
            "height 1, one output, empty extra nonce".into(),
            Coinbase {
                height: 1,
                outputs: vec![CoinbaseOutput {
                    pd: pd(1),
                    value: 35_184_372_088_831,
                }],
                claims: vec![],
                extra_nonce: vec![],
            },
        ),
        (
            "height 127, values at varint boundaries".into(),
            Coinbase {
                height: 127,
                outputs: [0u64, 127, 128, 16_383, 16_384, u64::MAX]
                    .iter()
                    .enumerate()
                    .map(|(k, &value)| CoinbaseOutput {
                        pd: pd(10 + k as u32),
                        value,
                    })
                    .collect(),
                claims: vec![],
                extra_nonce: vec![0xab],
            },
        ),
        (
            "height 128, 64-byte extra nonce".into(),
            Coinbase {
                height: 128,
                outputs: vec![CoinbaseOutput {
                    pd: pd(20),
                    value: 1_000_000,
                }],
                claims: vec![],
                extra_nonce: rand_bytes("extra", 0, 64),
            },
        ),
        (
            "height u64::MAX".into(),
            Coinbase {
                height: u64::MAX,
                outputs: vec![CoinbaseOutput {
                    pd: [0; 52],
                    value: 1,
                }],
                claims: vec![],
                extra_nonce: vec![0; 5],
            },
        ),
        (
            "1024 outputs (MAX_COINBASE_OUTPUTS)".into(),
            Coinbase {
                height: 99_999,
                outputs: (0..1024u32)
                    .map(|k| CoinbaseOutput {
                        pd: pd(1000 + k),
                        value: 1_000_000 + u64::from(k),
                    })
                    .collect(),
                claims: vec![],
                extra_nonce: vec![1, 2, 3],
            },
        ),
        (
            "two claims (n = 1, n = 2: 2 + 3 payee outputs, one with value 0), then a miner output"
                .into(),
            Coinbase {
                height: 500,
                outputs: [0u64, 300, 1 << 40, 5, 6, 2_000_000]
                    .iter()
                    .enumerate()
                    .map(|(k, &value)| CoinbaseOutput {
                        pd: pd(30 + (k as u32) % 3),
                        value,
                    })
                    .collect(),
                claims: vec![1, 2],
                extra_nonce: vec![7; 4],
            },
        ),
        (
            "four claims of n = 2^23 (claims section only, no outputs)".into(),
            Coinbase {
                height: 1 << 20,
                outputs: vec![],
                claims: vec![MAX_LEAF_COUNT; 4],
                extra_nonce: vec![],
            },
        ),
    ]
}

fn gen_coinbase() -> Value {
    Value::Array(
        coinbases()
            .iter()
            .map(|(n, c)| coinbase_json(n, c))
            .collect(),
    )
}

fn gen_coinbase_invalid() -> Value {
    let base = Coinbase {
        height: 300,
        outputs: vec![
            CoinbaseOutput {
                pd: wide("cbi", 0),
                value: 5_000_000,
            },
            CoinbaseOutput {
                pd: wide("cbi", 1),
                value: 7,
            },
        ],
        claims: vec![],
        extra_nonce: vec![9, 9],
    };
    let b0 = base.encode(); // 01 | ac 02 | 02 | pd0 | v0 | pd1 | v1 | 00 | 02 09 09
    let mut v: Vec<(String, Vec<u8>)> = vec![("empty".into(), vec![])];
    for ver in [0u8, 2] {
        let mut b = b0.clone();
        b[0] = ver;
        v.push((format!("version {ver}"), b));
    }
    v.push(("truncated".into(), b0[..b0.len() - 1].to_vec()));
    v.push(("trailing byte".into(), [b0.clone(), vec![0]].concat()));
    v.push((
        "height overlong varint 0x80 0x00".into(),
        vec![1, 0x80, 0x00, 0, 0],
    ));
    v.push((
        "height varint over u64".into(),
        [vec![1], vec![0xff; 9], vec![2, 0, 0]].concat(),
    ));
    let mut b = vec![1, 5];
    kd_crypto::encoding::write_varint(&mut b, 1025);
    v.push(("1025 outputs (count only)".into(), b));
    let mut b = vec![1, 5, 1];
    b.extend_from_slice(&wide("cbi", 2));
    b.extend_from_slice(&[0x80, 0x00, 0]);
    v.push(("output value overlong varint".into(), b));
    let mut b = b0.clone();
    break_elem(&mut b, 4 + 40, P);
    v.push(("output 0 pd element 10 = p".into(), b));
    let mut b = vec![1, 5, 0, 0, 65];
    b.extend_from_slice(&[0; 65]);
    v.push(("extra nonce of 65 bytes".into(), b));
    let mut b = vec![1, 5, 0, 0, 255];
    b.extend_from_slice(&[0; 255]);
    v.push(("extra nonce of 255 bytes".into(), b));
    v.push((
        "extra nonce length beyond input".into(),
        vec![1, 5, 0, 0, 3, 1, 2],
    ));
    v.push(("n_claims byte missing".into(), vec![1, 5, 0]));
    // Claims section (03 §3.6, D82: malformed claims are decoding failures).
    let claims = |c: &[u8]| [vec![1u8, 5, 0], c.to_vec(), vec![0]].concat();
    v.push((
        "n_claims = 5 > MAX_EPOCH_PROOFS_PER_BLOCK".into(),
        claims(&[5, 1, 1, 1, 1, 1]),
    ));
    v.push(("claim with leaf count 0".into(), claims(&[1, 0])));
    v.push((
        "claim with leaf count 2^23 + 1".into(),
        claims(&[1, 0x81, 0x80, 0x80, 0x04]),
    ));
    v.push((
        "claim with leaf count 2^64 (varint over u64)".into(),
        claims(&[
            1, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02,
        ]),
    ));
    v.push((
        "claim leaf count overlong varint".into(),
        claims(&[1, 0x81, 0x00]),
    ));
    v.push(("claim list truncated".into(), vec![1, 5, 0, 2, 3]));
    v.push(("n_out = 2 with one output".into(), {
        let mut b = vec![1, 5, 2];
        b.extend_from_slice(&digest("cbi", 3));
        b.extend_from_slice(&[1, 0]);
        b
    }));
    Value::Array(
        v.into_iter()
            .map(|(name, b)| {
                assert!(coinbase_decode(&b).is_none(), "{name}");
                invalid(&name, &b, "decode")
            })
            .collect(),
    )
}

fn sample_header(tag: u32, height: u64, timestamp: u64, nonce: u64) -> Header {
    Header {
        height,
        timestamp,
        prev_id: id48("hd-prev", tag),
        tx_root: id48("hd-tx", tag),
        witness_root: id48("hd-w", tag),
        state_root: pdigest("hd-state", tag),
        epoch_root: id48("hd-ep", tag),
        weight: 3_712 + u64::from(tag),
        fees: u128::from(tag) * 1_000_003,
        generated: u128::from(tag) << 50,
        epochs_proven: u64::from(tag / 2),
        nonce,
    }
}

fn gen_header() -> Value {
    let mut hz = sample_header(0, 0, 0, 0);
    hz.prev_id = [0; 48];
    Value::Array(vec![
        header_json("height 0, timestamp 0, zero prev_id", &hz),
        header_json(
            "typical",
            &sample_header(1, 12_345, 1_800_000_000, 0x0123_4567_89ab_cdef),
        ),
        header_json("height 127, timestamp 128", &sample_header(2, 127, 128, 1)),
        header_json(
            "u64::MAX height, timestamp and nonce",
            &sample_header(3, u64::MAX, u64::MAX, u64::MAX),
        ),
        header_json("largest header (331 bytes)", &{
            let mut x = sample_header(4, u64::MAX, u64::MAX, u64::MAX);
            x.weight = u64::MAX;
            x.fees = u128::MAX;
            x.generated = u128::MAX;
            x.epochs_proven = u64::MAX;
            x
        }),
        header_json("u128 fields at varint boundaries", &{
            let mut x = sample_header(5, 1, 2, 3);
            x.weight = 1 << 21;
            x.fees = (1 << 126) - 1;
            x.generated = 1 << 126;
            x.epochs_proven = 127;
            x
        }),
    ])
}

fn gen_header_invalid() -> Value {
    let b0 = sample_header(5, 300, 1_800_000_000, 77).encode();
    let mut v: Vec<(String, Vec<u8>)> = vec![("empty".into(), vec![])];
    for ver in [0u8, 2] {
        let mut b = b0.clone();
        b[0] = ver;
        v.push((format!("version {ver}"), b));
    }
    v.push((
        "truncated (no last nonce byte)".into(),
        b0[..b0.len() - 1].to_vec(),
    ));
    v.push(("trailing byte".into(), [b0.clone(), vec![0]].concat()));
    let mut b = vec![1, 0x80, 0x00];
    b.extend_from_slice(&b0[3..]);
    v.push(("height overlong varint".into(), b));
    // height 300 = ac 02 (2 bytes); timestamp follows at offset 3.
    let mut b = b0[..3].to_vec();
    b.extend_from_slice(&[0xff, 0x80, 0x00]);
    b.extend_from_slice(&b0[3 + 5..]);
    v.push(("timestamp overlong varint".into(), b));
    let ts_len = kd_crypto::encoding::encode_varint(1_800_000_000).len();
    let sr = 3 + ts_len + 144;
    let mut b = b0.clone();
    break_elem(&mut b, sr, P);
    v.push(("state_root element 0 = p".into(), b));
    let mut b = b0.clone();
    break_elem(&mut b, sr + 48, u32::MAX);
    v.push(("state_root element 12 = 2^32-1".into(), b));
    // The varint fields after epoch_root: weight, fees, generated, epochs_proven, then nonce.
    let fixed = sr + 52 + 48;
    let tail = |fields: &[&[u8]]| -> Vec<u8> {
        let mut b = b0[..fixed].to_vec();
        for f in fields {
            b.extend_from_slice(f);
        }
        b.extend_from_slice(&77u64.to_le_bytes());
        b
    };
    let u128_over = [vec![0xffu8; 18], vec![0x04]].concat(); // bit 128 set
    let u128_long = [vec![0x80u8; 19], vec![0x00]].concat(); // 20 bytes
    let u64_over = [vec![0xffu8; 9], vec![0x02]].concat();
    v.push((
        "weight varint over u64".into(),
        tail(&[&u64_over, &[0], &[0], &[0]]),
    ));
    v.push((
        "weight overlong varint".into(),
        tail(&[&[0x85, 0x00], &[0], &[0], &[0]]),
    ));
    v.push((
        "fees overlong varint".into(),
        tail(&[&[5], &[0x80, 0x00], &[0], &[0]]),
    ));
    v.push((
        "fees varint over u128".into(),
        tail(&[&[5], &u128_over, &[0], &[0]]),
    ));
    v.push((
        "generated varint of 20 bytes".into(),
        tail(&[&[5], &[0], &u128_long, &[0]]),
    ));
    v.push((
        "generated varint over u128".into(),
        tail(&[&[5], &[0], &u128_over, &[0]]),
    ));
    v.push((
        "epochs_proven varint over u64".into(),
        tail(&[&[5], &[0], &[0], &u64_over]),
    ));
    v.push((
        "truncated inside the u128 fields".into(),
        b0[..fixed + 2].to_vec(),
    ));
    Value::Array(
        v.into_iter()
            .map(|(name, b)| {
                assert!(Header::decode(&b).is_err(), "{name}");
                invalid(&name, &b, "decode")
            })
            .collect(),
    )
}

fn epoch_proofs() -> Vec<(String, EpochProof)> {
    let ep = |epoch: u64, n_leaves: u64, distinct: u32, tag: u32, proof: Proof| EpochProof {
        epoch,
        n_leaves,
        payees: payees("ep-pd", tag, n_leaves, distinct),
        proof,
    };
    vec![
        (
            "epoch 0, n = 1 (2 positions), empty proof".into(),
            ep(0, 1, 2, 0, proof(2, 0, 30)),
        ),
        (
            "epoch 1, n = 2 (3 positions), 5-byte proof".into(),
            ep(1, 2, 3, 1, proof(2, 5, 31)),
        ),
        (
            "epoch 2^40, n = 65 (task level 2, 70 positions, 5 distinct pd), 200-byte proof, system id 7"
                .into(),
            ep(1 << 40, 65, 5, 2, proof(7, 200, 32)),
        ),
        (
            "n = 2^23 (127 positions, one pd)".into(),
            ep(77, MAX_LEAF_COUNT, 1, 3, proof(2, 1, 33)),
        ),
    ]
}

fn gen_epoch_proof() -> Value {
    Value::Array(
        epoch_proofs()
            .iter()
            .map(|(n, e)| epoch_proof_json(n, e))
            .collect(),
    )
}

fn gen_epoch_proof_invalid() -> Value {
    let e1 = &epoch_proofs()[1].1;
    let b0 = e1.encode(); // 01 | 02 | 3 × pd | 02 | 05 | 5 bytes
    let mut v: Vec<(String, Vec<u8>)> = vec![("empty".into(), vec![])];
    v.push(("truncated".into(), b0[..b0.len() - 1].to_vec()));
    v.push(("trailing byte".into(), [b0.clone(), vec![0]].concat()));
    let mut b = vec![0x81, 0x00];
    b.extend_from_slice(&b0[1..]);
    v.push(("epoch overlong varint".into(), b));
    let mut b = b0.clone();
    break_elem(&mut b, 2 + 8, P);
    v.push(("payee 0 pd element 2 = p".into(), b));
    let mut b = b0.clone();
    break_elem(&mut b, 2 + 2 * 52 + 48, P);
    v.push(("payee 2 (root position) pd element 12 = p".into(), b));
    v.push(("leaf count 0".into(), vec![1, 0, 2, 0]));
    v.push((
        "leaf count 2^23 + 1 (count only)".into(),
        vec![1, 0x81, 0x80, 0x80, 0x04],
    ));
    let mut b = vec![1, 0x82, 0x00];
    b.extend_from_slice(&b0[2..]);
    v.push(("leaf count overlong varint".into(), b));
    let mut b = b0[..2 + 2 * 52].to_vec();
    b.extend_from_slice(&[2, 0]);
    v.push(("2 payees for n = 2 (P(2) = 3)".into(), b));
    // The former chain position (D145): one entry more than P(2) is not a valid list either.
    let mut b = b0[..2 + 3 * 52].to_vec();
    b.extend_from_slice(&b0[2 + 2 * 52..2 + 3 * 52]);
    b.extend_from_slice(&b0[2 + 3 * 52..]);
    v.push((
        "4 payees for n = 2 (the removed chain position, D145)".into(),
        b,
    ));
    let head = b0.len() - 1 - 1 - 5; // up to the proof's system id
    let mut b = b0[..head].to_vec();
    b.push(2);
    kd_crypto::encoding::write_varint(&mut b, 2_000_001);
    v.push(("proof length MAX_EPOCH_PROOF_BYTES + 1".into(), b));
    let mut b = b0[..head].to_vec();
    b.extend_from_slice(&[2, 0x80, 0x00]);
    v.push(("proof length overlong varint".into(), b));
    Value::Array(
        v.into_iter()
            .map(|(name, b)| {
                assert!(epoch_proof_decode(&b).is_none(), "{name}");
                invalid(&name, &b, "decode")
            })
            .collect(),
    )
}

struct BlockCase {
    name: &'static str,
    body: BlockBody,
    witnesses: Vec<Witness>,
}

fn block_cases() -> Vec<BlockCase> {
    let cb = |h: u64, n: usize, eps: &[EpochProof]| Coinbase {
        height: h,
        outputs: (0..n)
            .map(|k| CoinbaseOutput {
                pd: wide("blk-pd", (h * 10) as u32 + k as u32),
                value: 2_000_000 + k as u64,
            })
            .collect(),
        claims: eps.iter().map(|e| e.n_leaves).collect(),
        extra_nonce: rand_bytes("blk-extra", h as u32, 8),
    };
    let txs = |tag: u32, n: u32| -> Vec<Tx> {
        (0..n)
            .map(|i| {
                let t = tag * 100 + i;
                let shape = if i % 3 == 2 {
                    Shape::EightToTwo
                } else {
                    Shape::TwoToTwo
                };
                make_tx(t, shape, [i % 4 == 1, false], (i % 4) as u8, i as u8)
            })
            .collect()
    };
    let wit = |n: usize, tag: u32| -> Vec<Witness> {
        (0..n)
            .map(|i| Witness {
                proofs: vec![proof(1, 50 + i, tag * 100 + i as u32)],
            })
            .collect()
    };
    let eps =
        |n: usize| -> Vec<EpochProof> { epoch_proofs().into_iter().take(n).map(|e| e.1).collect() };
    let mk = |name, h: u64, n_out, n_tx: u32, n_ep| {
        let t = txs(h as u32, n_tx);
        let e = eps(n_ep);
        BlockCase {
            name,
            witnesses: wit(t.len(), h as u32),
            body: BlockBody {
                coinbase: cb(h, n_out, &e),
                txs: t,
                epoch_proofs: e,
            },
        }
    };
    vec![
        mk("coinbase only, no outputs", 1, 0, 0, 0),
        mk("one transaction", 2, 1, 1, 0),
        mk("two transactions, one epoch proof", 3, 2, 2, 1),
        mk("three transactions (padded to four leaves)", 4, 1, 3, 0),
        mk("five transactions, three epoch proofs", 5, 3, 5, 3),
        mk("eight transactions (incl. first contact)", 6, 1, 8, 2),
    ]
}

fn gen_block() -> Value {
    Value::Array(
        block_cases()
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let body_b = c.body.encode();
                let wit_b = encode_witnesses(&c.witnesses);
                assert_eq!(BlockBody::decode(&body_b).as_ref(), Ok(&c.body));
                assert_eq!(decode_witnesses(&wit_b, c.witnesses.len()).as_ref(), Ok(&c.witnesses));
                let mut hd = sample_header(100 + i as u32, c.body.coinbase.height, 1_800_000_000 + i as u64, i as u64);
                hd.tx_root = ids::tx_root(&c.body);
                hd.witness_root = ids::witness_root(&c.body, &c.witnesses);
                hd.epoch_root = ids::epoch_root(&c.body);
                json!({
                    "name": c.name,
                    "header": h(&hd.encode()),
                    "body": h(&body_b),
                    "witnesses": h(&wit_b),
                    "n_tx": c.body.txs.len(),
                    "n_ep": c.body.epoch_proofs.len(),
                    "coinbase_hash": h(&sha3_labeled(Sha3Label::Coinbase, &c.body.coinbase.encode())),
                    "txids": c.body.txs.iter().map(|t| h(&ids::txid(t))).collect::<Vec<_>>(),
                    "wtxids": c.body.txs.iter().zip(&c.witnesses).map(|(t, w)| h(&ids::wtxid(t, w))).collect::<Vec<_>>(),
                    "epoch_proof_ids": c.body.epoch_proofs.iter().map(|e| h(&ids::epoch_proof_id(e))).collect::<Vec<_>>(),
                    "tx_root": h(&hd.tx_root),
                    "witness_root": h(&hd.witness_root),
                    "epoch_root": h(&hd.epoch_root),
                    "block_id": h(&ids::block_id(&hd)),
                })
            })
            .collect(),
    )
}

fn gen_body_invalid() -> Value {
    let cases = block_cases();
    let b2 = cases[2].body.encode();
    let mut v: Vec<(String, Vec<u8>, &str)> = vec![
        ("empty".into(), vec![], "decode"),
        ("truncated".into(), b2[..b2.len() - 1].to_vec(), "decode"),
        (
            "trailing byte".into(),
            [b2.clone(), vec![0]].concat(),
            "decode",
        ),
    ];
    let cb = cases[0].body.coinbase.encode();
    v.push(("coinbase only, n_tx missing".into(), cb.clone(), "decode"));
    v.push((
        "n_tx = 0, n_ep missing".into(),
        [cb.clone(), vec![0]].concat(),
        "decode",
    ));
    v.push((
        "n_tx overlong varint".into(),
        [cb.clone(), vec![0x80, 0x00, 0]].concat(),
        "decode",
    ));
    let mut b = cb.clone();
    kd_crypto::encoding::write_varint(&mut b, 1_000_001);
    v.push(("n_tx = 10^6 + 1 (count only)".into(), b, "decode"));
    let tx = make_tx(500, Shape::TwoToTwo, [false, false], 0, 0).encode();
    v.push((
        "n_tx = 2 with one transaction".into(),
        [cb.clone(), vec![2], tx.clone(), vec![0]].concat(),
        "decode",
    ));
    let mut bad_tx = tx.clone();
    bad_tx[1] |= 0x40;
    v.push((
        "transaction with a reserved kind bit".into(),
        [cb.clone(), vec![1], bad_tx, vec![0]].concat(),
        "decode",
    ));
    let ep = epoch_proofs()[0].1.encode();
    let mut b = [cb.clone(), vec![0, 17]].concat();
    for _ in 0..17 {
        b.extend_from_slice(&ep);
    }
    v.push(("17 epoch proofs (decoding bound 16)".into(), b, "decode"));
    let mut b = [cb.clone(), vec![0, 5]].concat();
    for _ in 0..5 {
        b.extend_from_slice(&ep);
    }
    v.push((
        "5 epoch proofs (MAX_EPOCH_PROOFS_PER_BLOCK = 4)".into(),
        b,
        "validity",
    ));
    v.push((
        "n_ep = 1 without the proof".into(),
        [cb.clone(), vec![0, 1]].concat(),
        "decode",
    ));
    let mut b = vec![1, 1];
    kd_crypto::encoding::write_varint(&mut b, 1025);
    v.push((
        "coinbase with 1025 outputs (count only)".into(),
        b,
        "decode",
    ));
    let p = Params::mainnet();
    Value::Array(
        v.into_iter()
            .map(|(name, b, layer)| {
                match layer {
                    "decode" => assert!(BlockBody::decode(&b).is_err(), "{name}"),
                    _ => assert!(
                        BlockBody::decode(&b).map_or(true, |bd| bd.epoch_proofs.len()
                            > p.max_epoch_proofs_per_block),
                        "{name}"
                    ),
                }
                invalid(&name, &b, layer)
            })
            .collect(),
    )
}

fn gen_witness_body_invalid() -> Value {
    let ws = block_cases()[4].witnesses.clone();
    let b = encode_witnesses(&ws);
    let one = encode_witnesses(&ws[..1]);
    let v: Vec<(&str, Vec<u8>, usize)> = vec![
        ("five witnesses, n_tx = 6", b.clone(), 6),
        ("five witnesses, n_tx = 4 (trailing witness)", b.clone(), 4),
        ("trailing byte", [b.clone(), vec![0]].concat(), 5),
        ("truncated last witness", b[..b.len() - 1].to_vec(), 5),
        ("n_tx = 0 with one witness", one.clone(), 0),
        (
            "n_tx = 1, witness with n_proofs = 5",
            vec![5, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0],
            1,
        ),
        ("n_tx = 1, empty body", vec![], 1),
    ];
    Value::Array(
        v.into_iter()
            .map(|(name, b, n)| {
                assert!(decode_witnesses(&b, n).is_err(), "{name}");
                json!({"name": name, "hex": h(&b), "n_tx": n, "layer": "decode"})
            })
            .collect(),
    )
}

fn gen_implied_fee() -> Value {
    let p = Params::mainnet();
    let mut out = Vec::new();
    for shape in [Shape::TwoToTwo, Shape::EightToTwo] {
        for fc in [[false, false], [true, false], [false, true], [true, true]] {
            let tx = make_tx(0, shape, fc, 0, 0);
            let bytes = tx.encode().len() as u64;
            let wmax = p.witness_max[shape_index(shape)];
            let nominal = nominal_weight(&p, bytes, wmax);
            for tier in 0..4usize {
                for f_min in [1u128, 35_185, 1_000_000_007] {
                    let fee = implied_fee(&p, tier, f_min, nominal).unwrap();
                    out.push(json!({
                        "shape": shape_name(shape), "first_contact": fc,
                        "tier": tier, "f_min": f_min.to_string(), "tx_bytes": bytes,
                        "witness_max": wmax, "nominal_weight": nominal, "fee": fee.to_string(),
                    }));
                }
            }
        }
    }
    Value::Array(out)
}

fn state_with(params: Params) -> ChainState {
    let (hd, body) = genesis_block(&params, &PoseidonCrypto, [0; 32]);
    ChainState::from_genesis(params, &PoseidonCrypto, &hd, &body).unwrap()
}

fn gen_anchor() -> Value {
    let mut out = Vec::new();
    for window in [1u64, 100, 255] {
        let s = state_with(Params {
            anchor_window: window,
            ..Params::mainnet()
        });
        for height in [
            0u64,
            1,
            2,
            99,
            100,
            101,
            155,
            156,
            255,
            256,
            257,
            300,
            1000,
            1 << 40,
            u64::MAX,
        ] {
            let mut anchors: Vec<u8> = vec![0, 1, 44, 45, 155, 156, 254, 255];
            anchors.push((height.wrapping_sub(1) % 256) as u8);
            anchors.push((height.wrapping_sub(window) % 256) as u8);
            anchors.push((height.wrapping_sub(window + 1) % 256) as u8);
            anchors.sort_unstable();
            anchors.dedup();
            for a in anchors {
                out.push(json!({
                    "height": height, "anchor": a, "anchor_window": window,
                    "anchor_height": s.resolve_anchor(height, a),
                }));
            }
        }
    }
    Value::Array(out)
}

fn gen_genesis() -> Value {
    let mut out = Vec::new();
    for (t, hash) in [
        (0i64, [0u8; 32]),
        (1_800_000_000, {
            let mut x = [0u8; 32];
            x[0] = 2;
            x
        }),
        (1_712_345_678, arr32("btc-block", 1)),
    ] {
        let params = Params {
            genesis_time: t,
            ..Params::mainnet()
        };
        let (hd, body) = genesis_block(&params, &PoseidonCrypto, hash);
        out.push(json!({
            "genesis_time": t, "bitcoin_hash": h(&hash), "header": h(&hd.encode()),
            "body": h(&body.encode()), "block_id": h(&ids::block_id(&hd)), "state_root": h(&hd.state_root),
            "weight": hd.weight,
        }));
    }
    Value::Array(out)
}

fn gen_mtp() -> Value {
    let lists: Vec<Vec<u64>> = vec![
        vec![1_800_000_000],
        vec![100, 103],
        vec![100, 103, 101],
        vec![5, 5, 5, 5],
        (0..11).map(|i| 1000 + 120 * i).collect(),
        (0..12).map(|i| 1000 + 120 * i).collect(),
        (0..20).rev().collect(),
        vec![10, 50, 20, 40, 30, 1_000_000, 0, 60, 70, 80, 90, 100, 5],
        vec![(1 << 40) - 1; 3],
    ];
    let mut out = Vec::new();
    for l in lists {
        let mtp = median_time_past(&l).unwrap();
        let checks: Vec<Value> = [
            0,
            mtp.saturating_sub(1),
            mtp,
            mtp + 1,
            mtp + 120,
            (1 << 40) - 1,
            1 << 40,
            u64::MAX,
        ]
        .into_iter()
        .map(|t| json!({"timestamp": t, "valid": check_timestamp(t, &l).is_ok()}))
        .collect();
        out.push(json!({"timestamps": l, "mtp": mtp, "checks": checks}));
    }
    Value::Array(out)
}

fn hex_u256(x: U256) -> String {
    format!("{x:#066x}")
}

fn gen_pow_check() -> Value {
    let mut out = Vec::new();
    let mut hashes: Vec<[u8; 32]> = vec![[0; 32], [0xff; 32]];
    let mut one = [0u8; 32];
    one[0] = 1;
    hashes.push(one);
    let mut top = [0u8; 32];
    top[31] = 0x01;
    hashes.push(top);
    hashes.push(arr32("pow", 0));
    for hash in hashes {
        let v = U256::from_le_bytes(hash);
        let mut targets = vec![U256::ZERO, U256::from(1u8), U256::MAX, U256::MAX >> 20];
        if v > U256::ZERO {
            targets.push(v - U256::from(1u8));
        }
        targets.push(v);
        if v < U256::MAX {
            targets.push(v + U256::from(1u8));
        }
        targets.sort_unstable();
        targets.dedup();
        for t in targets {
            out.push(json!({"hash": h(&hash), "target": hex_u256(t), "valid": asert::meets_target(&hash, t)}));
        }
    }
    Value::Array(out)
}

fn gen_reward() -> Value {
    let mut out = Vec::new();
    for p in [Params::mainnet(), Params::devnet()] {
        for (height, generated) in [
            (0u64, 0u128),
            (1, 0),
            (5, 1 << 40),
            (10_079, 1 << 50),
            (10_080, 0),
            (2_000_000, 18_000_000_000_000_000_000),
            (3_000_000, u128::from(u64::MAX)),
        ] {
            for (fees, incl) in [
                (0u128, 0u128),
                (1_000_003, 0),
                (7, 123_456),
                (999_999_999_999, 5),
            ] {
                for (weight, m_s) in [
                    (0u64, 4_000_000u64),
                    (4_000_000, 4_000_000),
                    (4_000_001, 4_000_000),
                    (6_000_000, 4_000_000),
                    (8_000_000, 4_000_000),
                    (12_345_678, 10_000_000),
                ] {
                    let s = reward_split(&p, height, generated, fees, incl, weight, m_s);
                    out.push(json!({
                        "height": height, "slow_start": p.slow_start, "generated": generated.to_string(),
                        "fees": fees.to_string(), "incl": incl.to_string(), "weight": weight, "m_s": m_s,
                        "base_full": base_full(generated).to_string(), "base": base(&p, height, generated).to_string(),
                        "base_after_penalty": s.base_after_penalty.to_string(), "agg": s.agg.to_string(),
                        "miner": s.miner.to_string(),
                    }));
                }
            }
        }
    }
    Value::Array(out)
}

fn gen_supply() -> Value {
    let cases: [(u128, u128, u128, u128, u128); 7] = [
        (0, 35_184_372_088_831, 0, 0, 0),
        (1000, 500, 100, 25, 0),
        (1000, 0, 2000, 0, 0),
        (1000, 0, 1000, 0, 0),
        (5_000_000, 1_000_000, 40_000, 10_000, 3_000_000),
        (5_000_000, 1_000_000, 40_000, 10_000, 9_000_000),
        (u128::from(u64::MAX), 600_000_000_000, 4, 1, 0),
    ];
    Value::Array(
        cases
            .iter()
            .map(|&(g, cb, fees, agg, claimed)| {
                json!({
                    "generated": g.to_string(), "coinbase_total": cb.to_string(), "fees": fees.to_string(),
                    "agg": agg.to_string(), "claimed_agg": claimed.to_string(),
                    "next": next_generated(g, cb, fees, agg, claimed).map(|x| x.to_string()),
                })
            })
            .collect(),
    )
}

fn gen_note_tree() -> Value {
    let c = PoseidonCrypto;
    let empty = empty_roots(&c);
    let mut out = Vec::new();
    for n in [0usize, 1, 2, 3, 4, 5, 7, 8, 9, 16, 17] {
        let leaves: Vec<WideDigest> = (0..n).map(|i| wide("tree-leaf", i as u32)).collect();
        let mut f = Frontier::default();
        for l in &leaves {
            f.append(&c, *l).unwrap();
        }
        let root = f.root(&c, &empty);
        let mut positions: Vec<usize> = vec![0, n / 2, n.saturating_sub(1)];
        positions.dedup();
        let paths: Vec<Value> = if n == 0 {
            vec![]
        } else {
            positions
                .into_iter()
                .map(|pos| {
                    let path = auth_path(&c, &leaves, pos as u64).unwrap();
                    assert_eq!(root_from_path(&c, &leaves[pos], pos as u64, &path), root);
                    json!({"pos": pos, "path": path.iter().map(|x| h(x)).collect::<Vec<_>>(), "root": h(&root)})
                })
                .collect()
        };
        out.push(json!({"leaves": leaves.iter().map(|x| h(x)).collect::<Vec<_>>(), "root": h(&root), "paths": paths}));
    }
    Value::Array(out)
}

// ------------------------------------------------------------------ chain

/// Accepts every transaction proof (the chain vectors do not exercise proof verification); an
/// epoch proof is accepted iff its bytes are the encoded chain statement (the mock of the
/// development verifier).
struct AcceptAll;

impl ProofVerifier for AcceptAll {
    fn verify_tx(&self, _s: &TxStatement, _proof: &Proof) -> bool {
        true
    }
    fn verify_epoch(&self, s: &ChainStatement, proof: &Proof) -> bool {
        proof.bytes == s.encode()
    }
}

const CHAIN_BLOCKS: u64 = 66;

/// Transactions of block `h` (anchors relative to `h`).
fn chain_txs(h: u64) -> Vec<Tx> {
    let a = |back: u64| (h - back) as u8;
    let t = |i: u32| 10_000 + h as u32 * 10 + i;
    match h {
        3 => vec![make_tx(t(0), Shape::TwoToTwo, [false, false], 0, a(1))],
        5 => vec![make_tx(t(0), Shape::EightToTwo, [false, true], 1, a(3))],
        7 => vec![
            make_tx(t(0), Shape::TwoToTwo, [true, true], 2, a(2)),
            make_tx(t(1), Shape::TwoToTwo, [false, false], 3, a(6)),
        ],
        20 => vec![make_tx(t(0), Shape::EightToTwo, [true, false], 0, 0)],
        22 => vec![make_tx(t(0), Shape::TwoToTwo, [false, false], 1, a(5))],
        61 => vec![
            make_tx(t(0), Shape::TwoToTwo, [false, false], 1, a(1)),
            make_tx(t(1), Shape::EightToTwo, [false, false], 0, a(10)),
            make_tx(t(2), Shape::TwoToTwo, [true, false], 2, a(61)),
        ],
        64 => vec![make_tx(t(0), Shape::TwoToTwo, [false, false], 3, a(64))],
        _ => vec![],
    }
}

/// The claims of block `h`: `(epoch, distinct payout destinations)` (05 §5.10; claims in
/// epoch order; the leaf count is the chain's `n(E)`).
fn chain_claims(h: u64) -> Vec<(u64, u32)> {
    match h {
        22 => vec![(0, 128)],
        45 => vec![(1, 2)],
        63 => vec![(2, 1)],
        _ => vec![],
    }
}

/// Miner outputs of block `h` given `miner_cap`: block 1 pays two outputs (matured together
/// at height 61); block 2 leaves half of the reward unclaimed (burned); block 4 pays nothing;
/// the others claim everything.
fn chain_miner_outputs(h: u64, miner_cap: u128) -> Vec<CoinbaseOutput> {
    let pd = |k: u32| -> WideDigest {
        kd_core::crypto::wide_bytes(
            &account(300)
                .ivk()
                .subaddress_pd(k + (h % 3) as u32)
                .unwrap(),
        )
    };
    let v = |x: u128| u64::try_from(x).unwrap();
    match h {
        1 => vec![
            CoinbaseOutput {
                pd: pd(0),
                value: v(miner_cap / 3),
            },
            CoinbaseOutput {
                pd: pd(1),
                value: v(miner_cap - miner_cap / 3),
            },
        ],
        2 => vec![CoinbaseOutput {
            pd: pd(0),
            value: v(miner_cap / 2),
        }],
        4 => vec![],
        _ => vec![CoinbaseOutput {
            pd: pd(0),
            value: v(miner_cap),
        }],
    }
}

/// Assemble block `h` on top of `s` with every header field derived as 05 §5.2–5.8 define them:
/// payee outputs by the split of 05 §5.7, the miner outputs of the policy, `generated` from
/// the coinbase total, `weight` as the fixed point, `state_root` from the D65 state update.
#[allow(clippy::too_many_arguments)]
fn chain_block(
    s: &ChainState,
    c: &PoseidonCrypto,
    h: u64,
    txs: Vec<Tx>,
    witnesses: &[Witness],
    eps: Vec<EpochProof>,
    timestamp: u64,
    extra_nonce: Vec<u8>,
    nonce: u64,
) -> (Header, BlockBody) {
    let p = s.params();
    let mut fees = 0u128;
    let mut nominal_sum = 0u64;
    for tx in &txs {
        let (st, nominal) = s.tx_statement(h, tx).unwrap();
        fees += u128::from(st.fee);
        nominal_sum += nominal;
    }
    let k = eps.len() as u64;
    let epochs_proven = s.epochs_proven() + k;
    let mut hd = Header {
        height: h,
        timestamp,
        prev_id: s.tip().id,
        tx_root: [0; 48],
        witness_root: [0; 48],
        state_root: [0; 52],
        epoch_root: [0; 48],
        weight: 0,
        fees,
        generated: 0,
        epochs_proven,
        nonce,
    };
    let mut cb = Coinbase {
        height: h,
        outputs: vec![],
        claims: eps.iter().map(|e| e.n_leaves).collect(),
        extra_nonce,
    };
    let mut w = 0u64;
    for round in 0.. {
        assert!(round < 16, "no weight fixed point at height {h}");
        let e = s.econ().economics(p, w, fees, epochs_proven).unwrap();
        let mut outputs = Vec::new();
        for (cl, ep) in e.claims.iter().zip(&eps) {
            assert_eq!(cl.epoch, ep.epoch);
            // One payee output per position (05 §5.7).
            let shares = split(cl.payout, ep.n_leaves).unwrap();
            assert_eq!(shares.len(), ep.payees.len());
            for (pd, value) in ep.payees.iter().zip(shares) {
                outputs.push(CoinbaseOutput { pd: *pd, value });
            }
        }
        outputs.extend(chain_miner_outputs(h, u128::try_from(e.miner_cap).unwrap()));
        cb.outputs = outputs;
        let total: u128 = cb.outputs.iter().map(|o| u128::from(o.value)).sum();
        let g =
            U256::from(e.g) + U256::from(total) + U256::from(e.agg) - U256::from(fees) - e.claimed;
        hd.generated = u128::try_from(g).unwrap();
        hd.weight = w;
        let next = block_weight(
            p,
            hd.encode().len(),
            cb.encode().len(),
            cb.payee_section_len(),
            nominal_sum,
            k,
        )
        .unwrap();
        if next == w {
            break;
        }
        w = next;
    }
    // σ_h by the update order of 05 §5.3.
    let mut f = s.frontier().clone();
    for cm in s.coinbase_queue().maturing(h) {
        f.append(c, *cm).unwrap();
    }
    let nf = s.nullifier_tree();
    let mut d = nf.begin();
    for tx in &txs {
        for v in &tx.nullifiers {
            nf.insert(&mut d, v).unwrap();
        }
        for o in &tx.outputs {
            f.append(c, o.cm).unwrap();
        }
    }
    let nf_root = nf.finish(c, &mut d);
    let cb_cms: Vec<WideDigest> = cb
        .outputs
        .iter()
        .enumerate()
        .map(|(k, o)| c.coinbase_cm(&o.pd, o.value, h, k as u32))
        .collect();
    let sigma = StateVector {
        note_root: f.root(c, &empty_roots(c)),
        note_count: f.size(),
        nf_root,
        nf_count: d.count(),
        cbq_root: s.coinbase_queue().preview(c, h, &cb_cms),
    };
    hd.state_root = sigma.root(c, h);
    let body = BlockBody {
        coinbase: cb,
        txs,
        epoch_proofs: eps,
    };
    hd.tx_root = ids::tx_root(&body);
    hd.witness_root = ids::witness_root(&body, witnesses);
    hd.epoch_root = ids::epoch_root(&body);
    (hd, body)
}

/// Parameter overrides of the chain for the independent D65 reference (lower-case 05 §5.1
/// names of `refimpl/independent/d65_ref.py`).
fn d65_params_json(p: &Params) -> Value {
    let m = Params::mainnet();
    let mut o = serde_json::Map::new();
    for (k, a, b) in [
        ("slow_start", p.slow_start, m.slow_start),
        ("epoch_len", p.epoch_len, m.epoch_len),
        ("epoch_min_depth", p.epoch_min_depth, m.epoch_min_depth),
        ("prune_depth", p.prune_depth, m.prune_depth),
        ("anchor_window", p.anchor_window, m.anchor_window),
        (
            "epoch_proof_weight",
            p.epoch_proof_weight,
            m.epoch_proof_weight,
        ),
        ("max_epoch_leaves", p.max_epoch_leaves, m.max_epoch_leaves),
    ] {
        if a != b {
            o.insert(k.into(), json!(a));
        }
    }
    Value::Object(o)
}

fn gen_chain() -> Value {
    // The vector keeps the trivial target it was generated with (PoW is not checked here); the
    // devnet difficulty of D118 does not change it.
    let params = Params {
        genesis_time: 1_800_000_000,
        initial_target: U256::MAX >> 4,
        pow_limit: kd_consensus::params::MAX_TARGET,
        ..Params::devnet()
    };
    let btc = arr32("chain-btc", 0);
    let c = PoseidonCrypto;
    let (g_hd, g_body) = genesis_block(&params, &c, btc);
    let mut s = ChainState::from_genesis(params.clone(), &c, &g_hd, &g_body).unwrap();
    let mut blocks = vec![json!({
        "height": 0, "header": h(&g_hd.encode()), "body": h(&g_body.encode()), "witnesses": "",
        "block_id": h(&ids::block_id(&g_hd)), "state_root": h(&g_hd.state_root),
        "sigma": h(&s.sigma().encode()), "generated": "0",
        "f_min": s.f_min_at(0).unwrap().to_string(), "fees": "0", "weight": g_hd.weight,
        "cb_total": "0", "k": 0,
    })];
    let mut time = g_hd.timestamp;
    for height in 1..=CHAIN_BLOCKS {
        let generated = s.generated();
        let f_min = s.next_f_min();
        let txs = chain_txs(height);
        let witnesses: Vec<Witness> = (0..txs.len())
            .map(|i| Witness {
                proofs: vec![proof(1, 64 + i, height as u32 * 10 + i as u32)],
            })
            .collect();
        let eps: Vec<EpochProof> = chain_claims(height)
            .into_iter()
            .map(|(epoch, distinct)| {
                let n_leaves = s.leaf_count(epoch).unwrap();
                let mut e = EpochProof {
                    epoch,
                    n_leaves,
                    payees: payees("chain-payee", epoch as u32, n_leaves, distinct),
                    proof: Proof {
                        system_id: EPOCH_SYSTEM_ID,
                        bytes: vec![],
                    },
                };
                e.proof.bytes = s.chain_statement_for(&c, &e).unwrap().encode();
                e
            })
            .collect();
        // Timestamps: mostly on schedule, some early/late (always above the median time past).
        time = (time + [120u64, 1, 300, 60, 119][height as usize % 5]).max(s.min_next_timestamp());
        let extra = rand_bytes("chain-extra", height as u32, (height % 9) as usize);
        let (hd, body) = chain_block(
            &s,
            &c,
            height,
            txs,
            &witnesses,
            eps,
            time,
            extra,
            (height * 7919) ^ 0x5555,
        );
        let econ = s
            .econ()
            .derive(&params, &c, &hd, &ids::block_id(&hd))
            .unwrap_or_else(|e| panic!("chain block {height}: {e}"));
        s.apply_block(
            &c,
            &AcceptAll,
            BlockInput {
                header: &hd,
                body: &body,
                witnesses: &witnesses,
                pow_hash: &[0; 32],
            },
        )
        .unwrap_or_else(|e| panic!("chain block {height}: {e}"));
        assert_eq!(s.sigma().root(&c, height), hd.state_root);
        blocks.push(json!({
            "height": height, "header": h(&hd.encode()), "body": h(&body.encode()),
            "witnesses": h(&encode_witnesses(&witnesses)), "block_id": h(&ids::block_id(&hd)),
            "state_root": h(&hd.state_root), "sigma": h(&s.sigma().encode()),
            "generated": generated.to_string(), "f_min": f_min.to_string(),
            "fees": hd.fees.to_string(), "weight": hd.weight,
            "cb_total": econ.cb_total.to_string(), "k": econ.claims.len(),
        }));
    }
    assert_eq!(s.epochs_proven(), 3);
    let mut pj = params_json(&params);
    pj["genesis_time"] = json!(params.genesis_time);
    pj["initial_target"] = json!(hex_u256(params.initial_target));
    json!({
        "params": pj,
        "d65_params": d65_params_json(&params),
        "bitcoin_hash": h(&btc),
        "note": "transaction proofs are placeholders (the generator accepted every proof); epoch proofs are the encoded chain statements (mock); PoW not checked",
        "blocks": blocks,
    })
}

// ------------------------------------------------------------------ file

fn generate() -> Value {
    json!({
        "description": "krado M9 conformance vectors (spec 03 §3.4-3.6, 05 §5.2-5.11); schema in docs/testing.md; checked by refimpl/check_m9_vectors.py",
        "params": params_json(&Params::mainnet()),
        "tx": gen_tx(),
        "tx_invalid": gen_tx_invalid(),
        "witness": gen_witness(),
        "witness_invalid": gen_witness_invalid(),
        "wtxid": gen_wtxid(),
        "coinbase": gen_coinbase(),
        "coinbase_invalid": gen_coinbase_invalid(),
        "header": gen_header(),
        "header_invalid": gen_header_invalid(),
        "epoch_proof": gen_epoch_proof(),
        "epoch_proof_invalid": gen_epoch_proof_invalid(),
        "block": gen_block(),
        "body_invalid": gen_body_invalid(),
        "witness_body_invalid": gen_witness_body_invalid(),
        "implied_fee": gen_implied_fee(),
        "anchor": gen_anchor(),
        "genesis": gen_genesis(),
        "mtp": gen_mtp(),
        "pow_check": gen_pow_check(),
        "reward": gen_reward(),
        "supply": gen_supply(),
        "note_tree": gen_note_tree(),
        "chain": gen_chain(),
    })
}

#[test]
#[ignore = "regenerates tests/vectors/m9.json"]
fn generate_vectors() {
    let mut s = serde_json::to_string_pretty(&generate()).unwrap();
    s.push('\n');
    std::fs::write(PATH, s).unwrap();
}

#[test]
fn committed_vectors_match() {
    let committed: Value = serde_json::from_str(
        &std::fs::read_to_string(PATH).expect("m9.json exists; run the ignored `generate` test"),
    )
    .unwrap();
    assert!(
        committed == generate(),
        "m9.json is stale: run `cargo test -p kd-consensus --test m9_vectors -- --ignored generate`"
    );
}
