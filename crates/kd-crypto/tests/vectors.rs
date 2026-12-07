//! M1a test vectors (`tests/vectors/m1a.json`).
//!
//! * `cargo test -p kd-crypto -- --ignored generate_vectors` regenerates the file.
//! * `committed_vectors_match` checks that the committed file equals the output of the
//!   current code, and `committed_vectors_verify` checks the decoding direction of
//!   every entry (independently of the generator).

#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

use kd_crypto::address::{self, AddressKind, Network};
use kd_crypto::encoding::{self, KOALABEAR_P, M31_P};
use kd_crypto::kdf::{self, Sha3Label};
use kd_crypto::kem;
use kd_crypto::merkle;
use kd_crypto::seed::Seed;
use serde_json::{Value, json};

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/m1a.json");
const PRIMES: [u32; 2] = [KOALABEAR_P, M31_P];

/// Deterministic test bytes.
fn pattern(len: usize, tag: u8) -> Vec<u8> {
    (0..len)
        .map(|i| {
            (i as u8)
                .wrapping_mul(29)
                .wrapping_add(tag.wrapping_mul(101))
                ^ (i >> 8) as u8
        })
        .collect()
}

fn h(b: &[u8]) -> String {
    hex::encode(b)
}

fn unhex(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn gen_kdf() -> Value {
    let cases: Vec<(&str, Vec<Vec<u8>>, usize)> = vec![
        ("x", vec![], 64),
        ("x", vec![vec![]], 64),
        ("x", vec![vec![0x00, 0xff]], 64),
        ("x", vec![vec![], vec![]], 32),
        ("master", vec![pattern(30, 1), vec![]], 64),
        ("master", vec![pattern(30, 1), b"TREZOR".to_vec()], 64),
        (
            "view",
            vec![pattern(64, 2), 0u32.to_le_bytes().to_vec()],
            32,
        ),
        ("kem", vec![pattern(32, 3), 7u32.to_le_bytes().to_vec()], 32),
        (
            "deposit-div",
            vec![pattern(32, 4), u32::MAX.to_le_bytes().to_vec()],
            1,
        ),
        ("self", vec![pattern(32, 5)], 136),
        ("self", vec![pattern(32, 5)], 137),
        (
            "long",
            vec![pattern(300, 6), pattern(1, 7), pattern(2, 8)],
            300,
        ),
    ];
    Value::Array(
        cases
            .into_iter()
            .map(|(label, inputs, outlen)| {
                let refs: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
                let out = kdf::kdf(label, &refs, outlen).unwrap();
                json!({
                    "label": label,
                    "inputs_hex": inputs.iter().map(|i| h(i)).collect::<Vec<_>>(),
                    "outlen": outlen,
                    "out_hex": h(&out),
                })
            })
            .collect(),
    )
}

fn gen_kdf_field() -> Value {
    let cases: Vec<(&str, Vec<Vec<u8>>, usize)> = vec![
        ("x", vec![], 8),
        ("x", vec![], 0),
        (
            "spend",
            vec![pattern(64, 1), 0u32.to_le_bytes().to_vec()],
            8,
        ),
        (
            "spend",
            vec![pattern(64, 1), 1u32.to_le_bytes().to_vec()],
            8,
        ),
        ("div", vec![pattern(32, 2), 5u32.to_le_bytes().to_vec()], 4),
        ("internal-div", vec![pattern(32, 3)], 4),
        ("many", vec![vec![0xff; 3]], 33),
    ];
    let mut out = Vec::new();
    for (label, inputs, n) in cases {
        for p in PRIMES {
            let refs: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
            let elems = kdf::kdf_field(label, &refs, n, p).unwrap();
            out.push(json!({
                "label": label,
                "inputs_hex": inputs.iter().map(|i| h(i)).collect::<Vec<_>>(),
                "n": n,
                "p": p,
                "out": elems,
            }));
        }
    }
    Value::Array(out)
}

const VARINT_VALUES: [u64; 19] = [
    0,
    1,
    127,
    128,
    255,
    300,
    16_383,
    16_384,
    (1 << 21) - 1,
    1 << 21,
    (1 << 32) - 1,
    1 << 32,
    (1 << 56) - 1,
    1 << 56,
    (1 << 63) - 1,
    1 << 63,
    u64::MAX - 1,
    u64::MAX,
    0x0123_4567_89ab_cdef,
];

const VARINT_INVALID: [&str; 11] = [
    "",
    "80",
    "ff",
    "8000",
    "ff00",
    "818000",
    "ffffffffffffffffff",
    "ffffffffffffffffff02",
    "ffffffffffffffffff7f",
    "ffffffffffffffffffff01",
    "80808080808080808000",
];

fn gen_varint() -> (Value, Value) {
    let valid = VARINT_VALUES
        .iter()
        .map(|&v| json!({"value": v.to_string(), "hex": h(&encoding::encode_varint(v))}))
        .collect();
    let invalid = VARINT_INVALID.iter().map(|s| json!(s)).collect();
    (Value::Array(valid), Value::Array(invalid))
}

const PACK_LENGTHS: [usize; 15] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 30, 31, 32, 33, 64];

fn gen_pack() -> (Value, Value) {
    let var = PACK_LENGTHS
        .iter()
        .map(|&len| {
            let b = pattern(len, 9);
            json!({"hex": h(&b), "elems": encoding::pack_bytes_var(&b).unwrap()})
        })
        .collect();
    let fixed = PACK_LENGTHS
        .iter()
        .map(|&len| {
            let b = pattern(len, 10);
            json!({"hex": h(&b), "elems": encoding::pack_bytes_fixed(&b)})
        })
        .collect();
    (Value::Array(var), Value::Array(fixed))
}

fn gen_limbs() -> Value {
    [
        0u64,
        1,
        0xffff,
        0x1_0000,
        (1 << 32) - 1,
        0x0123_4567_89ab_cdef,
        u64::MAX,
    ]
    .iter()
    .map(|&v| json!({"value": v.to_string(), "limbs": encoding::u64_to_limbs(v)}))
    .collect()
}

fn gen_canonical() -> Value {
    let mut out = Vec::new();
    for p in PRIMES {
        let mut cases: Vec<Vec<u8>> = vec![vec![0u8; 36], vec![0u8; 52]];
        let mut d = vec![0u8; 36];
        d[32..].copy_from_slice(&(p - 1).to_le_bytes());
        cases.push(d.clone());
        d[32..].copy_from_slice(&p.to_le_bytes());
        cases.push(d);
        let mut w = vec![0u8; 52];
        w[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        cases.push(w);
        let mut w = vec![0u8; 52];
        w[..4].copy_from_slice(&KOALABEAR_P.to_le_bytes());
        cases.push(w);
        for c in cases {
            out.push(json!({"hex": h(&c), "p": p, "canonical": encoding::is_canonical(&c, p)}));
        }
    }
    Value::Array(out)
}

const MERKLE_SIZES: [usize; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 16, 17];

fn gen_merkle() -> Value {
    MERKLE_SIZES
        .iter()
        .map(|&n| {
            let leaves: Vec<merkle::Hash> = (0..n)
                .map(|i| merkle::leaf(&(i as u64).to_le_bytes()))
                .collect();
            json!({
                "leaves_hex": leaves.iter().map(|l| h(l)).collect::<Vec<_>>(),
                "root_hex": h(&merkle::merkle_root(&leaves)),
            })
        })
        .collect()
}

fn gen_sha3_labeled() -> Value {
    let mut out = Vec::new();
    for label in Sha3Label::ALL {
        for data in [vec![], b"abc".to_vec(), pattern(200, 11)] {
            out.push(json!({
                "label": label.as_str(),
                "data_hex": h(&data),
                "out_hex": h(&kdf::sha3_labeled(label, &data)),
            }));
        }
    }
    Value::Array(out)
}

fn gen_seed() -> Value {
    let cases: [(u8, u16, &str); 8] = [
        (0, 0, ""),
        (1, 1, ""),
        (2, 1023, ""),
        (3, 512, "TREZOR"),
        (4, 77, "caf\u{e9}"),
        (4, 77, "cafe\u{301}"),
        (5, 300, "\u{fb01} \u{30d1}\u{30b9}"),
        (6, 1000, "correct horse battery staple"),
    ];
    let mut out: Vec<Value> = cases
        .iter()
        .map(|&(tag, birthday, pass)| {
            let entropy: [u8; 32] = pattern(32, tag).try_into().unwrap();
            seed_entry(&Seed::new(entropy, birthday, 0).unwrap(), pass)
        })
        .collect();
    for e in [[0u8; 32], [0xff; 32]] {
        out.push(seed_entry(&Seed::new(e, 0, 0).unwrap(), ""));
    }
    Value::Array(out)
}

fn seed_entry(s: &Seed, pass: &str) -> Value {
    json!({
        "entropy_hex": h(s.entropy()),
        "birthday": s.birthday(),
        "features": s.features(),
        "words": s.to_words(),
        "passphrase": pass,
        "master_hex": h(s.master(pass).unwrap().as_bytes()),
    })
}

const F4JUMBLE_LENGTHS: [usize; 7] = [48, 49, 92, 128, 160, 200, 1276];

fn gen_f4jumble() -> Value {
    F4JUMBLE_LENGTHS
        .iter()
        .map(|&len| {
            let b = pattern(len, 12);
            json!({"in_hex": h(&b), "out_hex": h(&address::f4jumble(&b).unwrap())})
        })
        .collect()
}

/// A payload valid for `kind` under both primes.
fn address_payload(kind: AddressKind, tag: u8) -> Vec<u8> {
    let mut v = pattern(kind.payload_len(), tag);
    for r in kind.digest_ranges() {
        for chunk in v[r.clone()].chunks_mut(4) {
            chunk[3] &= 0x3f;
        }
    }
    if kind == AddressKind::Full {
        let (_, pk) = kem::keypair_from_seed([tag; 32]).unwrap();
        v[address::PD_LEN..].copy_from_slice(pk.as_bytes());
    }
    v
}

/// Every address kind with its vector tag: its index in the kind list before the short
/// address (index 1) was removed (D132), so that the remaining vectors stay unchanged.
fn kinds_with_tags() -> impl Iterator<Item = (usize, AddressKind)> {
    AddressKind::ALL.into_iter().map(|kind| {
        (
            if kind == AddressKind::Full {
                0
            } else {
                AddressKind::ALL.iter().position(|&k| k == kind).unwrap() + 1
            },
            kind,
        )
    })
}

fn gen_address() -> Value {
    let mut out = Vec::new();
    for (k, kind) in kinds_with_tags() {
        for net in Network::ALL {
            let payload = address_payload(kind, 20 + k as u8);
            let encoded = address::encode(kind, net, &payload, KOALABEAR_P).unwrap();
            out.push(json!({
                "kind": kind.name(),
                "network": net.name(),
                "payload_hex": h(&payload),
                "encoded": encoded,
            }));
        }
    }
    Value::Array(out)
}

/// `addr_checksum[]`: the 8-byte payload checksum of 01 §1.6 for every kind and network.
fn gen_addr_checksum() -> Value {
    let mut out = Vec::new();
    for (k, kind) in kinds_with_tags() {
        for net in Network::ALL {
            let payload = address_payload(kind, 40 + k as u8);
            let hrp = kind.hrp(net);
            out.push(json!({
                "hrp": hrp,
                "payload_hex": h(&payload),
                "chk_hex": h(&address::payload_checksum(hrp, &payload)),
            }));
        }
    }
    Value::Array(out)
}

/// bech32m of `x` jumbled under `hrp`, without adding a payload checksum.
fn raw_long(hrp: &str, x: &[u8]) -> String {
    let hrp = bech32::Hrp::parse(hrp).unwrap();
    bech32::encode_lower::<address::Bech32mZip316>(hrp, &address::f4jumble(x).unwrap()).unwrap()
}

/// `address_invalid[]`: strings with a valid bech32m checksum that MUST fail to decode.
fn gen_address_invalid() -> Value {
    let mut out = Vec::new();
    for (k, kind) in kinds_with_tags() {
        for net in Network::ALL {
            let hrp = kind.hrp(net);
            let p = address_payload(kind, 60 + k as u8);
            let chk = address::payload_checksum(hrp, &p);
            let with = |chk: &[u8]| {
                let mut x = p.clone();
                x.extend_from_slice(chk);
                x
            };
            let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
            let mut flipped = with(&chk);
            flipped[0] ^= 1;
            cases.push(("payload byte 0 flipped".into(), flipped));
            let mut flipped = with(&chk);
            let last = flipped.len() - 1;
            flipped[last] ^= 0x80;
            cases.push(("checksum byte 7 flipped".into(), flipped));
            let other_net = if net == Network::Mainnet {
                Network::Testnet
            } else {
                Network::Mainnet
            };
            cases.push((
                "checksum of the other network".into(),
                with(&address::payload_checksum(kind.hrp(other_net), &p)),
            ));
            cases.push(("no checksum".into(), p.clone()));
            let mut long = with(&chk);
            long.push(0);
            cases.push(("one byte too many".into(), long));
            let full = with(&chk);
            cases.push(("one byte too few".into(), full[..full.len() - 1].to_vec()));
            if kind == AddressKind::Deposit {
                cases.push((
                    "checksum of an IVK with the same payload".into(),
                    with(&address::payload_checksum(
                        AddressKind::IncomingViewingKey.hrp(net),
                        &p,
                    )),
                ));
            }
            for (name, x) in cases {
                out.push(json!({
                    "name": format!("{} {}: {}", kind.name(), net.name(), name),
                    "kind": kind.name(),
                    "network": net.name(),
                    "encoded": raw_long(hrp, &x),
                }));
            }
        }
    }
    Value::Array(out)
}

fn generate() -> Value {
    let (varint, varint_invalid) = gen_varint();
    let (pack_var, pack_fixed) = gen_pack();
    json!({
        "kdf": gen_kdf(),
        "kdf_field": gen_kdf_field(),
        "varint": varint,
        "varint_invalid_hex": varint_invalid,
        "pack_var": pack_var,
        "pack_fixed": pack_fixed,
        "limbs": gen_limbs(),
        "canonical": gen_canonical(),
        "merkle": gen_merkle(),
        "sha3_labeled": gen_sha3_labeled(),
        "seed": gen_seed(),
        "f4jumble": gen_f4jumble(),
        "address": gen_address(),
        "addr_checksum": gen_addr_checksum(),
        "address_invalid": gen_address_invalid(),
    })
}

fn load() -> Value {
    serde_json::from_str(&std::fs::read_to_string(PATH).unwrap()).unwrap()
}

#[test]
#[ignore = "regenerates tests/vectors/m1a.json"]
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
        "m1a.json is stale: run `cargo test -p kd-crypto -- --ignored generate_vectors`"
    );
}

fn arr<'a>(v: &'a Value, k: &str) -> &'a Vec<Value> {
    v[k].as_array().unwrap()
}

#[test]
fn committed_vectors_verify() {
    let v = load();

    for e in arr(&v, "varint") {
        let value: u64 = e["value"].as_str().unwrap().parse().unwrap();
        let bytes = unhex(&e["hex"]);
        assert_eq!(encoding::decode_varint(&bytes), Ok((value, bytes.len())));
    }
    for e in arr(&v, "varint_invalid_hex") {
        let bytes = unhex(e);
        assert!(encoding::decode_varint(&bytes).is_err(), "{e} accepted");
    }
    for e in arr(&v, "limbs") {
        let value: u64 = e["value"].as_str().unwrap().parse().unwrap();
        let limbs: Vec<u32> = serde_json::from_value(e["limbs"].clone()).unwrap();
        let limbs: [u32; 4] = limbs.try_into().unwrap();
        assert_eq!(encoding::limbs_to_u64(&limbs), Ok(value));
    }
    for e in arr(&v, "canonical") {
        let p = e["p"].as_u64().unwrap() as u32;
        let bytes = unhex(&e["hex"]);
        assert_eq!(
            encoding::is_canonical(&bytes, p),
            e["canonical"].as_bool().unwrap()
        );
    }
    for e in arr(&v, "seed") {
        let words: Vec<&str> = arr(e, "words")
            .iter()
            .map(|w| w.as_str().unwrap())
            .collect();
        let s = Seed::from_words(&words).unwrap();
        assert_eq!(h(s.entropy()), e["entropy_hex"].as_str().unwrap());
        assert_eq!(u64::from(s.birthday()), e["birthday"].as_u64().unwrap());
        assert_eq!(u64::from(s.features()), e["features"].as_u64().unwrap());
        let m = s.master(e["passphrase"].as_str().unwrap()).unwrap();
        assert_eq!(h(m.as_bytes()), e["master_hex"].as_str().unwrap());
    }
    for e in arr(&v, "f4jumble") {
        let input = unhex(&e["in_hex"]);
        let out = unhex(&e["out_hex"]);
        assert_eq!(address::f4jumble_inv(&out).unwrap(), input);
    }
    for e in arr(&v, "address") {
        let s = e["encoded"].as_str().unwrap();
        for p in PRIMES {
            let d = address::decode(s, p).unwrap();
            assert_eq!(d.kind.name(), e["kind"].as_str().unwrap());
            assert_eq!(d.network.name(), e["network"].as_str().unwrap());
            assert_eq!(h(&d.payload), e["payload_hex"].as_str().unwrap());
        }
    }
    for e in arr(&v, "addr_checksum") {
        let payload = unhex(&e["payload_hex"]);
        let chk = address::payload_checksum(e["hrp"].as_str().unwrap(), &payload);
        assert_eq!(h(&chk), e["chk_hex"].as_str().unwrap());
    }
    for e in arr(&v, "address_invalid") {
        let s = e["encoded"].as_str().unwrap();
        for p in PRIMES {
            assert!(address::decode(s, p).is_err(), "{} accepted", e["name"]);
        }
    }
    for e in arr(&v, "merkle") {
        let leaves: Vec<merkle::Hash> = arr(e, "leaves_hex")
            .iter()
            .map(|l| unhex(l).try_into().unwrap())
            .collect();
        assert_eq!(
            h(&merkle::merkle_root(&leaves)),
            e["root_hex"].as_str().unwrap()
        );
    }
    // Required edge cases are present.
    let sizes: Vec<usize> = arr(&v, "merkle")
        .iter()
        .map(|e| arr(e, "leaves_hex").len())
        .collect();
    for n in [0, 1, 2, 3, 5, 8] {
        assert!(sizes.contains(&n));
    }
    let birthdays: Vec<u64> = arr(&v, "seed")
        .iter()
        .map(|e| e["birthday"].as_u64().unwrap())
        .collect();
    assert!(birthdays.contains(&0) && birthdays.contains(&1023));
    let ps: Vec<u64> = arr(&v, "kdf_field")
        .iter()
        .map(|e| e["p"].as_u64().unwrap())
        .collect();
    assert!(ps.contains(&u64::from(KOALABEAR_P)) && ps.contains(&u64::from(M31_P)));
}
