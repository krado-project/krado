//! Differential tests of the proof codec (`kd_circuit::codec`, D199) against bincode 1.3.3, the
//! encoder that defined the format: with the options the codec used until D199 and its
//! "decode, then re-encode and compare" canonicality rule, bincode is the oracle. Both must
//! write the same bytes, accept the same inputs with the same value and reject the same inputs
//! with the same error class (malformed / not canonical).
//!
//! Inputs: the proof vectors (`tests/vectors/`, consensus `q128::Q128Proof` since D350), random
//! mutations of them, and random values and mutated encodings of a structure that uses every
//! part of the serde data model the format supports.

use std::collections::BTreeMap;

use bincode::Options;
use kd_circuit::codec::{self, CodecError, MAX_PROOF_BYTES, wire};
use kd_circuit::poseidon::F;
use kd_circuit::q128::Q128Proof;
use p3_field::PrimeCharacteristicRing;
use proptest::prelude::*;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

fn options() -> impl Options {
    bincode::DefaultOptions::new()
        .with_little_endian()
        .with_varint_encoding()
        .reject_trailing_bytes()
        .with_limit(MAX_PROOF_BYTES)
}

/// Outcome classes of a decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    Malformed,
    NonCanonical,
}

/// The decoder before D199: bincode, then re-encode and compare with the input.
fn oracle<T: Serialize + DeserializeOwned>(b: &[u8]) -> Result<T, Class> {
    if b.len() as u64 > MAX_PROOF_BYTES {
        return Err(Class::Malformed);
    }
    let v: T = options().deserialize(b).map_err(|_| Class::Malformed)?;
    match options().serialize(&v) {
        Ok(e) if e == b => Ok(v),
        Ok(_) => Err(Class::NonCanonical),
        Err(_) => Err(Class::Malformed),
    }
}

/// The project's format with the codec's rules, for any type.
fn ours<T: Serialize + DeserializeOwned>(b: &[u8]) -> Result<T, Class> {
    if b.len() as u64 > MAX_PROOF_BYTES {
        return Err(Class::Malformed);
    }
    let d = wire::from_bytes::<T>(b).map_err(|_| Class::Malformed)?;
    if !d.canonical {
        return Err(Class::NonCanonical);
    }
    match wire::to_bytes(&d.value) {
        Ok(e) if e == b => Ok(d.value),
        Ok(_) => Err(Class::NonCanonical),
        Err(_) => Err(Class::Malformed),
    }
}

fn class(e: &CodecError) -> Class {
    match e {
        CodecError::Malformed(_) => Class::Malformed,
        CodecError::NonCanonical => Class::NonCanonical,
    }
}

/// `codec::decode_as::<Q128Proof>` and the oracle agree on `b`: the same class, or values with
/// the same encoding under both encoders.
fn check_proof(b: &[u8]) -> bool {
    let new = codec::decode_as::<Q128Proof>(b);
    let old = oracle::<Q128Proof>(b);
    match (&new, &old) {
        (Ok(p), Ok(q)) => {
            let e = codec::encode_as(p).expect("encode");
            assert_eq!(e, options().serialize(q).expect("bincode encode"));
            assert_eq!(e, options().serialize(p).expect("bincode encode"));
            assert_eq!(e, b);
            true
        }
        (Err(e), Err(c)) => {
            assert_eq!(class(e), *c, "error class");
            false
        }
        _ => panic!(
            "codec and oracle disagree: codec {:?}, oracle {:?}",
            new.as_ref().map(|_| ()),
            old.as_ref().map(|_| ())
        ),
    }
}

fn vector(file: &str) -> Vec<u8> {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(file);
    std::fs::read(p).expect("vector file")
}

const VECTORS: [&str; 2] = ["tx_proof_2to2.bin", "tx_proof_8to2.bin"];

#[test]
fn vectors_encode_and_decode_as_bincode() {
    for file in VECTORS {
        let b = vector(file);
        assert!(check_proof(&b), "{file} decodes");
        let p: Q128Proof = codec::decode_as(&b).expect("decode");
        let fri = &p.opening_proof.1;
        // Part sizes as bincode's `serialized_size`.
        let parts: [(u64, u64); 6] = [
            (
                codec::encoded_len(&p.commitments),
                options().serialized_size(&p.commitments).expect("size"),
            ),
            (
                codec::encoded_len(&p.opened_values),
                options().serialized_size(&p.opened_values).expect("size"),
            ),
            (
                codec::encoded_len(&p.opening_proof),
                options().serialized_size(&p.opening_proof).expect("size"),
            ),
            (
                codec::encoded_len(&fri.final_poly),
                options().serialized_size(&fri.final_poly).expect("size"),
            ),
            (
                codec::encoded_len(&fri.commit_phase_openings),
                options()
                    .serialized_size(&fri.commit_phase_openings)
                    .expect("size"),
            ),
            (
                codec::encoded_len(&p),
                options().serialized_size(&p).expect("size"),
            ),
        ];
        for (k, (a, o)) in parts.iter().enumerate() {
            assert_eq!(a, o, "{file}: part {k}");
        }
        assert_eq!(codec::encoded_len(&p), b.len() as u64);
    }
}

#[test]
fn mutated_vectors_are_judged_as_bincode() {
    let mut r = StdRng::seed_from_u64(199);
    for file in VECTORS {
        let good = vector(file);
        let p: Q128Proof = codec::decode_as(&good).expect("decode");
        let mut accepted = 0;
        for i in 0..1200 {
            let mut m = good.clone();
            let at = r.random_range(0..m.len());
            match i % 6 {
                0 => m[at] ^= 1 << r.random_range(0..8),
                1 => m[at] = r.random(),
                2 => m.truncate(at),
                3 => m.insert(at, r.random()),
                4 => {
                    m.remove(at);
                }
                _ => m[at] = [0, 1, 2, 250, 251, 252, 253, 254, 255][r.random_range(0..9)],
            }
            if check_proof(&m) {
                accepted += 1;
            }
        }
        // Mutated field elements below p still decode (to other values): both sides agree.
        assert!(accepted > 0, "{file}: no mutation decoded");

        // `degree_bits` (one varint byte) in each longer form: decodes, not canonical.
        let at = codec::encoded_len(&p.commitments)
            + codec::encoded_len(&p.opened_values)
            + codec::encoded_len(&p.opening_proof);
        let at = usize::try_from(at).expect("offset");
        assert_eq!(usize::from(good[at]), p.degree_bits);
        let deg = u64::try_from(p.degree_bits).expect("degree_bits");
        for long in [
            [
                &[251u8][..],
                &u16::try_from(deg).expect("u16").to_le_bytes(),
            ]
            .concat(),
            [
                &[252u8][..],
                &u32::try_from(deg).expect("u32").to_le_bytes(),
            ]
            .concat(),
            [&[253u8][..], &deg.to_le_bytes()].concat(),
        ] {
            let m = [&good[..at], &long, &good[at + 1..]].concat();
            assert!(!check_proof(&m));
            assert_eq!(
                codec::decode_as::<Q128Proof>(&m).err(),
                Some(CodecError::NonCanonical)
            );
            // Not canonical and trailing data: malformed, as before.
            let mut t = m.clone();
            t.push(0);
            assert!(matches!(
                codec::decode_as::<Q128Proof>(&t),
                Err(CodecError::Malformed(_))
            ));
            assert!(!check_proof(&t));
        }
        // Over the limit.
        let mut big = good.clone();
        big.resize(usize::try_from(MAX_PROOF_BYTES).expect("limit") + 1, 0);
        assert!(!check_proof(&big));
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
enum E {
    A,
    B(u32),
    C(u8, i16),
    D { x: i64, y: Option<u16> },
}

/// Every part of the serde data model the format supports, and KoalaBear elements.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct S {
    a: u8,
    b: u16,
    c: u32,
    d: u64,
    e: usize,
    f: i8,
    g: i16,
    h: i32,
    i: i64,
    j: bool,
    k: Option<u32>,
    l: Vec<Vec<u64>>,
    m: [u32; 3],
    n: (u8, u64),
    o: Vec<E>,
    p: String,
    q: Vec<Option<bool>>,
    r: BTreeMap<u16, i32>,
    s: Vec<F>,
    t: Option<(usize, Vec<u8>)>,
    u: (),
}

fn arb_e() -> impl Strategy<Value = E> {
    prop_oneof![
        Just(E::A),
        any::<u32>().prop_map(E::B),
        (any::<u8>(), any::<i16>()).prop_map(|(a, b)| E::C(a, b)),
        (any::<i64>(), any::<Option<u16>>()).prop_map(|(x, y)| E::D { x, y }),
    ]
}

/// Integers spread over every varint width.
fn wide_u64() -> impl Strategy<Value = u64> {
    prop_oneof![
        0u64..=250,
        251u64..=65_535,
        65_536u64..=u64::from(u32::MAX),
        any::<u64>()
    ]
}

fn arb_s() -> impl Strategy<Value = S> {
    (
        (
            any::<u8>(),
            any::<u16>(),
            any::<u32>(),
            wide_u64(),
            wide_u64().prop_map(|v| usize::try_from(v).unwrap_or(usize::MAX)),
            any::<i8>(),
            any::<i16>(),
            any::<i32>(),
            any::<i64>(),
            any::<bool>(),
        ),
        (
            any::<Option<u32>>(),
            prop::collection::vec(prop::collection::vec(wide_u64(), 0..4), 0..4),
            any::<[u32; 3]>(),
            (any::<u8>(), wide_u64()),
            prop::collection::vec(arb_e(), 0..4),
            "\\PC{0,8}",
            prop::collection::vec(any::<Option<bool>>(), 0..4),
            prop::collection::btree_map(any::<u16>(), any::<i32>(), 0..4),
            prop::collection::vec(any::<u32>().prop_map(F::from_u32), 0..4),
            any::<Option<(usize, Vec<u8>)>>(),
        ),
    )
        .prop_map(
            |((a, b, c, d, e, f, g, h, i, j), (k, l, m, n, o, p, q, r, s, t))| S {
                a,
                b,
                c,
                d,
                e,
                f,
                g,
                h,
                i,
                j,
                k,
                l,
                m,
                n,
                o,
                p,
                q,
                r,
                s,
                t,
                u: (),
            },
        )
}

fn same<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(b: &[u8]) {
    let new = ours::<T>(b);
    let old = oracle::<T>(b);
    assert_eq!(new, old, "input {b:02x?}");
}

/// The varint forms of `v` longer than its shortest one (bincode accepts them, the codec does
/// not).
fn long_forms(v: u64) -> Vec<Vec<u8>> {
    let shortest = match v {
        0..=250 => 0,
        251..=65_535 => 1,
        65_536..=0xffff_ffff => 2,
        _ => 3,
    };
    let mut out = Vec::new();
    if shortest < 1 {
        let x = u16::try_from(v).expect("u16");
        out.push([&[251u8][..], &x.to_le_bytes()].concat());
    }
    if shortest < 2 {
        let x = u32::try_from(v).expect("u32");
        out.push([&[252u8][..], &x.to_le_bytes()].concat());
    }
    if shortest < 3 {
        out.push([&[253u8][..], &v.to_le_bytes()].concat());
    }
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn values_encode_as_bincode(s in arb_s()) {
        let e = wire::to_bytes(&s).expect("encode");
        prop_assert_eq!(&e, &options().serialize(&s).expect("bincode encode"));
        prop_assert_eq!(wire::encoded_size(&s).expect("size"), e.len() as u64);
        prop_assert_eq!(ours::<S>(&e), Ok(s.clone()));
        prop_assert_eq!(oracle::<S>(&e), Ok(s));
    }

    #[test]
    fn mutated_encodings_are_judged_as_bincode(
        s in arb_s(),
        muts in prop::collection::vec((any::<usize>(), any::<u8>(), 0u8..5), 1..4),
    ) {
        let mut b = wire::to_bytes(&s).expect("encode");
        for (at, v, kind) in muts {
            if b.is_empty() {
                break;
            }
            let at = at % b.len();
            match kind {
                0 => b[at] = v,
                1 => b[at] = 250u8.saturating_add(v % 6),
                2 => b.truncate(at),
                3 => b.insert(at, v),
                _ => {
                    b.remove(at);
                }
            }
        }
        same::<S>(&b);
    }

    #[test]
    fn random_bytes_are_judged_as_bincode(b in prop::collection::vec(any::<u8>(), 0..48)) {
        same::<(u8, Option<u16>, Vec<u32>, bool, i32, E)>(&b);
        same::<Vec<E>>(&b);
        same::<(u64, String)>(&b);
        same::<Vec<F>>(&b);
    }

    #[test]
    fn longer_varints_are_not_canonical(v in wide_u64(), w in any::<i64>()) {
        for long in long_forms(v) {
            same::<u64>(&long);
            prop_assert_eq!(ours::<u64>(&long), Err(Class::NonCanonical));
        }
        let z = wire::to_bytes(&w).expect("encode");
        let zv = wire::from_bytes::<u64>(&z).expect("zigzag").value;
        for long in long_forms(zv) {
            same::<i64>(&long);
        }
        // As a sequence length too.
        let n = v % 4;
        let mut seq = long_forms(n).swap_remove(0);
        seq.extend(std::iter::repeat_n(7u8, usize::try_from(n).expect("n")));
        same::<Vec<u8>>(&seq);
        prop_assert_eq!(ours::<Vec<u8>>(&seq), Err(Class::NonCanonical));
    }
}

#[test]
fn field_elements_at_and_above_p_are_rejected_as_by_bincode() {
    let p: u32 = 0x7f00_0001;
    for v in [0, 1, p - 1, p, p + 1, u32::MAX] {
        let b = v.to_le_bytes();
        same::<F>(&b);
        assert_eq!(ours::<F>(&b).is_ok(), v < p, "{v}");
    }
}
