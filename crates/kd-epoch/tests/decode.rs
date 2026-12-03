//! Fuzz-style decoding of chain-proof bytes (04 §4.5.5): every truncation length class, bit
//! flips in the header and the body, trailing bytes, oversize lengths, non-canonical field
//! elements and random bytes are always an error — never a panic of the decoder or verifier
//! (a caught panic counts as a failure here) — and decoding hostile lengths allocates boundedly.

mod common;

use common::{System, bytes, pd, proof, u32s};
use kd_epoch::{EpochError, EpochVerifier};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

/// Header: magic (8), version (2), kind (1), tag (2), body length (4).
const HEADER: usize = 17;

fn hwm_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|kb| kb.parse().ok())
        })
        .unwrap_or(0)
}

fn reset_hwm() {
    let _ = std::fs::write("/proc/self/clear_refs", "5");
}

fn no_panic(r: &Result<(), EpochError>, what: &str) {
    assert!(r.is_err(), "{what}: accepted");
    assert!(
        !matches!(r, Err(EpochError::Panicked(_))),
        "{what}: foreign code panicked"
    );
}

#[test]
fn hostile_proof_bytes_are_rejected_without_panics() {
    let sys = System::new();
    let pc = pd(70);
    let t0 = sys.root(0, sys.r0, false);
    let b0 = sys.base(&t0, &pc);
    let t1 = sys.root(1, b0.chain().r, false);
    let c1 = sys.step(&b0, &sys.b.relation.verifier, &t1, &pc);
    let v =
        EpochVerifier::with_relations(common::SET, sys.b.relation.clone(), sys.c.relation.clone())
            .expect("verifier");
    let st = u32s(&c1.chain());
    let good = bytes(&sys.c.relation, &c1.proof);
    let n = good.len();
    v.verify_elements(&st, &proof(&good)).expect("honest");
    let check = |b: &[u8], what: &str| {
        let r = v.verify_elements(&st, &proof(b));
        no_panic(&r, what);
        let d = sys.c.relation.decode_proof(b).map(|_| ());
        if let Err(EpochError::Panicked(_)) = d {
            panic!("{what}: decoder panicked");
        }
    };
    eprintln!("proof {n} bytes");

    // Truncations: every length up to the header and the first body fields, then a stride
    // through the body, and the last bytes.
    let mut lens: Vec<usize> = (0..=HEADER + 64).collect();
    lens.extend((HEADER + 64..n).step_by(n / 97 + 1));
    lens.extend(n.saturating_sub(64)..n);
    for l in lens {
        let r = sys.c.relation.decode_proof(&good[..l]);
        assert!(
            matches!(r, Err(EpochError::Malformed(_))),
            "truncation to {l} bytes not a decoding error"
        );
    }
    // Bit flips in the header: always a decoding error.
    for i in 0..HEADER {
        for bit in 0..8 {
            let mut b = good.clone();
            b[i] ^= 1 << bit;
            assert!(
                sys.c.relation.decode_proof(&b).is_err(),
                "header flip {i}.{bit} decoded"
            );
            check(&b, "header flip");
        }
    }
    // Bit flips in the body: a decoding error or a rejected proof.
    let mut rng = StdRng::seed_from_u64(0xdec0de);
    for k in 0..300 {
        let i = if k < 64 {
            HEADER + k
        } else {
            rng.random_range(HEADER..n)
        };
        let mut b = good.clone();
        b[i] ^= 1 << rng.random_range(0..8u32);
        check(&b, &format!("body flip at {i}"));
    }
    // Trailing bytes and an oversize body length.
    for extra in [1usize, 4, 100] {
        let mut b = good.clone();
        b.extend(std::iter::repeat_n(0u8, extra));
        assert!(sys.c.relation.decode_proof(&b).is_err());
        check(&b, "trailing bytes");
    }
    for len in [u32::MAX, u32::try_from(2 * n).expect("len"), 0] {
        let mut b = good.clone();
        b[13..17].copy_from_slice(&len.to_le_bytes());
        check(&b, "body length");
    }
    // Non-canonical field elements in the attached statement (found by its encoding).
    let pat: Vec<u8> = st[..4].iter().flat_map(|x| x.to_le_bytes()).collect();
    let off = good
        .windows(pat.len())
        .position(|w| w == pat.as_slice())
        .expect("attached statement in the encoding");
    assert!(off >= HEADER);
    for i in [0usize, 3, 20, 40, 55] {
        for bad in [
            kd_crypto::poseidon::P,
            u32::MAX,
            st[i] + kd_crypto::poseidon::P,
        ] {
            let mut b = good.clone();
            b[off + 4 * i..off + 4 * i + 4].copy_from_slice(&bad.to_le_bytes());
            assert!(
                sys.c.relation.decode_proof(&b).is_err(),
                "non-canonical statement element {i} decoded"
            );
            check(&b, "non-canonical element");
        }
    }
    // Hostile container lengths allocate boundedly: the statement's length prefix (the 4
    // bytes before it) and the length of the next container set to huge values.
    reset_hwm();
    let before = hwm_kb();
    for at in [off - 4, off + 4 * 56] {
        for len in [u32::MAX, 1 << 30, 1 << 24] {
            let mut b = good.clone();
            if at + 4 <= b.len() {
                b[at..at + 4].copy_from_slice(&len.to_le_bytes());
                check(&b, "hostile container length");
            }
        }
    }
    let grown = hwm_kb().saturating_sub(before);
    eprintln!("peak RSS growth while decoding hostile lengths: {grown} kB");
    assert!(
        grown < 256 * 1024,
        "decoding hostile lengths grew RSS by {grown} kB"
    );
    // Random bytes, bare and behind a valid header.
    for k in 0..400 {
        let len = rng.random_range(0..4096usize);
        let mut b: Vec<u8> = (0..len).map(|_| rng.random()).collect();
        if k % 2 == 1 && len >= HEADER {
            b[..HEADER].copy_from_slice(&good[..HEADER]);
            let body = u32::try_from(len - HEADER).expect("len");
            b[13..17].copy_from_slice(&body.to_le_bytes());
        }
        check(&b, "random bytes");
    }
    // The honest bytes still verify (nothing above mutated shared state).
    v.verify_elements(&st, &proof(&good))
        .expect("honest after fuzzing");
}
