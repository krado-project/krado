//! Leaf gadgets against their native counterparts (run-only): limb arithmetic, `varint_len`,
//! note append (kd-core `Frontier`), nullifier insertion (kd-consensus `NullifierTree`), the
//! coinbase queue (`CoinbaseQueue`), the header-record tree (`econ::record_root`), coinbase
//! commitments (kd-core), the implied fee (`weight::implied_fee`), the anchor window; the
//! constants the circuit hard-codes.

mod leaf_kit;

use std::collections::BTreeMap;

use kd_consensus::cbq::CoinbaseQueue;
use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::imt::NullifierTree;
use kd_consensus::params::Params;
use kd_core::tree::Frontier;
use kd_core::types::{Output, Shape, Tx};
use kd_crypto::poseidon::{DS_CBRCM, DS_CBRHO, DS_CM};
use kd_epoch::config::F;
use kd_epoch::gadgets::arith::{bits, bits_of_limbs, limb_add, limb_sub, suffix_or, varint_len};
use kd_epoch::gadgets::basic::h_circuit;
use kd_epoch::gadgets::items::{Consts, anchor_window, implied_fee_circuit, plain_tx_len};
use kd_epoch::gadgets::trees::{NfInsertTargets, cbq_root, nf_insert, note_append, record_root};
use kd_epoch::leaf::OpCounts;
use kd_epoch::native::Record;
use kd_epoch::statement::{Dig8, Digest, Wide, bytes_of, elements_n};
use leaf_kit::{
    Harness, Nfs, Notes, Queue, fake_cm, limbs, queue_digest, rec_elements, record_tree,
};
use p3_field::PrimeCharacteristicRing;

fn wide_bytes(w: &Wide) -> [u8; kd_core::field::WIDE_BYTES] {
    bytes_of(w).try_into().expect("40 bytes")
}

fn dig8_bytes(w: &Dig8) -> [u8; 36] {
    bytes_of(w).try_into().expect("32 bytes")
}

fn ok(r: Result<OpCounts, String>) -> OpCounts {
    r.unwrap_or_else(|e| panic!("honest circuit rejected: {e}"))
}

// ---------------------------------------------------------------------------- limbs

fn add_case(a: u128, b: u128, n: usize, tamper: bool) -> Result<OpCounts, String> {
    let mut h = Harness::new();
    let x = h.input(&limbs(a, n));
    let y = h.input(&limbs(b, n));
    let (s, c) = limb_add(&mut h.cb, &x, &y).expect("build");
    let bits = u32::try_from(16 * n).expect("bits");
    let (sum, carry) = if bits == 128 {
        a.overflowing_add(b)
    } else {
        let s = a + b;
        (s & ((1u128 << bits) - 1), s >> bits != 0)
    };
    let sum = if tamper { sum ^ 1 } else { sum };
    h.expect(&s, &limbs(sum, n));
    h.expect(&[c], &[F::from_bool(carry)]);
    h.run()
}

fn sub_case(a: u128, b: u128, n: usize) -> Result<OpCounts, String> {
    let mut h = Harness::new();
    let x = h.input(&limbs(a, n));
    let y = h.input(&limbs(b, n));
    let (d, nb) = limb_sub(&mut h.cb, &x, &y).expect("build");
    let bits = u32::try_from(16 * n).expect("bits");
    let mask = if bits == 128 {
        u128::MAX
    } else {
        (1u128 << bits) - 1
    };
    h.expect(&d, &limbs(a.wrapping_sub(b) & mask, n));
    h.expect(&[nb], &[F::from_bool(a >= b)]);
    h.run()
}

#[test]
fn limb_arithmetic_edges() {
    let m64 = u128::from(u64::MAX);
    for (a, b, n) in [
        (0, 0, 4),
        (0xffff, 1, 4),
        (m64, 0, 4),
        (m64, 1, 4),
        (m64, m64, 4),
        (0x1234_5678_9abc_def0, 0x0fed_cba9_8765_4321, 4),
        (u128::MAX, 1, 8),
        (u128::MAX, 0, 8),
        (1 << 64, (1 << 64) - 1, 8),
    ] {
        let c = ok(add_case(a, b, n, false));
        assert!(add_case(a, b, n, true).is_err(), "tampered sum accepted");
        ok(sub_case(a, b, n));
        ok(sub_case(b, a, n));
        if a == 0xffff {
            eprintln!("limb_add over {n} limbs: {c:?}");
        }
    }
}

// ---------------------------------------------------------------------------- varint

#[test]
fn varint_len_matches_kd_core() {
    let mut vals = vec![0u64, 1, 127, 128, u64::MAX, u64::MAX - 1];
    for j in 1..=9u32 {
        let p = 1u64 << (7 * j);
        vals.extend([p - 1, p, p + 1]);
    }
    for v in vals {
        let mut h = Harness::new();
        let l = h.input(&limbs(u128::from(v), 4));
        let b = bits_of_limbs(&mut h.cb, &l).expect("bits");
        let s = suffix_or(&mut h.cb, &b, 7);
        let n = varint_len(&mut h.cb, 64, &s);
        let want = kd_core::wire::varint_len(v) as u64;
        h.expect(&[n], &[F::from_u64(want)]);
        ok(h.run());
        let mut h = Harness::new();
        let l = h.input(&limbs(u128::from(v), 4));
        let b = bits_of_limbs(&mut h.cb, &l).expect("bits");
        let s = suffix_or(&mut h.cb, &b, 7);
        let n = varint_len(&mut h.cb, 64, &s);
        h.expect(&[n], &[F::from_u64(want + 1)]);
        assert!(h.run().is_err(), "wrong varint_len accepted for {v}");
    }
    // 11-bit values (out_index).
    for v in [0u64, 127, 128, 1023, 1024] {
        let mut h = Harness::new();
        let x = h.input(&[F::from_u64(v)]);
        let b = bits(&mut h.cb, x[0], 11).expect("bits");
        let s = suffix_or(&mut h.cb, &b, 7);
        let n = varint_len(&mut h.cb, 11, &s);
        h.expect(&[n], &[F::from_u64(kd_core::wire::varint_len(v) as u64)]);
        ok(h.run());
    }
}

// ---------------------------------------------------------------------------- note tree

fn append_case(
    notes: &Notes,
    cm: &Wide,
    count: u64,
    flag: bool,
    sib_tamper: bool,
) -> Result<OpCounts, String> {
    let mut after = notes.clone();
    let mut w = after.append(cm);
    if sib_tamper {
        w.siblings[3][0] += F::ONE;
    }
    let mut h = Harness::new();
    let f = h.bools(&[flag]);
    let root = h.input(&notes.tree.root());
    let cnt = h.bits(count, 33);
    let c = h.input(cm);
    let sib: Vec<Vec<_>> = w.siblings.iter().map(|s| h.input(s)).collect();
    let (r, n) = note_append(&mut h.cb, f[0], &root, &cnt, &c, &sib).expect("build");
    let (want_root, want_count) = if flag {
        (after.tree.root(), count + 1)
    } else {
        (notes.tree.root(), count)
    };
    h.expect(&r, &want_root);
    let nb: Vec<F> = (0..33)
        .map(|i| F::from_bool((want_count >> i) & 1 == 1))
        .collect();
    h.expect(&n, &nb);
    h.run()
}

#[test]
fn note_append_matches_frontier() {
    let c = PoseidonCrypto;
    let empty = kd_core::tree::empty_roots(&c);
    let mut fr = Frontier::default();
    let mut notes = Notes::default();
    for k in 0..6 {
        let cm = fake_cm(2, k);
        fr.append(&c, wide_bytes(&cm)).expect("append");
        notes.append(&cm);
        let r: Wide = elements_n(&fr.root(&c, &empty)).expect("root");
        assert_eq!(r, notes.tree.root(), "model note root after {k}");
    }
    let cm = fake_cm(3, 0);
    let n = ok(append_case(&notes, &cm, notes.count, true, false));
    eprintln!("note append (depth 32): {n:?}");
    ok(append_case(&notes, &cm, notes.count, false, false));
    // Inactive: anything goes for the witness.
    ok(append_case(&notes, &cm, notes.count, false, true));
    assert!(
        append_case(&notes, &cm, notes.count, true, true).is_err(),
        "wrong sibling"
    );
    assert!(
        append_case(&notes, &cm, notes.count - 1, true, false).is_err(),
        "occupied slot"
    );
    // A full tree (note_count = 2^32) cannot append.
    assert!(
        append_case(&notes, &cm, 1 << 32, true, false).is_err(),
        "full tree"
    );
}

// ---------------------------------------------------------------------------- nullifier tree

fn nf(x: u32, top: u32) -> Dig8 {
    let mut v = [F::ZERO; 9];
    v[0] = F::from_u32(x);
    v[3] = F::from_u32(x ^ 0x55);
    v[7] = F::from_u32(top);
    v
}

fn insert_case(
    nfs: &Nfs,
    v: &Dig8,
    low: Option<usize>,
    count: u64,
    tamper: bool,
) -> Result<OpCounts, String> {
    let mut after = nfs.clone();
    let mut w = match low {
        Some(i) => after.insert_with_low(v, i),
        None => after.insert(v).expect("fresh"),
    };
    if tamper {
        w.low_siblings[5][2] += F::ONE;
    }
    let mut h = Harness::new();
    let f = h.bools(&[true]);
    let root = h.input(&nfs.tree.root());
    let cnt = h.bits(count, 41);
    let vv = h.input(v);
    let t = NfInsertTargets {
        low_value: h.input(&w.low_value),
        low_next: h.input(&w.low_next),
        low_bits: h.bits(w.low_index, 40),
        low_sib: w.low_siblings.iter().map(|s| h.input(s)).collect(),
        new_sib: w.new_siblings.iter().map(|s| h.input(s)).collect(),
    };
    let (r, _) = nf_insert(&mut h.cb, f[0], &root, &cnt, &vv, &t).expect("build");
    h.expect(&r, &after.tree.root());
    h.run()
}

#[test]
fn nullifier_insertion_matches_nullifier_tree() {
    let c = PoseidonCrypto;
    let mut nt = NullifierTree::new(&c);
    let mut nfs = Nfs::default();
    let r0: Wide = elements_n(&nt.root()).expect("root");
    assert_eq!(r0, nfs.tree.root(), "sentinel tree");
    for (x, top) in [(5, 9), (1, 3), (7, 9), (2, 100), (6, 9)] {
        let v = nf(x, top);
        let mut d = nt.begin();
        nt.insert(&mut d, &dig8_bytes(&v)).expect("native insert");
        nt.commit(&c, d);
        nfs.insert(&v).expect("model insert");
        let r: Wide = elements_n(&nt.root()).expect("root");
        assert_eq!(r, nfs.tree.root(), "model nullifier root");
    }
    // Between existing values, below every value, above every value (next = +∞).
    for v in [nf(8, 9), nf(1, 1), nf(1, 1000)] {
        let n = ok(insert_case(&nfs, &v, None, nfs.count(), false));
        eprintln!("nullifier insertion (depth 40): {n:?}");
    }
    assert!(
        insert_case(&nfs, &nf(8, 9), None, nfs.count(), true).is_err(),
        "wrong sibling"
    );
    assert!(
        insert_case(&nfs, &nf(8, 9), None, nfs.count() - 1, false).is_err(),
        "occupied slot"
    );
    // Double spend: v already in the set, with its predecessor or its own leaf as low leaf.
    let v = nf(7, 9);
    let pred = nfs.leaves.iter().position(|l| l.1 == v).expect("pred");
    let own = nfs.leaves.iter().position(|l| l.0 == v).expect("own");
    assert!(
        insert_case(&nfs, &v, Some(pred), nfs.count(), false).is_err(),
        "double spend (pred)"
    );
    assert!(
        insert_case(&nfs, &v, Some(own), nfs.count(), false).is_err(),
        "double spend (own)"
    );
    // A low leaf that is not the predecessor (lu < v).
    assert!(
        insert_case(&nfs, &nf(8, 9), Some(0), nfs.count(), false).is_err(),
        "wrong low leaf"
    );
    // The zero nullifier is never accepted.
    assert!(
        insert_case(&nfs, &[F::ZERO; 9], Some(0), nfs.count(), false).is_err(),
        "zero nullifier"
    );
}

// ---------------------------------------------------------------------------- queue, records

#[test]
fn queue_and_record_trees_match_native() {
    let c = PoseidonCrypto;
    let mut cq = CoinbaseQueue::genesis(&c);
    let mut q = Queue::default();
    q.write(0, queue_digest(0, &[]));
    for h in 1..=70u64 {
        let cms: Vec<Wide> = (0..h % 4).map(|k| fake_cm(h, k)).collect();
        let bytes: Vec<[u8; kd_core::field::WIDE_BYTES]> = cms.iter().map(wide_bytes).collect();
        let want: Digest = elements_n(&kd_consensus::cbq::queue_digest(&c, h, &bytes)).expect("q");
        assert_eq!(queue_digest(h, &cms), want, "queue digest {h}");
        cq.commit(&c, h, bytes);
        q.write(h, want);
        let r: Digest = elements_n(&cq.root()).expect("root");
        assert_eq!(r, q.tree.root(), "cbq root after {h}");
    }
    for (slot, tamper) in [(5u64, false), (63, false), (5, true)] {
        let mut h = Harness::new();
        let leaf = h.input(&q.slot(slot));
        let p = q.path(slot);
        let sib: Vec<Vec<_>> = p.siblings.iter().map(|s| h.input(s)).collect();
        let b = h.bits(if tamper { slot ^ 1 } else { slot }, 6);
        let r = cbq_root(&mut h.cb, &leaf, &sib, &b).expect("build");
        h.expect(&r, &q.tree.root());
        assert_eq!(h.run().is_ok(), !tamper, "cbq path {slot} tamper {tamper}");
    }

    // P_E of epoch 1 (mainnet: heights 620 … 1439).
    let params = Params::mainnet();
    let rec = |h: u64| Record {
        height: h,
        block_id: [u8::try_from(h % 200).expect("byte"); 48],
        state_root: [3; kd_core::field::PROOF_DIGEST_BYTES],
        f_min: u128::from(h) * 7 + 1,
        w_prime: h * 1000,
        fees: u128::from(h) << 70,
        cb_total: u128::from(h) * 12345,
        payouts: (0..h % 5).map(|i| h * 10 + i).collect(),
    };
    let base = 620u64;
    let mut recs = BTreeMap::new();
    for h in 620..=1439u64 {
        recs.insert(h - base, rec_elements(&rec(h)));
    }
    let tree = record_tree(&recs);
    let native =
        kd_consensus::econ::record_root(&c, &params, 1, |h| Some(rec(h).digest())).expect("P_E");
    let p: Digest = elements_n(&native).expect("P");
    assert_eq!(tree.root(), p, "P_E");
    for (slot, tamper) in [(0u64, false), (819, false), (377, true)] {
        let mut h = Harness::new();
        let r = h.input(&recs[&slot]);
        let sib: Vec<Vec<_>> = tree.siblings(slot).iter().map(|s| h.input(s)).collect();
        let b = h.bits(if tamper { slot + 1 } else { slot }, 10);
        let root = record_root(&mut h.cb, &r, &sib, &b).expect("build");
        h.expect(&root, &p);
        let res = h.run();
        assert_eq!(res.is_ok(), !tamper, "record path {slot} tamper {tamper}");
        if slot == 0 {
            eprintln!("record opening (depth 10): {:?}", res.expect("ok"));
        }
    }
}

// ---------------------------------------------------------------------------- coinbase cm

#[test]
fn coinbase_commitment_matches_kd_core() {
    for (h0, k, v) in [
        (1000u64, 0u32, 1u64),
        (65_536 + 7, 1023, u64::MAX),
        (60, 5, 0),
    ] {
        let pd = leaf_kit::pd(k + 3);
        let want = leaf_kit::coinbase_cm(&pd, v, h0, k);
        let mut hn = Harness::new();
        let pdi = hn.input(&pd);
        let vi = hn.input(&limbs(u128::from(v), 4));
        let mut x = hn.input(&limbs(u128::from(h0), 4));
        x.extend(hn.input(&[F::from_u32(k)]));
        let rho = h_circuit(&mut hn.cb, DS_CBRHO, &x, kd_epoch::statement::DIG8).expect("rho");
        let rcm = h_circuit(&mut hn.cb, DS_CBRCM, &x, kd_epoch::statement::DIG8).expect("rcm");
        let mut y = pdi;
        y.extend(vi);
        y.extend(rho);
        y.extend(rcm);
        let cm = h_circuit(&mut hn.cb, DS_CM, &y, kd_epoch::statement::WIDE).expect("cm");
        hn.expect(&cm, &want);
        ok(hn.run());
    }
}

// ---------------------------------------------------------------------------- fee, window

fn tx_of(n_in: usize, fc: [bool; 2]) -> Tx {
    let out = |f: bool| Output {
        cm: [0; kd_core::field::WIDE_BYTES],
        tag: [1; 8],
        enc_v: [2; 8],
        kem_ct: f.then(|| Box::new([4u8; kd_core::types::KEM_CT_BYTES])),
    };
    Tx {
        shape: if n_in == 8 {
            Shape::EightToTwo
        } else {
            Shape::TwoToTwo
        },
        fee_tier: 0,
        anchor: 0,
        nullifiers: vec![[1; 36]; n_in],
        outputs: [out(fc[0]), out(fc[1])],
    }
}

fn fee_case(
    shape: usize,
    tier: usize,
    kind: [bool; 2],
    f_min: u128,
    flag: bool,
    want: Option<u64>,
) -> Result<OpCounts, String> {
    let c = Consts::v1();
    let mut h = Harness::new();
    let f = h.bools(&[flag]);
    let t: Vec<bool> = (0..4).map(|j| j == tier).collect();
    let ti = h.bools(&t);
    let ki = h.bools(&kind);
    let fm = h.input(&limbs(f_min, 8));
    let (fee, nominal) =
        implied_fee_circuit(&mut h.cb, &c, shape, f[0], &ti, &ki, &fm).expect("build");
    h.expect(&[nominal], &[F::from_u64(c.nominal(shape, kind))]);
    if let Some(w) = want {
        h.expect(&fee, &limbs(u128::from(w), 4));
    }
    h.run()
}

#[test]
fn implied_fee_matches_weight_rules() {
    let p = Params::mainnet();
    let c = Consts::v1();
    for (shape, n_in) in [(0usize, 2usize), (1, 8)] {
        assert_eq!(
            plain_tx_len(n_in),
            tx_of(n_in, [false; 2]).encode().len() as u64
        );
        for k in 0..4u8 {
            let kind = [k & 1 == 1, k & 2 == 2];
            let tx = tx_of(n_in, kind);
            let nominal = kd_consensus::weight::nominal_weight(
                &p,
                tx.encode().len() as u64,
                p.witness_max[shape],
            );
            assert_eq!(c.nominal(shape, kind), nominal, "nominal {n_in} {kind:?}");
            for tier in 0..4usize {
                for f_min in [1u128, 3, 0xffff, 0x1_0000, 123_456_789] {
                    let want =
                        kd_consensus::weight::implied_fee(&p, tier, f_min, nominal).expect("fee");
                    let want = u64::try_from(want).expect("u64");
                    let n = ok(fee_case(shape, tier, kind, f_min, true, Some(want)));
                    if k == 0 && tier == 0 && f_min == 1 {
                        eprintln!("implied fee ({n_in} inputs): {n:?}");
                    }
                }
                // The 2^64 bound.
                let m = u128::from(p.fee_tiers[tier]) * u128::from(nominal);
                let top = u128::from(u64::MAX) / m;
                let want = u64::try_from(top * m).expect("u64");
                ok(fee_case(shape, tier, kind, top, true, Some(want)));
                assert!(
                    fee_case(shape, tier, kind, top + 1, true, None).is_err(),
                    "fee ≥ 2^64"
                );
                ok(fee_case(shape, tier, kind, top + 1, false, None));
                assert!(
                    fee_case(shape, tier, kind, 1 << 64, true, None).is_err(),
                    "F_min ≥ 2^64"
                );
            }
        }
    }
    // A wrong fee is rejected.
    assert!(
        fee_case(0, 1, [false; 2], 3, true, Some(1)).is_err(),
        "wrong fee"
    );
}

fn window_case(h: u64, a: u64, flag: bool) -> bool {
    let c = Consts::v1();
    let mut hn = Harness::new();
    let f = hn.bools(&[flag]);
    let hl = hn.input(&limbs(u128::from(h), 4));
    let al = hn.input(&limbs(u128::from(a), 4));
    anchor_window(&mut hn.cb, &c, f[0], &hl, &al).expect("build");
    hn.run().is_ok()
}

#[test]
fn anchor_window_edges() {
    let w = Consts::v1().anchor_window;
    for (h, a, want) in [
        (1000, 999, true),
        (1000, 1000 - w, true),
        (1000, 999 - w, false),
        (1000, 1000, false),
        (1000, 1001, false),
        (1000, 0, false),
        (65_536 + 5, 65_536 - 50, true),
        (1 << 32, (1 << 32) - 1, true),
        (u64::MAX, u64::MAX - 1, true),
        (5, 0, true),
        (0, 0, false),
    ] {
        assert_eq!(window_case(h, a, true), want, "h = {h}, a = {a}");
        assert!(window_case(h, a, false), "inactive h = {h}, a = {a}");
    }
}

// ---------------------------------------------------------------------------- constants

#[test]
fn hard_coded_constants_agree_with_devnet() {
    let m = Params::mainnet();
    let d = Params::devnet();
    assert_eq!(Consts::of(&d), Consts::of(&m));
    assert_eq!(d.min_coinbase_output, m.min_coinbase_output);
    assert_eq!(d.anchor_window, m.anchor_window);
    assert_eq!(d.perm_mult, m.perm_mult);
    assert_eq!(d.witness_discount, m.witness_discount);
    assert_eq!(d.fee_tiers, m.fee_tiers);
    assert_eq!(d.witness_max, m.witness_max);
    Consts::v1().check().expect("constants fit");
    // 3 + 36·n_in + 136 bytes (D337; two 52-byte `cm`, D369).
    assert_eq!(plain_tx_len(2), 211);
    assert_eq!(plain_tx_len(8), 427);
}
