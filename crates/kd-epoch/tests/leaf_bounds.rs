//! Accumulator bounds at item level (run-only): `weight_acc < 2^64`, `cb_acc < 2^128` and
//! `grp_acc < 2^64` are enforced by the item that would push them over (a start state at the
//! bound passes, one unit more is refused); a coinbase value given as oversized limbs
//! (`v ≥ 2^64` or a limb `≥ 2^16`) is refused in-circuit.

mod leaf_kit;

use kd_epoch::config::{Challenge, F};
use kd_epoch::gadgets::basic::Cb;
use kd_epoch::gadgets::items::{CoinbaseOut, Consts, Rec};
use kd_epoch::gadgets::state::St;
use kd_epoch::geometry::enable_ops;
use kd_epoch::leaf::{self, LeafCircuit, Template, TxContext};
use kd_epoch::native::Record;
use kd_epoch::native::witness::{AccW, BoundaryW, LeafWitness, RecordW, SlotW};
use kd_epoch::system::ParamSet;
use leaf_kit::{Model, leaf, pad, pd};
use p3_field::PrimeCharacteristicRing;

const MINER: u64 = 2_000_000;

fn runs(c: &LeafCircuit, tx: &TxContext, w: &LeafWitness) -> bool {
    match c.run(tx, w, 3, &pd(42)) {
        Ok(_) => true,
        Err(e) => {
            let s = e.to_string();
            eprintln!("  rejected: {}", s.chars().take(160).collect::<String>());
            assert!(!s.contains("leaf witness"), "refused at witness fill: {s}");
            false
        }
    }
}

/// A record of height `h` with the payouts of its claims (the block is not closed here).
fn record(h: u64, payouts: &[u64]) -> Record {
    Record {
        height: h,
        block_id: [1; 48],
        state_root: [2; kd_core::field::PROOF_DIGEST_BYTES],
        f_min: 1,
        w_prime: 0,
        fees: 0,
        cb_total: 0,
        payouts: payouts.to_vec(),
    }
}

/// A `BL` leaf starting at the open block 1000 (accumulator set by `acc`) with up to two
/// coinbase outputs `(v, advance)` of a block with `n_out` outputs and claims `payouts`.
fn outs_leaf(
    acc: impl Fn(&mut AccW),
    n_out: u32,
    payouts: &[u64],
    outs: &[(u64, bool)],
) -> LeafWitness {
    let mut m = Model::new(1, 999, |_| 0);
    m.open();
    acc(m.acc.as_mut().expect("open"));
    let start = m.rho();
    m.coinbase(n_out, payouts);
    m.put_record(&record(1000, payouts));
    let mut o = [None, None];
    for (i, &(v, adv)) in outs.iter().enumerate() {
        o[i] = Some(m.out(pd(10 + u32::try_from(i).expect("i")), v, adv));
    }
    let slots = vec![SlotW::Boundary(Box::new(BoundaryW {
        rec: Some(m.record_w(1000)),
        outs: o,
        ..BoundaryW::default()
    }))];
    let mut w = [leaf(Template::Bl, 1, start, pad(Template::Bl, slots), None)];
    m.finish(&mut w);
    let [w] = w;
    w
}

#[test]
fn accumulator_bounds_at_item_level() {
    let tx = TxContext::new(ParamSet::TEST.tx).expect("tx");
    let c = leaf::build_circuit(&tx, Template::Bl).expect("BL");
    let consts = Consts::v1();
    // weight_acc + PERM_MULT · (44 + varint_len(v)) < 2^64 (44-byte pd, D338).
    let add = consts.perm_mult * (consts.pd_bytes + kd_core::wire::varint_len(MINER) as u64);
    for (over, want) in [(0u64, true), (1, false)] {
        let w = outs_leaf(
            |a| a.weight = u64::MAX - add + over,
            1,
            &[],
            &[(MINER, false)],
        );
        assert_eq!(runs(&c, &tx, &w), want, "weight_acc over by {over}");
    }
    // cb_acc + v < 2^128.
    for (over, want) in [(0u128, true), (1, false)] {
        let w = outs_leaf(
            |a| a.cb = u128::MAX - u128::from(MINER) + over,
            1,
            &[],
            &[(MINER, false)],
        );
        assert_eq!(runs(&c, &tx, &w), want, "cb_acc over by {over}");
    }
    // grp_acc + v < 2^64 (two payee outputs of one group).
    for (v2, want) in [(1u64, true), (2, false)] {
        let w = outs_leaf(|_| {}, 2, &[0], &[(u64::MAX - 1, false), (v2, false)]);
        assert_eq!(runs(&c, &tx, &w), want, "grp_acc with second value {v2}");
    }
}

/// One `CoinbaseOut` over an open start state with a payee group (`k_h = 1`), the value given as
/// raw limbs.
fn raw_value_runs(v_limbs: [u32; 4]) -> bool {
    let mut cb = Cb::new();
    enable_ops(&mut cb);
    let (mut st, start, _) = St::start(&mut cb).expect("start");
    let rec = Rec::alloc(&mut cb).expect("rec");
    let out = CoinbaseOut::build(&mut cb, &Consts::v1(), &mut st, &rec).expect("out");
    let n = cb.private_input_count();
    let circuit = cb.build().expect("build");
    let mut buf = vec![Challenge::ZERO; n];
    let mut m = Model::new(1, 999, |_| 0);
    m.open();
    start.fill(&mut buf, &m.rho()).expect("start");
    let mut r = vec![F::ZERO; kd_epoch::native::records::REC_LEN];
    r[leaf_kit::REC_K] = F::ONE;
    let rw = RecordW {
        rec: r,
        slot: 0,
        siblings: vec![[F::ZERO; kd_epoch::config::DIGEST]; 10],
    };
    rec.fill(&mut buf, Some(&rw)).expect("rec");
    let v: Vec<F> = v_limbs.iter().map(|&x| F::from_u32(x)).collect();
    out.fill_raw(&mut buf, 1, false, &pd(1), &v).expect("out");
    let mut runner = circuit.runner();
    runner.set_public_inputs(&[]).expect("publics");
    runner.set_private_inputs(&buf).expect("privates");
    runner.run().is_ok()
}

#[test]
fn oversized_value_limbs_are_refused() {
    assert!(raw_value_runs([0xffff; 4]), "v = 2^64 − 1");
    assert!(
        !raw_value_runs([0, 0, 0, 1 << 16]),
        "v = 2^64 as a limb ≥ 2^16"
    );
    assert!(!raw_value_runs([1 << 16, 0, 0, 0]), "limb 0 = 2^16");
    assert!(
        !raw_value_runs([0xffff, 0xffff, 0xffff, 0x1_ffff]),
        "v ≥ 2^64"
    );
}
