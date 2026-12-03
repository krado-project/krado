//! `L2` and `L8` leaves with real transaction proofs (`kd_circuit::testkit::build_tx` with
//! the implied fee as the input/output difference): the anchor, the implied fee, nullifier
//! insertions and output appends against the native model; proven and verified under `TEST`;
//! tampered transaction witnesses rejected.

mod leaf_kit;

use std::sync::Arc;

use kd_circuit::codec::TxProof;
use kd_epoch::config::F;
use kd_epoch::gadgets::items::Consts;
use kd_epoch::leaf::{self, LeafCircuit, Template, TxContext};
use kd_epoch::native::witness::{BoundaryW, LeafWitness, SlotW, TxW};
use kd_epoch::statement::{Dig8, Digest};
use kd_epoch::system::ParamSet;
use leaf_kit::{Model, leaf, pd};
use p3_field::PrimeCharacteristicRing;

const TIER: u8 = 1;
const F_A: u128 = 3;

fn tx_proof(n_in: usize, seed: u64, fee: u64) -> (Arc<TxProof>, Vec<F>) {
    let ins = vec![(10_000_000_000u64, false); n_in];
    let total: u64 = ins.iter().map(|x| x.0).sum();
    let t = kd_circuit::testkit::build_tx(seed, &ins, [total / 2, total - total / 2 - fee]);
    let bytes = kd_circuit::StarkProver::with_params(ParamSet::TEST.tx)
        .insecure_seeded(seed)
        .prove_bytes(&t.statement, &t.witness)
        .expect("tx proof");
    let proof = kd_circuit::codec::decode(&bytes).expect("decode");
    let pv = kd_circuit::witness::public_values(&t.statement).expect("pv");
    (Arc::new(proof), pv)
}

fn fee(shape: usize) -> u64 {
    let c = Consts::v1();
    let t = c.fee_tiers[usize::from(TIER)];
    u64::try_from(u128::from(t) * F_A * u128::from(c.nominal(shape, [false; 2]))).expect("fee")
}

/// A named mutation of a valid witness (one violated rule).
type Case = (&'static str, fn(&mut LeafWitness));

fn boundary(b: BoundaryW) -> SlotW {
    SlotW::Boundary(Box::new(b))
}

fn inactive() -> SlotW {
    boundary(BoundaryW::default())
}

/// An `L2` leaf: Open(1000), -, tx (anchor a1), -, tx (anchor a2), Close(1000) + Open(1001).
fn l2(txs: &[(Arc<TxProof>, Vec<F>)], a: [u64; 2]) -> (LeafWitness, Digest) {
    let mut m = Model::new(1, 999, |_| 0);
    let start = m.rho();
    let open = Some(m.open());
    let s0 = boundary(BoundaryW {
        open,
        ..BoundaryW::default()
    });
    let t1 = m.tx(txs[0].0.clone(), txs[0].1.clone(), 2, a[0], TIER, F_A);
    let t2 = m.tx(txs[1].0.clone(), txs[1].1.clone(), 2, a[1], TIER, F_A);
    let rec = Some(m.record_w(1000));
    let close = Some(m.close(0));
    let open = Some(m.open());
    let s5 = boundary(BoundaryW {
        rec,
        close,
        open,
        ..BoundaryW::default()
    });
    let slots = vec![
        s0,
        inactive(),
        SlotW::Tx(Some(Box::new(t1))),
        inactive(),
        SlotW::Tx(Some(Box::new(t2))),
        s5,
    ];
    let mut w = [leaf(Template::L2, 1, start, slots, None)];
    m.finish(&mut w);
    let [w] = w;
    (w, m.rho().digest())
}

fn txw(w: &mut LeafWitness, i: usize) -> &mut TxW {
    match &mut w.slots[i] {
        SlotW::Tx(Some(t)) => t,
        _ => panic!("not an active tx slot"),
    }
}

fn runs(c: &LeafCircuit, tx: &TxContext, w: &LeafWitness, pd: &Dig8) -> bool {
    match c.run(tx, w, 2, pd) {
        Ok(_) => true,
        Err(e) => {
            eprintln!(
                "  rejected: {}",
                e.to_string().chars().take(200).collect::<String>()
            );
            false
        }
    }
}

#[test]
fn l2_and_l8_with_transaction_proofs() {
    let set = ParamSet::TEST;
    let tx = TxContext::new(set.tx).expect("tx context");
    let payee = pd(5);
    let txs = vec![tx_proof(2, 11, fee(0)), tx_proof(2, 12, fee(0))];

    // L2: honest, proven and verified.
    let p2 = leaf::build(&set, &tx, Template::L2).expect("L2");
    let (w, d_out) = l2(&txs, [995, 900]);
    let proof = p2.prove(&tx, &w, 2, &payee).expect("prove L2");
    p2.relation
        .verify(&proof, &w.statement(&d_out, 2, &payee).to_elements())
        .expect("verify L2");

    // One violated rule per case.
    let cases: [Case; 7] = [
        ("fee tier", |w| txw(w, 2).fee_tier = 0),
        ("first-contact bit", |w| txw(w, 2).first_contact[1] = true),
        ("anchor state", |w| txw(w, 2).sigma_a.note_count += 1),
        ("low-leaf index", |w| txw(w, 2).nfs[1].low_index += 1),
        ("output append sibling", |w| {
            txw(w, 4).cms[1].siblings[7][0] += F::ONE
        }),
        ("statement of another proof", |w| {
            let v = txw(w, 4).public_values.clone();
            txw(w, 2).public_values = v;
        }),
        ("transaction before Open", |w| {
            w.slots.swap(0, 2);
        }),
    ];
    for (name, f) in cases {
        let mut x = w.clone();
        f(&mut x);
        eprintln!("case: {name}");
        assert!(!runs(&p2.circuit, &tx, &x, &payee), "accepted: {name}");
    }
    // A consistent leaf whose anchor is outside the window (h − a = 101) or at h.
    for a in [899, 1000] {
        let (x, _) = l2(&txs, [995, a]);
        assert!(!runs(&p2.circuit, &tx, &x, &payee), "accepted: anchor {a}");
    }
    let (x, _) = l2(&txs, [995, 999]);
    assert!(runs(&p2.circuit, &tx, &x, &payee), "anchor h − 1");

    // fees_acc + fee < 2^128 at item level: an open start at the bound passes, one more fails.
    for (over, want) in [(0u128, true), (1, false)] {
        let mut m = Model::new(1, 999, |_| 0);
        m.open();
        m.acc.as_mut().expect("open").fees = u128::MAX - u128::from(fee(0)) + over;
        let start = m.rho();
        let t1 = m.tx(txs[0].0.clone(), txs[0].1.clone(), 2, 995, TIER, F_A);
        let slots = vec![
            inactive(),
            inactive(),
            SlotW::Tx(Some(Box::new(t1))),
            inactive(),
            SlotW::Tx(None),
            inactive(),
        ];
        let mut wf = [leaf(Template::L2, 1, start, slots, None)];
        m.finish(&mut wf);
        assert_eq!(
            runs(&p2.circuit, &tx, &wf[0], &payee),
            want,
            "fees_acc over by {over}"
        );
    }

    // L8: Open(1000), -, tx, Close(1000), -.
    let t8 = tx_proof(8, 13, fee(1));
    let p8 = leaf::build(&set, &tx, Template::L8).expect("L8");
    let mut m = Model::new(1, 999, |_| 0);
    let start = m.rho();
    let open = Some(m.open());
    let s0 = boundary(BoundaryW {
        open,
        ..BoundaryW::default()
    });
    let t = m.tx(t8.0, t8.1, 8, 950, TIER, F_A);
    let rec = Some(m.record_w(1000));
    let close = Some(m.close(7));
    let s3 = boundary(BoundaryW {
        rec,
        close,
        ..BoundaryW::default()
    });
    let slots = vec![s0, inactive(), SlotW::Tx(Some(Box::new(t))), s3, inactive()];
    let mut w = [leaf(Template::L8, 1, start, slots, None)];
    m.finish(&mut w);
    let [w] = w;
    let proof = p8.prove(&tx, &w, 2, &payee).expect("prove L8");
    p8.relation
        .verify(
            &proof,
            &w.statement(&m.rho().digest(), 2, &payee).to_elements(),
        )
        .expect("verify L8");
    let mut x = w.clone();
    txw(&mut x, 2).nfs.pop();
    assert!(
        p8.circuit.run(&tx, &x, 2, &payee).is_err(),
        "accepted: missing nullifier"
    );
}
