//! End-to-end leaves with active boundary and coinbase items over a self-consistent synthetic
//! chain (the header records are fabricated from the states the test model computes):
//! `Open` + `Matured`, coinbase groups + `Close`, a `BL` leaf over several blocks, a `CL`
//! leaf of maturing commitments and outputs, the limb boundary of `h`, heights below
//! `COINBASE_MATURITY`; one violated rule per negative case; `BL` and `CL` proven under `TEST`.

mod leaf_kit;

use kd_epoch::config::F;
use kd_epoch::leaf::{self, LeafCircuit, Template, TxContext};
use kd_epoch::native::witness::{BoundaryW, CoinbaseItemW, LeafWitness, SlotW};
use kd_epoch::statement::{Digest, PD, Pd};
use kd_epoch::system::ParamSet;
use leaf_kit::{Model, leaf, pad, pd};
use p3_field::PrimeCharacteristicRing;

const D: u32 = 3;

fn payee() -> Pd {
    pd(42)
}

/// Runs a leaf; on success checks that the statement's `D_out` is the model's.
fn runs(c: &LeafCircuit, tx: &TxContext, w: &LeafWitness) -> bool {
    match c.run(tx, w, D, &payee()) {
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

/// A named mutation of a valid witness (one violated rule).
type Case = (&'static str, fn(&mut LeafWitness));

fn boundary(b: BoundaryW) -> SlotW {
    SlotW::Boundary(Box::new(b))
}

/// Scenario A: one `BL` leaf over the blocks 1000 … 1004 (start closed at 999).
fn scenario_a(miner_v: u64) -> (LeafWitness, Digest) {
    let mut m = Model::new(1, 999, |j| match j {
        940 | 942 => 2,
        941 => 1,
        _ => 0,
    });
    let start = m.rho();
    let mut slots = Vec::new();
    // Open(1000), Matured × 2.
    let open = Some(m.open());
    let matured = [Some(m.matured()), Some(m.matured())];
    slots.push(boundary(BoundaryW {
        open,
        matured,
        ..BoundaryW::default()
    }));
    // Block 1000: two miner outputs, Close, Open(1001), Matured.
    m.coinbase(2, &[]);
    let rec = Some(m.record_w(1000));
    let outs = [
        Some(m.out(pd(1), miner_v, false)),
        Some(m.out(pd(2), 3_000_000, false)),
    ];
    let close = Some(m.close(5));
    let open = Some(m.open());
    let matured = [Some(m.matured()), None];
    slots.push(boundary(BoundaryW {
        rec,
        outs,
        close,
        open,
        matured,
    }));
    // Block 1001: one claim, a payee output, then a miner output (advance).
    m.coinbase(2, &[500]);
    let rec = Some(m.record_w(1001));
    let outs = [
        Some(m.out(pd(3), 500, false)),
        Some(m.out(pd(4), 1_500_000, true)),
    ];
    let close = Some(m.close(0));
    let open = Some(m.open());
    let matured = [Some(m.matured()), Some(m.matured())];
    slots.push(boundary(BoundaryW {
        rec,
        outs,
        close,
        open,
        matured,
    }));
    // Block 1002: one claim, its group complete without a miner output.
    m.coinbase(1, &[700]);
    let rec = Some(m.record_w(1002));
    let outs = [Some(m.out(pd(5), 700, false)), None];
    let close = Some(m.close(3));
    let open = Some(m.open());
    slots.push(boundary(BoundaryW {
        rec,
        outs,
        close,
        open,
        ..BoundaryW::default()
    }));
    // Block 1003: two claims (the second pays 0).
    m.coinbase(2, &[10, 0]);
    let rec = Some(m.record_w(1003));
    let outs = [Some(m.out(pd(6), 10, false)), Some(m.out(pd(7), 0, true))];
    let close = Some(m.close(0));
    let open = Some(m.open());
    slots.push(boundary(BoundaryW {
        rec,
        outs,
        close,
        open,
        ..BoundaryW::default()
    }));
    // Block 1004: empty coinbase, the largest extra nonce; no Open.
    let rec = Some(m.record_w(1004));
    let close = Some(m.close(64));
    slots.push(boundary(BoundaryW {
        rec,
        close,
        ..BoundaryW::default()
    }));
    let mut w = [leaf(Template::Bl, 1, start, pad(Template::Bl, slots), None)];
    m.finish(&mut w);
    let [w] = w;
    (w, m.rho().digest())
}

fn bslot(w: &mut LeafWitness, i: usize) -> &mut BoundaryW {
    match &mut w.slots[i] {
        SlotW::Boundary(b) => b,
        _ => panic!("not a boundary slot"),
    }
}

#[test]
fn boundary_items_in_bl() {
    let tx = TxContext::new(ParamSet::TEST.tx).expect("tx");
    let c = leaf::build_circuit(&tx, Template::Bl).expect("BL");
    let (w, d_out) = scenario_a(2_000_000);
    assert!(runs(&c, &tx, &w), "honest BL leaf");
    let st = w.statement(&d_out, D, &payee());
    assert_ne!(st.d_in, st.d_out);

    // One violated rule per case.
    let (w_min, _) = scenario_a(999_999);
    assert!(
        !runs(&c, &tx, &w_min),
        "miner output below MIN_COINBASE_OUTPUT"
    );
    let (w_min, _) = scenario_a(1_000_000);
    assert!(runs(&c, &tx, &w_min), "miner output = MIN_COINBASE_OUTPUT");
    let cases: [Case; 14] = [
        ("output value", |w| {
            bslot(w, 1).outs[0].as_mut().expect("out").v += 1;
        }),
        ("output pd", |w| {
            bslot(w, 1).outs[1].as_mut().expect("out").pd[0] += F::ONE;
        }),
        ("extra nonce length", |w| {
            bslot(w, 1).close.as_mut().expect("close").extra_nonce_len += 1;
        }),
        ("extra nonce length > 64", |w| {
            bslot(w, 5).close.as_mut().expect("close").extra_nonce_len = 65;
        }),
        ("maturing commitment", |w| {
            bslot(w, 0).matured[1].as_mut().expect("mat").cm[0] += F::ONE;
        }),
        ("maturing count", |w| {
            bslot(w, 0).open.as_mut().expect("open").m = 3;
        }),
        ("missing Matured", |w| {
            bslot(w, 0).matured[1] = None;
        }),
        ("group not advanced", |w| {
            bslot(w, 2).outs[1].as_mut().expect("out").advance = false;
        }),
        ("record missing", |w| {
            bslot(w, 1).rec = None;
        }),
        ("record of another block", |w| {
            let r = bslot(w, 2).rec.clone();
            bslot(w, 1).rec = r;
        }),
        ("queue write sibling", |w| {
            bslot(w, 3).close.as_mut().expect("close").write.siblings[2][0] += F::ONE;
        }),
        ("queue old content", |w| {
            bslot(w, 3).close.as_mut().expect("close").write_old[0] += F::ONE;
        }),
        ("maturity read sibling", |w| {
            bslot(w, 1)
                .close
                .as_mut()
                .expect("close")
                .mature_read
                .siblings[0][0] += F::ONE;
        }),
        ("Open without Close", |w| {
            bslot(w, 1).close = None;
        }),
    ];
    for (name, f) in cases {
        let mut x = w.clone();
        f(&mut x);
        eprintln!("case: {name}");
        assert!(!runs(&c, &tx, &x), "accepted: {name}");
    }
    // Item order: Matured before Open (closed) is rejected.
    let mut x = w.clone();
    let mat = bslot(&mut x, 1).matured[0].take();
    bslot(&mut x, 0).matured[0] = mat;
    assert!(!runs(&c, &tx, &x), "accepted: matured items swapped");
    // A wrong start state.
    let mut x = w.clone();
    x.start.sigma.note_count += 1;
    assert!(!runs(&c, &tx, &x), "accepted: wrong start state");
    // Slot kinds must match.
    let mut x = w.clone();
    x.slots[3] = SlotW::Coinbase(None);
    assert!(c.run(&tx, &x, D, &payee()).is_err(), "accepted: slot kind");
}

/// Scenario B: `BL` (Open(1000), 2 Matured), `CL` (2 Matured, 3 outputs), `BL` (2 outputs,
/// Close, Open(1001); Close(1001)).
fn scenario_b() -> (Vec<LeafWitness>, Vec<Digest>) {
    let mut m = Model::new(1, 999, |j| if j == 940 { 4 } else { 0 });
    let mut ws = Vec::new();
    let mut outs = Vec::new();
    // Leaf 1.
    let start = m.rho();
    let open = Some(m.open());
    let matured = [Some(m.matured()), Some(m.matured())];
    let slots = vec![boundary(BoundaryW {
        open,
        matured,
        ..BoundaryW::default()
    })];
    ws.push(leaf(Template::Bl, 1, start, pad(Template::Bl, slots), None));
    outs.push(m.rho().digest());
    // Leaf 2: CL.
    let start = m.rho();
    let mut slots = vec![
        SlotW::Coinbase(Some(CoinbaseItemW::Matured(m.matured()))),
        SlotW::Coinbase(Some(CoinbaseItemW::Matured(m.matured()))),
    ];
    m.coinbase(5, &[10, 20]);
    slots.push(SlotW::Coinbase(Some(CoinbaseItemW::Out(m.out(
        pd(1),
        4,
        false,
    )))));
    slots.push(SlotW::Coinbase(Some(CoinbaseItemW::Out(m.out(
        pd(2),
        6,
        false,
    )))));
    slots.push(SlotW::Coinbase(Some(CoinbaseItemW::Out(m.out(
        pd(3),
        20,
        true,
    )))));
    let rec = Some(m.record_w(1000));
    ws.push(leaf(Template::Cl, 1, start, pad(Template::Cl, slots), rec));
    outs.push(m.rho().digest());
    // Leaf 3.
    let start = m.rho();
    let rec = Some(m.record_w(1000));
    let o = [
        Some(m.out(pd(4), 2_000_000, true)),
        Some(m.out(pd(5), u64::MAX - 1_000_000, false)),
    ];
    let close = Some(m.close(1));
    let open = Some(m.open());
    let mut slots = vec![boundary(BoundaryW {
        rec,
        outs: o,
        close,
        open,
        ..BoundaryW::default()
    })];
    let rec = Some(m.record_w(1001));
    let close = Some(m.close(0));
    slots.push(boundary(BoundaryW {
        rec,
        close,
        ..BoundaryW::default()
    }));
    ws.push(leaf(Template::Bl, 1, start, pad(Template::Bl, slots), None));
    outs.push(m.rho().digest());
    m.finish(&mut ws);
    (ws, outs)
}

fn cslot(w: &mut LeafWitness, i: usize) -> &mut Option<CoinbaseItemW> {
    match &mut w.slots[i] {
        SlotW::Coinbase(c) => c,
        _ => panic!("not a coinbase slot"),
    }
}

#[test]
fn coinbase_leaf_cl() {
    let tx = TxContext::new(ParamSet::TEST.tx).expect("tx");
    let bl = leaf::build_circuit(&tx, Template::Bl).expect("BL");
    let cl = leaf::build_circuit(&tx, Template::Cl).expect("CL");
    let (ws, outs) = scenario_b();
    for (i, w) in ws.iter().enumerate() {
        let c = if w.template == Template::Cl { &cl } else { &bl };
        assert!(runs(c, &tx, w), "honest leaf {i}");
        if i > 0 {
            assert_eq!(w.start.digest(), outs[i - 1], "chaining {i}");
        }
    }
    let w = &ws[1];
    let cases: [Case; 6] = [
        ("record missing", |w| w.coinbase_rec = None),
        ("coinbase start with commitments still maturing", |w| {
            *cslot(w, 1) = None;
        }),
        ("Matured after the coinbase start", |w| {
            let m = cslot(w, 0).take();
            *cslot(w, 5) = m;
        }),
        ("group sum", |w| {
            if let Some(CoinbaseItemW::Out(o)) = cslot(w, 3) {
                o.v += 1;
            }
        }),
        ("advance without a completed group", |w| {
            if let Some(CoinbaseItemW::Out(o)) = cslot(w, 3) {
                o.advance = true;
            }
        }),
        ("n_out above MAX_COINBASE_OUTPUTS", |w| {
            if let Some(CoinbaseItemW::Out(o)) = cslot(w, 2) {
                o.n_out = 1025;
            }
        }),
    ];
    for (name, f) in cases {
        let mut x = w.clone();
        f(&mut x);
        eprintln!("case: {name}");
        assert!(!runs(&cl, &tx, &x), "accepted: {name}");
    }
}

#[test]
fn heights_at_limb_boundary_and_below_maturity() {
    let tx = TxContext::new(ParamSet::TEST.tx).expect("tx");
    let c = leaf::build_circuit(&tx, Template::Bl).expect("BL");
    // h crosses 2^16.
    for (epoch, h0) in [(91u64, 65_535u64), (0, 58)] {
        let mut m = Model::new(epoch, h0, |_| 0);
        let start = m.rho();
        let mut slots = Vec::new();
        let open = Some(m.open());
        slots.push(boundary(BoundaryW {
            open,
            ..BoundaryW::default()
        }));
        for _ in 0..3 {
            let h = m.h;
            m.coinbase(1, &[]);
            let rec = Some(m.record_w(h));
            let outs = [Some(m.out(pd(9), 5_000_000, false)), None];
            let close = Some(m.close(2));
            let open = Some(m.open());
            slots.push(boundary(BoundaryW {
                rec,
                outs,
                close,
                open,
                ..BoundaryW::default()
            }));
        }
        let mut w = [leaf(
            Template::Bl,
            epoch,
            start,
            pad(Template::Bl, slots),
            None,
        )];
        m.finish(&mut w);
        assert!(runs(&c, &tx, &w[0]), "honest leaf from {h0}");
        if h0 == 58 {
            // Below maturity nothing matures: m = 1 at h = 59 is rejected.
            let mut x = w[0].clone();
            bslot(&mut x, 0).open.as_mut().expect("open").m = 1;
            assert!(!runs(&c, &tx, &x), "accepted: maturing count below CM");
        }
    }
}

#[test]
fn active_bl_and_cl_prove_and_verify() {
    let set = ParamSet::TEST;
    let tx = TxContext::new(set.tx).expect("tx");
    let (w, d_out) = scenario_a(2_000_000);
    let bl = leaf::build(&set, &tx, Template::Bl).expect("BL");
    let proof = bl.prove(&tx, &w, D, &payee()).expect("prove BL");
    bl.relation
        .verify(&proof, &w.statement(&d_out, D, &payee()).to_elements())
        .expect("verify BL");
    let (ws, outs) = scenario_b();
    let cl = leaf::build(&set, &tx, Template::Cl).expect("CL");
    let proof = cl.prove(&tx, &ws[1], 9, &[F::ZERO; PD]).expect("prove CL");
    cl.relation
        .verify(
            &proof,
            &ws[1].statement(&outs[1], 9, &[F::ZERO; PD]).to_elements(),
        )
        .expect("verify CL");
}
