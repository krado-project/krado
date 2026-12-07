//! The four leaf relations: circuit sizes against the strict leaf profile, preparation under
//! `ParamSet::V1` and `ParamSet::TEST`, and all-inactive leaves proven and verified under
//! `TEST` with the expected statement (`D_in = D_out = D(start)`, `c = 1`, `Y` by class).

mod leaf_kit;

use kd_epoch::config::F;
use kd_epoch::leaf::{self, Template, TxContext};
use kd_epoch::native::witness::LeafWitness;
use kd_epoch::node;
use kd_epoch::statement::ZERO;
use kd_epoch::system::ParamSet;
use leaf_kit::{Model, pd};
use p3_field::PrimeCharacteristicRing;

/// Capacities of the leaf profile `[17, 11, 17, 15, 11]`.
const ALU_CAP: usize = 4 << 17;
const P2_CAP: usize = 1 << 15;
const CONST_CAP: usize = 1 << 17;
const PUBLIC_CAP: usize = 1 << 11;

#[test]
fn templates_fit_prepare_and_prove_inactive() {
    let tx = TxContext::new(ParamSet::V1.tx).expect("tx context");
    for t in Template::ALL {
        let c = leaf::build_circuit(&tx, t).expect("build");
        let n = c.counts();
        eprintln!(
            "{}: ALU {} / {} ({} %), Poseidon1 {} / {} ({} %), const {} / {}, public {} / {}, recompose {}, hints {}",
            t.name(),
            n.alu,
            ALU_CAP,
            pct(n.alu, ALU_CAP),
            n.poseidon,
            P2_CAP,
            pct(n.poseidon, P2_CAP),
            n.consts,
            CONST_CAP,
            n.publics,
            PUBLIC_CAP,
            n.recompose,
            n.hints
        );
    }
    for set in [ParamSet::TEST, ParamSet::V1] {
        let mut verifiers = Vec::new();
        for t in Template::ALL {
            let p = leaf::build(&set, &tx, t).expect("prepare under the strict profile");
            verifiers.push(p.relation.verifier.clone());
            eprintln!(
                "{} {}: heights {:?}, key hash {}",
                set.name,
                t.name(),
                node::table_heights(&p.relation.verifier),
                hex::encode(p.relation.hash())
            );
            if set.name != "test" {
                continue;
            }
            prove_inactive(&tx, &p, t);
        }
        // One table structure for all four leaves (an inner relation accepts any of them).
        let st = vec![F::ZERO; kd_epoch::statement::STATEMENT_LEN];
        for v in &verifiers[1..] {
            kd_epoch::slot::check_compatible(&verifiers[0], v).expect("compatible leaves");
            assert!(
                kd_epoch::slot::same_shape(&verifiers[0], &st, v, &st),
                "same shape"
            );
        }
    }
}

fn prove_inactive(tx: &TxContext, p: &leaf::LeafProver, t: Template) {
    // All-inactive leaves: closed start with d = 2 (task), open start with d = 9 (below).
    let mut m = Model::new(1, 999, |_| 0);
    let closed = m.rho();
    m.open();
    let open = m.rho();
    for (start, d) in [(closed, 2u32), (open, 9)] {
        let w = LeafWitness::inactive(t, 1, [F::from_u32(5); kd_epoch::config::DIGEST], start);
        let payee = pd(7);
        let pdv = if d <= 7 {
            payee
        } else {
            [F::ZERO; kd_epoch::statement::PD]
        };
        let proof = p.prove(tx, &w, d, &pdv).expect("prove inactive leaf");
        let st = w.statement(&start.digest(), d, &pdv);
        assert_eq!(st.d_in, st.d_out);
        if d > 7 {
            assert_eq!(st.y, ZERO);
        }
        p.relation
            .verify(&proof, &st.to_elements())
            .expect("verify inactive leaf");
        // A wrong statement is rejected.
        let mut bad = st;
        bad.c = 2;
        assert!(p.relation.verify(&proof, &bad.to_elements()).is_err());
        // pd must be zero below the task level.
        if d > 7 {
            assert!(
                p.circuit.run(tx, &w, d, &payee).is_err(),
                "pd below the task level"
            );
        }
    }
}

fn pct(a: usize, b: usize) -> String {
    let x = a * 1000 / b;
    format!("{}.{}", x / 10, x % 10)
}

/// Operation counts of each item gadget alone (over the start state).
#[test]
fn item_costs() {
    use kd_epoch::gadgets::basic::Cb;
    use kd_epoch::gadgets::items::{Close, CoinbaseOut, Consts, Matured, Open, Rec, TxItem};
    use kd_epoch::gadgets::state::St;
    use kd_epoch::geometry::enable_ops;
    use kd_epoch::leaf::op_counts;
    let c = Consts::v1();
    let measure = |name: &str, f: &dyn Fn(&mut Cb, &mut St)| {
        let base = {
            let mut cb = Cb::new();
            enable_ops(&mut cb);
            St::start(&mut cb).expect("start");
            op_counts(&cb.build().expect("build"))
        };
        let mut cb = Cb::new();
        enable_ops(&mut cb);
        let (mut st, _, _) = St::start(&mut cb).expect("start");
        f(&mut cb, &mut st);
        let n = op_counts(&cb.build().expect("build"));
        eprintln!(
            "item {name}: ALU {}, Poseidon1 {}, const {}, hints {}",
            n.alu - base.alu,
            n.poseidon - base.poseidon,
            n.consts.saturating_sub(base.consts),
            n.hints - base.hints
        );
    };
    measure("start state + D_in", &|_, _| {});
    measure("record opening", &|cb, _| {
        Rec::alloc(cb).expect("rec");
    });
    measure("Open", &|cb, st| {
        Open::build(cb, st).expect("open");
    });
    measure("Matured", &|cb, st| {
        Matured::build(cb, st).expect("matured");
    });
    measure("CoinbaseOut (+ record)", &|cb, st| {
        let r = Rec::alloc(cb).expect("rec");
        CoinbaseOut::build(cb, &c, st, &r).expect("out");
    });
    measure("Close (+ record)", &|cb, st| {
        let r = Rec::alloc(cb).expect("rec");
        Close::build(cb, &c, st, &r).expect("close");
    });
    for n_in in [2usize, 8] {
        measure(&format!("Tx state part ({n_in} inputs)"), &|cb, st| {
            let stmt: Vec<_> = (0..kd_circuit::layout::pv::len(n_in))
                .map(|_| cb.alloc_private_input("stmt"))
                .collect();
            let p: Vec<_> = (0..kd_epoch::config::DIGEST)
                .map(|_| cb.alloc_private_input("p"))
                .collect();
            TxItem::build(cb, &c, st, &p, n_in, &stmt).expect("tx");
        });
    }
    measure("D_out", &|cb, st| {
        st.digest(cb).expect("digest");
    });
}
