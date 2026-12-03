//! Inner relations `I_k` (04 §4.5.3, §4.5.7) over stand-in leaves: honest nodes of several
//! levels and payee classes prove and verify with the statement of `inner::combine`; every rule
//! violated once is refused (witness conflict, prover or native verifier).

mod common;

use common::{Node, PD0, SET, accepted_inner, dig, leaf, leaf_st, pd};
use kd_epoch::config::{Challenge, F};
use kd_epoch::inner::{self, InnerProver, Overrides};
use kd_epoch::leaf::Template;
use kd_epoch::statement::{NodeStatement, ZERO, y_task, y_upper};
use kd_epoch::system::Relation;
use kd_epoch::testing;
use p3_field::PrimeCharacteristicRing;

/// Proves an `I_k` node and checks its statement against `combine`.
fn honest(
    ip: &InnerProver,
    l: &Node,
    r: Option<&Node>,
    v: &[&Relation],
    src: [usize; 2],
    p: &kd_epoch::statement::Dig8,
) -> Node {
    let lc = l.child(&v[0].verifier, src[0]);
    let rc = r.map(|r| r.child(&v[1].verifier, src[1]));
    let n = accepted_inner(ip, || ip.circuit.run(lc, rc.unwrap_or(lc), r.is_none(), p))
        .expect("honest node accepted");
    let expect =
        inner::combine(ip.circuit.level, &l.st(), r.map(|r| r.st()).as_ref(), p).expect("combines");
    assert_eq!(n.st(), expect, "statement = combine");
    n
}

#[allow(clippy::too_many_arguments)]
fn refused(
    ip: &InnerProver,
    l: &Node,
    r: &Node,
    v: [&Relation; 2],
    src: [usize; 2],
    pad: bool,
    p: &kd_epoch::statement::Dig8,
    what: &str,
) {
    eprintln!("case: {what}");
    let lc = l.child(&v[0].verifier, src[0]);
    let rc = r.child(&v[1].verifier, src[1]);
    assert!(
        accepted_inner(ip, || ip.circuit.run(lc, rc, pad, p)).is_none(),
        "accepted: {what}"
    );
}

#[test]
fn inner_relations_enforce_chaining_shape_level_and_payees() {
    let leaves = common::leaves(&SET);
    let lrel: Vec<&Relation> = leaves.iter().map(|l| &l.relation).collect();
    let (l2, l8, bl) = (&leaves[0], &leaves[1], &leaves[2]);
    let s = leaf(l2, &testing::sample_statement(24));
    let i2 = inner::build(&SET, 2, &lrel, &s.proof).expect("I_2");
    // All four leaf commitments differ.
    for a in 0..4 {
        for b in a + 1..4 {
            assert_ne!(lrel[a].hash(), lrel[b].hash());
        }
    }
    let (x0, x1, x2, x3) = (dig(1), dig(2), dig(3), dig(4));
    let p1 = pd(1);
    let lv = [&leaves[0].relation, &leaves[1].relation];

    // ---- honest I_2 nodes.
    // Upper class (d = 2), unpadded, children of two different leaf relations.
    let a = leaf(l2, &leaf_st(x0, x1, 5, 2));
    let b = leaf(l8, &leaf_st(x1, x2, 5, 2));
    let n_up = honest(&i2, &a, Some(&b), &lv, [0, 1], &p1);
    assert_eq!(n_up.st().c, 2);
    assert_eq!(n_up.st().d_in, x0);
    assert_eq!(n_up.st().d_out, x2);
    assert_eq!(n_up.st().y, y_upper(&p1, &a.st().y, Some(&b.st().y)));
    // Upper class, padded (the right child is a copy and is ignored).
    let c = leaf(bl, &leaf_st(x2, x3, 5, 2));
    let n_pad = honest(
        &i2,
        &c,
        None,
        &[&leaves[2].relation, &leaves[2].relation],
        [2, 2],
        &p1,
    );
    assert_eq!(n_pad.st().c, 1);
    assert_eq!(n_pad.st().d_out, x3);
    assert_eq!(n_pad.st().y, y_upper(&p1, &c.st().y, None));
    // Task class (d = 8 = k + 6).
    let a8 = leaf(l2, &leaf_st(x0, x1, 5, 8));
    let b8 = leaf(l2, &leaf_st(x1, x2, 5, 8));
    let n_task = honest(&i2, &a8, Some(&b8), &[lv[0], lv[0]], [0, 0], &p1);
    assert_eq!(n_task.st().y, y_task(&p1));
    // Below the task level (d = 9): Y = 0, pd = 0 ...
    let a9 = leaf(l2, &leaf_st(x0, x1, 5, 9));
    let b9 = leaf(l2, &leaf_st(x1, x2, 5, 9));
    let n_below = honest(&i2, &a9, Some(&b9), &[lv[0], lv[0]], [0, 0], &PD0);
    assert_eq!(n_below.st().y, ZERO);
    // ... and any other pd is refused.
    refused(
        &i2,
        &a9,
        &b9,
        [lv[0], lv[0]],
        [0, 0],
        false,
        &p1,
        "pd != 0 below the task level",
    );
    assert!(inner::combine(2, &a9.st(), Some(&b9.st()), &p1).is_none());

    // ---- I_3 and I_4.
    let i3 = inner::build(&SET, 3, &[&i2.relation], &n_up.proof).expect("I_3");
    let i2r = [&i2.relation, &i2.relation];
    // d = 3 tree of four leaves.
    let la = leaf(l2, &leaf_st(x0, x1, 5, 3));
    let lb = leaf(l2, &leaf_st(x1, x2, 5, 3));
    let lc = leaf(l2, &leaf_st(x2, x3, 5, 3));
    let ld = leaf(l2, &leaf_st(x3, dig(5), 5, 3));
    let left = honest(&i2, &la, Some(&lb), &[lv[0], lv[0]], [0, 0], &pd(2));
    let right = honest(&i2, &lc, Some(&ld), &[lv[0], lv[0]], [0, 0], &pd(3));
    let right_pad = honest(&i2, &lc, None, &[lv[0], lv[0]], [0, 0], &pd(3));
    let n3 = honest(&i3, &left, Some(&right), &i2r, [0, 0], &pd(4));
    assert_eq!((n3.st().c, n3.st().d), (4, 3));
    let n3b = honest(&i3, &left, Some(&right_pad), &i2r, [0, 0], &pd(4));
    assert_eq!(n3b.st().c, 3);
    let n3p = honest(&i3, &left, None, &i2r, [0, 0], &pd(4));
    assert_eq!(n3p.st().c, 2);
    // Unpadded with an incomplete left child (c = 1 ≠ 2^(k−2) = 2).
    refused(
        &i3,
        &right_pad,
        &left,
        i2r,
        [0, 0],
        false,
        &pd(4),
        "unpadded I_3 with L.c = 1",
    );
    // d < k: an I_3 over children of a d = 2 tree.
    refused(
        &i3,
        &n_up,
        &n_up,
        i2r,
        [0, 0],
        true,
        &pd(4),
        "I_3 with d = 2 < k",
    );
    let i4 = inner::build(&SET, 4, &[&i3.relation], &n3.proof).expect("I_4");
    // A child of another level (an I_2 proof where I_3 is pinned; same structure).
    refused(
        &i4,
        &n_up,
        &n_up,
        i2r,
        [0, 0],
        true,
        &PD0,
        "I_2 child of I_4",
    );
    // I_3 at its task level (d = 9) over below-task I_2 nodes.
    let n3t = honest(&i3, &n_below, None, &i2r, [0, 0], &pd(5));
    assert_eq!(n3t.st().y, y_task(&pd(5)));

    // ---- violations at I_2 (stand-in children with arbitrary statements).
    let v2 = [lv[0], lv[0]];
    let mk = |st: NodeStatement| leaf(l2, &st);
    let base = leaf_st(x0, x1, 5, 2);
    let next = leaf_st(x1, x2, 5, 2);
    let r_gap = mk(NodeStatement { d_in: x3, ..next });
    refused(&i2, &a, &r_gap, v2, [0, 0], false, &p1, "L.D_out != R.D_in");
    let r_p = mk(NodeStatement { p: dig(77), ..next });
    refused(&i2, &a, &r_p, v2, [0, 0], false, &p1, "L.P != R.P");
    let r_e = mk(NodeStatement { epoch: 6, ..next });
    refused(&i2, &a, &r_e, v2, [0, 0], false, &p1, "L.E != R.E");
    let r_d = mk(NodeStatement { d: 3, ..next });
    refused(&i2, &a, &r_d, v2, [0, 0], false, &p1, "L.d != R.d");
    let l_d1 = mk(NodeStatement { d: 1, ..base });
    let r_d1 = mk(NodeStatement { d: 1, ..next });
    refused(&i2, &l_d1, &r_d1, v2, [0, 0], false, &p1, "d = 1 < k");
    refused(
        &i2,
        &l_d1,
        &l_d1,
        v2,
        [0, 0],
        true,
        &p1,
        "d = 1 < k (padded)",
    );
    let l_d25 = mk(NodeStatement { d: 25, ..base });
    refused(&i2, &l_d25, &l_d25, v2, [0, 0], true, &p1, "d = 25 > 24");
    let l_c2 = mk(NodeStatement { c: 2, ..base });
    refused(
        &i2,
        &l_c2,
        &b,
        [lv[0], lv[1]],
        [0, 1],
        false,
        &p1,
        "unpadded L.c != 1",
    );
    // Wrong exported values are refused by the native verifier.
    for (what, f) in [
        (
            "c",
            Box::new(|s: &mut NodeStatement| s.c += 1) as Box<dyn Fn(&mut NodeStatement)>,
        ),
        ("d", Box::new(|s: &mut NodeStatement| s.d += 1)),
        ("Y", Box::new(|s: &mut NodeStatement| s.y[0] += F::ONE)),
        ("D_out", Box::new(|s: &mut NodeStatement| s.d_out = x1)),
    ] {
        let mut st = n_up.st();
        f(&mut st);
        assert!(
            i2.relation.verify(&n_up.proof, &st.to_elements()).is_err(),
            "wrong {what} accepted"
        );
    }
    // A Y of another class is refused (task digest on an upper node).
    let mut st = n_up.st();
    st.y = y_task(&p1);
    assert!(i2.relation.verify(&n_up.proof, &st.to_elements()).is_err());

    // ---- child pinning.
    // An unpinned twin leaf (same tables and statement, another commitment).
    let twin = testing::build(&SET, Template::L2, 1).expect("twin");
    assert_ne!(twin.relation.hash(), leaves[0].relation.hash());
    let ta = leaf(&twin, &leaf_st(x0, x1, 5, 2));
    for v in [&twin.relation, &leaves[0].relation] {
        refused(
            &i2,
            &ta,
            &b,
            [v, lv[1]],
            [0, 1],
            false,
            &p1,
            "unpinned twin leaf",
        );
    }
    // A proof of a leaf relation under another leaf's selector (and key).
    refused(
        &i2,
        &b,
        &b,
        [lv[1], lv[1]],
        [0, 0],
        true,
        &p1,
        "L8 proof under the L2 selector",
    );
    refused(
        &i2,
        &b,
        &b,
        [lv[0], lv[0]],
        [0, 0],
        true,
        &p1,
        "L8 proof presented as L2",
    );
    // An inner proof as a leaf child (input shape).
    refused(
        &i2,
        &n_up,
        &n_up,
        i2r,
        [0, 0],
        true,
        &p1,
        "I_2 proof as a leaf child",
    );
    // Non-one-hot leaf selectors.
    let (one, zero) = (Challenge::ONE, Challenge::ZERO);
    let bad: [&[Challenge]; 3] = [
        &[zero, zero, zero, zero],
        &[one, one, zero, zero],
        &[one + one, zero - one, zero, zero],
    ];
    let (ac, bc) = (a.child(&lv[0].verifier, 0), b.child(&lv[1].verifier, 1));
    for (k, sel) in bad.iter().enumerate() {
        eprintln!("case: selector {k}");
        let o = Overrides {
            left_selectors: Some(sel),
            ..Overrides::default()
        };
        assert!(
            accepted_inner(&i2, || i2.circuit.run_with(ac, bc, false, &p1, &o)).is_none(),
            "selector case {k} accepted"
        );
    }
    // Non-one-hot or misplaced level decompositions (d = 2: b_2 … b_24).
    let mut none = vec![zero; 23];
    let mut two = vec![zero; 23];
    two[0] = one;
    two[5] = one;
    let mut wrong = vec![zero; 23];
    wrong[1] = one;
    let mut half = vec![zero; 23];
    half[0] = one + one;
    half[1] = zero - one;
    for (k, b) in [&mut none, &mut two, &mut wrong, &mut half]
        .into_iter()
        .enumerate()
    {
        eprintln!("case: levels {k}");
        let o = Overrides {
            levels: Some(b),
            ..Overrides::default()
        };
        assert!(
            accepted_inner(&i2, || i2.circuit.run_with(ac, bc, false, &p1, &o)).is_none(),
            "level case {k} accepted"
        );
    }
    // A padded node may not change the class of its level either: d = 8 padded is a task.
    let n_task_pad = honest(&i2, &a8, None, &[lv[0], lv[0]], [0, 0], &p1);
    assert_eq!(n_task_pad.st().y, y_task(&p1));
    eprintln!("all inner cases done");
}
