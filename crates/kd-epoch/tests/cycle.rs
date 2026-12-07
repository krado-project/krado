//! The cycle `B → C → C` (04 §4.5.4; the P0 test table of `docs/design/state-proofs.md` §13.3,
//! ported to the production relations): an honest chain `B_0 → C_1 → C_2` over `I_2` and `I_3`
//! roots (a `C` proof verified inside `C`), its native verification, and every negative case of
//! the P0 table plus the root selection (`t.d = j`), the exported `n`, `d`, `Y` and the epoch
//! carries across 16-bit limbs.
//!
//! `testing::SET` (insecure FRI; stand-in leaves).

mod common;

use common::{Node, SET, System, accepted, dig, epoch_p, leaf, leaf_st_p, pd};
use kd_epoch::chain::{self, PREV_BASE, PREV_SELF, StepCircuit, StepInputs};
use kd_epoch::config::{Challenge, F};
use kd_epoch::inner;
use kd_epoch::native::witness::RecordW;
use kd_epoch::node::NodeVerifier;
use kd_epoch::slot::{Child, commitment};
use kd_epoch::statement::{
    ChainStmt, Digest, NodeStatement, Pd, ZERO, history, limbs16_u64, positional_y, y_chain,
};
use kd_epoch::testing;
use p3_field::PrimeCharacteristicRing;

fn key_of(v: &NodeVerifier) -> chain::Key {
    chain::node_commitment(v).expect("key")
}

/// Run-time inputs of `C` in the tests; the boundary opening defaults to the one of the
/// stand-in `P_E` of the root (`common::boundary` of its `D_in` and `E`).
#[derive(Clone, Copy)]
struct Inp<'a> {
    key: &'a chain::Key,
    epoch: u64,
    pd: &'a Pd,
    prev_selectors: Option<&'a [Challenge]>,
    t_selectors: Option<&'a [Challenge]>,
    root_keys: Option<&'a [F]>,
    boundary: Option<&'a RecordW>,
}

impl<'a> Inp<'a> {
    fn new(key: &'a chain::Key, epoch: u64, pd: &'a Pd) -> Self {
        Self {
            key,
            epoch,
            pd,
            prev_selectors: None,
            t_selectors: None,
            root_keys: None,
            boundary: None,
        }
    }
}

fn run_c(
    c: &StepCircuit,
    prev: Child<'_>,
    t: Child<'_>,
    inp: &Inp<'_>,
) -> Result<p3_circuit::tables::Traces<Challenge>, kd_epoch::EpochError> {
    let default = NodeStatement::from_elements(t.statement)
        .map(|st| common::boundary(&st.d_in, st.epoch))
        .ok_or_else(|| kd_epoch::EpochError::Circuit("root statement".into()))?;
    let si = StepInputs {
        key: inp.key,
        epoch: inp.epoch,
        pd: inp.pd,
        boundary: inp.boundary.unwrap_or(&default),
        prev_selectors: inp.prev_selectors,
        t_selectors: inp.t_selectors,
        root_keys: inp.root_keys,
    };
    c.run(prev, t, &si)
}

/// `true` iff `C` accepts `prev` and `t` with inputs `inp`.
fn c_accepts(
    sys: &System,
    prev: Child<'_>,
    t: Child<'_>,
    inp: &Inp<'_>,
    what: &str,
) -> Option<Node> {
    eprintln!("case: {what}");
    accepted(&sys.c.prepared, &sys.c.relation.verifier, || {
        run_c(&sys.c.circuit, prev, t, inp)
    })
}

fn t_child<'a>(sys: &'a System, t: &'a Node, level: u8) -> Child<'a> {
    let v = if level == 3 {
        &sys.i3.relation.verifier
    } else {
        &sys.i2.relation.verifier
    };
    t.child(v, sys.c.circuit.roots.source(level).expect("root level"))
}

#[test]
fn chain_of_three_epochs_and_cycle_soundness() {
    let sys = System::new();
    let vk = sys.c.vk().expect("vk");
    let key = sys.c.key().expect("key");
    let (b, c) = (&sys.b.relation, &sys.c.relation);
    chain::check_cycle(&sys.i2.relation.verifier, &b.verifier, &c.verifier).expect("cycle");
    let pc = pd(70);

    // ---- the honest chain: E0 one leaf (n = 1), E1 two leaves (n = 2), E2 three leaves at
    // level 3 (n = 3, an I_3 root).
    // The chain steps reuse their root's pd (D145): pd(20), pd(21) and pd(32).
    let t0 = sys.root(0, sys.r0, false);
    let b0 = sys.base(&t0, &pd(20));
    assert_eq!(
        b0.chain(),
        chain::base_statement(&t0.st(), &sys.r0, &vk, &pd(20)).expect("st")
    );
    let t1 = sys.root(1, b0.chain().r, true);
    let c1 = sys.step(&b0, &b.verifier, &t1, &pd(21));
    let t2 = sys.root3(2, c1.chain().r);
    let c2 = sys.step(&c1, &c.verifier, &t2, &pd(32));
    // Native expectations: R, A, vk, Y, n, d.
    let a0 = history(&ZERO, &t0.st().p, 0);
    let a1 = history(&a0, &t1.st().p, 1);
    let a2 = history(&a1, &t2.st().p, 2);
    let lists: [Vec<Pd>; 3] = [
        vec![pd(50), pd(20)],
        vec![pd(50), pd(50), pd(21)],
        vec![pd(50), pd(50), pd(50), pd(30), pd(31), pd(32)],
    ];
    let expect = |e: u64, r: Digest, a: Digest, t: &Node, n: u64| {
        ChainStmt {
            epoch: e,
            r,
            a,
            vk,
            y: positional_y(n, &lists[usize::try_from(e).expect("e")]).expect("positional Y"),
            n: u32::try_from(n).expect("n"),
            d: kd_epoch::statement::root_level(n),
        }
        .with_check(t)
    };
    let e0 = expect(0, t0.st().d_out, a0, &t0, 1);
    let e1 = expect(1, t1.st().d_out, a1, &t1, 2);
    let e2 = expect(2, t2.st().d_out, a2, &t2, 3);
    for (n, e) in [(&b0, &e0), (&c1, &e1), (&c2, &e2)] {
        assert_eq!(n.chain(), *e, "statement of epoch {}", e.epoch);
        chain::verify_chain(b, c, &n.proof, e).expect("chain verifies");
    }
    assert_eq!((e2.n, e2.d), (3, 3));
    eprintln!("honest chain B_0 -> C_1 -> C_2 verified");

    // ---- native pins.
    let wrong = |s: &ChainStmt, f: &dyn Fn(&mut ChainStmt)| {
        let mut s = *s;
        f(&mut s);
        s
    };
    let one = F::ONE;
    let bad: Vec<(&str, &Node, ChainStmt)> = vec![
        ("B proof as epoch 1", &b0, wrong(&e0, &|s| s.epoch = 1)),
        ("C proof as epoch 0", &c1, wrong(&e1, &|s| s.epoch = 0)),
        ("wrong R", &c2, wrong(&e2, &|s| s.r = e1.r)),
        ("wrong A", &c2, wrong(&e2, &|s| s.a = a1)),
        ("wrong Y", &c2, wrong(&e2, &|s| s.y[0] += one)),
        (
            "Y of another root prover",
            &c2,
            wrong(&e2, &|s| {
                let mut l = lists[2].clone();
                l[5] = pd(71);
                s.y = positional_y(3, &l).expect("y");
            }),
        ),
        (
            "Y re-pointed at the chain step (the former chain position, D145)",
            &c2,
            wrong(&e2, &|s| s.y = y_chain(&pd(71), &t2.st().y)),
        ),
        ("wrong n", &c2, wrong(&e2, &|s| s.n = 4)),
        ("wrong d", &c2, wrong(&e2, &|s| s.d = 4)),
    ];
    for (what, n, s) in &bad {
        assert!(
            chain::verify_chain(b, c, &n.proof, s).is_err(),
            "{what} accepted"
        );
    }
    // vk must be S12(DS_VK, commit(C)) natively.
    assert!(chain::verify_chain(b, c, &c2.proof, &wrong(&e2, &|s| s.vk = ZERO)).is_err());

    let inp = |e: u64| Inp::new(&key, e, &pc);
    // ---- (1) a child with another vk: a valid B proof made with vk = 0.
    let b0_bad = accepted(&sys.b.prepared, &b.verifier, || {
        sys.b.circuit.run(t_child(&sys, &t0, 2), &ZERO, &pc)
    })
    .expect("B with vk 0");
    assert!(
        c_accepts(
            &sys,
            b0_bad.child(&b.verifier, PREV_BASE),
            t_child(&sys, &t1, 2),
            &inp(1),
            "child with vk 0"
        )
        .is_none()
    );

    // ---- (2) wrong commitment selector / key for prev.
    assert!(
        c_accepts(
            &sys,
            c1.child(&c.verifier, PREV_BASE),
            t_child(&sys, &t2, 3),
            &inp(2),
            "C proof as B"
        )
        .is_none()
    );
    assert!(
        c_accepts(
            &sys,
            b0.child(&b.verifier, PREV_SELF),
            t_child(&sys, &t1, 2),
            &inp(1),
            "B proof as C"
        )
        .is_none()
    );
    assert!(
        c_accepts(
            &sys,
            c1.child(&b.verifier, PREV_BASE),
            t_child(&sys, &t2, 3),
            &inp(2),
            "C proof with B's key"
        )
        .is_none()
    );
    let (o, z) = (Challenge::ONE, Challenge::ZERO);
    let sels: [&[Challenge]; 3] = [&[z, z], &[o, o], &[o + o, z - o]];
    for (k, s) in sels.iter().enumerate() {
        let i = Inp {
            prev_selectors: Some(s),
            ..inp(2)
        };
        assert!(
            c_accepts(
                &sys,
                c1.child(&c.verifier, PREV_SELF),
                t_child(&sys, &t2, 3),
                &i,
                &format!("prev selectors {k}")
            )
            .is_none()
        );
        let i = Inp {
            t_selectors: Some(s),
            ..inp(2)
        };
        assert!(
            c_accepts(
                &sys,
                c1.child(&c.verifier, PREV_SELF),
                t_child(&sys, &t2, 3),
                &i,
                &format!("t selectors {k}")
            )
            .is_none()
        );
    }

    // ---- (3) non-consecutive epochs.
    for e in [1u64, 3, 0, 1 + (1 << 16)] {
        assert!(
            c_accepts(
                &sys,
                c1.child(&c.verifier, PREV_SELF),
                t_child(&sys, &t2, 3),
                &inp(e),
                &format!("epoch {e} after epoch 1")
            )
            .is_none()
        );
    }
    // Skipping an epoch: B_0 followed directly by an epoch-2 root from R_0's successor.
    let t2_skip = sys.root(2, b0.chain().r, false);
    assert!(
        c_accepts(
            &sys,
            b0.child(&b.verifier, PREV_BASE),
            t_child(&sys, &t2_skip, 2),
            &inp(2),
            "epoch skipped"
        )
        .is_none()
    );

    // ---- (4) state continuity: an epoch-2 root that does not start at R_1.
    let t2_gap = sys.root(2, dig(4444), false);
    assert!(
        c_accepts(
            &sys,
            c1.child(&c.verifier, PREV_SELF),
            t_child(&sys, &t2_gap, 2),
            &inp(2),
            "discontinuous state"
        )
        .is_none()
    );

    // ---- (5) a root of another epoch: E = 3 from R_1 at epoch 2; the epoch-1 root again.
    let t3 = sys.root(3, c1.chain().r, false);
    assert!(
        c_accepts(
            &sys,
            c1.child(&c.verifier, PREV_SELF),
            t_child(&sys, &t3, 2),
            &inp(2),
            "T_3 at epoch 2"
        )
        .is_none()
    );
    assert!(
        c_accepts(
            &sys,
            c1.child(&c.verifier, PREV_SELF),
            t_child(&sys, &t3, 2),
            &inp(3),
            "epoch 3 after epoch 1"
        )
        .is_none()
    );
    assert!(
        c_accepts(
            &sys,
            c1.child(&c.verifier, PREV_SELF),
            t_child(&sys, &t1, 2),
            &inp(2),
            "T_1 at epoch 2"
        )
        .is_none()
    );

    // ---- (6) root selection: t.d must be the selected level j.
    // An I_2 proof inside a level-3 tree (d = 3) under the I_2 selector ...
    let x = c1.chain().r;
    let la = leaf(&sys.leaves[0], &leaf_st_p(x, dig(81), 2, 3, epoch_p(2, &x)));
    let lb = leaf(
        &sys.leaves[0],
        &leaf_st_p(dig(81), dig(82), 2, 3, epoch_p(2, &x)),
    );
    let (p23, s23) = sys
        .i2
        .prove(
            la.child(sys.lv(0), 0),
            Some(lb.child(sys.lv(0), 0)),
            &pd(30),
        )
        .expect("I_2 node of a d = 3 tree");
    let n23 = Node {
        proof: p23,
        el: s23.to_elements(),
    };
    let src2 = sys.c.circuit.roots.source(2).expect("I_2");
    let src3 = sys.c.circuit.roots.source(3).expect("I_3");
    assert!(
        c_accepts(
            &sys,
            c1.child(&c.verifier, PREV_SELF),
            n23.child(&sys.i2.relation.verifier, src2),
            &inp(2),
            "t.d = 3 under selector 2"
        )
        .is_none()
    );
    // ... and under the I_3 selector (commitment mismatch).
    assert!(
        c_accepts(
            &sys,
            c1.child(&c.verifier, PREV_SELF),
            n23.child(&sys.i2.relation.verifier, src3),
            &inp(2),
            "I_2 proof under selector 3"
        )
        .is_none()
    );
    assert!(
        c_accepts(
            &sys,
            c1.child(&c.verifier, PREV_SELF),
            t2.child(&sys.i3.relation.verifier, src2),
            &inp(2),
            "I_3 proof under selector 2"
        )
        .is_none()
    );
    // A non-root inner node is not a root for B either (d = 3 under I_2).
    assert!(chain::base_statement(&n23.st(), &sys.r0, &vk, &pc).is_none());

    // ---- (7) B: epoch, start state, root selection.
    let t1_as_0 = sys.root(1, sys.r0, false);
    for (what, t, l) in [
        ("B over an epoch-1 root", &t1_as_0, 2u8),
        ("B over a root not starting at R_0", &t2_gap, 2),
    ] {
        eprintln!("case: {what}");
        assert!(
            accepted(&sys.b.prepared, &b.verifier, || sys.b.circuit.run(
                t_child(&sys, t, l),
                &vk,
                &pc
            ))
            .is_none(),
            "{what}"
        );
    }
    for (k, s) in sels.iter().enumerate() {
        eprintln!("case: B t selectors {k}");
        assert!(
            accepted(&sys.b.prepared, &b.verifier, || sys.b.circuit.run_with(
                t_child(&sys, &t0, 2),
                &vk,
                &pc,
                Some(s)
            ))
            .is_none()
        );
    }

    // ---- (8) children of unpinned but compatible relations.
    // I_2' (over L2 only: same tables and statement, another commitment) in the t slot.
    let i2w =
        inner::build(&SET, 2, &[&sys.leaves[0].relation], &sys.leaf_sample.proof).expect("I_2'");
    assert_ne!(
        commitment(&i2w.relation.verifier).ok(),
        commitment(&sys.i2.relation.verifier).ok()
    );
    let lw = leaf(
        &sys.leaves[0],
        &leaf_st_p(c1.chain().r, dig(91), 2, 2, epoch_p(2, &c1.chain().r)),
    );
    let tw2 = common::padded(&i2w, &lw, sys.lv(0), 0, &pd(20));
    for v in [&sys.i2.relation.verifier, &i2w.relation.verifier] {
        assert!(
            c_accepts(
                &sys,
                c1.child(&c.verifier, PREV_SELF),
                tw2.child(v, src2),
                &inp(2),
                "twin root"
            )
            .is_none()
        );
    }
    // B' (a base over the twin root relation) in the prev slot as B.
    let tw0 = common::padded(
        &i2w,
        &leaf(
            &sys.leaves[0],
            &leaf_st_p(sys.r0, dig(92), 0, 2, epoch_p(0, &sys.r0)),
        ),
        sys.lv(0),
        0,
        &pd(20),
    );
    let roots_w = [&i2w.relation, &sys.i3.relation];
    let bw = chain::build_base(&SET, &roots_w, &tw0.proof, &sys.r0).expect("B'");
    let cw = chain::build_step(
        &SET,
        &sys.i2.relation,
        &sys.sample.proof,
        &bw.relation,
        &[&sys.i2.relation, &sys.i3.relation],
        &sys.sample.proof,
    )
    .expect("C'");
    let vkw = cw.vk().expect("vk'");
    let keyw = cw.key().expect("key'");
    assert_ne!(vkw, vk);
    let tw0_child = tw0.child(
        &i2w.relation.verifier,
        bw.circuit.roots.source(2).expect("2"),
    );
    let bw0 = accepted(&bw.prepared, &bw.relation.verifier, || {
        bw.circuit.run(tw0_child, &vkw, &pc)
    })
    .expect("B'_0");
    let t1w = sys.root(1, bw0.chain().r, true);
    for v in [&b.verifier, &bw.relation.verifier] {
        assert!(
            c_accepts(
                &sys,
                bw0.child(v, PREV_BASE),
                t_child(&sys, &t1w, 2),
                &Inp::new(&keyw, 1, &pc),
                "twin base"
            )
            .is_none()
        );
    }
    // The twin chain B' → C' (self-consistent with vk' = commit(C')).
    let cw1 = accepted(&cw.prepared, &cw.relation.verifier, || {
        run_c(
            &cw.circuit,
            bw0.child(&bw.relation.verifier, PREV_BASE),
            t_child(&sys, &t1w, 2),
            &Inp::new(&keyw, 1, &pc),
        )
    })
    .expect("C'_1");
    let t2w = sys.root(2, cw1.chain().r, false);
    // C'_1 as C's prev with vk = commit(C): the commitment differs.
    assert!(
        c_accepts(
            &sys,
            cw1.child(&cw.relation.verifier, PREV_SELF),
            t_child(&sys, &t2w, 2),
            &inp(2),
            "C' proof as C"
        )
        .is_none()
    );
    // With vk = commit(C') C proves it (the cycle is relative to vk); the chain verifier pins
    // vk = commit(C) and rejects.
    let fake = c_accepts(
        &sys,
        cw1.child(&cw.relation.verifier, PREV_SELF),
        t_child(&sys, &t2w, 2),
        &Inp::new(&keyw, 2, &pc),
        "C over C' with vk'",
    )
    .expect("C proof with vk = commit(C')");
    assert_eq!(fake.chain().vk, vkw);
    assert!(chain::verify_chain(b, c, &fake.proof, &fake.chain()).is_err());
    assert!(chain::verify_chain(b, c, &fake.proof, &ChainStmt { vk, ..fake.chain() }).is_err());

    // ---- (9) bypassed runner: traces of the twin C' proven under C.
    let traces = run_c(
        &cw.circuit,
        bw0.child(&bw.relation.verifier, PREV_BASE),
        t_child(&sys, &t1w, 2),
        &Inp::new(&keyw, 1, &pc),
    )
    .expect("twin run");
    let ok = inner::prove(&sys.c.prepared, &traces)
        .ok()
        .is_some_and(|p| {
            kd_epoch::node::attached_statement(&c.verifier, &p)
                .is_some_and(|st| c.verify(&p, &st).is_ok())
        });
    assert!(!ok, "traces of C' proven under C");

    // ---- (10) epoch carries across 16-bit limbs (a fake prev of the chain layout, accepted
    // only with vk = its own commitment).
    let fake_rel = testing::build_chain_standin(&SET, 5).expect("chain stand-in");
    let fkey = key_of(&fake_rel.relation.verifier);
    let fvk = chain::vk_of_key(&fkey);
    for e in [0xffffu64, 0xffff_ffff, 0xffff_ffff_ffff, 0x1_2345_ffff] {
        let ps = ChainStmt {
            epoch: e,
            r: dig(600),
            a: dig(601),
            vk: fvk,
            y: dig(602),
            n: 1,
            d: 2,
        };
        let (pp, pel) = fake_rel
            .prove_elements(&ps.to_elements())
            .expect("fake prev");
        let prev = Node { proof: pp, el: pel };
        let t = sys.root(e + 1, ps.r, false);
        let out = c_accepts(
            &sys,
            prev.child(&fake_rel.relation.verifier, PREV_SELF),
            t_child(&sys, &t, 2),
            &Inp::new(&fkey, e + 1, &pc),
            &format!("carry after {e:#x}"),
        )
        .expect("successor epoch");
        assert_eq!(
            out.chain(),
            chain::step_statement(&ps, &t.st(), &common::boundary_of(&t), &fvk, &pc).expect("st")
        );
        assert_eq!(&out.el[..4], &limbs16_u64(e + 1));
        for wrong_e in [e, e + 2, (e + 1) ^ (1 << 16)] {
            assert!(
                c_accepts(
                    &sys,
                    prev.child(&fake_rel.relation.verifier, PREV_SELF),
                    t_child(&sys, &t, 2),
                    &Inp::new(&fkey, wrong_e, &pc),
                    &format!("{wrong_e:#x} after {e:#x}")
                )
                .is_none()
            );
        }
    }
    // E = 2^64 − 1 has no successor.
    let ps = ChainStmt {
        epoch: u64::MAX,
        r: dig(610),
        a: dig(611),
        vk: fvk,
        y: dig(612),
        n: 1,
        d: 2,
    };
    let (pp, pel) = fake_rel
        .prove_elements(&ps.to_elements())
        .expect("fake prev");
    let prev = Node { proof: pp, el: pel };
    let t = sys.root(0, ps.r, false);
    for e in [0u64, u64::MAX] {
        assert!(
            c_accepts(
                &sys,
                prev.child(&fake_rel.relation.verifier, PREV_SELF),
                t_child(&sys, &t, 2),
                &Inp::new(&fkey, e, &pc),
                "successor of 2^64 - 1"
            )
            .is_none()
        );
    }
    // ---- (11) the boundary record (D86).
    boundary_cases(&sys, &c1, &t0, &vk, &key, &pc);
    eprintln!("all cycle cases rejected");
}

/// D86: `C` continues only from the `R` of the header record at the boundary slot of `t.P`;
/// tampered root-key lists and a `prev.vk` differing in one element are refused.
fn boundary_cases(sys: &System, c1: &Node, t0: &Node, vk: &Digest, key: &chain::Key, pc: &Pd) {
    let c = &sys.c.relation;
    let r1 = c1.chain().r;
    let prev = || c1.child(&c.verifier, PREV_SELF);
    // The honest epoch-2 root and its boundary opening.
    let t2 = sys.root(2, r1, false);
    let honest = common::boundary_of(&t2);
    assert!(
        c_accepts(
            sys,
            prev(),
            t_child(sys, &t2, 2),
            &Inp::new(key, 2, pc),
            "honest boundary"
        )
        .is_some()
    );
    // (a) C_1 ended at an open running-state digest r1 ≠ the state root of the header at last(1):
    // a root from r1 whose P_E holds the true header record (R = r_hdr) is refused ...
    let r_hdr = dig(7777);
    let p_hdr = epoch_p(2, &r_hdr);
    let t_open = sys.root_p(2, r1, false, p_hdr);
    let w_hdr = common::boundary(&r_hdr, 2);
    assert!(
        c_accepts(
            sys,
            prev(),
            t_child(sys, &t_open, 2),
            &Inp {
                boundary: Some(&w_hdr),
                ..Inp::new(key, 2, pc)
            },
            "open boundary (true record)"
        )
        .is_none()
    );
    // ... and so is the opening of another tree (with R = r1) under that P_E.
    let w_r1 = common::boundary(&r1, 2);
    assert!(
        c_accepts(
            sys,
            prev(),
            t_child(sys, &t_open, 2),
            &Inp {
                boundary: Some(&w_r1),
                ..Inp::new(key, 2, pc)
            },
            "open boundary (foreign record)"
        )
        .is_none()
    );
    assert!(chain::step_statement(&c1.chain(), &t_open.st(), &w_hdr, vk, pc).is_none());
    // (b) a record at another slot, not in P, or with another R.
    for slot in [
        chain::boundary_slot() - 1,
        chain::boundary_slot() + 1,
        0,
        1023,
    ] {
        let w = testing::boundary_at(&r1, 2, slot);
        let t = sys.root_p(2, r1, false, w.root());
        assert!(
            c_accepts(
                sys,
                prev(),
                t_child(sys, &t, 2),
                &Inp {
                    boundary: Some(&w),
                    ..Inp::new(key, 2, pc)
                },
                &format!("record at slot {slot}")
            )
            .is_none()
        );
        assert!(chain::step_statement(&c1.chain(), &t.st(), &w, vk, pc).is_none());
    }
    for k in [0usize, 4, 9] {
        let mut w = honest.clone();
        w.siblings[k][3] += F::ONE;
        assert!(
            c_accepts(
                sys,
                prev(),
                t_child(sys, &t2, 2),
                &Inp {
                    boundary: Some(&w),
                    ..Inp::new(key, 2, pc)
                },
                &format!("sibling {k} tampered")
            )
            .is_none()
        );
    }
    for i in [15usize, 20, 26, 0, 71] {
        let mut w = honest.clone();
        w.rec[i] += F::ONE;
        assert!(
            c_accepts(
                sys,
                prev(),
                t_child(sys, &t2, 2),
                &Inp {
                    boundary: Some(&w),
                    ..Inp::new(key, 2, pc)
                },
                &format!("record element {i} tampered")
            )
            .is_none()
        );
    }
    // (c) a root-key list W with one element changed.
    let w = sys.c.circuit.roots.witness();
    for k in [0usize, 13, w.len() - 1] {
        let mut bad = w.clone();
        bad[k] += F::ONE;
        assert!(
            c_accepts(
                sys,
                prev(),
                t_child(sys, &t2, 2),
                &Inp {
                    root_keys: Some(&bad),
                    ..Inp::new(key, 2, pc)
                },
                &format!("W element {k} tampered")
            )
            .is_none()
        );
    }
    // (d) a prev whose vk differs from vk in one element (a valid B proof made with it).
    for k in [0usize, 6, 11] {
        let mut vk_bad = *vk;
        vk_bad[k] += F::ONE;
        let b_bad = accepted(&sys.b.prepared, &sys.b.relation.verifier, || {
            sys.b.circuit.run(t_child(sys, t0, 2), &vk_bad, pc)
        })
        .expect("B with a tampered vk");
        let t1b = sys.root(1, b_bad.chain().r, false);
        assert!(
            c_accepts(
                sys,
                b_bad.child(&sys.b.relation.verifier, PREV_BASE),
                t_child(sys, &t1b, 2),
                &Inp::new(key, 1, pc),
                &format!("prev.vk element {k} tampered")
            )
            .is_none()
        );
    }
}

trait WithCheck {
    fn with_check(self, t: &Node) -> Self;
}

impl WithCheck for ChainStmt {
    /// `n` and `d` of a chain statement are the root's `c` and `d`.
    fn with_check(self, t: &Node) -> Self {
        let ts: NodeStatement = t.st();
        assert_eq!((self.n, self.d), (ts.c, ts.d), "n, d = t.c, t.d");
        self
    }
}
