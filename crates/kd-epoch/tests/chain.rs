//! Native statement rules of the chain relations (04 §4.5.4) and of `I_k` (§4.5.3, §4.5.7),
//! without proofs: which children combine, the exported `n`, `d`, `A`, `Y`, and the chain `Y`
//! of a canonical tree equals the positional digest of its payee list.

mod common;

use common::{dig, pd};
use kd_epoch::chain::{self, DS_ROOTKEYS};
use kd_epoch::inner::combine;
use kd_epoch::statement::{
    ChainStmt, NodeStatement, ZERO, history, positional_y, root_level, s12, y_chain, y_task,
    y_upper,
};

#[test]
fn boundary_opening_is_the_record_of_last_e_minus_1() {
    use kd_epoch::native::data::Record;
    use kd_epoch::native::records::RecordTree;
    use std::collections::BTreeMap;
    let rec = |h: u64| Record {
        height: h,
        block_id: [u8::try_from(h % 251).expect("byte"); 48],
        state_root: kd_epoch::statement::digest_bytes(&dig(h)),
        f_min: u128::from(h),
        w_prime: h,
        fees: 0,
        cb_total: 0,
        payouts: vec![],
    };
    // Epoch heights 201 … 260 with ANCHOR_WINDOW = 100: slot 99 is height 200 = last(E − 1).
    let records: BTreeMap<u64, Record> = (101..=260).map(|h| (h, rec(h))).collect();
    let tree = RecordTree::from_records(201, 260, 100, &records).expect("tree");
    let w = tree.boundary_opening().expect("opening");
    assert_eq!(w.slot, chain::boundary_slot());
    assert_eq!(Some(w.clone()), tree.opening(200));
    assert_eq!(w.root(), tree.root());
    assert!(chain::boundary_ok(&w, &tree.root(), &dig(200)));
    assert!(!chain::boundary_ok(&w, &tree.root(), &dig(199)));
}

fn leaf(d_in: u64, d_out: u64, e: u64, d: u32, p: u64) -> NodeStatement {
    NodeStatement {
        d_in: dig(d_in),
        d_out: dig(d_out),
        p: dig(900),
        epoch: e,
        y: if d <= 7 { y_task(&pd(p)) } else { ZERO },
        c: 1,
        d,
    }
}

#[test]
fn genesis_root_and_domain() {
    let r0 = chain::genesis_root().expect("R_0");
    let bytes = kd_consensus::state::genesis_state_root(&kd_consensus::crypto::PoseidonCrypto);
    assert_eq!(kd_epoch::statement::digest_bytes(&r0), bytes);
    // DS_ROOTKEYS is new: not one of the assigned constants (spec 01 §1.2: 1–9, 16–29).
    assert!((30..=63).contains(&DS_ROOTKEYS));
    assert_ne!(
        s12(DS_ROOTKEYS, &[]),
        s12(kd_crypto::poseidon::DS_PAYEE, &[])
    );
}

#[test]
fn inner_combine_rules() {
    let p = pd(9);
    let a = leaf(1, 2, 4, 2, 1);
    let b = leaf(2, 3, 4, 2, 2);
    let n = combine(2, &a, Some(&b), &p).expect("combines");
    assert_eq!((n.d_in, n.d_out, n.c, n.d), (dig(1), dig(3), 2, 2));
    assert_eq!(n.y, y_upper(&p, &a.y, Some(&b.y)));
    let padded = combine(2, &a, None, &p).expect("padded");
    assert_eq!((padded.d_out, padded.c), (dig(2), 1));
    assert_eq!(padded.y, y_upper(&p, &a.y, None));
    // Every rule.
    for (what, r) in [
        ("gap", NodeStatement { d_in: dig(7), ..b }),
        ("P", NodeStatement { p: dig(7), ..b }),
        ("E", NodeStatement { epoch: 5, ..b }),
        ("d", NodeStatement { d: 3, ..b }),
    ] {
        assert!(combine(2, &a, Some(&r), &p).is_none(), "{what}");
    }
    assert!(
        combine(2, &NodeStatement { c: 2, ..a }, Some(&b), &p).is_none(),
        "L.c"
    );
    assert!(
        combine(2, &NodeStatement { c: 2, ..a }, None, &p).is_some(),
        "padded L.c"
    );
    assert!(combine(3, &a, None, &p).is_none(), "d < k");
    assert!(
        combine(2, &NodeStatement { d: 25, ..a }, None, &p).is_none(),
        "d > 24"
    );
    assert!(combine(1, &a, None, &p).is_none(), "k = 1");
    assert!(combine(25, &a, None, &p).is_none(), "k = 25");
    // Classes at k = 2: task at d = 8, below at d ≥ 9 (pd must be zero).
    let t = combine(2, &NodeStatement { d: 8, ..a }, None, &p).expect("task");
    assert_eq!(t.y, y_task(&p));
    assert!(combine(2, &NodeStatement { d: 9, ..a }, None, &p).is_none());
    let z = combine(2, &NodeStatement { d: 9, ..a }, None, &common::PD0).expect("below");
    assert_eq!(z.y, ZERO);
    // k = 19 … 24 are always upper.
    let top = combine(24, &NodeStatement { d: 24, ..a }, None, &p).expect("I_24");
    assert_eq!(top.y, y_upper(&p, &a.y, None));
}

#[test]
fn chain_statement_rules() {
    let r0 = dig(1);
    let vk = dig(500);
    let p = pd(3);
    let t0 = leaf(1, 2, 0, 2, 1);
    let b = chain::base_statement(&t0, &r0, &vk, &p).expect("B");
    assert_eq!(
        b,
        ChainStmt {
            epoch: 0,
            r: dig(2),
            a: history(&ZERO, &t0.p, 0),
            vk,
            y: y_chain(&p, &t0.y),
            n: 1,
            d: 2,
        }
    );
    assert!(chain::base_statement(&NodeStatement { epoch: 1, ..t0 }, &r0, &vk, &p).is_none());
    assert!(chain::base_statement(&t0, &dig(9), &vk, &p).is_none());
    // The boundary record of P_1 (D86) has R = R_0's successor b.r.
    let w = kd_epoch::testing::boundary(&b.r, 1);
    let t1 = NodeStatement {
        p: w.root(),
        ..leaf(2, 3, 1, 2, 1)
    };
    let c = chain::step_statement(&b, &t1, &w, &vk, &p).expect("C");
    // A boundary record with another R, at another slot, or under another P.
    let w_other = kd_epoch::testing::boundary(&dig(77), 1);
    assert!(
        chain::step_statement(
            &b,
            &NodeStatement {
                p: w_other.root(),
                ..t1
            },
            &w_other,
            &vk,
            &p
        )
        .is_none()
    );
    let w98 = kd_epoch::testing::boundary_at(&b.r, 1, chain::boundary_slot() - 1);
    assert!(
        chain::step_statement(
            &b,
            &NodeStatement {
                p: w98.root(),
                ..t1
            },
            &w98,
            &vk,
            &p
        )
        .is_none()
    );
    assert!(chain::step_statement(&b, &NodeStatement { p: dig(900), ..t1 }, &w, &vk, &p).is_none());
    assert!(chain::boundary_ok(&w, &t1.p, &b.r));
    assert_eq!(chain::boundary_slot(), 99);
    assert_eq!((c.epoch, c.r, c.a), (1, dig(3), history(&b.a, &t1.p, 1)));
    assert!(
        chain::step_statement(&b, &t1, &w, &dig(501), &p).is_none(),
        "prev.vk"
    );
    assert!(chain::step_statement(&b, &NodeStatement { epoch: 2, ..t1 }, &w, &vk, &p).is_none());
    assert!(
        chain::step_statement(&b, &NodeStatement { d_in: dig(9), ..t1 }, &w, &vk, &p).is_none()
    );
    let last = ChainStmt {
        epoch: u64::MAX,
        ..b
    };
    assert!(
        chain::step_statement(&last, &t1, &w, &vk, &p).is_none(),
        "E overflow"
    );
}

#[test]
fn chain_y_of_a_canonical_tree_is_the_positional_digest() {
    // n = 5 leaves at d = 4 (task level 1): leaves, level 2 (3 nodes, the last padded),
    // level 3 (2 nodes, the last padded), the root; the chain step reuses the root's pd (D145).
    let n = 5u64;
    let d = root_level(n);
    assert_eq!(d, 4);
    let leaves: Vec<NodeStatement> = (0..5).map(|i| leaf(i, i + 1, 7, d, 10 + i)).collect();
    let mut list = (0..5).map(|i| pd(10 + i)).collect::<Vec<_>>();
    let l2: Vec<NodeStatement> = vec![
        combine(2, &leaves[0], Some(&leaves[1]), &pd(20)).expect("2,0"),
        combine(2, &leaves[2], Some(&leaves[3]), &pd(21)).expect("2,1"),
        combine(2, &leaves[4], None, &pd(22)).expect("2,2"),
    ];
    list.extend([pd(20), pd(21), pd(22)]);
    let l3 = [
        combine(3, &l2[0], Some(&l2[1]), &pd(30)).expect("3,0"),
        combine(3, &l2[2], None, &pd(31)).expect("3,1"),
    ];
    list.extend([pd(30), pd(31)]);
    let root = combine(4, &l3[0], Some(&l3[1]), &pd(40)).expect("root");
    list.push(pd(40));
    assert_eq!((root.c, root.d), (5, 4));
    let st = chain::base_statement(
        &NodeStatement {
            d_in: dig(0),
            epoch: 0,
            ..root
        },
        &dig(0),
        &dig(1),
        &pd(40),
    )
    .expect("B");
    assert_eq!(Some(st.y), positional_y(n, &list));
    // A chain step under another pd (the former chain position) matches no positional list
    // with this root.
    let other = chain::base_statement(
        &NodeStatement {
            d_in: dig(0),
            epoch: 0,
            ..root
        },
        &dig(0),
        &dig(1),
        &pd(50),
    )
    .expect("B");
    assert_ne!(Some(other.y), positional_y(n, &list));
    list.push(pd(50));
    assert_eq!(positional_y(n, &list), None);
    assert_eq!((st.n, st.d), (5, 4));
    // A different packing of the same count cannot change the shape rule: an unpadded
    // level-3 node over an incomplete left child does not combine.
    assert!(combine(3, &l2[2], Some(&l2[0]), &pd(30)).is_none());
}
