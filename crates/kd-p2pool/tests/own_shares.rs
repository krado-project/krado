//! Unpropagated own shares (06 §6.12.6 **Network zones**, D196 as amended 2026-11-19): they
//! stay at the top of the chain; the tip shown outside the home zone is the best visible share;
//! an own share becomes ordinary when a validated share of another node names it (parent or
//! uncle) or a peer outside the home zone sends it back, together with the own shares it names;
//! the record survives a restart, and a store without one gets a guess that hides.

mod common;

use common::{Builder, pd, small_params};
use kd_p2pool::zone::OwnShares;

/// pd 2 is the node's own destination in these tests.
fn is_own(p: &[u8; 32]) -> bool {
    *p == pd(2)
}

#[test]
fn own_shares_are_hidden_until_another_node_builds_on_them() {
    let mut b = Builder::new(small_params());
    let others = b.extend(3, 1, 30);
    let mut own = OwnShares::new();
    let o: Vec<_> = b.extend(2, 2, 30);
    for s in &o {
        own.insert(s.id());
    }
    let (o1, o2) = (o[0].id(), o[1].id());
    assert_eq!(b.tip().id, o2);
    // Outside the home zone the tip is the last share of another node.
    assert_eq!(own.public_tip(&b.chain).map(|n| n.id), Some(others[2].id()));
    // A share that names nothing own changes nothing.
    assert!(own.named_by(&b.chain, &others[1]).is_empty());
    assert_eq!(own.len(), 2);
    // A share of another node on top of o2: o2 and (as o2's parent) o1, oldest first.
    let next = b.next(3);
    assert_eq!(own.named_by(&b.chain, &next), vec![o1, o2]);
    assert!(own.is_empty());
    assert_eq!(own.public_tip(&b.chain).map(|n| n.id), Some(o2));
}

#[test]
fn an_own_share_echoed_from_the_other_zone_is_propagated_with_its_own_ancestors() {
    let mut b = Builder::new(small_params());
    b.extend(2, 1, 30);
    let o = b.extend(3, 2, 30);
    let mut own = OwnShares::new();
    for s in &o {
        own.insert(s.id());
    }
    // o[1] came back from outside the home zone: o[1] and o[0], not o[2] above it.
    assert_eq!(own.echoed(&b.chain, o[1].id()), vec![o[0].id(), o[1].id()]);
    assert!(own.contains(&o[2].id()));
    assert_eq!(own.public_tip(&b.chain).map(|n| n.id), Some(o[1].id()));
    // Again: nothing more.
    assert!(own.echoed(&b.chain, o[1].id()).is_empty());
}

#[test]
fn an_own_share_named_as_uncle_is_propagated() {
    let mut b = Builder::new(small_params());
    b.extend(5, 1, 30);
    // Two competing shares on one parent: another node's (stored first, the tip) and an own.
    let a = b.next(3);
    let c = b.next(2);
    let (ida, idc) = (a.id(), c.id());
    b.accept(a).expect("a");
    b.accept(c).expect("c");
    let mut own = OwnShares::new();
    own.insert(idc);
    assert_eq!(own.public_tip(&b.chain).map(|n| n.id), Some(ida));
    assert_eq!(OwnShares::guess_from_chain(&b.chain, is_own).len(), 1);
    // A share of another node includes the own share as an uncle.
    b.ts += 30;
    let side = b.next_side(4);
    assert_eq!(side.uncles, vec![idc]);
    let s = b.share_with(side);
    assert_eq!(own.named_by(&b.chain, &s), vec![idc]);
    assert!(own.is_empty());
    b.accept(s).expect("with uncle");
    assert!(OwnShares::guess_from_chain(&b.chain, is_own).is_empty());
}

/// M1 of the review: the tip shown outside the home zone is the best visible share, not the
/// visible ancestor of the hidden tip. An own share and a share of another node compete on one
/// parent; the own one, stored first, is the tip.
#[test]
fn the_public_tip_is_the_best_visible_share() {
    let mut b = Builder::new(small_params());
    let base = b.extend(4, 1, 30);
    let own_share = b.next(2);
    let other = b.next(3);
    let (ido, idp) = (own_share.id(), other.id());
    assert!(b.accept(own_share).expect("own").new_tip);
    assert!(
        !b.accept(other).expect("other").new_tip,
        "equal work: first stays"
    );
    let mut own = OwnShares::new();
    own.insert(ido);
    assert_eq!(b.tip().id, ido);
    // Not the common parent: the competing share of another node.
    assert_ne!(own.public_tip(&b.chain).map(|n| n.id), Some(base[3].id()));
    assert_eq!(own.public_tip(&b.chain).map(|n| n.id), Some(idp));
    // Without hidden shares the public tip is the tip.
    assert_eq!(
        OwnShares::new().public_tip(&b.chain).map(|n| n.id),
        Some(ido)
    );
}

#[test]
fn the_record_survives_a_restart_and_a_missing_one_is_guessed() {
    let mut b = Builder::new(small_params());
    b.extend(2, 1, 30);
    let o1 = b.extend(1, 2, 30)[0].id();
    // Another node built on o1: propagated.
    b.extend(1, 3, 30);
    let o = b.extend(2, 2, 30);
    // The record: exactly what was unpropagated, whatever pays the own destination.
    let mut own = OwnShares::new();
    own.insert(o[1].id());
    let text = own.encode();
    let back = OwnShares::decode(
        &format!("{text}garbage\n{}\n", hex::encode([7u8; 32])),
        &b.chain,
    );
    assert_eq!(back, own, "unknown ids and bad lines are skipped");
    // Without a record: the own shares nothing of another node builds on.
    let guess = OwnShares::guess_from_chain(&b.chain, is_own);
    assert!(!guess.contains(&o1));
    assert!(guess.contains(&o[0].id()) && guess.contains(&o[1].id()));
    assert_eq!(guess.len(), 2);
    // Only own shares: nothing to show outside the home zone.
    let mut b = Builder::new(small_params());
    b.extend(3, 2, 30);
    let mut own = OwnShares::guess_from_chain(&b.chain, is_own);
    assert_eq!(own.len(), 3);
    assert!(own.public_tip(&b.chain).is_none());
    assert!(own.retain_stored(&Builder::new(small_params()).chain));
    assert!(own.is_empty(), "pruned shares are forgotten");
}
