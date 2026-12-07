//! Parallel first-contact scanning (`WalletConfig::scan_threads`): wallets scanning the same
//! chain with one thread and with several hold byte-identical contents after every sync —
//! first contacts to several subaddresses and to others, a payment on a channel opened earlier
//! in the same block, a subaddress watched only after an earlier output of the same block,
//! own spends and a reorg.
#![allow(clippy::unwrap_used)]

mod common;
use common::*;

use kd_wallet::records::Dest;
use kd_wallet::{TransferRequest, Wallet};

const COIN: u64 = 1_000_000_000_000;

fn pay(from: &mut Wallet, to: &Wallet, sub: u32, amount: u64, tier: u8) {
    from.transfer(&TransferRequest {
        destination: to.address(sub).unwrap(),
        amount,
        tier,
        inputs: None,
    })
    .unwrap();
}

/// Sync every scanner and require the contents of all to equal the first's (one thread).
fn sync_same(scanners: &mut [Wallet]) {
    for w in scanners.iter_mut() {
        w.sync().unwrap();
    }
    let base = scanners[0].plain_image().unwrap();
    for w in &scanners[1..] {
        let other = w.plain_image().unwrap();
        if let Some(i) = (0..base.len().max(other.len())).find(|&i| base.get(i) != other.get(i)) {
            panic!(
                "{} threads differ from 1 at row {i}: {:?} vs {:?}",
                w.config().scan_threads,
                base.get(i).map(|r| (r.0, hex::encode(&r.1))),
                other.get(i).map(|r| (r.0, hex::encode(&r.1)))
            );
        }
    }
}

fn subs_credited(w: &Wallet) -> Vec<u32> {
    let mut s: Vec<u32> = w
        .notes()
        .unwrap()
        .iter()
        .filter_map(|n| match n.dest {
            Dest::Sub(i) => Some(i),
            _ => None,
        })
        .collect();
    s.sort_unstable();
    s.dedup();
    s
}

#[test]
fn parallel_scan_equals_sequential_scan() {
    let node = new_node();
    let (mut a, _) = wallet(&node);
    let (mut b, _) = wallet(&node);
    let (mut r, phrase) = wallet(&node);
    let (c, _) = wallet(&node);
    mine(&node, a.subaddress_pd(0).unwrap(), 30);
    mine(&node, b.subaddress_pd(0).unwrap(), 30);
    mine(&node, r.subaddress_pd(0).unwrap(), 4);
    mine(&node, BURN, 61);
    let mut scanners: Vec<Wallet> = [1usize, 3, 8]
        .into_iter()
        .map(|n| {
            let mut w = restore(&node, &phrase);
            w.set_scan_threads(n);
            w
        })
        .collect();
    sync_same(&mut scanners);

    // Blocks with several first contacts: to R's subaddresses (A pays R's subaddress 3 twice:
    // the second payment is on the channel the first opens in the same block) and to C.
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = |m: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % m
    };
    pay(&mut a, &r, 3, COIN, 0);
    pay(&mut a, &r, 3, COIN, 0);
    for round in 0..5u32 {
        for k in 0..1 + next(3) {
            let sender = if (u64::from(round) + k) % 2 == 0 {
                &mut a
            } else {
                &mut b
            };
            let to = if next(3) == 0 { &c } else { &r };
            // Subaddresses below 10: the watched set stays below 80 until the block below.
            pay(sender, to, u32::try_from(next(10)).unwrap(), COIN, 0);
        }
        mine(&node, BURN, 1);
        sync_same(&mut scanners);
    }

    // Same-block dependency: the payment to subaddress 40 (first in the block: higher tier)
    // extends the watched set past 80, so the later output to subaddress 80 is found by the
    // keys watched after the block's prefetch.
    assert!(!subs_credited(&scanners[0]).contains(&80));
    pay(&mut a, &r, 40, COIN, 1);
    pay(&mut b, &r, 80, COIN, 0);
    mine(&node, BURN, 1);
    sync_same(&mut scanners);
    let subs = subs_credited(&scanners[0]);
    assert!(
        subs.contains(&3) && subs.contains(&40) && subs.contains(&80),
        "{subs:?}"
    );

    // Own spends (R pays C; change on R's self channel).
    mine(&node, BURN, 10);
    r.sync().unwrap();
    pay(&mut r, &c, 2, COIN / 2, 0);
    mine(&node, BURN, 1);
    sync_same(&mut scanners);
    assert!(
        scanners[0]
            .notes()
            .unwrap()
            .iter()
            .any(|n| n.spent.is_some())
    );

    // Reorg: a first contact on a branch that a heavier one replaces, then re-included.
    let fork_h = height(&node);
    pay(&mut a, &r, 45, COIN, 0);
    pay(&mut b, &c, 5, COIN, 0);
    mine(&node, BURN, 2);
    sync_same(&mut scanners);
    assert!(subs_credited(&scanners[0]).contains(&45));
    let other = new_node();
    copy_blocks(&node, &other, 1, fork_h);
    mine(&other, BURN, 4);
    copy_blocks(&other, &node, fork_h + 1, fork_h + 4);
    sync_same(&mut scanners);
    assert!(!subs_credited(&scanners[0]).contains(&45));
    mine(&node, BURN, 1);
    sync_same(&mut scanners);
    assert!(subs_credited(&scanners[0]).contains(&45));
}
