//! A realistic devnet chain with real transaction proofs (`support::chain`) is valid, covers
//! the cases the epoch circuits must handle, and `native::ChainTracker` extracts consistent
//! epoch data from it (records, `P_E`, start and anchor states, block contents). Run with
//! `--release`.

mod support;

use std::collections::BTreeSet;
use std::sync::OnceLock;

use kd_core::types::Shape;
use kd_epoch::native::{ChainTracker, Record, TrackerError};
use support::chain::{Builder, Chain, Scenario};
use support::checks::{assert_same, check_epoch, follow, genesis_state, replay_consensus};

fn chain() -> &'static Chain {
    static CHAIN: OnceLock<Chain> = OnceLock::new();
    CHAIN.get_or_init(|| Builder::build(&Scenario::standard(1, 0)))
}

/// Complete epochs of the chain.
fn complete(c: &Chain) -> Vec<u64> {
    (0..)
        .take_while(|e| (e + 1) * c.params.epoch_len - 1 <= c.tip())
        .collect()
}

#[test]
fn chain_is_valid_and_covers_the_cases() {
    let c = chain();
    let st = replay_consensus(c);
    assert_eq!(st.tip(), c.tracker.state().tip());
    let p = &c.params;

    let mut kinds = BTreeSet::new();
    let mut tiers = BTreeSet::new();
    let mut n_out = BTreeSet::new();
    let mut nonce = BTreeSet::new();
    let mut ks = BTreeSet::new();
    let (mut tip_anchor, mut before_epoch, mut deepest, mut n_tx) = (0, 0, 0, 0);
    for h in 1..=c.tip() {
        let b = c.block(h);
        let s = (h / p.epoch_len * p.epoch_len).max(1);
        n_out.insert(b.body.coinbase.outputs.len());
        nonce.insert(b.body.coinbase.extra_nonce.len());
        ks.insert(b.body.coinbase.claims.len());
        for tx in &b.body.txs {
            n_tx += 1;
            kinds.insert((
                tx.shape == Shape::EightToTwo,
                tx.outputs[0].kem_ct.is_some(),
                tx.outputs[1].kem_ct.is_some(),
            ));
            tiers.insert(tx.fee_tier);
            // Anchor resolution depends on the height and the parameters only.
            let a = st.resolve_anchor(h, tx.anchor).expect("anchor");
            tip_anchor += usize::from(a == h - 1);
            before_epoch += usize::from(a < s);
            deepest += usize::from(h.checked_sub(p.anchor_window) == Some(a));
        }
    }
    println!(
        "{} blocks, {n_tx} txs, coinbase sizes {n_out:?}, claims {ks:?}, anchors: tip {tip_anchor}, \
         before epoch {before_epoch}, deepest {deepest}; tx-note spends {}",
        c.tip(),
        c.tx_note_spends
    );
    assert_eq!(kinds.len(), 8, "every kind");
    assert_eq!(tiers, (0..4).collect());
    for n in [0, 1, 2, 3] {
        assert!(n_out.contains(&n), "a coinbase with {n} outputs");
    }
    assert!(n_out.iter().any(|&n| n > 70));
    assert!(nonce.contains(&0) && nonce.contains(&64));
    assert_eq!(ks, (0..=4).collect());
    assert!(tip_anchor > 0 && before_epoch > 0 && deepest > 0);
    assert!(c.tx_note_spends > 0);
}

#[test]
fn epoch_data_is_consistent() {
    let c = chain();
    let epochs = complete(c);
    assert_eq!(epochs.len(), 10);
    for &e in &epochs {
        let d = c.tracker.epoch_data(e).expect("complete epoch");
        check_epoch(c, &d);
    }
    let next = epochs.len() as u64;
    assert!(c.tracker.epoch_data(next).is_none(), "incomplete epoch");
}

#[test]
fn tracker_from_snapshot_and_retention() {
    let c = chain();
    // Start at the boundary last(4): epochs 5 … 9 are complete, 4 is not available.
    let boundary = 5 * c.params.epoch_len - 1;
    let (state, recs) = c.snapshots.get(&boundary).expect("snapshot").clone();
    let mut bad: Vec<Record> = recs.clone();
    bad[3].fees += 1;
    assert_eq!(
        ChainTracker::new(state.clone(), bad).err(),
        Some(TrackerError::Record(3))
    );
    let mut t = ChainTracker::new(state, recs).expect("tracker");
    t.set_retain(u64::MAX);
    follow(c, &mut t, boundary + 1, c.tip());
    assert!(t.epoch_data(4).is_none());
    for e in 5..=9 {
        let full = c.tracker.epoch_data(e).expect("full");
        assert_same(&t.epoch_data(e).expect("from snapshot"), &full);
    }

    // Retention: one complete epoch before the tip's epoch.
    let mut t = ChainTracker::from_genesis(genesis_state(c), &c.genesis).expect("tracker");
    t.set_retain(1);
    let p = &c.params;
    for h in 1..=c.tip() {
        follow(c, &mut t, h, h);
        let s = t.stats();
        let bound = 2 * p.epoch_len + p.anchor_window;
        assert!(
            s.records as u64 <= bound && s.sigmas as u64 <= bound,
            "{s:?} at {h}"
        );
        assert!(
            s.blocks as u64 <= 2 * p.epoch_len && s.starts <= 3,
            "{s:?} at {h}"
        );
    }
    let tip_epoch = c.tip() / p.epoch_len;
    assert_eq!(t.oldest_epoch(), tip_epoch - 1);
    assert!(t.epoch_data(tip_epoch - 2).is_none());
    let e = tip_epoch - 1;
    assert_same(
        &t.epoch_data(e).expect("retained"),
        &c.tracker.epoch_data(e).expect("full"),
    );
    t.prune_before(tip_epoch);
    assert!(t.epoch_data(e).is_none());
}

/// More seeds and transactions (slow: ~40 transaction proofs per chain).
#[test]
#[ignore = "slow: builds two more chains with real proofs"]
fn other_seeds() {
    for seed in [2, 3] {
        let c = Builder::build(&Scenario::standard(seed, 16));
        replay_consensus(&c);
        for e in complete(&c) {
            check_epoch(&c, &c.tracker.epoch_data(e).expect("complete epoch"));
        }
    }
}
