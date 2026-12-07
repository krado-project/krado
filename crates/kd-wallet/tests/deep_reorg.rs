//! DoD 7: a reorg deeper than both `COINBASE_MATURITY` (60) and the anchor window, checked on
//! the node's state, its mempool and the wallets.
//!
//! Test-local parameters: `anchor_window = 20` (mainnet 100) so that the reorg (71 blocks) is
//! deeper than the window, and `epoch_len = 40` so that the node's undo horizon
//! `max(anchor_window, COINBASE_MATURITY, 2·epoch_len)` (spec 06 §6.8; 80 here, 1440 on
//! mainnet) covers the reorg. A reorg deeper than the undo horizon is refused by policy.
//!
//! The losing branch has 71 blocks with timestamps far apart (easy ASERT targets, little
//! work); the winning branch has only a few on-schedule blocks with more total work. So the
//! winning tip is close enough to the fork point that a payment anchored before the fork is
//! still inside the anchor window and returns to the mempool, while transactions anchored on
//! the losing branch (and the spend of a coinbase that matured only there) die.
#![allow(clippy::unwrap_used)]

mod common;
use common::*;

use std::sync::{Arc, Mutex};

use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::params::{COINBASE_MATURITY, MAX_TARGET, Params};
use kd_crypto::address::Network;
use kd_node::node::{NodeCore, PowHasher};
use kd_storage::Store;
use kd_wallet::{MockVerifier, TransferRequest, Wallet, WalletConfig};

const COIN: u64 = 1_000_000_000_000;
/// Blocks disconnected by the reorg.
const DEPTH: u64 = 71;

fn deep_params() -> Params {
    Params {
        anchor_window: 20,
        epoch_len: 40,
        // No devnet minimum difficulty (D118): the losing branch's slow blocks must get ever
        // easier targets, hence little work.
        pow_limit: MAX_TARGET,
        ..params()
    }
}

fn deep_node() -> Shared {
    let mut n = NodeCore::open(
        deep_params(),
        PoseidonCrypto,
        MockVerifier,
        MockPow,
        Store::in_memory().unwrap(),
        common::GENESIS_BTC,
    )
    .unwrap();
    n.set_clock(|| NOW);
    Arc::new(Mutex::new(n))
}

fn deep_wallet(node: &Shared) -> Wallet {
    let mut c = WalletConfig::new(deep_params(), Network::Testnet, common::GENESIS_BTC);
    c.allow_insecure_prover = true;
    c.verify_pow = false;
    let (w, _) = Wallet::create(None, "", c, Box::new(InProc(node.clone())), "", Some(0)).unwrap();
    with_mock_pow(w)
}

/// Mine `count` blocks paying `pd`, each `gap` seconds after its parent.
fn mine_spaced(node: &Shared, pd: [u8; 52], count: usize, gap: u64) {
    for _ in 0..count {
        let mut n = node.lock().unwrap();
        let t = n.state().tip().timestamp + gap;
        let (mut h, b, w) = n.block_template(pd, t, vec![]).unwrap();
        let seed = n.next_seed_id();
        let target = n.next_target();
        while !kd_consensus::asert::meets_target(
            &MockPow
                .pow_hash(&kd_pow::rx_key(&seed), &h.encode())
                .expect("mock"),
            target,
        ) {
            h.nonce += 1;
        }
        n.submit_block(h, b, w).unwrap();
    }
}

fn req(dest: &str, amount: u64) -> TransferRequest {
    TransferRequest {
        destination: dest.to_string(),
        amount,
        tier: 0,
        inputs: None,
    }
}

/// Everything of the consensus state that a node exposes, for comparing two nodes.
fn fingerprint(node: &Shared) -> String {
    let n = node.lock().unwrap();
    let s = n.state();
    let h = s.tip().height;
    let window: Vec<_> = (h.saturating_sub(25)..=h)
        .map(|k| (k, s.note_root_at(k), s.f_min_at(k)))
        .collect();
    let epochs: Vec<_> = (0..=h / s.params().epoch_len)
        .map(|e| (e, s.agg(e), s.is_proven(e)))
        .collect();
    // sigma commits to the note tree, the nullifier tree and the coinbase queue (05 §5.3).
    format!(
        "tip {:?}\nsigma {:?}\nnote_root {:?}\nnotes {}\ngenerated {}\ntarget {}\nmedians {:?}\n\
         f_min {}\nmin_ts {}\nwindow {window:?}\nepochs {epochs:?}\nwork {}",
        s.tip(),
        s.sigma(),
        s.note_root(&PoseidonCrypto),
        s.note_count(),
        s.generated(),
        s.next_target(),
        s.medians(),
        s.next_f_min(),
        s.min_next_timestamp(),
        n.best_work(),
    )
}

fn mempool_txids(node: &Shared) -> Vec<kd_core::ids::Id> {
    let n = node.lock().unwrap();
    let mut v: Vec<kd_core::ids::Id> = n.mempool().iter().map(|e| e.txid).collect();
    v.sort_unstable();
    v
}

fn is_spent(node: &Shared, nf: &[u8; 36]) -> bool {
    node.lock().unwrap().state().is_spent(nf)
}

#[test]
#[allow(clippy::too_many_lines)]
fn reorg_deeper_than_coinbase_maturity_and_anchor_window() {
    let p = deep_params();
    let node = deep_node();
    let mut a = deep_wallet(&node);
    let mut b = deep_wallet(&node);
    let pd_a = a.subaddress_pd(0).unwrap();
    let pd_b = b.subaddress_pd(0).unwrap();
    mine(&node, pd_a, 80);
    let fork_h = height(&node);
    // The competing miner shares the chain up to the fork point.
    let other = deep_node();
    copy_blocks(&node, &other, 1, fork_h);

    // ---- Losing branch on `node`: 71 blocks (deeper than maturity and the window). ----
    // tx1: A pays B, anchored before the fork (tip − 9), mined in the branch's first block.
    a.sync().unwrap();
    let tx1 = a
        .build_transfer(&req(&b.address(0).unwrap(), 2 * COIN))
        .unwrap();
    let anchor1 = fork_h - 9;
    assert_eq!(u64::from(tx1.tx.anchor), anchor1 % 256);
    a.broadcast(&tx1.txid).unwrap();
    // 40 000 s between blocks: each block more than doubles the target (ASERT half-life
    // 17 280 s), so the branch's work is small.
    let slow = 40_000;
    mine_spaced(&node, pd_b, 1, slow);
    assert_eq!(mempool_len(&node), 0, "tx1 mined on the losing branch");
    // B's first coinbase of the branch matures inside the branch (it enters the note tree at
    // fork + 61; the wallet anchors at tip − 9). B spends it (tx3, more than tx1 paid B).
    mine_spaced(&node, pd_b, 69, slow);
    b.sync().unwrap();
    assert!(b.balance().unwrap().spendable > u128::from(4 * COIN));
    let tx3 = b
        .build_transfer(&req(&a.address(0).unwrap(), 4 * COIN))
        .unwrap();
    b.broadcast(&tx3.txid).unwrap();
    mine_spaced(&node, pd_b, 1, slow);
    assert_eq!(height(&node), fork_h + DEPTH);
    assert!(is_spent(&node, &tx3.tx.nullifiers[0]), "tx3 mined");
    // tx2: A pays B again, anchored on the losing branch; still in the mempool at the reorg.
    a.sync().unwrap();
    b.sync().unwrap();
    let tx2 = a
        .build_transfer(&req(&b.address(0).unwrap(), COIN))
        .unwrap();
    assert!(tx2.statement.root != tx1.statement.root);
    a.broadcast(&tx2.txid).unwrap();
    assert_eq!(mempool_txids(&node), vec![tx2.txid]);
    a.sync().unwrap();
    b.sync().unwrap();
    assert!(b.balance().unwrap().total > 0);

    // ---- Winning branch on `other`: on-schedule blocks, more work, few blocks. ----
    let losing_work = node.lock().unwrap().best_work();
    let mut k = 0u64;
    while other.lock().unwrap().best_work() <= losing_work {
        mine(&other, BURN, 1);
        k += 1;
    }
    let new_tip = fork_h + k;
    // The reorg is deeper than maturity and the window, but tx1's anchor stays in the window
    // of the next block on the winning branch.
    assert!(DEPTH > COINBASE_MATURITY && DEPTH > p.anchor_window);
    // (`anchor1 ≥ (new_tip + 1) − anchor_window`.)
    assert!(anchor1 + p.anchor_window > new_tip, "k = {k}");
    let winning = fingerprint(&other);

    // ---- The reorg on `node`. ----
    copy_blocks(&other, &node, fork_h + 1, new_tip);
    assert_eq!(height(&node), new_tip);
    assert_eq!(fingerprint(&node), winning, "state after the reorg");
    // A third node that only ever saw the winning chain agrees.
    let fresh = deep_node();
    copy_blocks(&other, &fresh, 1, new_tip);
    assert_eq!(fingerprint(&fresh), winning);
    // Mempool: tx1 (anchor before the fork, inside the window) is back; tx3 (anchored on the
    // losing branch, spending a coinbase that exists only there) and tx2 (anchored on the
    // losing branch) are dropped.
    assert_eq!(mempool_txids(&node), vec![tx1.txid]);
    for nf in tx1
        .tx
        .nullifiers
        .iter()
        .chain(&tx2.tx.nullifiers)
        .chain(&tx3.tx.nullifiers)
    {
        assert!(!is_spent(&node, nf));
    }
    // Neither dead transaction can be submitted again.
    for t in [&tx2, &tx3] {
        assert!(
            node.lock()
                .unwrap()
                .submit_tx(t.tx.clone(), t.witness.clone(), NOW)
                .is_err()
        );
    }

    // ---- Wallets. ----
    let rep = b.sync().unwrap();
    assert_eq!(rep.rolled_back, DEPTH);
    assert!(!rep.rescanned);
    assert_eq!(
        b.balance().unwrap().total,
        0,
        "B's coinbases and receipts are gone"
    );
    let rep = a.sync().unwrap();
    assert_eq!(rep.rolled_back, DEPTH);
    let bal = a.balance().unwrap();
    assert_eq!(bal.total, coinbase_total(&node, &pd_a));
    assert!(bal.locked > 0, "tx1 is pending again");

    // tx1 is re-included on the winning branch; tx2's inputs are released.
    mine(&node, BURN, 1);
    copy_blocks(&node, &other, new_tip + 1, new_tip + 1);
    assert_eq!(fingerprint(&node), fingerprint(&other));
    assert!(is_spent(&node, &tx1.tx.nullifiers[0]));
    assert_eq!(mempool_len(&node), 0);
    a.sync().unwrap();
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, u128::from(2 * COIN));
    let bal = a.balance().unwrap();
    assert_eq!(bal.locked, 0);
    assert_eq!(
        bal.total,
        coinbase_total(&node, &pd_a) - u128::from(2 * COIN + tx1.fee)
    );

    // Both wallets spend on the winning branch (note paths rebuilt after the reorg).
    mine(&node, BURN, 10);
    let t = a.transfer(&req(&b.address(0).unwrap(), COIN)).unwrap();
    let fee_a = a.sent(&t).unwrap().unwrap().fee;
    let t = b.transfer(&req(&a.address(0).unwrap(), COIN / 2)).unwrap();
    let fee_b = b.sent(&t).unwrap().unwrap().fee;
    mine(&node, BURN, 1);
    assert_eq!(mempool_len(&node), 0);
    a.sync().unwrap();
    b.sync().unwrap();
    assert_eq!(
        b.balance().unwrap().total,
        u128::from(3 * COIN - COIN / 2 - fee_b)
    );
    assert_eq!(
        a.balance().unwrap().total,
        coinbase_total(&node, &pd_a) - u128::from(2 * COIN + tx1.fee) - u128::from(COIN + fee_a)
            + u128::from(COIN / 2)
    );
}
