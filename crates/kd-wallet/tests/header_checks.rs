//! The wallet's own header checks against a lying node (07 §7.1, review of D65): timestamp
//! rules (median time past, `2^40`, FTL), header rules 2–5, the pinned genesis, reorgs only
//! onto a valid branch with more work, and no overflow on node-supplied heights.
#![allow(clippy::unwrap_used)]

mod common;
use common::*;

use kd_consensus::crypto::PoseidonCrypto;
use kd_core::types::Header;
use kd_node::config::Network as NodeNetwork;
use kd_node::node::NodeCore;
use kd_storage::Store;
use kd_wallet::node::{ChainBlock, NodeClient};
use kd_wallet::{MockVerifier, Wallet, WalletConfig, WalletError};

/// `common::params().genesis_time`.
const G: u64 = 1_700_000_000;

/// A fresh wallet (birthday 0, test clock [`NOW`]) on `node`.
fn on(node: impl NodeClient + Send + 'static) -> Wallet {
    with_mock_pow(
        Wallet::create(None, "", cfg(), Box::new(node), "", Some(0))
            .unwrap()
            .0,
    )
}

fn refused(w: &mut Wallet) -> &'static str {
    match w.sync() {
        Err(WalletError::InconsistentChain(r)) => r,
        other => panic!("expected a refused chain, got {other:?}"),
    }
}

/// Blocks 1–5 are honest, block 6 is forged by `edit` (re-mined: its proof of work is valid):
/// the wallet must stop at 5 with `reason`.
fn forged_block_is_refused(edit: fn(&mut Header), reason: &str) {
    let node = new_node();
    mine(&node, BURN, 7);
    let mut w = on(Forger(node.clone(), 6, edit));
    assert_eq!(refused(&mut w), reason);
    assert_eq!(w.synced_height().unwrap(), Some(5), "{reason}");
}

#[test]
fn timestamps_must_follow_the_median_time_past_and_the_2_40_bound() {
    assert_eq!(params().genesis_time, G as i64);
    // Blocks 0–5 have timestamps G, G + 120, …, G + 600: MTP(6) is G + 360.
    forged_block_is_refused(
        |h| h.timestamp = G + 360,
        "timestamp not after the median time past",
    );
    forged_block_is_refused(|h| h.timestamp = 1 << 40, "timestamp at or beyond 2^40");
}

#[test]
fn blocks_beyond_the_ftl_are_refused() {
    // The attack of the review: one block ~52 days ahead makes ASERT shift by ≥ 256 (MAX_TARGET
    // for its child), after which a node could feed the wallet blocks that cost nothing.
    let node = new_node();
    mine(&node, BURN, 7);
    let mut w = on(Forger(node.clone(), 6, |h| h.timestamp += 52 * 86_400));
    // A local clock at the chain's time.
    w.set_clock(|| G + 7 * 120);
    assert_eq!(
        refused(&mut w),
        "timestamp more than FTL ahead of the local clock"
    );
    assert_eq!(w.synced_height().unwrap(), Some(5));
    // The bound is local_time + FTL (900 s): a block 900 s ahead of the clock is accepted.
    let mut ok = on(InProc(node.clone()));
    ok.set_clock(|| G + 7 * 120 - 900);
    assert_eq!(ok.sync().unwrap().height, 7);
    let mut late = on(InProc(node));
    late.set_clock(|| G + 7 * 120 - 901);
    assert_eq!(
        refused(&mut late),
        "timestamp more than FTL ahead of the local clock"
    );
    assert_eq!(late.synced_height().unwrap(), Some(6));
}

#[test]
fn header_rules_2_to_5_are_checked() {
    // Rule 2.
    forged_block_is_refused(|h| h.weight = u64::MAX, "block weight above the limit");
    // Rule 3 (epoch 0 ends at 19).
    forged_block_is_refused(
        |h| h.epochs_proven = 1,
        "epoch claimed before EPOCH_MIN_DEPTH",
    );
    forged_block_is_refused(|h| h.epochs_proven = 5, "too many claims");
    // Rule 4: fees above G(h), and a coinbase total above the cap (value from nothing: a
    // miner paying itself more than the block allows).
    forged_block_is_refused(|h| h.fees = u128::MAX, "fees above G(h)");
    forged_block_is_refused(
        |h| h.generated += 1,
        "coinbase total above the payouts plus miner_cap",
    );
    forged_block_is_refused(|h| h.generated = 0, "coinbase total below the payouts");
    // Rule 5.
    forged_block_is_refused(|h| h.weight = 100, "W' negative");
}

#[test]
fn genesis_is_pinned() {
    // Another network's chain (another genesis), valid in itself.
    let other = node_with_genesis(MockVerifier, [8; 32]);
    mine(&other, BURN, 3);
    let mut w = on(InProc(other));
    assert_eq!(
        refused(&mut w),
        "genesis block is not the configured network's"
    );
    assert_eq!(w.synced_height().unwrap(), None);
    // The test network's genesis is accepted.
    let node = new_node();
    mine(&node, BURN, 3);
    assert_eq!(on(InProc(node)).sync().unwrap().height, 3);
}

#[test]
fn presets_pin_the_daemons_genesis() {
    for (name, net) in [
        ("mainnet", NodeNetwork::Mainnet),
        ("testnet", NodeNetwork::Testnet),
        ("devnet", NodeNetwork::Devnet),
    ] {
        let (c, _) = WalletConfig::preset(name).unwrap();
        assert_eq!(c.params, net.params(), "{name}");
        assert_eq!(c.genesis_bitcoin_hash, net.genesis_bitcoin_hash(), "{name}");
        // The genesis the daemon builds for this network (kd-node main: same arguments).
        let n = NodeCore::open(
            net.params(),
            PoseidonCrypto,
            MockVerifier,
            MockPow,
            Store::in_memory().unwrap(),
            net.genesis_bitcoin_hash(),
        )
        .unwrap();
        assert_eq!(n.state().tip().height, 0);
        assert_eq!(c.genesis_id(), n.state().tip().id, "{name}");
    }
    // The test network is the devnet preset.
    assert_eq!(
        cfg().genesis_id(),
        WalletConfig::preset("devnet").unwrap().0.genesis_id()
    );
}

#[test]
fn reorgs_need_a_valid_branch_with_more_work() {
    let node = new_node();
    let (mut a, _) = wallet(&node);
    mine(&node, a.subaddress_pd(0).unwrap(), 20);
    assert_eq!(a.sync().unwrap().height, 20);
    let before = a.balance().unwrap();
    assert!(before.total > 0);

    // A node on a branch from 10 with less work (3 blocks against 10): no rewind.
    let weak = new_node();
    copy_blocks(&node, &weak, 1, 10);
    mine(&weak, BURN, 3);
    a.set_node(Box::new(InProc(weak.clone())));
    assert_eq!(
        refused(&mut a),
        "the node's branch does not have more work than the wallet's chain"
    );
    assert_eq!(a.synced_height().unwrap(), Some(20));
    assert_eq!(a.balance().unwrap(), before);
    // Equal work is not enough either (10 blocks against 10).
    mine(&weak, BURN, 7);
    assert_eq!(
        refused(&mut a),
        "the node's branch does not have more work than the wallet's chain"
    );
    assert_eq!(a.synced_height().unwrap(), Some(20));

    // A heavier branch whose first block breaks a header rule: no rewind.
    let heavy = new_node();
    copy_blocks(&node, &heavy, 1, 10);
    mine(&heavy, BURN, 15);
    a.set_node(Box::new(Forger(heavy.clone(), 11, |h| h.generated += 1)));
    assert_eq!(
        refused(&mut a),
        "coinbase total above the payouts plus miner_cap"
    );
    assert_eq!(a.synced_height().unwrap(), Some(20));
    assert_eq!(a.balance().unwrap(), before);
    // A heavier branch with a bad block after the point where its work exceeds the stored
    // chain's: the rewind happens, and scanning then stops at the bad block.
    a.set_node(Box::new(Forger(heavy.clone(), 22, |h| h.generated += 1)));
    match a.sync() {
        Err(WalletError::InconsistentChain(r)) => {
            assert_eq!(r, "coinbase total above the payouts plus miner_cap");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(a.synced_height().unwrap(), Some(21));

    // The valid heavier branch is followed.
    a.set_node(Box::new(InProc(heavy.clone())));
    let rep = a.sync().unwrap();
    assert_eq!(rep.height, 25);
    assert!(!rep.rescanned);
    assert_eq!(
        a.balance().unwrap().total,
        coinbase_total(&heavy, &a.subaddress_pd(0).unwrap())
    );
}

/// Serves a normal header chain while HISTORY state for part of its body range is pending.
struct AwaitingHistory(InProc, u64);

impl NodeClient for AwaitingHistory {
    fn tip(&self) -> kd_wallet::Result<(u64, kd_core::ids::Id)> {
        self.0.tip()
    }
    fn blocks(&self, from: u64, count: u64) -> kd_wallet::Result<Vec<ChainBlock>> {
        let mut blocks = self.0.blocks(from, count)?;
        for b in blocks.iter_mut().filter(|b| b.height >= self.1) {
            b.verified = false;
            b.sigma = None;
        }
        Ok(blocks)
    }
    fn f_min(&self, height: u64) -> kd_wallet::Result<u128> {
        self.0.f_min(height)
    }
    fn send_raw_transaction(
        &self,
        tx: &kd_core::types::Tx,
        w: &kd_core::types::Witness,
    ) -> kd_wallet::Result<kd_core::ids::Id> {
        self.0.send_raw_transaction(tx, w)
    }
    fn mempool(&self) -> kd_wallet::Result<Vec<kd_core::types::Tx>> {
        self.0.mempool()
    }
}

#[test]
fn a_heavier_header_chain_without_checked_bodies_keeps_the_wallet_view() {
    let node = new_node();
    let dir = tempfile::tempdir().expect("wallet dir");
    let path = dir.path().join("reorg.kdw");
    let (w, _) = Wallet::create(
        Some(&path),
        PASSWORD,
        cfg(),
        Box::new(InProc(node.clone())),
        "",
        Some(0),
    )
    .expect("wallet");
    let mut w = with_mock_pow(w);
    let pd = w.subaddress_pd(0).expect("recipient");
    mine(&node, pd, 20);
    assert_eq!(w.sync().expect("old chain").height, 20);
    let old_tip = w.block_id(20).expect("tip id");
    let old_notes = w.notes().expect("notes");
    let old_balance = w.balance().expect("balance");

    let heavy = new_node();
    copy_blocks(&node, &heavy, 1, 10);
    mine(&heavy, BURN, 15);
    w.set_node(Box::new(AwaitingHistory(InProc(heavy.clone()), 18)));
    assert!(matches!(
        w.sync(),
        Err(WalletError::IncompleteBranch("awaiting verified state"))
    ));
    assert_eq!(w.synced_height().unwrap(), Some(20));
    assert_eq!(w.block_id(20).unwrap(), old_tip);
    assert_eq!(w.notes().unwrap(), old_notes);
    assert_eq!(w.balance().unwrap(), old_balance);
    drop(w);

    let mut w = with_mock_pow(
        Wallet::open(&path, PASSWORD, cfg(), Box::new(InProc(heavy.clone()))).expect("reopen"),
    );
    assert_eq!(w.block_id(20).unwrap(), old_tip);
    assert_eq!(w.notes().unwrap(), old_notes);
    assert_eq!(w.balance().unwrap(), old_balance);
    let report = w.sync().expect("checked replacement now available");
    assert_eq!((report.height, report.rolled_back), (25, 10));
    assert_eq!(w.balance().unwrap().total, coinbase_total(&heavy, &pd));
}

/// A node reporting tip `u64::MAX` (it serves only the blocks it has).
#[derive(Clone, Debug)]
struct HugeTip(InProc);

impl NodeClient for HugeTip {
    fn tip(&self) -> kd_wallet::Result<(u64, kd_core::ids::Id)> {
        Ok((u64::MAX, self.0.tip()?.1))
    }
    fn blocks(&self, from: u64, count: u64) -> kd_wallet::Result<Vec<ChainBlock>> {
        let (tip, _) = self.0.tip()?;
        if from > tip {
            return Ok(vec![]);
        }
        self.0.blocks(from, count.min(tip - from + 1))
    }
    fn f_min(&self, height: u64) -> kd_wallet::Result<u128> {
        self.0.f_min(height)
    }
    fn send_raw_transaction(
        &self,
        tx: &kd_core::types::Tx,
        w: &kd_core::types::Witness,
    ) -> kd_wallet::Result<kd_core::ids::Id> {
        self.0.send_raw_transaction(tx, w)
    }
    fn mempool(&self) -> kd_wallet::Result<Vec<kd_core::types::Tx>> {
        self.0.mempool()
    }
}

#[test]
fn a_node_tip_of_u64_max_does_not_overflow() {
    let node = new_node();
    mine(&node, BURN, 4);
    let mut w = on(HugeTip(InProc(node.clone())));
    assert_eq!(w.sync().unwrap().height, 4);
    mine(&node, BURN, 1);
    assert_eq!(w.sync().unwrap().height, 5);
}
