//! T3 / DoD 7: a real-proof rollback deeper than both maturity and the anchor window.
//! The ordinary process E2E uses the stock devnet (undo horizon 100); this isolated in-process
//! fixture uses a longer epoch so the existing policy permits a rollback of 101 blocks. Blocks
//! are handed directly between two independent nodes, not discovered by P2P or snapshot sync.
//! Wallets use the ordinary loopback RPC and independently verify the winning headers and state.

use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::params::{BLOCK_TIME, COINBASE_MATURITY, Params};
use kd_consensus::state::{ChainState, EPOCH_SYSTEM_ID};
use kd_core::crypto::{wide_bytes, wide_fe};
use kd_core::ids::{block_id, txid};
use kd_core::note::coinbase_cm;
use kd_core::types::{BlockBody, EpochProof, Header, Proof, Witness, decode_witnesses};
use kd_crypto::seed::{ENTROPY_BYTES, Seed};
use kd_epoch::ParamSet;
use kd_epoch::native::ChainTracker;
use kd_epoch::prover::{NoStore, Prover};
use kd_epoch::statement::{bytes_of, elements_n};
use kd_node::backend::{DaemonVerifier, daemon_verifier};
use kd_node::config::Network;
use kd_node::node::{NodeCore, PowHasher, SubmitOutcome};
use kd_node::pow::{Miner, MiningMode, RandomxVerifier};
use kd_storage::Store;
use kd_wallet::build::PendingTx;
use kd_wallet::node::RpcNode;
use kd_wallet::records::{Dest, NoteRec, Source};
use kd_wallet::{TransferRequest, Wallet, WalletConfig};

const BTC: [u8; 32] = [0xd7; 32];
const BURN: [u8; 52] = [0; 52];
const PAYMENT: u64 = 2_000_000_000_000;
const LOSING_DEPTH: u64 = 101;
const NONCE_BUDGET: u64 = 1 << 16;

type Node = NodeCore<PoseidonCrypto, DaemonVerifier, RandomxVerifier>;
type Block = (Header, BlockBody, Vec<Witness>);

fn fixture_params() -> Params {
    Params {
        epoch_len: 51,
        prune_depth: 102,
        ..Network::Devnet.params()
    }
}

fn open(params: &Params) -> Node {
    NodeCore::open(
        params.clone(),
        PoseidonCrypto,
        daemon_verifier(Network::Devnet, false).expect("pinned v1 proof keys"),
        RandomxVerifier::new(),
        Store::in_memory().expect("private node store"),
        BTC,
    )
    .expect("node from genesis")
}

fn wallet(params: &Params, url: &str, tag: u8) -> Wallet {
    let seed = Seed::new([tag; ENTROPY_BYTES], 0, 0).expect("test seed");
    let config = WalletConfig::new(params.clone(), kd_crypto::address::Network::Testnet, BTC);
    Wallet::restore(
        None,
        "",
        config,
        Box::new(RpcNode::new(url).expect("loopback wallet RPC")),
        &seed.to_phrase(),
        "",
    )
    .expect("wallet with real STARKs and RandomX")
}

fn mine(node: &mut Node, miner: &Miner, pd: [u8; 52]) {
    // Exact ASERT spacing keeps both sides at the unmodified devnet target. The timestamps
    // are in the past; no fake wall clock, future-time override or difficulty shortcut.
    let t = node.state().tip().timestamp + u64::try_from(BLOCK_TIME).expect("block time");
    let (header, body, witnesses) = node.block_template(pd, t, vec![]).expect("template");
    let target = node.state().next_target();
    assert_eq!(target, node.state().params().initial_target);
    let header = miner
        .solve(
            &header,
            &kd_pow::rx_key(&node.next_seed_id()),
            target,
            &AtomicBool::new(false),
            NONCE_BUDGET,
        )
        .unwrap_or_else(|| panic!("RandomX nonce budget at height {}", header.height));
    assert_eq!(
        node.submit_block(header, body, witnesses)
            .expect("mined block"),
        SubmitOutcome::NewTip { disconnected: 0 },
    );
}

fn main_block(node: &Node, height: u64) -> Block {
    let store = node.store().read().expect("read node store");
    let id = store
        .main_at(height)
        .expect("main index")
        .expect("block id");
    let header = Header::decode(
        &store
            .header(&id)
            .expect("read header")
            .expect("header bytes"),
    )
    .expect("canonical header");
    let body = BlockBody::decode(
        &store
            .block_data(&id)
            .expect("read body")
            .expect("body bytes"),
    )
    .expect("canonical body");
    let witnesses = if body.txs.is_empty() {
        vec![]
    } else {
        let bytes = store
            .witnesses(&id)
            .expect("read witnesses")
            .expect("unpruned witnesses");
        decode_witnesses(&bytes, body.txs.len()).expect("canonical witnesses")
    };
    (header, body, witnesses)
}

fn relay(from: &Node, to: &mut Node, h: u64) -> SubmitOutcome {
    let (header, body, witnesses) = main_block(from, h);
    to.submit_block(header, body, witnesses)
        .unwrap_or_else(|e| panic!("relay main-chain block {h}: {e}"))
}

fn prove_common_epoch(node: &Node, params: &Params) -> EpochProof {
    let (genesis, body, _) = main_block(node, 0);
    let state = ChainState::from_genesis(params.clone(), &PoseidonCrypto, &genesis, &body)
        .expect("tracker genesis state");
    let mut tracker = ChainTracker::from_genesis(state, &genesis).expect("epoch tracker");
    let pow = node.pow_handle();
    let verifier = node.verifier_handle();
    for h in 1..params.epoch_len {
        let (header, body, witnesses) = main_block(node, h);
        let seed = node.seed_id(h, &header.prev_id).expect("RandomX seed");
        let hash = pow
            .pow_hash(&kd_pow::rx_key(&seed), &header.encode())
            .expect("RandomX hash");
        tracker
            .apply(
                &PoseidonCrypto,
                &*verifier,
                &header,
                &body,
                &witnesses,
                &hash,
            )
            .expect("record independently validated block");
    }
    let data = tracker.epoch_data(0).expect("complete epoch zero");
    let started = Instant::now();
    eprintln!("T3: generating v1 epoch keys and proving common epoch 0");
    let prover = Prover::new(ParamSet::V1, &mut |_| {}).expect("v1 epoch prover");
    let pd = elements_n(&BURN).expect("canonical payout pd");
    let out = prover
        .prove_epoch(&data, None, &pd, &mut NoStore, &mut |_| {})
        .expect("real epoch 0 proof");
    eprintln!("T3: common epoch proof ready after {:?}", started.elapsed());
    EpochProof {
        epoch: 0,
        n_leaves: out.n,
        payees: out
            .payees
            .iter()
            .map(|pd| bytes_of(pd).try_into().expect("32-byte payee"))
            .collect(),
        proof: Proof {
            system_id: EPOCH_SYSTEM_ID,
            bytes: out.chain.bytes,
        },
    }
}

fn assert_same_tip(a: &Node, b: &Node) {
    let (a_state, b_state) = (a.state(), b.state());
    assert_eq!(a_state.tip().height, b_state.tip().height);
    assert_eq!(a_state.tip().id, b_state.tip().id);
    assert_eq!(a_state.sigma(), b_state.sigma());
    assert_eq!(a_state.generated(), b_state.generated());
    assert_eq!(a_state.note_count(), b_state.note_count());
    assert_eq!(a_state.next_target(), b_state.next_target());
    assert_eq!(a_state.epochs_proven(), b_state.epochs_proven());
    assert_eq!(a.best_work(), b.best_work());
}

fn pay(payer: &mut Wallet, address: &str) -> PendingTx {
    let tx = payer
        .build_transfer(&TransferRequest {
            destination: address.to_owned(),
            amount: PAYMENT,
            ..TransferRequest::default()
        })
        .expect("real wallet transaction proof");
    payer.broadcast(&tx.txid).expect("node verified the proof");
    tx
}

fn assert_payment(node: &Node, height: u64, payment: &PendingTx) {
    let (_, body, _) = main_block(node, height);
    assert!(body.txs.iter().any(|t| txid(t) == payment.txid));
    assert!(
        payment
            .tx
            .nullifiers
            .iter()
            .all(|nf| node.state().is_spent(nf))
    );
}

fn assert_receipt(wallet: &Wallet, payment: &PendingTx, height: u64) {
    assert_eq!(
        wallet.balance().expect("recipient balance").total,
        u128::from(PAYMENT)
    );
    let history = wallet.transfers().expect("recipient history");
    assert_eq!(history.len(), 1, "the recipient has exactly one payment");
    assert_eq!(history[0].txid, Some(payment.txid));
    assert_eq!(history[0].height, Some(height));
    assert_eq!(history[0].amount, u128::from(PAYMENT));
}

fn assert_winning_coins(
    payer: &Wallet,
    losing_notes: &[NoteRec],
    winner: &Node,
    heights: std::ops::RangeInclusive<u64>,
    pd: [u8; 52],
    sub: u32,
) -> u128 {
    let mut expected = BTreeMap::new();
    let pd_fe = wide_fe(&pd).expect("canonical payout destination");
    for h in heights {
        for (i, out) in main_block(winner, h).1.coinbase.outputs.iter().enumerate() {
            if out.pd == pd {
                let index = u32::try_from(i).expect("coinbase index");
                let cm = coinbase_cm(&pd_fe, out.value, h, index).expect("coinbase commitment");
                expected.insert((h, index), (out.value, wide_bytes(&cm)));
            }
        }
    }
    let payout: u128 = expected.values().map(|(value, _)| u128::from(*value)).sum();
    assert!(payout > 0);
    let actual = payer.notes().expect("replace branch coins");
    assert_eq!(actual.len(), expected.len(), "all and only winning outputs");
    // Coinbase rho is keyed by height and output index, not by block ID. Equal
    // rho across a fork is expected even though pd and the commitments differ.
    assert!(
        actual
            .iter()
            .any(|n| losing_notes.iter().any(|old| n.rho == old.rho))
    );
    for n in actual {
        let Source::Coinbase { height, index } = n.source else {
            panic!("a losing-branch payment output survived rewind");
        };
        let (value, cm) = expected
            .remove(&(height, index))
            .expect("winning coinbase source");
        assert_eq!(n.height, height);
        assert_eq!(n.dest, Dest::Sub(sub));
        assert_eq!(n.pd, pd);
        assert_eq!((n.value, n.cm), (value, cm));
        assert!(
            n.spent.is_none(),
            "losing-branch spend must not carry over by rho"
        );
        assert!(losing_notes.iter().all(|old| n.cm != old.cm));
    }
    assert!(expected.is_empty());
    assert_eq!(
        payer.balance().expect("winning coinbase balance").total,
        payout
    );
    payout
}

#[test]
#[ignore = "heavy: real RandomX, wallet STARKs and pinned v1 epoch proofs"]
#[allow(clippy::too_many_lines)]
fn v1_reorg_past_maturity_and_anchor_window() {
    let params = fixture_params();
    params.validate().expect("valid test-only parameters");
    assert_eq!((COINBASE_MATURITY, params.anchor_window), (60, 100));
    assert!(LOSING_DEPTH <= params.reorg_horizon());
    let fork = params.epoch_len - 1 + params.epoch_min_depth;
    let miner = Miner::new(MiningMode::Light, 4);
    let mut winning = open(&params);
    let losing = Arc::new(Mutex::new(open(&params)));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("wallet RPC runtime");
    let (addr, rpc) = rt
        .block_on(kd_node::rpc::serve(
            ([127, 0, 0, 1], 0).into(),
            Arc::clone(&losing),
        ))
        .expect("private wallet RPC");
    let url = format!("http://{addr}");
    let mut payer = wallet(&params, &url, 0xb2);
    let mut recipient = wallet(&params, &url, 0xa1);
    let address = recipient.address(0).expect("recipient address");
    let pd_losing = payer.subaddress_pd(0).expect("losing coinbase pd");
    let (sub, _) = payer.new_address().expect("issue winner subaddress");
    let pd_winning = payer.subaddress_pd(sub).expect("winner coinbase pd");
    assert_ne!(pd_losing, pd_winning);

    {
        let mut node = losing.lock().expect("losing node");
        for h in 1..=fork {
            mine(&mut node, &miner, BURN);
            assert_eq!(
                relay(&node, &mut winning, h),
                SubmitOutcome::NewTip { disconnected: 0 }
            );
        }
        assert_same_tip(&node, &winning);
    }
    let fork_id = winning.state().tip().id;
    let epoch = prove_common_epoch(&winning, &params);
    {
        let mut node = losing.lock().expect("losing node");
        node.submit_epoch_proof(epoch.clone())
            .expect("verified epoch proof");
        for _ in 1..LOSING_DEPTH {
            mine(&mut node, &miner, pd_losing);
        }
        assert_eq!(node.epoch_proof_height(0), Some(fork + 1));
    }
    payer
        .sync()
        .expect("payer scans mature losing-branch subsidies");
    let orphaned = pay(&mut payer, &address);
    let (old_height, old_id) = {
        let mut node = losing.lock().expect("losing node");
        mine(&mut node, &miner, pd_losing);
        let tip = node.state().tip();
        assert_payment(&node, tip.height, &orphaned);
        (tip.height, tip.id)
    };
    payer.sync().expect("payer sees confirmed losing spend");
    assert_eq!(
        recipient.sync().expect("scan losing tip").height,
        old_height
    );
    assert_eq!(
        recipient.block_id(old_height).expect("wallet tip"),
        Some(old_id)
    );
    assert_receipt(&recipient, &orphaned, old_height);
    let losing_notes = payer.notes().expect("losing-branch coins");
    assert!(
        losing_notes
            .iter()
            .any(|n| n.spent == Some((old_height, orphaned.txid)))
    );

    // Until this point neither branch has received any block newer than the common fork
    // from the other. The winner grows exactly one more block than the loser at equal target.
    for _ in 0..=LOSING_DEPTH {
        mine(&mut winning, &miner, pd_winning);
    }
    let (win_height, win_id) = (winning.state().tip().height, winning.state().tip().id);
    let depth = {
        let mut node = losing.lock().expect("losing node");
        assert!(winning.best_work() > node.best_work());
        assert_eq!(
            node.main_id_at(fork).expect("loser fork index"),
            Some(fork_id)
        );
        assert_eq!(
            winning.main_id_at(fork).expect("winner fork index"),
            Some(fork_id)
        );
        assert_ne!(
            block_id(&main_block(&node, fork + 1).0),
            block_id(&main_block(&winning, fork + 1).0)
        );
        let depth = old_height - fork;
        assert_eq!(depth, LOSING_DEPTH);
        assert!(depth > COINBASE_MATURITY && depth > params.anchor_window);
        let mut undone = 0;
        for h in fork + 1..=win_height {
            if let SubmitOutcome::NewTip { disconnected } = relay(&winning, &mut node, h)
                && disconnected > 0
            {
                assert_eq!(undone, 0, "only one positive rollback");
                undone = disconnected;
            }
        }
        assert_eq!(u64::try_from(undone).expect("undo length"), depth);
        assert_same_tip(&node, &winning);
        assert_eq!(
            node.state().epochs_proven(),
            0,
            "losing claim was disconnected"
        );
        assert_eq!(node.pending_epoch_proof(0), Some(&epoch));
        // The compact anchor can name the same height, but not the same statement.
        let reanchored = node
            .state()
            .tx_statement(win_height + 1, &orphaned.tx)
            .ok()
            .map(|(statement, _)| statement);
        assert_ne!(reanchored.as_ref(), Some(&orphaned.statement));
        assert!(node.mempool().get(&orphaned.txid).is_none());
        assert!(
            node.store()
                .read()
                .expect("canonical transaction index")
                .tx_location(&orphaned.txid)
                .expect("old transaction lookup")
                .is_none()
        );
        assert!(
            orphaned
                .tx
                .nullifiers
                .iter()
                .all(|nf| !node.state().is_spent(nf))
        );
        depth
    };
    eprintln!(
        "T3: losing {old_height} {}, ancestor {fork} {}, disconnected {depth}, winner {win_height} {}",
        hex::encode(old_id),
        hex::encode(fork_id),
        hex::encode(win_id),
    );

    for wallet in [&mut payer, &mut recipient] {
        let report = wallet
            .sync()
            .expect("wallet verifies and adopts winning branch");
        assert_eq!(report.rolled_back, depth);
        assert_eq!(report.height, win_height);
        assert!(!report.rescanned);
        assert_eq!(
            wallet.block_id(win_height).expect("wallet tip"),
            Some(win_id)
        );
    }
    assert_eq!(recipient.balance().expect("rolled-back receipt").total, 0);
    assert!(recipient.transfers().expect("recipient history").is_empty());
    let payout = assert_winning_coins(
        &payer,
        &losing_notes,
        &winning,
        fork + 1..=win_height,
        pd_winning,
        sub,
    );

    // A fresh proof spends the winner's coins, not the orphaned losing transaction. The
    // returned recursive proof is also claimed again. The independent winner validates both.
    let replacement = pay(&mut payer, &address);
    assert_ne!(replacement.txid, orphaned.txid);
    let confirmed = win_height + 1;
    let final_id = {
        let mut node = losing.lock().expect("reorganised node");
        mine(&mut node, &miner, BURN);
        assert_payment(&node, confirmed, &replacement);
        assert_eq!(node.epoch_proof_height(0), Some(confirmed));
        assert_eq!(
            relay(&node, &mut winning, confirmed),
            SubmitOutcome::NewTip { disconnected: 0 }
        );
        assert_same_tip(&node, &winning);
        node.state().tip().id
    };
    assert_payment(&winning, confirmed, &replacement);
    payer.sync().expect("payer scans replacement");
    recipient.sync().expect("recipient scans replacement");
    assert_receipt(&recipient, &replacement, confirmed);
    assert_eq!(
        recipient.block_id(confirmed).expect("verified final tip"),
        Some(final_id)
    );
    assert_eq!(
        payer.balance().expect("replacement debit").total,
        payout - u128::from(PAYMENT) - u128::from(replacement.fee),
    );
    eprintln!(
        "T3: final height {confirmed}, tip {}, epoch 0 re-claimed; replacement {}",
        hex::encode(final_id),
        hex::encode(replacement.txid),
    );
    rpc.stop().expect("stop wallet RPC");
}
