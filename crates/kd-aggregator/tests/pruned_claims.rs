//! The follower on a node that pruned the epoch proofs of its deep claims (05 §5.10, D93): the
//! node serves those claiming blocks with `n_ep = 0`. A fresh follower (an aggregator started
//! after the pruning, e.g. a restart) replays the chain from genesis through them, ends on the
//! node's state, has the newest claimed proof (`C_{E−1}` of the next epoch; the node keeps it
//! however deep) and the native data of the next epoch, whose manifest equals the node's.
//!
//! Devnet parameters (`EPOCH_LEN = 20`, `PRUNE_DEPTH = 100`) with insecure mock proofs (the
//! node's `DevMockVerifier`) and a mock PoW; no transaction or epoch proof is generated.
#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};

use kd_agg_net::payee::Pd;
use kd_aggregator::{EpochWork, Follower, MAX_RESPONSE_BYTES, NodeRpc};
use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::params::Params;
use kd_consensus::state::EPOCH_SYSTEM_ID;
use kd_core::types::{BlockBody, EpochProof, Proof};
use kd_crypto::kdf::{Sha3Label, sha3_labeled_parts};
use kd_node::backend::DevMockVerifier;
use kd_node::node::{NodeCore, PowHasher};
use kd_storage::Store;

#[derive(Debug)]
struct MockPow;

impl PowHasher for MockPow {
    fn pow_hash(
        &self,
        seed: &[u8; 32],
        blob: &[u8],
    ) -> Result<[u8; 32], kd_node::node::PowUnavailable> {
        let h = sha3_labeled_parts(Sha3Label::Block, &[seed, blob]);
        let mut out = [0u8; 32];
        out.copy_from_slice(&h[..32]);
        Ok(out)
    }
}

type Core = NodeCore<PoseidonCrypto, DevMockVerifier, MockPow>;

fn params() -> Params {
    Params {
        genesis_time: 1_700_000_000,
        ..Params::devnet()
    }
}

fn mine_one(n: &mut Core) -> BlockBody {
    let t = n.state().tip().timestamp + 120;
    let (mut h, b, w) = n.block_template([1; 52], t, vec![]).unwrap();
    let seed = n.next_seed_id();
    let target = n.next_target();
    while !kd_consensus::asert::meets_target(
        &MockPow
            .pow_hash(&seed[..32].try_into().unwrap(), &h.encode())
            .expect("mock"),
        target,
    ) {
        h.nonce += 1;
    }
    n.submit_block(h, b.clone(), w).unwrap();
    b
}

fn mine_to(n: &mut Core, height: u64) {
    while n.state().tip().height < height {
        mine_one(n);
    }
}

/// Submits the mock proof of `epoch` (the encoded chain statement) and mines the block that
/// claims it; returns that block's height.
fn claim(n: &mut Core, epoch: u64) -> u64 {
    let n_leaves = n.state().leaf_count(epoch).unwrap();
    let mut e = EpochProof {
        epoch,
        n_leaves,
        payees: vec![[4; 52]; kd_consensus::payee::payee_count(n_leaves)],
        proof: Proof {
            system_id: EPOCH_SYSTEM_ID,
            bytes: vec![],
        },
    };
    e.proof.bytes = n
        .state()
        .chain_statement_for(n.crypto(), &e)
        .unwrap()
        .encode();
    n.submit_epoch_proof(e).unwrap();
    let body = mine_one(n);
    assert_eq!(body.epoch_proofs.len(), 1);
    assert_eq!(n.state().epochs_proven(), epoch + 1);
    n.state().tip().height
}

fn body_at(n: &Core, h: u64) -> BlockBody {
    let r = n.store().read().unwrap();
    let id = r.main_at(h).unwrap().unwrap();
    BlockBody::decode(&r.block_data(&id).unwrap().unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fresh_follower_replays_claims_whose_proofs_were_pruned() {
    let p = params();
    let (len, depth, min_depth) = (p.epoch_len, p.prune_depth, p.epoch_min_depth);
    let mut core = NodeCore::open(
        p.clone(),
        PoseidonCrypto,
        DevMockVerifier::new(),
        MockPow,
        Store::in_memory().unwrap(),
        [9; 32],
    )
    .unwrap();
    core.set_clock(|| 4_000_000_000);
    core.set_pruning(true);
    // Epochs 0, 1, 2 claimed one after another, each as soon as it is eligible.
    let mut claims = Vec::new();
    for e in 0..3 {
        mine_to(&mut core, (e + 1) * len - 1 + min_depth);
        claims.push(claim(&mut core, e));
    }
    // Every claim is PRUNE_DEPTH deep: the proofs of epochs 0 and 1 are pruned, those of the
    // highest claimed epoch 2 are kept; epochs 3 … are complete and unclaimed.
    mine_to(&mut core, claims[2] + depth + 2);
    let tip = core.state().tip().clone();
    assert!(core.is_epoch_pruned(1));
    for &h in &claims[..2] {
        let b = body_at(&core, h);
        assert!(b.epoch_proofs.is_empty(), "claim at {h} not pruned");
        assert_eq!(b.coinbase.claims.len(), 1);
    }
    let kept = body_at(&core, claims[2]).epoch_proofs;
    assert_eq!(kept.len(), 1);
    // The node's manifest of epoch 3 (the next one to prove).
    let node_manifest = core
        .manifest_input(3)
        .unwrap()
        .unwrap()
        .build()
        .unwrap()
        .manifest;
    let node = Arc::new(Mutex::new(core));
    let (addr, handle) = kd_node::rpc::serve("127.0.0.1:0".parse().unwrap(), node.clone())
        .await
        .unwrap();

    // A fresh follower (an aggregator started now) replays everything from genesis.
    let rpc = NodeRpc::new(&format!("http://{addr}"), MAX_RESPONSE_BYTES).unwrap();
    let mut f = Follower::start(&rpc, p.clone()).await.unwrap();
    let mut rounds = 0;
    while f.tip_height() < tip.height {
        let r = f.sync(&rpc).await.unwrap();
        assert!(r.applied > 0, "no progress at {}", f.tip_height());
        rounds += 1;
        assert!(rounds < 100);
    }
    assert_eq!(f.state().tip(), &tip);
    assert_eq!(f.state().epochs_proven(), 3);
    // The claimed proofs: the pruned ones are unknown, the newest one is the node's.
    assert!(f.claimed_proof(0).is_none());
    assert!(f.claimed_proof(1).is_none());
    assert_eq!(f.claimed_proof(2), Some(&kept[0]));
    // The next epoch can be proven: its native data replays to the node's manifest.
    let data = f.epoch_data(3).expect("native data of epoch 3");
    let work =
        tokio::task::block_in_place(|| EpochWork::new(data, Pd::new([5; 52]).unwrap())).unwrap();
    assert_eq!(work.id(), node_manifest.id());
    handle.stop().unwrap();
}
