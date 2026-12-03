//! The node RPC `get_epoch_manifest` (06 §6.10.2) on a devnet chain with real Poseidon
//! hashing (the insecure development proof verifier stands in for the STARKs): transactions of
//! both shapes, maturing coinbases and claims with payee outputs.
//!
//! Every manifest the node serves is parsed and checked by the overlay's client
//! (`kd_agg_net::manifest::RpcManifestSource`: re-packing, canonical digests, `manifest_id`)
//! and compared with a manifest built from a native replay from genesis (the aggregator's
//! path), with the consensus leaf count `n(E)`, `D_0 = R_{s(E)−1}`, `D_n = R_{last(E)}` and
//! `block_id(last(E))` of the node's chain. `null` before `MANIFEST_DEPTH`; an error for an
//! epoch whose start boundary the node no longer keeps.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::{Arc, Mutex};

use common::{MockPow, mock_epoch_proof, solve_with, wide};
use jsonrpsee::core::client::ClientT;
use kd_agg_net::manifest::{JsonRpcCall, ManifestSource, RpcManifestSource, manifest_from_json};
use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::params::Params;
use kd_consensus::state::{ChainState, TX_SYSTEM_ID};
use kd_core::types::{Output, Proof, Shape, Tx, Witness};
use kd_epoch::native::ChainTracker;
use kd_node::backend::DevMockVerifier;
use kd_node::node::NodeCore;
use kd_node::node::manifest::{MANIFEST_DEPTH, manifest_of};
use kd_storage::Store;
use serde_json::{Value, json};

type Core = NodeCore<PoseidonCrypto, DevMockVerifier, MockPow>;
const NOW: u64 = 4_000_000_000;

fn params() -> Params {
    Params {
        genesis_time: 1_800_000_000,
        ..Params::devnet()
    }
}

fn node() -> Core {
    let mut n = NodeCore::open(
        params(),
        PoseidonCrypto,
        DevMockVerifier::new(),
        MockPow,
        Store::in_memory().unwrap(),
        [9; 32],
    )
    .unwrap();
    n.set_clock(|| NOW);
    n
}

/// A transaction of `shape` anchored at the tip, unique to `k`, with the proof the
/// development verifier accepts.
fn tx(n: &Core, shape: Shape, k: u16) -> (Tx, Witness) {
    let h = n.state().tip().height;
    let kb = k.to_le_bytes();
    let inputs: u8 = if shape == Shape::TwoToTwo { 2 } else { 8 };
    let out = |j: u8| Output {
        cm: wide(&[&kb[..], &[j][..]]),
        tag: [1; 8],
        enc_v: [2; 8],
        kem_ct: None,
    };
    let tx = Tx {
        shape,
        fee_tier: 0,
        anchor: u8::try_from(h % 256).unwrap(),
        nullifiers: (0..inputs)
            .map(|j| {
                let mut d = [0u8; 32];
                d[..3].copy_from_slice(&[kb[0], kb[1], j + 1]);
                d
            })
            .collect(),
        outputs: [out(0), out(1)],
    };
    let s = n.state().tx_statement(h + 1, &tx).unwrap().0;
    let w = Witness {
        proofs: vec![Proof {
            system_id: TX_SYSTEM_ID,
            bytes: DevMockVerifier::new().tx_proof_bytes(&s),
        }],
    };
    (tx, w)
}

fn mine(n: &mut Core, pd: u8) {
    let t = n.state().tip().timestamp + 120;
    let (h, b, w) = n.block_template([pd; 32], t, vec![]).unwrap();
    let h = solve_with(n.next_seed_id(), n.next_target(), h);
    n.submit_block(h, b, w).unwrap();
}

/// A chain of `blocks` blocks: transactions of both shapes in some blocks, and every complete
/// unclaimed epoch claimed (mock chain proof) as soon as it is eligible.
fn chain(n: &mut Core, blocks: u64) {
    let p = params();
    for _ in 0..blocks {
        let h = n.state().tip().height;
        if h >= 2 && h.is_multiple_of(3) {
            // Nullifiers unique to the height and the index.
            for (i, shape) in [Shape::TwoToTwo, Shape::EightToTwo, Shape::TwoToTwo]
                .into_iter()
                .enumerate()
            {
                let k = u16::try_from(h * 4 + i as u64 + 1).unwrap();
                let (t, w) = tx(n, shape, k);
                n.submit_tx(t, w, NOW).unwrap();
            }
        }
        let e = n.state().epochs_proven();
        let last = (e + 1) * p.epoch_len - 1;
        if last + p.epoch_min_depth <= h + 1 && n.pending_epoch_proof(e).is_none() {
            let proof = mock_epoch_proof(n, e, 0x21);
            n.submit_epoch_proof(proof).unwrap();
        }
        mine(n, 0x11);
    }
}

/// The manifest of `epoch` built from a native replay of the node's main chain from genesis
/// with witnesses (the aggregator's follower).
fn replayed(n: &Core, epoch: u64) -> kd_node::node::manifest::EpochManifest {
    let c = PoseidonCrypto;
    let v = DevMockVerifier::new();
    let r = n.store().read().unwrap();
    let id0 = r.main_at(0).unwrap().unwrap();
    drop(r);
    let (g, gb) = n.block_data(&id0).unwrap().unwrap();
    let state = ChainState::from_genesis(params(), &c, &g, &gb).unwrap();
    let mut t = ChainTracker::from_genesis(state, &g).unwrap();
    t.set_retain(u64::MAX);
    let last = (epoch + 1) * params().epoch_len - 1;
    for h in 1..=last {
        let id = n.main_id_at(h).unwrap().unwrap();
        let (hd, b) = n.block_data(&id).unwrap().unwrap();
        let ws = n.block_witnesses(&id).unwrap().unwrap_or_default();
        t.apply(&c, &v, &hd, &b, &ws, &[0; 32]).unwrap();
    }
    manifest_of(&t.epoch_data(epoch).unwrap()).unwrap()
}

/// `JsonRpcCall` over the node's HTTP RPC (blocking on a private runtime).
struct Http {
    rt: tokio::runtime::Runtime,
    client: jsonrpsee_http_client::HttpClient,
}

impl JsonRpcCall for Http {
    fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let mut p = jsonrpsee::core::params::ArrayParams::new();
        for v in params.as_array().cloned().unwrap_or_default() {
            p.insert(v).unwrap();
        }
        self.rt
            .block_on(self.client.request::<Value, _>(method, p))
            .map_err(|e| e.to_string())
    }
}

#[test]
fn get_epoch_manifest_matches_the_native_replay() {
    let mut core = node();
    chain(&mut core, 129);
    let p = params();
    let tip = core.state().tip().height;
    assert_eq!(tip, 129);
    assert!(core.state().epochs_proven() >= 4, "claims on the chain");
    let node = Arc::new(Mutex::new(core));

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (addr, handle) = rt
        .block_on(kd_node::rpc::serve(
            "127.0.0.1:0".parse().unwrap(),
            node.clone(),
        ))
        .unwrap();
    let url = format!("http://{addr}");
    let client = || {
        jsonrpsee_http_client::HttpClientBuilder::default()
            .max_response_size(64 << 20)
            .build(&url)
            .unwrap()
    };
    let src = RpcManifestSource::new(Http {
        rt: tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap(),
        client: client(),
    });

    let complete = (tip + 1 - MANIFEST_DEPTH) / p.epoch_len;
    let mut seen_mat = false;
    let mut seen_8 = false;
    for e in 0..complete {
        let m = src.epoch_manifest(e).unwrap().expect("published");
        let n = node.lock().unwrap();
        let first = e * p.epoch_len;
        let last = first + p.epoch_len - 1;
        let header = |h: u64| {
            let id = n.main_id_at(h).unwrap().unwrap();
            n.header(&id).unwrap().unwrap()
        };
        assert_eq!(m.epoch(), e);
        assert_eq!(*m.last_block_id(), n.main_id_at(last).unwrap().unwrap());
        assert_eq!(
            Some(u64::from(m.n_leaves())),
            n.state().leaf_count(e),
            "epoch {e}: n(E) of the consensus"
        );
        assert_eq!(
            m.boundaries()[0].bytes(),
            &header(first.max(1) - 1).state_root,
            "epoch {e}: D_0 = R_(s(E)-1)"
        );
        assert_eq!(
            m.boundaries().last().unwrap().bytes(),
            &header(last).state_root,
            "epoch {e}: D_n = R_last(E)"
        );
        let native = replayed(&n, e);
        drop(n);
        assert_eq!(m, native.manifest, "epoch {e}: node and native replay");
        // The raw result carries the blocks the client re-packed.
        let raw: Value = src_raw(&rt, &url, e);
        let (m2, blocks) = manifest_from_json(&raw).unwrap();
        assert_eq!(m2, m);
        assert_eq!(blocks, native.blocks);
        seen_mat |= blocks.iter().any(|b| b.n_matured > 0);
        seen_8 |= blocks
            .iter()
            .any(|b| b.txs.contains(&kd_agg_net::packing::TxShape::EightToTwo));
    }
    assert!(
        seen_mat && seen_8,
        "maturing coinbases and 8→2 transactions covered"
    );
    // Not published while last(E) is less than MANIFEST_DEPTH deep.
    assert!(src.epoch_manifest(complete).unwrap().is_none());
    assert_eq!(src_raw(&rt, &url, complete + 3), Value::Null);

    // Longer chain: the boundaries of old claimed epochs are dropped (06 §6.9), and so are
    // their manifests; the newest ones stay available.
    {
        let mut n = node.lock().unwrap();
        chain(&mut n, 140);
    }
    // The first server still answers from its cache (a manifest of the main chain never
    // changes); a new RPC module has no cache and cannot build it any more.
    assert!(src.epoch_manifest(2).unwrap().is_some());
    let (addr2, handle2) = rt
        .block_on(kd_node::rpc::serve(
            "127.0.0.1:0".parse().unwrap(),
            node.clone(),
        ))
        .unwrap();
    let c2 = jsonrpsee_http_client::HttpClientBuilder::default()
        .build(format!("http://{addr2}"))
        .unwrap();
    let r = rt.block_on(c2.request::<Value, _>(
        "get_epoch_manifest",
        jsonrpsee::rpc_params![json!({"epoch": 2})],
    ));
    let e = r.expect_err("the state at last(1) is no longer kept");
    assert!(e.to_string().contains("not kept"), "{e}");
    handle2.stop().unwrap();
    let tip = node.lock().unwrap().state().tip().height;
    let newest = (tip + 1 - MANIFEST_DEPTH) / p.epoch_len - 1;
    let m = src.epoch_manifest(newest).unwrap().expect("published");
    let n = node.lock().unwrap();
    assert_eq!(m, replayed(&n, newest).manifest);
    drop(n);
    handle.stop().unwrap();
}

/// The raw `get_epoch_manifest` result (object parameter form).
fn src_raw(rt: &tokio::runtime::Runtime, url: &str, epoch: u64) -> Value {
    let c = jsonrpsee_http_client::HttpClientBuilder::default()
        .max_response_size(64 << 20)
        .build(url)
        .unwrap();
    rt.block_on(c.request::<Value, _>(
        "get_epoch_manifest",
        jsonrpsee::rpc_params![json!({ "epoch": epoch })],
    ))
    .unwrap()
}

/// `get_blocks` with `epoch_proofs: false` serves the bodies without their epoch proofs (light
/// wallets do not need them), with the same transactions; the default keeps them.
#[test]
fn get_blocks_without_epoch_proofs() {
    let mut core = node();
    chain(&mut core, 60);
    assert!(core.state().epochs_proven() >= 1, "claims on the chain");
    let node = Arc::new(Mutex::new(core));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (addr, handle) = rt
        .block_on(kd_node::rpc::serve(
            "127.0.0.1:0".parse().unwrap(),
            node.clone(),
        ))
        .unwrap();
    let c = jsonrpsee_http_client::HttpClientBuilder::default()
        .max_response_size(64 << 20)
        .build(format!("http://{addr}"))
        .unwrap();
    let bodies = |params: Value| -> Vec<kd_core::types::BlockBody> {
        let v: Value = rt
            .block_on(c.request("get_blocks", jsonrpsee::rpc_params![params]))
            .unwrap();
        v.as_array()
            .unwrap()
            .iter()
            .map(|b| {
                let hex = b["body"].as_str().unwrap();
                kd_core::types::BlockBody::decode(&hex::decode(hex).unwrap()).unwrap()
            })
            .collect()
    };
    let full = bodies(json!({"from": 1, "count": 60}));
    let slim = bodies(json!({"from": 1, "count": 60, "epoch_proofs": false}));
    assert_eq!(full.len(), slim.len());
    assert!(
        full.iter().any(|b| !b.epoch_proofs.is_empty()),
        "claiming blocks served"
    );
    for (f, s) in full.iter().zip(&slim) {
        assert!(s.epoch_proofs.is_empty());
        assert_eq!(kd_core::ids::tx_root(f), kd_core::ids::tx_root(s));
        assert_eq!(f.txs, s.txs);
    }
    handle.stop().unwrap();
}

/// QA N17: requests for a manifest that is not cached yet each collected its input, a walk of
/// the main chain from genesis under the node lock, until the first build was cached; any
/// client could repeat that by asking concurrently. Builds now run one at a time and the
/// waiting requests find the result cached: one walk per epoch and branch.
#[test]
fn concurrent_manifest_requests_walk_the_chain_once() {
    let mut core = node();
    chain(&mut core, 60);
    let node = Arc::new(Mutex::new(core));
    let module = Arc::new(kd_node::rpc::module(Arc::clone(&node)).unwrap());
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let results: Vec<Value> = rt.block_on(async {
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let m = Arc::clone(&module);
                tokio::spawn(async move {
                    m.call::<_, Value>("get_epoch_manifest", jsonrpsee::rpc_params![1u64])
                        .await
                        .unwrap()
                })
            })
            .collect();
        let mut out = Vec::new();
        for t in tasks {
            out.push(t.await.unwrap());
        }
        out
    });
    assert!(!results[0].is_null());
    assert!(results.iter().all(|v| *v == results[0]));
    assert_eq!(
        node.lock().unwrap().manifest_walks(),
        1,
        "concurrent requests walked the chain under the node lock more than once"
    );
}
