//! Test support of the real-proof aggregator tests: a devnet `NodeCore` with the real
//! transaction verifier and a chain-proof verifier over the `ParamSet::TEST` relations, its
//! JSON-RPC, mining with a mock PoW, an in-process wallet client, the shared prover.
#![allow(clippy::unwrap_used, dead_code)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};

use kd_circuit::{EpochProofVerifier, StarkVerifier};
use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::params::{Params, VK_C};
use kd_core::statement::ChainStatement;
use kd_core::types::{BlockBody, EpochProof, Header, Proof, Tx, Witness};
use kd_crypto::kdf::{Sha3Label, sha3_labeled_parts};
use kd_epoch::prover::Prover;
use kd_epoch::{EpochVerifier, ParamSet, RelationId};
use kd_node::node::{NodeCore, PowHasher};
use kd_storage::Store;
use kd_wallet::WalletError;
use kd_wallet::node::{ChainBlock, NodeClient};

/// The test clock.
pub const NOW: u64 = 4_000_000_000;
/// One coin.
pub const COIN: u64 = 1_000_000_000_000;
/// A coinbase destination nobody owns.
pub const BURN: [u8; 52] = [0; 52];

/// Mock PoW (SHA3), as in the node and wallet tests.
#[derive(Debug)]
pub struct MockPow;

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

impl kd_wallet::pow::PowHasher for MockPow {
    fn pow_hash(&self, seed_id: &[u8; 32], blob: &[u8]) -> [u8; 32] {
        let h = sha3_labeled_parts(Sha3Label::Block, &[seed_id, blob]);
        let mut out = [0u8; 32];
        out.copy_from_slice(&h[..32]);
        out
    }
}

/// Chain proofs under the `ParamSet::TEST` relations. The consensus statement carries the
/// pinned `VK_C` of the consensus set (all zeros while the v1 keys are not pinned, S4); this
/// verifier checks the proof against the same statement with `vk = commit(C_TEST)` instead —
/// every other element (`E`, `R_{last(E)}`, `A_E`, the positional `Y`, `n`, `d`) is the one the
/// node computed from its chain.
#[derive(Debug)]
pub struct TestEpochVerifier {
    inner: EpochVerifier,
}

impl EpochProofVerifier for TestEpochVerifier {
    fn verify_epoch(&self, s: &ChainStatement, proof: &Proof) -> bool {
        let Ok(vk) = self.inner.vk_c() else {
            return false;
        };
        s.vk == VK_C
            && self
                .inner
                .verify(&ChainStatement { vk, ..*s }, proof)
                .is_ok()
    }
}

/// The prover of `ParamSet::TEST`, shared by every test of the process; its relations are
/// cached under the cargo test tmp dir (key generation once per build directory).
pub fn prover() -> Arc<Prover> {
    static P: OnceLock<Arc<Prover>> = OnceLock::new();
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                tracing_subscriber::EnvFilter::new("kd_aggregator=info,kd_agg_net=info")
            }),
        )
        .with_test_writer()
        .try_init();
    P.get_or_init(|| {
        // One key cache per test binary: the TEST relations are not pinned, so a cache made
        // by an earlier build of the circuits would only fail when a node is proven.
        let exe = std::fs::metadata(std::env::current_exe().unwrap()).unwrap();
        let stamp = exe
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());
        let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("agg-test-keys-{stamp}-{}", exe.len()));
        kd_aggregator::keys::load_prover(ParamSet::TEST, &dir, 8).unwrap()
    })
    .clone()
}

/// Devnet parameters with a fixed genesis time.
pub fn params() -> Params {
    Params {
        genesis_time: 1_700_000_000,
        ..Params::devnet()
    }
}

/// The node type.
pub type Core = NodeCore<PoseidonCrypto, StarkVerifier, MockPow>;
/// A shared node.
pub type Node = Arc<Mutex<Core>>;

/// A devnet node verifying transaction proofs for real and chain proofs under the TEST
/// relations of `prover`.
pub fn node(params: Params, prover: &Prover) -> Node {
    let inner = EpochVerifier::with_relations(
        ParamSet::TEST,
        prover.relation(RelationId::Base).unwrap().clone(),
        prover.relation(RelationId::Chain).unwrap().clone(),
    )
    .unwrap();
    let verifier = StarkVerifier::new().with_epoch_verifier(Arc::new(TestEpochVerifier { inner }));
    let mut n = NodeCore::open(
        params,
        PoseidonCrypto,
        verifier,
        MockPow,
        Store::in_memory().unwrap(),
        [9; 32],
    )
    .unwrap();
    n.set_clock(|| NOW);
    Arc::new(Mutex::new(n))
}

/// Mines one block on the node's tip paying the miner reward to `pd`; returns its body.
pub fn mine_one(node: &Node, pd: [u8; 52]) -> BlockBody {
    let mut n = node.lock().unwrap();
    let t = n.state().tip().timestamp + 120;
    let (mut h, b, w) = n.block_template(pd, t, vec![]).unwrap();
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

/// Mines `count` blocks.
pub fn mine(node: &Node, pd: [u8; 52], count: usize) -> Vec<BlockBody> {
    (0..count).map(|_| mine_one(node, pd)).collect()
}

/// Mines a block with explicit contents (no epoch proofs) on top of `node`'s tip.
pub fn block_on(node: &Node, pd: [u8; 52]) -> (Header, BlockBody, Vec<Witness>) {
    let n = node.lock().unwrap();
    let t = n.state().tip().timestamp + 120;
    let (mut h, b, w) = n.block_template(pd, t, vec![]).unwrap();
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
    (h, b, w)
}

/// The node's JSON-RPC on 127.0.0.1.
pub async fn rpc(node: &Node) -> (SocketAddr, jsonrpsee::server::ServerHandle) {
    kd_node::rpc::serve("127.0.0.1:0".parse().unwrap(), node.clone())
        .await
        .unwrap()
}

/// One claim's payout: epoch, total payout, `(pd, value)` per position.
pub type Paid = (u64, u64, Vec<([u8; 52], u64)>);

/// Checks the coinbase payout of every claim in `body`: claim `i` pays `P(n_i)` outputs, in
/// position order, to the proof's payee list, split by `kd_consensus::payee::split` (05 §5.7).
/// Returns `(epoch, payout, outputs)` per claim.
pub fn check_claims(body: &BlockBody) -> Vec<Paid> {
    let mut at = 0;
    let mut out = Vec::new();
    assert_eq!(body.coinbase.claims.len(), body.epoch_proofs.len());
    for (e, &n) in body.epoch_proofs.iter().zip(&body.coinbase.claims) {
        assert_eq!(e.n_leaves, n);
        let k = kd_core::payee::payee_count(n);
        let outs: Vec<([u8; 52], u64)> = body.coinbase.outputs[at..at + k]
            .iter()
            .map(|o| (o.pd, o.value))
            .collect();
        at += k;
        let payout: u64 = outs.iter().map(|o| o.1).sum();
        let split = kd_consensus::payee::split(payout, n).unwrap();
        assert_eq!(outs.iter().map(|o| o.1).collect::<Vec<_>>(), split);
        assert_eq!(outs.iter().map(|o| o.0).collect::<Vec<_>>(), e.payees);
        assert!(payout > 0);
        out.push((e.epoch, payout, outs));
    }
    out
}

/// The epoch proofs claimed in blocks `from ..= tip` of the node.
pub fn claims_since(node: &Node, from: u64) -> Vec<(u64, EpochProof)> {
    let n = node.lock().unwrap();
    let r = n.store().read().unwrap();
    let mut out = Vec::new();
    for h in from..=n.state().tip().height {
        let id = r.main_at(h).unwrap().unwrap();
        let body = BlockBody::decode(&r.block_data(&id).unwrap().unwrap()).unwrap();
        for e in body.epoch_proofs {
            out.push((h, e));
        }
    }
    out
}

/// The body of the main-chain block at `h`.
pub fn body_at(node: &Node, h: u64) -> BlockBody {
    let n = node.lock().unwrap();
    let r = n.store().read().unwrap();
    let id = r.main_at(h).unwrap().unwrap();
    BlockBody::decode(&r.block_data(&id).unwrap().unwrap()).unwrap()
}

/// Node access for a wallet, directly over `NodeCore`.
#[derive(Clone, Debug)]
pub struct InProc(pub Node);

impl NodeClient for InProc {
    fn tip(&self) -> kd_wallet::Result<(u64, [u8; 48])> {
        let n = self.0.lock().unwrap();
        Ok((n.state().tip().height, n.state().tip().id))
    }

    fn blocks(&self, from: u64, count: u64) -> kd_wallet::Result<Vec<ChainBlock>> {
        let n = self.0.lock().unwrap();
        let r = n.store().read().unwrap();
        let mut out = Vec::new();
        for h in from..from + count {
            let Some(id) = r.main_at(h).unwrap() else {
                break;
            };
            let header = Header::decode(&r.header(&id).unwrap().unwrap()).unwrap();
            let body = BlockBody::decode(&r.block_data(&id).unwrap().unwrap()).unwrap();
            out.push(ChainBlock {
                height: h,
                id,
                header,
                body,
                verified: n.is_verified(&id),
                sigma: r
                    .sigma(h)
                    .unwrap()
                    .map(|b| kd_consensus::sigma::StateVector::decode(&b).unwrap()),
            });
        }
        Ok(out)
    }

    fn f_min(&self, height: u64) -> kd_wallet::Result<u128> {
        let n = self.0.lock().unwrap();
        n.state()
            .f_min_at(height)
            .ok_or_else(|| WalletError::Node("outside window".into()))
    }

    fn send_raw_transaction(&self, tx: &Tx, w: &Witness) -> kd_wallet::Result<[u8; 48]> {
        let mut n = self.0.lock().unwrap();
        n.submit_tx(tx.clone(), w.clone(), NOW)
            .map_err(|e| WalletError::Rejected(e.to_string()))?;
        Ok(kd_core::ids::txid(tx))
    }

    fn mempool(&self) -> kd_wallet::Result<Vec<Tx>> {
        let n = self.0.lock().unwrap();
        Ok(n.mempool()
            .select(u64::MAX)
            .into_iter()
            .map(|e| e.tx.clone())
            .collect())
    }
}

/// A minimal wallet RPC (`create_address`) handing out the given addresses in order (the
/// aggregator's fresh subaddress per epoch).
pub async fn wallet_rpc(addresses: Vec<String>) -> (String, jsonrpsee::server::ServerHandle) {
    use jsonrpsee::server::{RpcModule, Server};
    let server = Server::builder().build("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let mut m = RpcModule::new(Mutex::new((0usize, addresses)));
    m.register_method("create_address", |_, ctx, _| {
        let mut g = ctx.lock().unwrap();
        let i = g.0;
        g.0 += 1;
        serde_json::json!({ "index": i, "address": g.1[i % g.1.len()] })
    })
    .unwrap();
    (format!("http://{addr}"), server.start(m))
}
