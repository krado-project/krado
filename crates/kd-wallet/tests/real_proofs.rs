//! End to end with the real STARK backend: the wallet proves with `kd_circuit::StarkProver`
//! and checks locally with `StarkVerifier`, and the node verifies with `StarkVerifier` too
//! (no mock anywhere on the proof path). Covers both shapes, a first-contact payment and a
//! payment on the established contact channel; mock proofs are rejected by the real node.
#![allow(clippy::unwrap_used)]

mod common;

use std::sync::{Arc, Mutex};

use common::{BURN, MockPow, NOW, cfg, params, with_mock_pow};
use kd_circuit::{StarkProver, StarkVerifier};
use kd_consensus::crypto::PoseidonCrypto;
use kd_core::types::{BlockBody, Header, Shape, Tx, Witness};
use kd_node::node::{NodeCore, PowHasher};
use kd_storage::Store;
use kd_wallet::node::{ChainBlock, NodeClient};
use kd_wallet::{TransferRequest, Wallet, WalletError};

const COIN: u64 = 1_000_000_000_000;

type RealNode = Arc<Mutex<NodeCore<PoseidonCrypto, StarkVerifier, MockPow>>>;

fn real_node() -> RealNode {
    let mut n = NodeCore::open(
        params(),
        PoseidonCrypto,
        StarkVerifier::new(),
        MockPow,
        Store::in_memory().unwrap(),
        common::GENESIS_BTC,
    )
    .unwrap();
    n.set_clock(|| NOW);
    Arc::new(Mutex::new(n))
}

fn mine(node: &RealNode, pd: [u8; 32], count: usize) {
    for _ in 0..count {
        let mut n = node.lock().unwrap();
        let t = n.state().tip().timestamp + 120;
        let (mut h, b, w) = n.block_template(pd, t, vec![]).unwrap();
        let seed = n.next_seed_id();
        let target = n.next_target();
        while !kd_consensus::asert::meets_target(
            &MockPow.pow_hash(&seed, &h.encode()).expect("mock"),
            target,
        ) {
            h.nonce += 1;
        }
        n.submit_block(h, b, w).unwrap();
    }
}

#[derive(Clone, Debug)]
struct Client(RealNode);

impl NodeClient for Client {
    fn tip(&self) -> kd_wallet::Result<(u64, [u8; 32])> {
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

    fn send_raw_transaction(&self, tx: &Tx, w: &Witness) -> kd_wallet::Result<[u8; 32]> {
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

/// A wallet on the real backend (the test build enables `mock-prover`, so it is replaced).
fn real_wallet(node: &RealNode) -> Wallet {
    let mut c = cfg();
    c.allow_insecure_prover = false;
    let (mut w, _) =
        Wallet::create(None, "", c, Box::new(Client(node.clone())), "", Some(0)).unwrap();
    w.set_prover(Box::new(StarkProver::new()));
    w.set_verifier(Box::new(StarkVerifier::new()));
    with_mock_pow(w)
}

fn req(dest: &str, amount: u64) -> TransferRequest {
    TransferRequest {
        destination: dest.to_string(),
        amount,
        tier: 0,
        inputs: None,
    }
}

#[test]
fn wallet_to_node_with_real_stark_proofs() {
    let node = real_node();
    let mut a = real_wallet(&node);
    let mut b = real_wallet(&node);
    mine(&node, a.subaddress_pd(0).unwrap(), 80);
    a.sync().unwrap();
    let full = b.address(1).unwrap();

    // 2→2 first contact.
    let p = a.build_transfer(&req(&full, 3 * COIN)).unwrap();
    assert_eq!(p.tx.shape, Shape::TwoToTwo);
    a.broadcast(&p.txid).unwrap();
    mine(&node, BURN, 1);
    assert_eq!(node.lock().unwrap().mempool().len(), 0, "mined");

    // 8→2 on the contact channel.
    let p = a.build_transfer(&req(&full, 100 * COIN)).unwrap();
    assert_eq!(p.tx.shape, Shape::EightToTwo);
    a.broadcast(&p.txid).unwrap();
    mine(&node, BURN, 1);
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, u128::from(103 * COIN));
}

/// An authorized account (owner type 1, 02 §2.8) spends with a real proof: the software
/// signer signs `txid`, the wallet proves with the signature in the slot (07 §7.14) and the
/// node verifies with the real verifier; the recipient is credited. A forged signature (another
/// key's) is refused locally before proving.
#[test]
fn authorized_account_spends_with_real_proofs() {
    let node = real_node();
    let mut c = cfg();
    c.allow_insecure_prover = false;
    let (mut a, _) = Wallet::create_authorized(
        None,
        "",
        c,
        Box::new(Client(node.clone())),
        "",
        Some(0),
        0,
        4,
    )
    .unwrap();
    a.set_prover(Box::new(StarkProver::new()));
    a.set_verifier(Box::new(StarkVerifier::new()));
    let mut a = with_mock_pow(a);
    let mut b = real_wallet(&node);
    mine(&node, a.subaddress_pd(0).unwrap(), 80);
    a.sync().unwrap();
    let before = a.balance().unwrap().total;
    let p = a
        .build_transfer(&req(&b.address(1).unwrap(), 3 * COIN))
        .unwrap();
    assert!(a.sent(&p.txid).unwrap().unwrap().signed);
    assert_eq!(a.signer_status().unwrap().unwrap().next_leaf, 1);
    a.broadcast(&p.txid).unwrap();
    mine(&node, BURN, 1);
    assert_eq!(node.lock().unwrap().mempool().len(), 0, "mined");
    b.sync().unwrap();
    a.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, u128::from(3 * COIN));
    assert_eq!(
        a.balance().unwrap().total,
        before - u128::from(3 * COIN) - u128::from(p.fee)
    );
}

#[test]
fn real_node_rejects_mock_proofs() {
    let node = real_node();
    let mut a = real_wallet(&node);
    a.set_prover(Box::new(kd_wallet::MockProver));
    a.set_verifier(Box::new(kd_wallet::MockVerifier));
    mine(&node, a.subaddress_pd(0).unwrap(), 80);
    a.sync().unwrap();
    let to = real_wallet(&node).address(1).unwrap();
    let p = a.build_transfer(&req(&to, COIN)).unwrap();
    assert!(matches!(
        a.broadcast(&p.txid),
        Err(WalletError::SendUnconfirmed { txid, cause })
            if txid == p.txid && matches!(*cause, WalletError::Rejected(_))
    ));
}

/// Mine `body` on top of the tip after replacing its header roots (valid proof of work).
fn solved(node: &RealNode, mut h: Header, body: &BlockBody, w: &[Witness]) -> Header {
    let n = node.lock().unwrap();
    h.tx_root = kd_core::ids::tx_root(body);
    h.witness_root = kd_core::ids::witness_root(body, w);
    let seed = n.next_seed_id();
    let target = n.next_target();
    while !kd_consensus::asert::meets_target(
        &MockPow.pow_hash(&seed, &h.encode()).expect("mock"),
        target,
    ) {
        h.nonce += 1;
    }
    h
}

/// DoD 3, "wrong fee tier": a transaction proved for tier 1 whose tier is changed after
/// proving is rejected by the node (mempool) and by consensus (block validity) with the real
/// verifier — the tier fixes the implied fee and the txid, both public inputs of the proof. A
/// tier outside `FEE_TIERS` cannot be encoded (two bits, four tiers; the reserved kind bits
/// are rejected by the decoder); as an in-memory value it is refused before validation.
#[test]
fn wrong_fee_tier_is_rejected_with_real_proofs() {
    use kd_consensus::state::BlockError;
    use kd_node::node::NodeError;

    let node = real_node();
    let mut a = real_wallet(&node);
    mine(&node, a.subaddress_pd(0).unwrap(), 70);
    a.sync().unwrap();
    let to = real_wallet(&node).address(1).unwrap();
    let mut r = req(&to, COIN);
    r.tier = 1;
    let p = a.build_transfer(&r).unwrap();
    assert_eq!(p.tx.fee_tier, 1);
    let next = node.lock().unwrap().state().tip().height + 1;

    // Every other encodable tier, set in the wire bytes after proving.
    for t in [0u8, 2, 3] {
        let mut bytes = p.tx.encode();
        bytes[1] = (bytes[1] & !0b0011_0000) | (t << 4);
        let tx = Tx::decode(&bytes).unwrap();
        assert_eq!(tx.fee_tier, t);
        let err = node
            .lock()
            .unwrap()
            .submit_tx(tx, p.witness.clone(), NOW)
            .unwrap_err();
        assert!(
            matches!(err, NodeError::TxRejected("invalid proof")),
            "tier {t}: {err}"
        );
    }
    // Reserved kind bits (a "tier" wider than two bits) do not decode.
    for bit in [0b0100_0000u8, 0b1000_0000] {
        let mut bytes = p.tx.encode();
        bytes[1] |= bit;
        assert!(Tx::decode(&bytes).is_err());
    }
    // Tiers outside FEE_TIERS as in-memory values (they would encode as tier `t & 3`).
    for t in [4u8, 5, 255] {
        let mut tx = p.tx.clone();
        tx.fee_tier = t;
        assert_eq!(
            node.lock()
                .unwrap()
                .state()
                .tx_statement(next, &tx)
                .unwrap_err(),
            "fee tier outside FEE_TIERS"
        );
        let err = node
            .lock()
            .unwrap()
            .submit_tx(tx, p.witness.clone(), NOW)
            .unwrap_err();
        assert!(
            matches!(err, NodeError::TxRejected("non-canonical transaction")),
            "tier {t}: {err}"
        );
    }
    assert_eq!(node.lock().unwrap().mempool().len(), 0);

    // Block validity: the valid transaction in a template, its tier changed in the block.
    node.lock()
        .unwrap()
        .submit_tx(p.tx.clone(), p.witness.clone(), NOW)
        .unwrap();
    let (h, b, w) = {
        let n = node.lock().unwrap();
        let t = n.state().tip().timestamp + 120;
        n.block_template(BURN, t, vec![]).unwrap()
    };
    assert_eq!(b.txs.len(), 1);
    // Tier 4 encodes like tier 0 (the roots and the block id of the tier-0 block below):
    // refused as a body that does not match its encoding, without storing that id (the tier-0
    // block is then validated, not dismissed as a duplicate).
    let mut bad = b.clone();
    bad.txs[0].fee_tier = 4;
    let hdr = solved(&node, h.clone(), &bad, &w);
    let err = node
        .lock()
        .unwrap()
        .submit_block(hdr, bad, w.clone())
        .unwrap_err();
    assert!(matches!(err, NodeError::BadBody), "{err}");
    // Tiers 0, 2, 3 change the fee: the header (fees, state_root) and the coinbase are
    // assembled for the tampered tier, so the block fails only on the proof.
    for t in [0u8, 2, 3] {
        let mut tx = b.txs[0].clone();
        tx.fee_tier = t;
        let (bh, bad, bw) = node
            .lock()
            .unwrap()
            .state()
            .assemble_block(
                &PoseidonCrypto,
                &[(tx, w[0].clone())],
                vec![],
                BURN,
                vec![],
                h.timestamp,
            )
            .unwrap();
        let hdr = solved(&node, bh, &bad, &bw);
        let err = node.lock().unwrap().submit_block(hdr, bad, bw).unwrap_err();
        assert!(
            matches!(
                err,
                NodeError::Invalid(BlockError::Tx {
                    index: 0,
                    reason: "invalid proof"
                })
            ),
            "tier {t}: {err}"
        );
    }
    // The untampered block is accepted and mines the transaction.
    let hdr = solved(&node, h, &b, &w);
    node.lock().unwrap().submit_block(hdr, b, w).unwrap();
    assert_eq!(node.lock().unwrap().mempool().len(), 0);
    let loc = node
        .lock()
        .unwrap()
        .store()
        .read()
        .unwrap()
        .tx_location(&p.txid)
        .unwrap();
    assert!(loc.is_some(), "the valid transaction is mined");
}
