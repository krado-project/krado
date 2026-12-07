//! In-process devnet for wallet tests: a real `NodeCore` with Poseidon hashing, the
//! statement-hash mock verifier and a SHA3 mock PoW.
#![allow(dead_code, clippy::unwrap_used)]

use std::sync::{Arc, Mutex};

use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::params::Params;
use kd_consensus::state::ProofVerifier;
use kd_core::types::{BlockBody, Header, Tx, Witness};
use kd_crypto::address::Network;
use kd_crypto::kdf::{Sha3Label, sha3_labeled_parts};
use kd_node::node::{NodeCore, PowHasher};
use kd_storage::Store;
use kd_wallet::node::{ChainBlock, NodeClient};
use kd_wallet::{MockVerifier, Wallet, WalletConfig, WalletError};

pub const NOW: u64 = 4_000_000_000;

/// Mock PoW: the first 32 bytes of a labelled SHA3-384 hash.
fn mock_pow(seed: &[u8; 32], blob: &[u8]) -> [u8; 32] {
    let h = sha3_labeled_parts(Sha3Label::Block, &[seed, blob]);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h[..32]);
    out
}

#[derive(Debug)]
pub struct MockPow;
impl PowHasher for MockPow {
    fn pow_hash(
        &self,
        seed: &[u8; 32],
        blob: &[u8],
    ) -> Result<[u8; 32], kd_node::node::PowUnavailable> {
        Ok(mock_pow(seed, blob))
    }
}
// The wallet checks every header with the same mock PoW (target and seed block as in
// production; only the hash function differs).
impl kd_wallet::pow::PowHasher for MockPow {
    fn pow_hash(&self, seed: &[u8; 32], blob: &[u8]) -> [u8; 32] {
        mock_pow(seed, blob)
    }
}

/// Install the test PoW hasher and the test clock ([`NOW`]) in a wallet.
pub fn with_mock_pow(mut w: Wallet) -> Wallet {
    w.set_pow_hasher(Some(Box::new(MockPow)));
    w.set_clock(|| NOW);
    w
}

/// Password of test wallet files.
pub const PASSWORD: &str = "correct horse battery staple";

pub type Node<V = MockVerifier> = NodeCore<PoseidonCrypto, V, MockPow>;
pub type Shared<V = MockVerifier> = Arc<Mutex<Node<V>>>;

/// The test network is the `devnet` preset (parameters and genesis), with a fixed genesis time.
pub fn params() -> Params {
    Params {
        genesis_time: 1_700_000_000,
        ..Params::devnet()
    }
}

/// Bitcoin block hash of the test genesis (the devnet placeholder, 05 §5.11).
pub const GENESIS_BTC: [u8; 32] = {
    let mut h = [0u8; 32];
    h[0] = 3;
    h
};

pub fn cfg() -> WalletConfig {
    let mut c = WalletConfig::new(params(), Network::Testnet, GENESIS_BTC);
    c.allow_insecure_prover = true;
    // Headers are checked with `MockPow` (see `with_mock_pow`); a wallet without it has PoW
    // verification off.
    c.verify_pow = false;
    c
}

pub fn new_node() -> Shared {
    node_with(MockVerifier)
}

pub fn node_with<V: ProofVerifier + Send + Sync + 'static>(verifier: V) -> Shared<V> {
    node_with_genesis(verifier, GENESIS_BTC)
}

/// A node whose genesis commits to the Bitcoin block hash `btc` (another network unless it is
/// [`GENESIS_BTC`]).
pub fn node_with_genesis<V: ProofVerifier + Send + Sync + 'static>(
    verifier: V,
    btc: [u8; 32],
) -> Shared<V> {
    let mut n = NodeCore::open(
        params(),
        PoseidonCrypto,
        verifier,
        MockPow,
        Store::in_memory().unwrap(),
        btc,
    )
    .unwrap();
    n.set_clock(|| NOW);
    Arc::new(Mutex::new(n))
}

/// Mine `count` blocks paying the coinbase to `pd`.
pub fn mine<V: ProofVerifier>(node: &Shared<V>, pd: [u8; 52], count: usize) {
    for _ in 0..count {
        let mut n = node.lock().unwrap();
        let t = n.state().tip().timestamp + 120;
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

/// Coinbase pd that belongs to nobody (burn).
pub const BURN: [u8; 52] = [0; 52];

/// Node access for the wallet, directly over `NodeCore`.
#[derive(Debug)]
pub struct InProc<V = MockVerifier>(pub Shared<V>);

impl<V> Clone for InProc<V> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<V: ProofVerifier + std::fmt::Debug + Send + Sync + 'static> NodeClient for InProc<V> {
    fn tip(&self) -> kd_wallet::Result<(u64, kd_core::ids::Id)> {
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

    fn send_raw_transaction(&self, tx: &Tx, w: &Witness) -> kd_wallet::Result<kd_core::ids::Id> {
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

/// A new in-memory wallet with birthday 0.
pub fn wallet(node: &Shared) -> (Wallet, String) {
    let (w, p) =
        Wallet::create(None, "", cfg(), Box::new(InProc(node.clone())), "", Some(0)).unwrap();
    (with_mock_pow(w), p)
}

pub fn restore<V: ProofVerifier + std::fmt::Debug + Send + Sync + 'static>(
    node: &Shared<V>,
    phrase: &str,
) -> Wallet {
    with_mock_pow(
        Wallet::restore(None, "", cfg(), Box::new(InProc(node.clone())), phrase, "").unwrap(),
    )
}

/// Sum of all coinbase outputs paid to `pd` on the main chain.
pub fn coinbase_total(node: &Shared, pd: &[u8; 52]) -> u128 {
    let c = InProc(node.clone());
    let (tip, _) = c.tip().unwrap();
    c.blocks(0, tip + 1)
        .unwrap()
        .iter()
        .flat_map(|b| b.body.coinbase.outputs.clone())
        .filter(|o| &o.pd == pd)
        .map(|o| u128::from(o.value))
        .sum()
}

/// Mempool size.
pub fn mempool_len(node: &Shared) -> usize {
    node.lock().unwrap().mempool().len()
}

/// Copy main-chain blocks `from..=to` of `src` into `dst` (with witnesses).
pub fn copy_blocks(src: &Shared, dst: &Shared, from: u64, to: u64) {
    let blocks: Vec<(Header, BlockBody, Vec<Witness>)> = {
        let n = src.lock().unwrap();
        let r = n.store().read().unwrap();
        (from..=to)
            .map(|h| {
                let id = r.main_at(h).unwrap().unwrap();
                let header = Header::decode(&r.header(&id).unwrap().unwrap()).unwrap();
                let body = BlockBody::decode(&r.block_data(&id).unwrap().unwrap()).unwrap();
                let w = kd_core::types::decode_witnesses(
                    &r.witnesses(&id).unwrap().unwrap_or_default(),
                    body.txs.len(),
                )
                .unwrap();
                (header, body, w)
            })
            .collect()
    };
    let mut n = dst.lock().unwrap();
    for (h, b, w) in blocks {
        match n.submit_block(h, b, w) {
            Ok(_) | Err(kd_node::node::NodeError::Duplicate) => {}
            Err(e) => panic!("copy: {e}"),
        }
    }
}

pub fn height(node: &Shared) -> u64 {
    node.lock().unwrap().state().tip().height
}

/// How [`Lossy`] treats `send_raw_transaction`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendMode {
    /// Accept, but lose the transaction (it is never mined: a dropped broadcast).
    Drop,
    /// Answer with an explicit rejection.
    Reject,
    /// Fail at the transport level after sending (outcome unknown to the wallet).
    Transport,
    /// A response names a different transaction.
    WrongTxid,
    /// Model a key store refusal on a retry; the previous attempt remains uncertain.
    RetryKeyStore,
}

/// A node connection that misbehaves on `send_raw_transaction` only.
#[derive(Clone, Debug)]
pub struct Lossy(pub Shared, pub SendMode);

impl NodeClient for Lossy {
    fn tip(&self) -> kd_wallet::Result<(u64, kd_core::ids::Id)> {
        InProc(self.0.clone()).tip()
    }
    fn blocks(&self, from: u64, count: u64) -> kd_wallet::Result<Vec<ChainBlock>> {
        InProc(self.0.clone()).blocks(from, count)
    }
    fn f_min(&self, height: u64) -> kd_wallet::Result<u128> {
        InProc(self.0.clone()).f_min(height)
    }
    fn send_raw_transaction(&self, tx: &Tx, _: &Witness) -> kd_wallet::Result<kd_core::ids::Id> {
        match self.1 {
            SendMode::Drop => Ok(kd_core::ids::txid(tx)),
            SendMode::Reject => Err(WalletError::Rejected("test: rejected".into())),
            SendMode::Transport => Err(WalletError::Node("test: connection reset".into())),
            SendMode::WrongTxid => Ok([0; 48]),
            SendMode::RetryKeyStore => Err(WalletError::NodeKey(Box::new(
                kd_wallet::nodekeys::NodeKeyError::StoreUnavailable {
                    endpoint: "fixture".into(),
                    detail: "test: unavailable".into(),
                },
            ))),
        }
    }
    fn mempool(&self) -> kd_wallet::Result<Vec<Tx>> {
        InProc(self.0.clone()).mempool()
    }
}

/// How [`Tampering`] corrupts the blocks it serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tamper {
    /// A coinbase value changed (the body no longer matches `tx_root`).
    TxRoot,
    /// An epoch proof added to the body (it no longer matches `epoch_root`).
    EpochRoot,
    /// A `σ_h` that does not hash to the header's `state_root`.
    Sigma,
}

/// A dishonest node: serves blocks from `from` on corrupted as given (07 §7.1).
#[derive(Clone, Debug)]
pub struct Tampering(pub Shared, pub Tamper, pub u64);

impl NodeClient for Tampering {
    fn tip(&self) -> kd_wallet::Result<(u64, kd_core::ids::Id)> {
        InProc(self.0.clone()).tip()
    }
    fn blocks(&self, from: u64, count: u64) -> kd_wallet::Result<Vec<ChainBlock>> {
        let mut v = InProc(self.0.clone()).blocks(from, count)?;
        for b in v.iter_mut().filter(|b| b.height >= self.2) {
            match self.1 {
                Tamper::TxRoot => {
                    if let Some(o) = b.body.coinbase.outputs.first_mut() {
                        o.value ^= 1;
                    }
                }
                Tamper::EpochRoot => b.body.epoch_proofs.push(kd_core::types::EpochProof {
                    epoch: 0,
                    n_leaves: 1,
                    payees: vec![[1; 52]; kd_core::payee::payee_count(1)],
                    proof: kd_core::types::Proof {
                        system_id: 2,
                        bytes: vec![0; 224],
                    },
                }),
                Tamper::Sigma => {
                    let mut s = b.sigma.unwrap_or(kd_consensus::sigma::StateVector {
                        note_root: [0; 52],
                        note_count: 0,
                        nf_root: [0; 52],
                        nf_count: 1,
                        cbq_root: [0; 52],
                    });
                    s.note_count += 1;
                    b.sigma = Some(s);
                }
            }
        }
        Ok(v)
    }
    fn f_min(&self, height: u64) -> kd_wallet::Result<u128> {
        InProc(self.0.clone()).f_min(height)
    }
    fn send_raw_transaction(&self, tx: &Tx, w: &Witness) -> kd_wallet::Result<kd_core::ids::Id> {
        InProc(self.0.clone()).send_raw_transaction(tx, w)
    }
    fn mempool(&self) -> kd_wallet::Result<Vec<Tx>> {
        InProc(self.0.clone()).mempool()
    }
}

/// A dishonest node that serves the main chain of `.0` with the header of block `.1` changed by
/// `.2`; that block and every later one are re-linked and re-mined (valid mock PoW for the
/// ASERT target of their parent), so only the change itself is wrong. Bodies and `σ_h` are the
/// real ones (they still match the changed headers' roots).
#[derive(Clone, Debug)]
pub struct Forger(pub Shared, pub u64, pub fn(&mut Header));

impl Forger {
    fn chain(&self, to: u64) -> kd_wallet::Result<Vec<ChainBlock>> {
        let mut v = InProc(self.0.clone()).blocks(0, to.saturating_add(1))?;
        let p = params();
        // Short test chains: every block's RandomX seed is genesis (05 §5.5).
        assert!(self.1 >= 1 && to <= 2_000);
        let seed = v[0].id;
        for i in 1..v.len() {
            if v[i].height < self.1 {
                continue;
            }
            let (prev_id, prev_h, prev_t) =
                (v[i - 1].id, v[i - 1].height, v[i - 1].header.timestamp);
            let b = &mut v[i];
            if b.height == self.1 {
                (self.2)(&mut b.header);
            }
            b.header.prev_id = prev_id;
            let target = kd_consensus::asert::target_after(&p, prev_h, prev_t);
            while !kd_consensus::asert::meets_target(
                &PowHasher::pow_hash(&MockPow, &kd_pow::rx_key(&seed), &b.header.encode())
                    .expect("mock"),
                target,
            ) {
                b.header.nonce += 1;
            }
            b.id = kd_core::ids::block_id(&b.header);
        }
        Ok(v)
    }
}

impl NodeClient for Forger {
    fn tip(&self) -> kd_wallet::Result<(u64, kd_core::ids::Id)> {
        let (h, _) = InProc(self.0.clone()).tip()?;
        Ok((h, self.chain(h)?[usize::try_from(h).unwrap()].id))
    }
    fn blocks(&self, from: u64, count: u64) -> kd_wallet::Result<Vec<ChainBlock>> {
        let (tip, _) = InProc(self.0.clone()).tip()?;
        let to = from.saturating_add(count).saturating_sub(1).min(tip);
        Ok(self
            .chain(to)?
            .into_iter()
            .filter(|b| b.height >= from)
            .collect())
    }
    fn f_min(&self, height: u64) -> kd_wallet::Result<u128> {
        InProc(self.0.clone()).f_min(height)
    }
    fn send_raw_transaction(&self, tx: &Tx, w: &Witness) -> kd_wallet::Result<kd_core::ids::Id> {
        InProc(self.0.clone()).send_raw_transaction(tx, w)
    }
    fn mempool(&self) -> kd_wallet::Result<Vec<Tx>> {
        InProc(self.0.clone()).mempool()
    }
}
