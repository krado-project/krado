//! Shared mocks for kd-node tests (non-cryptographic hashing, proofs and PoW).
#![allow(dead_code)]

use kd_consensus::params::Params;
use kd_consensus::state::{ConsensusCrypto, ProofVerifier, TX_SYSTEM_ID};
use kd_core::statement::{ChainStatement, TxStatement};
use kd_core::tree::Compress;
use kd_core::types::{
    EpochProof, Header, Output, Proof, ProofDigest, Shape, Tx, WideDigest, Witness,
};
use kd_crypto::kdf::{Sha3Label, sha3_labeled_parts};
use kd_node::node::{NodeCore, PowHasher};
use kd_storage::Store;

#[derive(Debug)]
pub struct Mock;

pub fn wide(parts: &[&[u8]]) -> WideDigest {
    let a = sha3_labeled_parts(Sha3Label::Node, parts);
    let b = sha3_labeled_parts(Sha3Label::Leaf, parts);
    let mut out = [0u8; 52];
    out[..48].copy_from_slice(&a);
    out[48..].copy_from_slice(&b[..4]);
    for c in out.chunks_exact_mut(4) {
        c[3] &= 0x3f;
    }
    out
}

pub fn proof_digest(parts: &[&[u8]]) -> ProofDigest {
    let a = sha3_labeled_parts(Sha3Label::Node, parts);
    let b = sha3_labeled_parts(Sha3Label::Leaf, parts);
    let mut out = [0u8; 52];
    out[..26].copy_from_slice(&a[..26]);
    out[26..].copy_from_slice(&b[..26]);
    for c in out.chunks_exact_mut(4) {
        c[3] &= 0x3f;
    }
    out
}

impl Compress for Mock {
    fn h2(&self, l: &WideDigest, r: &WideDigest) -> WideDigest {
        wide(&[l, r])
    }
}
impl ConsensusCrypto for Mock {
    fn coinbase_cm(&self, pd: &WideDigest, value: u64, height: u64, index: u32) -> WideDigest {
        wide(&[
            b"cb",
            pd,
            &value.to_le_bytes(),
            &height.to_le_bytes(),
            &index.to_le_bytes(),
        ])
    }
    fn statement_hash(&self, s: &TxStatement) -> ProofDigest {
        let e: Vec<u8> = s
            .to_elements()
            .iter()
            .flat_map(|x| x.to_le_bytes())
            .collect();
        proof_digest(&[b"stmt", &e])
    }
}

#[derive(Debug)]
pub struct MockVerifier;
impl ProofVerifier for MockVerifier {
    fn verify_tx(&self, s: &TxStatement, proof: &Proof) -> bool {
        proof.bytes == Mock.statement_hash(s).to_vec()
    }
    fn verify_epoch(&self, s: &ChainStatement, proof: &Proof) -> bool {
        proof.bytes == s.encode()
    }
}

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

pub type Node = NodeCore<Mock, MockVerifier, MockPow>;

pub fn params() -> Params {
    Params {
        genesis_time: 1_800_000_000,
        ..Params::devnet()
    }
}

pub fn node_with(store: Store) -> Node {
    let mut n =
        NodeCore::open(params(), Mock, MockVerifier, MockPow, store, [9; 32]).expect("open");
    n.set_clock(|| 4_000_000_000);
    n
}

/// Solves `header` on the RandomX key of the seed block `seed` (its first 32 bytes, 05 §5.5).
/// `seed` is the seed block id (48 bytes) or already the 32-byte key.
pub fn solve_with(
    seed: impl AsRef<[u8]>,
    target: ruint::aliases::U256,
    mut header: Header,
) -> Header {
    let key = kd_pow::rx_key(seed.as_ref());
    loop {
        let h = MockPow.pow_hash(&key, &header.encode()).expect("mock");
        if kd_consensus::asert::meets_target(&h, target) {
            return header;
        }
        header.nonce += 1;
    }
}

pub fn make_tx(
    height_next: u64,
    anchor: u8,
    nfs: [u8; 2],
    statement: impl Fn(&Tx) -> TxStatement,
) -> (Tx, Witness) {
    let out = Output {
        cm: wide(&[&nfs]),
        tag: [1; 8],
        enc_v: [2; 8],
        kem_ct: None,
    };
    let mut out2 = out.clone();
    out2.cm = wide(&[&nfs, b"2"]);
    let tx = Tx {
        shape: Shape::TwoToTwo,
        fee_tier: 0,
        anchor,
        nullifiers: vec![[nfs[0]; 36], [nfs[1]; 36]],
        outputs: [out, out2],
    };
    let _ = height_next;
    let s = statement(&tx);
    let w = Witness {
        proofs: vec![Proof {
            system_id: TX_SYSTEM_ID,
            bytes: Mock.statement_hash(&s).to_vec(),
        }],
    };
    (tx, w)
}

/// A positional payee list for a tree of `n_leaves` leaves with `[pd; 52]` at every position
/// (canonical for `pd < 0x7f`).
pub fn payees(pd: u8, n_leaves: u64) -> Vec<WideDigest> {
    vec![[pd; 52]; kd_consensus::payee::payee_count(n_leaves)]
}

/// An epoch proof of `epoch` that `MockVerifier` accepts on the node's main chain (its bytes
/// are the encoded chain statement, 05 §5.10; its leaf count is the node's `n(E)`).
pub fn mock_epoch_proof<C: ConsensusCrypto, V: ProofVerifier, P: PowHasher>(
    n: &NodeCore<C, V, P>,
    epoch: u64,
    pd: u8,
) -> EpochProof {
    let n_leaves = n.state().leaf_count(epoch).expect("epoch complete");
    let mut e = EpochProof {
        epoch,
        n_leaves,
        payees: payees(pd, n_leaves),
        proof: Proof {
            system_id: kd_consensus::state::EPOCH_SYSTEM_ID,
            bytes: vec![],
        },
    };
    let st = n
        .state()
        .chain_statement_for(n.crypto(), &e)
        .expect("epoch complete and unclaimed");
    e.proof.bytes = st.encode();
    e
}
