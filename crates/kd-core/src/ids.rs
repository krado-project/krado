//! Chain-level identifiers and header roots (spec 03 §3.5, 05 §5.2, 05 §5.10): SHA3-384, 48 bytes
//! (D340).

pub use kd_crypto::kdf::Id;
use kd_crypto::kdf::{Sha3Label, sha3_labeled, sha3_labeled_parts};
use kd_crypto::merkle::{leaf, merkle_root};

use crate::types::{BlockBody, EpochProof, Header, Tx, Witness};

/// `txid = SHA3-384("krado/v1/txid" ‖ serialize(Tx))`.
pub fn txid(tx: &Tx) -> Id {
    sha3_labeled(Sha3Label::Txid, &tx.encode())
}

/// `wtxid = SHA3-384("krado/v1/wtxid" ‖ serialize(Tx) ‖ serialize(Witness))`.
pub fn wtxid(tx: &Tx, w: &Witness) -> Id {
    sha3_labeled_parts(Sha3Label::Wtxid, &[&tx.encode(), &w.encode()])
}

/// `block_id = SHA3-384("krado/v1/block" ‖ serialize(Header))`.
pub fn block_id(h: &Header) -> Id {
    sha3_labeled(Sha3Label::Block, &h.encode())
}

/// `epoch_proof_id = SHA3-384("krado/v1/epoch" ‖ serialize(EpochProof))`.
pub fn epoch_proof_id(e: &EpochProof) -> Id {
    sha3_labeled(Sha3Label::Epoch, &e.encode())
}

/// `tx_root = root([leaf(SHA3("krado/v1/coinbase" ‖ coinbase)), leaf(txid_1), …])`.
pub fn tx_root(body: &BlockBody) -> Id {
    let mut leaves = Vec::with_capacity(body.txs.len() + 1);
    leaves.push(leaf(&sha3_labeled(
        Sha3Label::Coinbase,
        &body.coinbase.encode(),
    )));
    leaves.extend(body.txs.iter().map(|t| leaf(&txid(t))));
    merkle_root(&leaves)
}

/// `witness_root = root([leaf(wtxid_1), …])`; `witnesses[i]` belongs to `body.txs[i]`.
pub fn witness_root(body: &BlockBody, witnesses: &[Witness]) -> Id {
    let leaves: Vec<_> = body
        .txs
        .iter()
        .zip(witnesses)
        .map(|(t, w)| leaf(&wtxid(t, w)))
        .collect();
    merkle_root(&leaves)
}

/// `epoch_root = root([leaf(epoch_proof_id_1), …])` (the list may be empty).
pub fn epoch_root(body: &BlockBody) -> Id {
    let leaves: Vec<_> = body
        .epoch_proofs
        .iter()
        .map(|e| leaf(&epoch_proof_id(e)))
        .collect();
    merkle_root(&leaves)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Coinbase, Proof};

    #[test]
    fn roots_change_with_content() {
        let body = BlockBody {
            coinbase: Coinbase {
                height: 1,
                outputs: vec![],
                claims: vec![],
                extra_nonce: vec![],
            },
            txs: vec![],
            epoch_proofs: vec![],
        };
        let r0 = tx_root(&body);
        let mut b2 = body.clone();
        b2.coinbase.extra_nonce = vec![1];
        assert_ne!(r0, tx_root(&b2));
        assert_eq!(witness_root(&body, &[]), merkle_root(&[]));
        let mut b3 = body.clone();
        b3.epoch_proofs.push(EpochProof {
            epoch: 0,
            n_leaves: 1,
            payees: vec![[0; crate::field::WIDE_BYTES]; crate::payee::payee_count(1)],
            proof: Proof {
                system_id: 2,
                bytes: vec![],
            },
        });
        assert_ne!(epoch_root(&body), epoch_root(&b3));
    }
}
