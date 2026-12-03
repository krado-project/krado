//! Proof-verifier backend of the daemon.
//!
//! The daemon verifies proofs with the real STARK verifier of `kd-circuit`. For fast local
//! experiments a **development** network may instead use [`DevMockVerifier`], an insecure
//! stand-in that accepts a transaction proof whose bytes equal the statement hash; it is
//! selected only with `--network devnet --insecure-mock-proofs` and refused everywhere else.

use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::state::{ConsensusCrypto, ProofVerifier};
use kd_core::statement::{ChainStatement, TxStatement};
use kd_core::types::Proof;

use crate::config::Network;

/// The proof verifier the daemon runs with.
#[derive(Debug)]
pub enum DaemonVerifier {
    /// Real STARK verification (`kd-circuit`).
    Real(Box<kd_circuit::StarkVerifier>),
    /// INSECURE development stand-in (devnet + `--insecure-mock-proofs` only).
    DevMock(DevMockVerifier),
}

impl ProofVerifier for DaemonVerifier {
    fn verify_tx(&self, s: &TxStatement, proof: &Proof) -> bool {
        match self {
            DaemonVerifier::Real(v) => v.verify_tx(s, proof),
            DaemonVerifier::DevMock(v) => v.verify_tx(s, proof),
        }
    }

    fn verify_epoch(&self, s: &ChainStatement, proof: &Proof) -> bool {
        match self {
            DaemonVerifier::Real(v) => v.verify_epoch(s, proof),
            DaemonVerifier::DevMock(v) => v.verify_epoch(s, proof),
        }
    }
}

/// Why no verifier could be constructed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BackendError {
    /// The insecure mock verifier was requested outside devnet.
    #[error("--insecure-mock-proofs is only allowed with --network devnet")]
    MockOutsideDevnet,
    /// An embedded epoch-circuit verifier key does not match its pinned hash or does not
    /// decode (corrupt build).
    #[error("epoch verifier keys: {0}")]
    EpochKeys(String),
}

/// Constructs the daemon's proof verifier: the real STARK verifier, or — only on devnet with
/// `insecure_mock_proofs` — the insecure [`DevMockVerifier`].
pub fn daemon_verifier(
    network: Network,
    insecure_mock_proofs: bool,
) -> Result<DaemonVerifier, BackendError> {
    match (network, insecure_mock_proofs) {
        (Network::Devnet, true) => Ok(DaemonVerifier::DevMock(DevMockVerifier::new())),
        (_, true) => Err(BackendError::MockOutsideDevnet),
        // Transaction proofs plus epoch proofs against the pinned verifier keys (kd-epoch),
        // which are checked against their hashes before the node starts.
        (_, false) => {
            kd_epoch::EpochVerifier::v1()
                .self_check()
                .map_err(|e| BackendError::EpochKeys(e.to_string()))?;
            Ok(DaemonVerifier::Real(Box::new(kd_epoch::node_verifier())))
        }
    }
}

/// **Insecure** development verifier: a transaction proof is "valid" iff its bytes are the
/// Poseidon statement hash; an epoch proof iff its bytes are the encoded chain statement
/// (`ChainStatement::encode`, 224 bytes).
/// Anyone can forge such proofs.
#[derive(Clone, Copy, Debug, Default)]
pub struct DevMockVerifier {
    crypto: PoseidonCrypto,
}

impl DevMockVerifier {
    /// New verifier (use [`daemon_verifier`] in the daemon).
    pub fn new() -> Self {
        Self {
            crypto: PoseidonCrypto,
        }
    }

    /// The proof bytes this verifier accepts for a transaction statement (for devnet tools).
    pub fn tx_proof_bytes(&self, s: &TxStatement) -> Vec<u8> {
        self.crypto.statement_hash(s).to_vec()
    }

    /// The proof bytes this verifier accepts for an epoch statement.
    pub fn epoch_proof_bytes(&self, s: &ChainStatement) -> Vec<u8> {
        s.encode()
    }
}

impl ProofVerifier for DevMockVerifier {
    fn verify_tx(&self, s: &TxStatement, proof: &Proof) -> bool {
        proof.bytes == self.tx_proof_bytes(s)
    }

    fn verify_epoch(&self, s: &ChainStatement, proof: &Proof) -> bool {
        proof.bytes == self.epoch_proof_bytes(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_verifier_only_on_devnet_with_flag() {
        assert!(matches!(
            daemon_verifier(Network::Devnet, true),
            Ok(DaemonVerifier::DevMock(_))
        ));
        for net in [Network::Devnet, Network::Testnet, Network::Mainnet] {
            assert!(matches!(
                daemon_verifier(net, false),
                Ok(DaemonVerifier::Real(_))
            ));
        }
        assert_eq!(
            daemon_verifier(Network::Mainnet, true).err(),
            Some(BackendError::MockOutsideDevnet)
        );
        assert_eq!(
            daemon_verifier(Network::Testnet, true).err(),
            Some(BackendError::MockOutsideDevnet)
        );
    }
}
