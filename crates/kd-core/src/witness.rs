//! Private witness of the transaction circuit (spec 04 §4.2) and the prover interface shared by
//! wallets (which build witnesses) and `kd-circuit` (which proves them).

use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::statement::TxStatement;
use crate::tree::DEPTH;
use crate::types::{Digest, Proof, WideDigest};

/// One input of the transaction circuit. Holds the spending key: zeroised on drop, `Debug`
/// redacted, `==` constant-time.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SpendInput {
    /// Spending key `sk` (8 elements, canonical bytes); for an authorized input the
    /// proof-authorization secret `nsk` (spec 02 §2.8).
    pub sk: Digest,
    /// Diversifier `d` (4 elements, canonical bytes).
    pub d: [u8; 16],
    /// Value.
    pub value: u64,
    /// `rho` of the note.
    pub rho: Digest,
    /// `rcm` of the note.
    pub rcm: Digest,
    /// Merkle authentication path (32 wide siblings, leaf level first).
    pub path: Vec<WideDigest>,
    /// Leaf position.
    pub position: u64,
    /// Dummy input (value 0, Merkle check not enforced).
    pub dummy: bool,
    /// Owner type 1 (authorized, spec 02 §2.8, D151): `ok` commits to the auth root of the
    /// transaction's signature ([`TxWitnessData::auth`]) instead of `ak`.
    pub authorized: bool,
}

impl ConstantTimeEq for SpendInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        let paths = self.path.len().ct_eq(&other.path.len())
            & self
                .path
                .iter()
                .zip(&other.path)
                .fold(Choice::from(1), |acc, (a, b)| acc & a.ct_eq(b));
        self.sk.ct_eq(&other.sk)
            & self.d.ct_eq(&other.d)
            & self.value.ct_eq(&other.value)
            & self.rho.ct_eq(&other.rho)
            & self.rcm.ct_eq(&other.rcm)
            & paths
            & self.position.ct_eq(&other.position)
            & u8::from(self.dummy).ct_eq(&u8::from(other.dummy))
            & u8::from(self.authorized).ct_eq(&u8::from(other.authorized))
    }
}

impl PartialEq for SpendInput {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for SpendInput {}

impl std::fmt::Debug for SpendInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpendInput")
            .field("value", &self.value)
            .field("position", &self.position)
            .field("dummy", &self.dummy)
            .field("authorized", &self.authorized)
            .finish_non_exhaustive()
    }
}

/// One output of the transaction circuit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputNote {
    /// Payment destination.
    pub pd: Digest,
    /// Value.
    pub value: u64,
    /// `rcm`.
    pub rcm: Digest,
}

/// Complete private witness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxWitnessData {
    /// Inputs (2 or 8).
    pub inputs: Vec<SpendInput>,
    /// The two outputs.
    pub outputs: [OutputNote; 2],
    /// The authorization signature on `txid` for the signature slot (spec 04 §4.2, D153);
    /// required iff an input is authorized. Without one the prover fills the slot with a dummy
    /// signature from its own randomness (spec 04 §4.3).
    pub auth: Option<kd_crypto::authsig::Signature>,
}

impl TxWitnessData {
    /// Basic shape checks (the circuit checks everything else).
    pub fn well_formed(&self) -> bool {
        matches!(self.inputs.len(), 2 | 8)
            && self.inputs.iter().all(|i| i.path.len() == DEPTH)
            && (self.auth.is_some() || !self.inputs.iter().any(|i| i.authorized))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(tag: u8) -> SpendInput {
        SpendInput {
            sk: [tag; 32],
            d: [tag; 16],
            value: 5,
            rho: [1; 32],
            rcm: [2; 32],
            path: vec![[3; 40]; DEPTH],
            position: 9,
            dummy: false,
            authorized: false,
        }
    }

    #[test]
    fn spend_input_hygiene() {
        let a = input(7);
        assert_eq!(a, a.clone());
        assert_ne!(a, input(8));
        let mut short = a.clone();
        short.path.pop();
        assert_ne!(a, short);
        assert!(!format!("{a:?}").contains("7,"));
        let mut z = a.clone();
        z.zeroize();
        assert_eq!(z.sk, [0u8; 32]);
        assert_eq!(z.rcm, [0u8; 32]);
        assert!(z.path.is_empty());
    }
}

/// Proving failed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("proving failed: {0}")]
pub struct ProveError(pub String);

/// Produces transaction proofs (`system_id` 1).
pub trait TxProver {
    /// Prove that `witness` satisfies the circuit for `statement`.
    fn prove(&self, statement: &TxStatement, witness: &TxWitnessData) -> Result<Proof, ProveError>;
}
