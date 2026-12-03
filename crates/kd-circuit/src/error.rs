//! Error types.

use crate::codec::CodecError;

/// Proving errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CircuitError {
    /// Only 2→2 and 8→2 exist (D23).
    #[error("unsupported shape: {0} inputs")]
    Shape(usize),
    /// Statement and witness disagree on the number of inputs.
    #[error("statement has {statement} nullifiers, witness has {witness} inputs")]
    ShapeMismatch {
        /// Nullifiers in the statement.
        statement: usize,
        /// Inputs in the witness.
        witness: usize,
    },
    /// A witness value is not a canonical field encoding.
    #[error("non-canonical field element in {0}")]
    NonCanonical(&'static str),
    /// A Merkle path does not have 32 siblings.
    #[error("Merkle path of input {input} has {len} siblings")]
    PathLength {
        /// Input index.
        input: usize,
        /// Path length.
        len: usize,
    },
    /// Leaf position `≥ 2^32`.
    #[error("leaf position {0} out of range")]
    Position(u64),
    /// The statement has a non-canonical element.
    #[error("non-canonical statement")]
    Statement,
    /// The witness does not satisfy the circuit for this statement.
    #[error("witness does not satisfy the statement (row {row}, constraint {constraint})")]
    Unsatisfied {
        /// First failing row.
        row: usize,
        /// Constraint index within the row.
        constraint: usize,
    },
    /// An input is authorized (owner type 1) but the witness carries no signature.
    #[error("an authorized input needs the authorization signature")]
    MissingSignature,
    /// The authorization signature is malformed (height, leaf index or chain count).
    #[error("malformed authorization signature")]
    Signature,
    /// The operating system's CSPRNG failed.
    #[error("system randomness unavailable")]
    Randomness,
    /// Plonky3 returned an error.
    #[error("prover: {0}")]
    Prover(String),
    /// Encoding failed.
    #[error(transparent)]
    Codec(#[from] CodecError),
}

/// Verification errors (the `ProofVerifier` interface reduces them to `false`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    /// Wrong proof system id.
    #[error("proof system id {0} is not the transaction circuit")]
    SystemId(u8),
    /// Unsupported number of nullifiers.
    #[error("unsupported shape: {0} inputs")]
    Shape(usize),
    /// The statement has a non-canonical element.
    #[error("non-canonical statement")]
    Statement,
    /// Proof bytes do not decode.
    #[error(transparent)]
    Codec(#[from] CodecError),
    /// The proof claims another trace height.
    #[error("degree bits {got}, expected {expected}")]
    DegreeBits {
        /// Expected `log2` of the committed height.
        expected: usize,
        /// Claimed.
        got: usize,
    },
    /// The STARK verifier rejected the proof.
    #[error("rejected: {0}")]
    Rejected(String),
    /// The STARK verifier panicked (treated as rejection).
    #[error("verifier panicked")]
    Panicked,
}
