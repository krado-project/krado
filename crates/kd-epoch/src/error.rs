//! Error types.

/// Errors of epoch proving and verification.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EpochError {
    /// The epoch has no transactions (no epoch proof exists, 05 §5.10).
    #[error("epoch has no transactions")]
    Empty,
    /// More transactions than the deepest pinned relation can aggregate.
    #[error("{m} transactions exceed the maximal tree depth {max_depth}")]
    TooManyTransactions {
        /// Transactions.
        m: usize,
        /// Maximal depth.
        max_depth: usize,
    },
    /// Statements and proofs do not pair up.
    #[error("{statements} statements but {proofs} proofs")]
    Count {
        /// Statements.
        statements: usize,
        /// Proofs.
        proofs: usize,
    },
    /// A transaction statement has an unsupported shape or non-canonical elements.
    #[error("transaction {index}: {reason}")]
    Statement {
        /// Index in the epoch.
        index: usize,
        /// Reason.
        reason: String,
    },
    /// A transaction proof does not decode or does not verify.
    #[error("transaction proof {index}: {reason}")]
    TxProof {
        /// Index in the epoch.
        index: usize,
        /// Reason.
        reason: String,
    },
    /// Building, preparing or checking a node relation failed.
    #[error("relation: {0}")]
    Relation(String),
    /// A pinned verifier key does not match.
    #[error("verifier key of {relation} does not match its pinned hash")]
    KeyMismatch {
        /// Relation name.
        relation: String,
    },
    /// Running a node circuit (witness generation) failed.
    #[error("circuit: {0}")]
    Circuit(String),
    /// The batch-STARK prover failed.
    #[error("prover: {0}")]
    Prover(String),
    /// Proof bytes are malformed, non-canonical or too long.
    #[error("malformed proof: {0}")]
    Malformed(String),
    /// The proof does not verify.
    #[error("rejected: {0}")]
    Rejected(String),
    /// The epoch's chain data violates a transition rule at `height` (04 §4.5.2, D87): the
    /// native model refuses it before any circuit would.
    #[error("height {height}: {reason}")]
    Invalid {
        /// Height of the block (or record) concerned.
        height: u64,
        /// The rule and the values that violate it.
        reason: String,
    },
    /// Foreign verifier or prover code panicked (treated as rejection / failure).
    #[error("{0} panicked")]
    Panicked(&'static str),
}
