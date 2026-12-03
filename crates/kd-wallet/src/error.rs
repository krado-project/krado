//! Wallet errors.

use kd_core::crypto::CryptoError;

/// Errors of the wallet library. No variant is produced by a panic: untrusted node data that
/// fails to decode or verify is reported as [`WalletError::Node`] or
/// [`WalletError::InconsistentChain`].
#[derive(Debug, thiserror::Error)]
pub enum WalletError {
    /// Database error.
    #[error("database: {0}")]
    Db(String),
    /// A stored record could not be decoded.
    #[error("corrupt wallet database: {0}")]
    Corrupt(&'static str),
    /// Talking to the node failed (transport, JSON-RPC error, malformed answer).
    #[error("node: {0}")]
    Node(String),
    /// The refused connection could not authenticate the node (07 §7.11). This says
    /// nothing about any earlier connection used by the same logical operation.
    #[error("{0}")]
    NodeKey(Box<crate::nodekeys::NodeKeyError>),
    /// The node rejected a transaction.
    #[error("node rejected the transaction: {0}")]
    Rejected(String),
    /// A write-ahead send attempt lacks a matching acknowledgement (D264, D266).
    #[error("delivery of transaction {} is unconfirmed: {cause}", hex::encode(.txid))]
    SendUnconfirmed {
        /// The id computed locally from the transaction bytes.
        txid: [u8; 32],
        /// Why the acknowledgement could not be established.
        #[source]
        cause: Box<WalletError>,
    },
    /// The node acknowledged the exact transaction but the local update failed (D265).
    #[error("node accepted transaction {} but recording it locally failed: {cause}", hex::encode(.txid))]
    SendRecordingFailed {
        /// Exact transaction id acknowledged by the node.
        txid: [u8; 32],
        /// The local recording failure, not a node rejection.
        #[source]
        cause: Box<WalletError>,
    },
    /// Data from the node is inconsistent (block id, roots, note-tree root).
    #[error("inconsistent chain data from the node: {0}")]
    InconsistentChain(&'static str),
    /// A replacement scan lacked enough verified data; the checked wallet state was kept.
    #[error("incomplete replacement branch: {0}; previous wallet state kept")]
    IncompleteBranch(&'static str),
    /// Field / KDF / KEM error.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// Seed error.
    #[error(transparent)]
    Seed(#[from] kd_crypto::seed::SeedError),
    /// Address or key string could not be parsed.
    #[error("invalid address or key: {0}")]
    Address(String),
    /// The wallet has no spending key (view-only).
    #[error("view-only wallet: {0} requires the spending key")]
    ViewOnly(&'static str),
    /// The wallet lacks the full viewing key.
    #[error("incoming-view-only wallet: {0} requires the full viewing key")]
    NoFullViewingKey(&'static str),
    /// Not enough spendable funds.
    #[error("insufficient spendable funds: need {need}, have {have}")]
    InsufficientFunds {
        /// Amount plus fee.
        need: u128,
        /// Spendable value.
        have: u128,
    },
    /// The chain is too short for an anchor with the required confirmations.
    #[error("no anchor: the chain needs at least {0} blocks")]
    NoAnchor(u64),
    /// Counter gap limit (07 §7.3): wait for confirmations.
    #[error("counter gap limit reached on the {0} channel: wait for confirmations")]
    GapLimit(&'static str),
    /// The channel counter bound `MAX_CHANNEL_COUNTER = 2^20` (07 §7.3, D190): the deposit
    /// address (pay another one) or an authorized account's self channel has no counter left.
    #[error("no counter below 2^20 is left on the {0} channel (07 §7.3)")]
    CounterLimit(&'static str),
    /// Proving failed.
    #[error("prover: {0}")]
    Prover(String),
    /// The built transaction failed local verification.
    #[error("local verification failed: {0}")]
    LocalVerification(String),
    /// Requested object not found.
    #[error("not found: {0}")]
    NotFound(String),
    /// Invalid argument.
    #[error("invalid argument: {0}")]
    Invalid(String),
    /// Randomness unavailable.
    #[error("system randomness unavailable")]
    Randomness,
    /// Payment proof does not verify.
    #[error("payment proof rejected: {0}")]
    ProofRejected(&'static str),
    /// The wallet file password is wrong (or the file header was tampered with).
    #[error("wrong wallet password")]
    WrongPassword,
    /// The implied fee exceeds the configured cap ([`crate::WalletConfig::max_fee`]).
    #[error("implied fee {fee} exceeds the configured maximum {max}")]
    FeeTooHigh {
        /// Implied fee.
        fee: u64,
        /// Configured cap.
        max: u64,
    },
    /// The requested fee tier is below the lowest tier the node's mempool accepts now (it is
    /// full, 06 §6.3): the transaction would be refused. Use `min` or the automatic tier.
    #[error(
        "fee tier {tier} is below the node's current minimum {min} (mempool full): use tier {min} or auto"
    )]
    TierTooLow {
        /// Requested tier.
        tier: u8,
        /// The node's `min_accept_tier`.
        min: u8,
    },
    /// The node's mempool is full of top-tier transactions: it accepts no fee tier now.
    #[error("the node's mempool is full and accepts no fee tier now: retry later")]
    NoTierAccepted,
    /// The operation was cancelled by the caller (e.g. a front end stopping a sync).
    #[error("cancelled")]
    Cancelled,
    /// The signer of an authorized account refused or failed (07 §7.13–7.14), or its
    /// signature does not verify.
    #[error("signer: {0}")]
    Signer(#[from] crate::signer::SignerError),
    /// This recovery scan did not reach its captured verified chain tip.
    #[error("signer recovery needs a complete verified scan: finish syncing before signing")]
    SignerRestoreIncomplete,
    /// A payment batch requires more signatures than the authorized account can make.
    #[error("not enough signing leaves: this payment needs {needed}, only {remaining} remain")]
    SigningCapacity {
        /// Number of transaction signatures in the plan.
        needed: usize,
        /// Leaves available at the scanned state, including a pending restore floor.
        remaining: u64,
    },
    /// A transaction differs from the breakdown the user confirmed (07 §7.14): the chain, the
    /// fee rule or the spendable notes changed since the preview. Nothing was signed for it.
    #[error(
        "the transaction differs from the confirmed summary (the chain, the fee or the spendable \
         notes changed): nothing was sent, review the new summary"
    )]
    SummaryChanged,
}

impl WalletError {
    /// A matching node acknowledgement retained in a local recording error.
    pub fn accepted_txid(&self) -> Option<[u8; 32]> {
        match self {
            Self::SendRecordingFailed { txid, .. } => Some(*txid),
            _ => None,
        }
    }
}

/// Result alias.
pub type Result<T> = core::result::Result<T, WalletError>;

macro_rules! db_err {
    ($($t:ty),*) => {$(
        impl From<$t> for WalletError {
            fn from(e: $t) -> Self {
                Self::Db(e.to_string())
            }
        }
    )*};
}

db_err!(
    redb::Error,
    redb::DatabaseError,
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError
);

impl From<kd_core::wire::DecodeError> for WalletError {
    fn from(_: kd_core::wire::DecodeError) -> Self {
        Self::Corrupt("record encoding")
    }
}

impl From<kd_crypto::address::AddressError> for WalletError {
    fn from(e: kd_crypto::address::AddressError) -> Self {
        Self::Address(e.to_string())
    }
}
