//! The chain data the transition proof `T_E` of one epoch is computed from (04 §4.5.2): the
//! state at `s(E) − 1`, the header records of `P_E`, the anchor states before the epoch and
//! the contents of every block of the epoch. Everything here comes from the headers, the
//! permanent bodies and the witnesses (transaction proofs) of the chain; nothing is trusted by
//! the circuit (a wrong value only makes the epoch unprovable).

use std::collections::BTreeMap;

use kd_consensus::cbq::CoinbaseQueue;
use kd_consensus::imt::NullifierTree;
use kd_consensus::sigma::StateVector;
use kd_core::statement::TxStatement;
use kd_core::tree::Frontier;
use kd_core::types::ProofDigest;

/// The preimage of a header record `rec_h` (04 §4.5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// Height `h`.
    pub height: u64,
    /// `block_id_h`.
    pub block_id: [u8; 48],
    /// `R_h` (the header's `state_root`).
    pub state_root: ProofDigest,
    /// `F_min(h)`.
    pub f_min: u128,
    /// `W'_h` (`0 ≤ W'_h < 2^64` on a valid chain).
    pub w_prime: u64,
    /// `fees_h`.
    pub fees: u128,
    /// `cb_total(h)`.
    pub cb_total: u128,
    /// `payout_0 … payout_{k_h − 1}` (`k_h ≤ 4`).
    pub payouts: Vec<u64>,
}

impl Record {
    /// The 77 elements of `rec_h` (canonical: limbs `< 2^16`).
    pub fn to_u32s(&self) -> Vec<u32> {
        use kd_consensus::sigma::{elements, limbs16_u64, limbs16_u128};
        let mut x = Vec::with_capacity(crate::native::records::REC_LEN);
        x.extend_from_slice(&limbs16_u64(self.height));
        x.extend(kd_crypto::encoding::pack_bytes_fixed(&self.block_id));
        x.extend(elements(&self.state_root));
        x.extend_from_slice(&limbs16_u128(self.f_min));
        x.extend_from_slice(&limbs16_u64(self.w_prime));
        x.extend_from_slice(&limbs16_u128(self.fees));
        x.extend_from_slice(&limbs16_u128(self.cb_total));
        x.push(u32::try_from(self.payouts.len()).unwrap_or(u32::MAX));
        for i in 0..4 {
            x.extend_from_slice(&limbs16_u64(self.payouts.get(i).copied().unwrap_or(0)));
        }
        x
    }

    /// `rec_h = S12(DS_PREC, …)` (equals `kd_consensus::econ::header_record`).
    pub fn digest(&self) -> ProofDigest {
        use kd_consensus::state::ConsensusCrypto as _;
        kd_consensus::crypto::PoseidonCrypto.s12(kd_crypto::poseidon::DS_PREC, &self.to_u32s())
    }
}

/// One transaction of a block, as the transition relation sees it (04 §4.5.2 item 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxData {
    /// The statement `(1, root, nf[], cm_out[0..2], fee, txid)` (assembled by the node).
    pub statement: TxStatement,
    /// The resolved anchor height `a`.
    pub anchor_height: u64,
    /// Fee tier index (0..=3).
    pub fee_tier: u8,
    /// First-contact bits of the two outputs (a KEM ciphertext is present).
    pub first_contact: [bool; 2],
    /// The transaction proof (system id 1, canonical bytes).
    pub proof: Vec<u8>,
}

/// The contents of one block of the epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockData {
    /// Height.
    pub height: u64,
    /// Transactions in block order.
    pub txs: Vec<TxData>,
    /// Coinbase outputs `(pd, v)` in output order (payee outputs first, then miner outputs).
    pub coinbase: Vec<(kd_core::types::WideDigest, u64)>,
    /// The number of payee outputs of each claim, in claim order (`k_h` entries; the sizes of
    /// the payee groups of 04 §4.5.2 item 3, from the coinbase's claims section). The group of
    /// every output follows from it; the circuit does not need it to be canonical, but the
    /// boundary digests `D_j` inside a coinbase do.
    pub payee_counts: Vec<u32>,
    /// `|extra_nonce|` (≤ 64).
    pub extra_nonce_len: u8,
}

/// The proven state at `s(E) − 1` with the structures needed to continue it.
#[derive(Clone, Debug)]
pub struct StartState {
    /// Height `s(E) − 1` (0 for epoch 0).
    pub height: u64,
    /// `σ` at that height (must agree with the structures below).
    pub sigma: StateVector,
    /// The note tree (frontier).
    pub notes: Frontier,
    /// The nullifier tree.
    pub nullifiers: NullifierTree,
    /// The coinbase-maturity queue (slots and pending commitments).
    pub queue: CoinbaseQueue,
}

/// Everything the transition proof of epoch `epoch` is computed from.
#[derive(Clone, Debug)]
pub struct EpochData {
    /// The epoch `E`.
    pub epoch: u64,
    /// `EPOCH_LEN` of the chain's parameters.
    pub epoch_len: u64,
    /// `ANCHOR_WINDOW` of the chain's parameters.
    pub anchor_window: u64,
    /// The state at `s(E) − 1`.
    pub start: StartState,
    /// The header records of every height `max(0, first(E) − ANCHOR_WINDOW) ..= last(E)`
    /// (the non-empty slots of `P_E`).
    pub records: BTreeMap<u64, Record>,
    /// `σ_a` for the anchor heights before `s(E)` (`first(E) − ANCHOR_WINDOW ≤ a < s(E)`, as far
    /// as the transactions of the epoch anchor there).
    pub anchor_sigmas: BTreeMap<u64, StateVector>,
    /// The blocks `s(E) ..= last(E)` in order.
    pub blocks: Vec<BlockData>,
}

impl EpochData {
    /// `first(E)`.
    pub fn first(&self) -> u64 {
        self.epoch.saturating_mul(self.epoch_len)
    }

    /// `last(E)`.
    pub fn last(&self) -> u64 {
        (self.epoch + 1)
            .saturating_mul(self.epoch_len)
            .saturating_sub(1)
    }

    /// `s(E)` (1 for epoch 0).
    pub fn start_height(&self) -> u64 {
        self.first().max(1)
    }
}
