//! The witness of one leaf proof: the interface between the native model (which computes it
//! from [`super::EpochData`] by replaying the item stream) and the leaf circuits (which consume
//! it). Item semantics: spec 04 §4.5.2–4.5.3 and the exact definitions of D87.
//!
//! Conventions:
//!
//! * digests are field elements (canonical); numbers are integers (the circuit takes limbs);
//! * Merkle siblings are listed bottom-up (level 0 = the sibling of the leaf);
//! * an item that a slot does not perform is `None` (inactive: the identity on `ρ`); a slot's
//!   items run in the order of its fields;
//! * the payee digest inputs (`d`, `pd`) are not part of the witness: they are given when the
//!   leaf is proven (`d` follows from `n(E)`, `pd` from the prover).

use std::sync::Arc;

use kd_circuit::codec::TxProof;

use crate::leaf::Template;
use crate::statement::{Dig8, Digest, Wide};

/// `σ` (05 §5.3) in circuit form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigmaW {
    /// `note_root`.
    pub note_root: Wide,
    /// `note_count` (`≤ 2^32`).
    pub note_count: u64,
    /// `nf_root`.
    pub nf_root: Wide,
    /// `nf_count` (`≤ 2^40`).
    pub nf_count: u64,
    /// `cbq_root`.
    pub cbq_root: Digest,
}

/// The accumulator `acc` of an open running state (04 §4.5.3, D87).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct AccW {
    /// `fees_acc` (`< 2^128`).
    pub fees: u128,
    /// `weight_acc` (`< 2^64`).
    pub weight: u64,
    /// `cb_acc` (`< 2^128`).
    pub cb: u128,
    /// `out_index`: next coinbase output index.
    pub out_index: u32,
    /// `phase`: 1 maturing, 2 transactions, 3 coinbase.
    pub phase: u32,
    /// `q_new`: queue digest of the block's coinbase (`0^12` before the coinbase starts).
    pub q_new: Digest,
    /// `q_mat`: queue digest of the maturing commitments (`0^12` below `COINBASE_MATURITY`).
    pub q_mat: Digest,
    /// `matured_left`: maturing commitments still to come (phase 1) or coinbase outputs still
    /// to come (phase 3); 0 in phase 2.
    pub matured_left: u32,
    /// `grp`: current payee group (`k_h`: miner outputs).
    pub grp: u32,
    /// `grp_n`: outputs of the current group so far.
    pub grp_n: u32,
    /// `grp_acc`: their value sum (`< 2^64`).
    pub grp_acc: u64,
}

/// The running state `ρ = (h, σ, acc)`; `acc = None` means closed (`D(ρ) = R_h`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RhoW {
    /// Height.
    pub h: u64,
    /// `σ`.
    pub sigma: SigmaW,
    /// `acc` (`None`: closed).
    pub acc: Option<AccW>,
}

/// An opening of a header record in `P_E` (04 §4.5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordW {
    /// The 72 elements of `rec_h`.
    pub rec: Vec<crate::config::F>,
    /// Its slot `j < REC_SLOTS` (not bound to the height: the record contains `h`).
    pub slot: u32,
    /// The 10 siblings of the slot (`S12(DS_PRECNODE, ·)` nodes).
    pub siblings: Vec<Digest>,
}

/// The append of one commitment to the note tree at slot `note_count`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteAppendW {
    /// The 32 siblings of slot `note_count` before the append.
    pub siblings: Vec<Wide>,
}

/// The insertion of one nullifier `v` into the nullifier tree (05 §5.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NfInsertW {
    /// Index of the low leaf.
    pub low_index: u64,
    /// The low leaf's value `lv`.
    pub low_value: Dig8,
    /// The low leaf's next `lu` (`0^8`: none).
    pub low_next: Dig8,
    /// The 40 siblings of the low leaf before the update.
    pub low_siblings: Vec<Wide>,
    /// The 40 siblings of slot `nf_count` after the low leaf was replaced by `(lv, v)`.
    pub new_siblings: Vec<Wide>,
}

/// A path in the coinbase-queue tree; the slot is fixed by the height.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CbqPathW {
    /// The 6 siblings (`S12(DS_CBQNODE, ·)` nodes).
    pub siblings: Vec<Digest>,
}

/// `Matured(cm)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaturedW {
    /// The maturing commitment.
    pub cm: Wide,
    /// Its append.
    pub append: NoteAppendW,
}

/// `CoinbaseOut(k, g, pd, v)` with `k = out_index`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoinbaseOutW {
    /// `n_out` of the block, used iff this item starts the coinbase (phase 1 or 2 before it).
    pub n_out: u32,
    /// `g = grp + 1` (closes group `grp` first).
    pub advance: bool,
    /// The output's payment destination.
    pub pd: Dig8,
    /// The output's value.
    pub v: u64,
}

/// `Close(h)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloseW {
    /// `|extra_nonce|` (`≤ 64`).
    pub extra_nonce_len: u32,
    /// Path of slot `(h − COINBASE_MATURITY) mod CBQ_SLOTS` (unused below maturity).
    pub mature_read: CbqPathW,
    /// The content of slot `h mod CBQ_SLOTS` before the write.
    pub write_old: Digest,
    /// Path of slot `h mod CBQ_SLOTS`.
    pub write: CbqPathW,
}

/// `Open(h + 1)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenW {
    /// `m`: number of commitments maturing in the opened block.
    pub m: u32,
}

/// A boundary slot: `CoinbaseOut, CoinbaseOut, Close(h), Open(h + 1), Matured, Matured`, each
/// optional, in this order.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct BoundaryW {
    /// `rec_h` of the block `h` at the slot's start, opened iff an output or `Close` is active.
    pub rec: Option<RecordW>,
    /// Inline coinbase outputs.
    pub outs: [Option<CoinbaseOutW>; 2],
    /// `Close(h)`.
    pub close: Option<CloseW>,
    /// `Open(h + 1)`.
    pub open: Option<OpenW>,
    /// Inline maturing commitments of block `h + 1`.
    pub matured: [Option<MaturedW>; 2],
}

/// One transaction (04 §4.5.2 item 2).
#[derive(Clone)]
pub struct TxW {
    /// The decoded transaction proof (shared: decoded once natively).
    pub proof: Arc<TxProof>,
    /// Its public values (`kd_circuit::witness::public_values` of the statement).
    pub public_values: Vec<crate::config::F>,
    /// `rec_a` opened in `P_E`.
    pub anchor: RecordW,
    /// `σ_a` (`S12(DS_STATE, limbs16_u64(a) ‖ σ_a)` is the `R` of `rec_a`).
    pub sigma_a: SigmaW,
    /// Fee tier index (0..=3).
    pub fee_tier: u8,
    /// First-contact bits of the two outputs.
    pub first_contact: [bool; 2],
    /// One insertion per nullifier, in order.
    pub nfs: Vec<NfInsertW>,
    /// The appends of `cm_out[0]`, `cm_out[1]`.
    pub cms: [NoteAppendW; 2],
}

impl core::fmt::Debug for TxW {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TxW")
            .field("n_in", &self.nfs.len())
            .finish_non_exhaustive()
    }
}

/// A coinbase slot of `CL`: one `Matured` or one `CoinbaseOut` item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoinbaseItemW {
    /// `Matured(cm)`.
    Matured(MaturedW),
    /// `CoinbaseOut`.
    Out(CoinbaseOutW),
}

/// One slot of a leaf (kinds by template: `B` boundary, `T2`/`T8` transaction, `C` coinbase).
#[derive(Clone, Debug)]
pub enum SlotW {
    /// A boundary slot.
    Boundary(Box<BoundaryW>),
    /// A transaction slot (`None`: inactive; the circuit then verifies the sample proof).
    Tx(Option<Box<TxW>>),
    /// A coinbase slot of `CL` (`None`: inactive).
    Coinbase(Option<CoinbaseItemW>),
}

/// The witness of one leaf.
#[derive(Clone, Debug)]
pub struct LeafWitness {
    /// The leaf relation.
    pub template: Template,
    /// The epoch `E` (exported).
    pub epoch: u64,
    /// `P_E` (exported; every record opening is against it).
    pub p: Digest,
    /// `ρ` at the start of the leaf (`D_in = D(start)`).
    pub start: RhoW,
    /// The slots, one per slot of the template.
    pub slots: Vec<SlotW>,
    /// `CL` only: `rec_h` of the leaf's block, opened iff a `CoinbaseOut` slot is active.
    pub coinbase_rec: Option<RecordW>,
}
