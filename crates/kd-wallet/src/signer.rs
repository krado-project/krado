//! The reference software signer of an authorized account (owner type 1; spec 02 §2.8,
//! 07 §7.13–7.14, D156, D157).
//!
//! The signer holds the account's signing key (derived from the seed's master secret) and two
//! persistent high-water marks: the next unused leaf and the next self-channel counter it may
//! sign for (D173). It signs a transaction id only after it has checked the signing request:
//! it recomputes `txid` from the serialized transaction, checks every output's commitment
//! against the opening the prover sent (`rho_j` from the transaction's first nullifier), every
//! payment's destination against the address shown, recomputes every payment output from the
//! recipient's address and the payment's channel (`kem_ct`, `tag`, `rcm`, `enc_v`, `cm`; D183)
//! and every change output from `self_a` and its counter (`pd_int`, `tag`, `rcm`, `enc_v`,
//! `cm`), so that the change can be found and spent from the seed alone. A full address is
//! paid by first contact only, never over a contact channel (D183 as amended 2026-11-16), and
//! no deposit or change counter is `≥ 2^20` (D190), so a deep scan finds every output it
//! signed. It never signs twice for one self counter. Both marks
//! are persisted (written, `fsync`ed with their directory) **before** a signature is returned
//! (a lost signature burns its leaf and its counters).
//!
//! What the signer shows the user ([`Summary`]: payments, change, fee tier and implied fee) is
//! computed by [`summarize`]; a wallet's send confirmation shows the same breakdown
//! ([`Breakdown`]) before the transaction exists, from [`Breakdown::of`] over the outputs the
//! wallet will build (`kd_wallet::build`), so the two cannot disagree.

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use kd_consensus::params::Params;
use kd_consensus::weight::{implied_fee, nominal_weight};
use kd_core::channel::{ChannelKey, channel_output, first_contact_derand};
use kd_core::crypto::{digest_bytes, digest_fe, wide_bytes};
use kd_core::keys::{
    DepositAddress, authorized_owner_key, authorized_secrets, payment_destination,
};
use kd_core::note::{note_commitment, output_rho};
use kd_core::types::{Digest, Shape, Tx};
use kd_crypto::address::FullAddress;
use kd_crypto::authsig::{self, D8, H_MAX, Signature, SigningKey};
use kd_crypto::kdf::{self, u32_input};
use kd_crypto::poseidon::{self, DS_NK, Fe, P};

use crate::MAX_CHANNEL_COUNTER;

/// Default tree height of the software signer (2^16 signatures; D156).
pub const DEFAULT_HEIGHT: usize = 16;
/// Fewer leaves left than this: wallets warn and offer a sweep (07 §7.13).
pub const LOW_LEAVES: u64 = 64;
/// The restore floor is rounded up to a multiple of this (07 §7.13).
pub const FLOOR_ROUNDING: u32 = 64;
/// Half the self-channel window (`W_self / 2` = [`crate::SELF_COUNTER_GAP`], 07 §7.3): the
/// restore floor's margin and the signer's step limit (D190 as amended 2026-11-16).
pub const SELF_GAP: u32 = crate::SELF_COUNTER_GAP;

/// Signer errors.
#[derive(Debug, thiserror::Error)]
pub enum SignerError {
    /// Key derivation failed.
    #[error("key derivation: {0}")]
    Derive(String),
    /// The signing key is exhausted or a leaf would be reused.
    #[error("signing key: {0}")]
    Key(#[from] authsig::AuthSigError),
    /// The request does not decode or is inconsistent.
    #[error("malformed signing request: {0}")]
    Request(String),
    /// An output does not match its opening or its destination.
    #[error("output {0} does not match the request")]
    Output(usize),
    /// The state file could not be read or written.
    #[error("signer state: {0}")]
    State(String),
    /// The user (or the device) declined the request.
    #[error("signing declined")]
    Declined,
    /// An external signer could not be reached or answered garbage after the request was
    /// sent: whether it signed is unknown.
    #[error("signer transport: {0}")]
    Transport(String),
}

impl SignerError {
    /// True if the error proves that no signature left the signer, so the transaction's
    /// counters may be released. False for [`SignerError::Transport`]: a signature may have
    /// been made and seen on the way (07 §7.13, restore floor).
    pub fn released_nothing(&self) -> bool {
        !matches!(self, SignerError::Transport(_))
    }
}

/// What a signer reports about its key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignerStatus {
    /// Tree height `h` (`2^h` signatures in all).
    pub height: usize,
    /// The high-water mark: the next unused leaf.
    pub next_leaf: u32,
    /// Leaves left.
    pub remaining: u64,
}

impl SignerStatus {
    /// The status of a key of height `height` whose mark is `next_leaf`.
    pub fn new(height: usize, next_leaf: u32) -> Self {
        let total = 1u64.checked_shl(u32::try_from(height).unwrap_or(u32::MAX));
        Self {
            height,
            next_leaf,
            remaining: total.map_or(0, |t| t.saturating_sub(u64::from(next_leaf))),
        }
    }

    /// True when fewer than [`LOW_LEAVES`] leaves are left: wallets warn and offer a sweep
    /// (07 §7.13).
    pub fn low(&self) -> bool {
        self.remaining < LOW_LEAVES
    }
}

/// The signer of an authorized account as the prover sees it (07 §7.14): the in-process
/// [`SoftwareSigner`] or, later, an external device behind the same interface.
pub trait Signer: Send {
    /// The auth root `A` of the signing key.
    fn auth_root(&self) -> D8;
    /// Height and high-water mark of the key.
    fn status(&self) -> SignerStatus;
    /// After a restore from seed, from the highest confirmed self-channel counter of the scan
    /// (`None`: none confirmed): raise the leaf mark to the restore floor and the counter mark
    /// to `highest + 1` (07 §7.13, D190 as amended 2026-11-16), and persist both.
    fn restore(&mut self, highest_confirmed_self_counter: Option<u32>) -> Result<(), SignerError>;
    /// Check `req`, show it to the user if the signer has a display, and sign its `txid`
    /// with the next leaf (the marks are persisted before the signature is returned).
    fn sign(&mut self, req: &SigningRequest) -> Result<(Summary, Signature), SignerError>;
    /// The lowest self-channel counter the signer still signs for (its counter mark, D173),
    /// if it reports it: the prover takes its next self counter at or above it. Missing
    /// reporting cannot satisfy a positive mark already known to the recovering wallet.
    fn next_self_counter(&self) -> Option<u32> {
        None
    }
}

/// What an output pays, as the prover claims it (07 §7.14).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pays {
    /// A recipient address with this payment destination.
    Recipient(Digest),
    /// The account's own change (its `pd_int`) on self-channel counter `n` (D173).
    Change {
        /// The self-channel counter of the output.
        n: u32,
    },
}

/// The channel of a payment output as the prover claims it (07 §7.14, D183): what the signer
/// needs to recompute the output's `kem_ct`, `tag`, `rcm` and `enc_v`. `Debug` is redacted.
#[derive(Clone, PartialEq, Eq)]
pub enum PaymentChannel {
    /// A first contact to a full address with the randomness `r` of 03 §3.3 (counter 0).
    FirstContact {
        /// The recipient's address.
        address: Box<FullAddress>,
        /// The fresh randomness `r` of the first contact.
        r: Zeroizing<[u8; 32]>,
    },
    /// An established contact channel to a full address: the `eseed` of the first contact
    /// that opened it (its `K` follows from it and the address) and the counter. The
    /// software signer of an authorized account refuses it (D183 as amended 2026-11-16: such
    /// an account pays a full address by first contact only); it stays in the request format
    /// so that a request carrying one is refused rather than misread.
    Contact {
        /// The recipient's address.
        address: Box<FullAddress>,
        /// `eseed` of the channel's first contact.
        eseed: Zeroizing<[u8; 64]>,
        /// The channel counter of this output.
        n: u32,
    },
    /// A deposit address (its channel key `dep`) and the counter.
    Deposit {
        /// The recipient's deposit address.
        address: DepositAddress,
        /// The channel counter of this output.
        n: u32,
    },
}

impl core::fmt::Debug for PaymentChannel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PaymentChannel::FirstContact { .. } => f.write_str("FirstContact(<redacted>)"),
            PaymentChannel::Contact { n, .. } => write!(f, "Contact(n = {n}, <redacted>)"),
            PaymentChannel::Deposit { n, .. } => write!(f, "Deposit(n = {n}, <redacted>)"),
        }
    }
}

impl PaymentChannel {
    /// The payment destination of the channel's address.
    pub fn pd(&self) -> Digest {
        match self {
            PaymentChannel::FirstContact { address, .. }
            | PaymentChannel::Contact { address, .. } => address.pd,
            PaymentChannel::Deposit { address, .. } => digest_bytes(&address.pd),
        }
    }
}

/// The opening of one output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputOpening {
    /// Payment destination.
    pub pd: Digest,
    /// Value.
    pub value: u64,
    /// `rcm`.
    pub rcm: Digest,
    /// What it pays.
    pub pays: Pays,
    /// The channel of a payment to a recipient (required for [`Pays::Recipient`], absent for
    /// change; D183).
    pub channel: Option<PaymentChannel>,
}

/// A signing request (07 §7.14).
#[derive(Clone, Debug)]
pub struct SigningRequest {
    /// The account the transaction spends from.
    pub account: u32,
    /// The serialized transaction (03 §3.5).
    pub tx: Vec<u8>,
    /// The anchor's `F_min` as the prover reports it (shown, not checked).
    pub f_min: u64,
    /// The openings of both outputs.
    pub outputs: [OutputOpening; 2],
}

/// What the signer shows the user before it signs (07 §7.14).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    /// `txid`.
    pub txid: [u8; 32],
    /// `(output index, pd, value)` of every payment to a recipient.
    pub payments: Vec<(usize, Digest, u64)>,
    /// Total change to the account.
    pub change: u64,
    /// Fee tier.
    pub tier: u8,
    /// Implied fee `FEE_TIERS[tier] · F_min · nominal_weight(kind)` with the `F_min` of the
    /// request.
    pub fee: u64,
}

impl Summary {
    /// The summary without `txid` and output order: what a send confirmation shows before the
    /// transaction is built.
    pub fn breakdown(&self) -> Breakdown {
        Breakdown {
            payments: self.payments.iter().map(|&(_, pd, v)| (pd, v)).collect(),
            change: self.change,
            tier: self.tier,
            fee: self.fee,
        }
    }
}

/// One transaction as a send confirmation shows it: the signer's [`Summary`] without the
/// transaction id and the output order, which exist only once it is built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Breakdown {
    /// `(pd, value)` of every payment to a recipient.
    pub payments: Vec<(Digest, u64)>,
    /// Total change to the account (for a consolidation: the merged value).
    pub change: u64,
    /// Fee tier.
    pub tier: u8,
    /// Implied fee.
    pub fee: u64,
}

impl Breakdown {
    /// The breakdown of a transaction whose outputs pay `outputs` (`(what it pays, value)`,
    /// in any order), at fee tier `tier` with implied fee `fee`: the same tally as the
    /// signer's [`summarize`]. `None` if the change overflows.
    pub fn of(outputs: &[(Pays, u64)], tier: u8, fee: u64) -> Option<Self> {
        let (payments, change) = tally(outputs.iter().map(|(p, v)| (p, *v)))?;
        Some(
            Summary {
                txid: [0; 32],
                payments,
                change,
                tier,
                fee,
            }
            .breakdown(),
        )
    }

    /// Total paid to recipients.
    pub fn amount(&self) -> u128 {
        self.payments.iter().map(|&(_, v)| u128::from(v)).sum()
    }
}

/// Payments `(output index, pd, value)` and total change.
type Tally = (Vec<(usize, Digest, u64)>, u64);

/// The payments `(output index, pd, value)` and the total change of outputs given in output
/// order with what each pays. `None` if the change overflows.
fn tally<'a>(outputs: impl IntoIterator<Item = (&'a Pays, u64)>) -> Option<Tally> {
    let mut payments = Vec::new();
    let mut change = 0u64;
    for (j, (pays, value)) in outputs.into_iter().enumerate() {
        match pays {
            Pays::Recipient(pd) => payments.push((j, *pd, value)),
            Pays::Change { .. } => change = change.checked_add(value)?,
        }
    }
    Some((payments, change))
}

/// The implied fee of a transaction of `tx_bytes` serialized bytes and shape `shape` at fee
/// tier `tier` (05 §5.8): `FEE_TIERS[tier] · f_min · nominal_weight`. `None` on an invalid tier
/// or if it exceeds `u64`.
pub fn implied_tx_fee(
    params: &Params,
    tier: u8,
    f_min: u128,
    tx_bytes: u64,
    shape: Shape,
) -> Option<u64> {
    let wmax = *params
        .witness_max
        .get(usize::from(shape == Shape::EightToTwo))?;
    let nominal = nominal_weight(params, tx_bytes, wmax);
    u64::try_from(implied_fee(params, usize::from(tier), f_min, nominal)?).ok()
}

/// What a signer shows for a signing request (07 §7.14): `txid` recomputed from the
/// serialized transaction, the payments and the change from what each output pays, the fee
/// tier and the implied fee with the request's `F_min`. It checks nothing else:
/// [`SoftwareSigner::check`] verifies the outputs first. The wallet computes the summary of
/// every transaction it builds with this function.
pub fn summarize(req: &SigningRequest, params: &Params) -> Result<Summary, SignerError> {
    let tx = Tx::decode(&req.tx).map_err(|e| SignerError::Request(e.to_string()))?;
    let (payments, change) = tally(req.outputs.iter().map(|o| (&o.pays, o.value)))
        .ok_or_else(|| SignerError::Request("change overflows".into()))?;
    let fee = implied_tx_fee(
        params,
        tx.fee_tier,
        u128::from(req.f_min),
        req.tx.len() as u64,
        tx.shape,
    )
    .ok_or_else(|| SignerError::Request("invalid fee tier or fee overflow".into()))?;
    Ok(Summary {
        txid: kd_core::ids::txid(&tx),
        payments,
        change,
        tier: tx.fee_tier,
        fee,
    })
}

/// A software signer of one authorized account.
pub struct SoftwareSigner {
    account: u32,
    key: SigningKey,
    nk: D8,
    pd_int: D8,
    /// `out_a`, the outgoing root (first contacts are recomputed with it, 03 §3.3).
    out: Zeroizing<[u8; 32]>,
    /// `self_a`, the self-channel secret (change outputs are checked against it).
    self_k: ChannelKey,
    /// The lowest self-channel counter it still signs for (D173).
    next_self: u32,
    state: Option<SignerState>,
    /// A floor reached in memory that still needs a successful durable publication.
    marks_pending: bool,
    params: Params,
}

/// The state is replaced atomically, so lock a different, stable inode for the entire
/// signer lifetime. Use our existing redb backend's exclusive file lock (D250); this
/// auxiliary database contains no marks or keys and is not removed on close.
struct SignerState {
    path: PathBuf,
    _owner: redb::Database,
}

impl SignerState {
    fn open(path: &Path) -> Result<Self, SignerError> {
        let io = |e: std::io::Error| SignerError::State(e.to_string());
        let name = path
            .file_name()
            .ok_or_else(|| SignerError::State("state path must name a file".into()))?;
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let dir = std::fs::canonicalize(dir).map_err(io)?;
        let path = dir.join(name);
        let mut lock_name = name.to_os_string();
        lock_name.push(".lock");
        let lock = dir.join(lock_name);
        let owner = crate::db::try_file_owner(&lock).map_err(|e| {
            if e.kind() == std::io::ErrorKind::WouldBlock {
                SignerError::State("another signer is using this state file".into())
            } else {
                SignerError::State(format!("cannot open state lock: {e}"))
            }
        })?;
        Ok(Self {
            path,
            _owner: owner,
        })
    }
}

impl core::fmt::Debug for SoftwareSigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SoftwareSigner")
            .field("account", &self.account)
            .field("next_leaf", &self.key.next_leaf())
            .field("next_self", &self.next_self)
            .finish_non_exhaustive()
    }
}

fn derive(e: impl core::fmt::Display) -> SignerError {
    SignerError::Derive(e.to_string())
}

impl SoftwareSigner {
    /// The signer of account `account` with a key of height `h` (key generation: `2^h` leaves,
    /// about 0.8 ms each on one core). `state` is the file that keeps the high-water mark; an
    /// existing state raises the marks (it never lowers them). `params`: the network's
    /// consensus parameters (the implied fee it shows, 07 §7.14).
    pub fn new(
        master: &[u8; kd_core::keys::MASTER_BYTES],
        account: u32,
        h: usize,
        state: Option<&Path>,
        params: &Params,
    ) -> Result<Self, SignerError> {
        let state = state.map(SignerState::open).transpose()?;
        let (nsk, ss) = authorized_secrets(master, account).map_err(derive)?;
        let nk = poseidon::sponge_digest(DS_NK, &nsk[..]).map_err(derive)?;
        let key = generate_key(&ss, h)?;
        let ok = authorized_owner_key(&key.auth_root(), &nk).map_err(derive)?;
        let out = Zeroizing::new(
            kdf::kdf_array::<32>("out", &[master, &u32_input(account)]).map_err(derive)?,
        );
        let d: Vec<Fe> = poseidon::elements_from_u32s(
            &kdf::kdf_field("internal-div", &[&out[..]], 4, P).map_err(derive)?,
        )
        .map_err(derive)?;
        let d: [Fe; 4] = d.try_into().map_err(|_| derive("diversifier"))?;
        let pd_int = payment_destination(&ok, &d).map_err(derive)?;
        let self_k = ChannelKey::from_bytes(kdf::kdf_array("self", &[&out[..]]).map_err(derive)?);
        let mut s = Self {
            account,
            key,
            nk,
            pd_int,
            out,
            self_k,
            next_self: 0,
            state,
            marks_pending: false,
            params: params.clone(),
        };
        if let Some(state) = &s.state
            && let Some((next, next_self)) = read_marks(&state.path)?
        {
            s.key.raise_floor(next);
            s.next_self = next_self;
        }
        Ok(s)
    }

    /// The account's auth root `A` (what the prover's FVK holds instead of `ak`).
    pub fn auth_root(&self) -> D8 {
        self.key.auth_root()
    }

    /// The account index.
    pub fn account(&self) -> u32 {
        self.account
    }

    /// Tree height `h`.
    pub fn height(&self) -> usize {
        self.key.height()
    }

    /// The high-water mark: the next unused leaf.
    pub fn next_leaf(&self) -> u32 {
        self.key.next_leaf()
    }

    /// Raises the high-water mark to `floor` (never lowers it) and persists it.
    pub fn raise_floor(&mut self, floor: u32) -> Result<(), SignerError> {
        if floor > self.key.next_leaf() {
            self.key.raise_floor(floor);
            self.marks_pending = true;
        }
        if self.marks_pending {
            self.persist()?;
        }
        Ok(())
    }

    /// The lowest self-channel counter it still signs for (D173).
    pub fn next_self(&self) -> u32 {
        self.next_self
    }

    /// Raises the self-counter mark to `floor` (never lowers it) and persists it.
    pub fn raise_self_floor(&mut self, floor: u32) -> Result<(), SignerError> {
        if floor > self.next_self {
            self.next_self = floor;
            self.marks_pending = true;
        }
        if self.marks_pending {
            self.persist()?;
        }
        Ok(())
    }

    /// The account's nullifier key.
    pub fn nk(&self) -> D8 {
        self.nk
    }

    /// The account's change destination `pd_int`.
    pub fn pd_int(&self) -> D8 {
        self.pd_int
    }

    /// Leaves left.
    pub fn remaining(&self) -> u64 {
        self.key.remaining()
    }

    /// True when fewer than [`LOW_LEAVES`] leaves are left.
    pub fn low(&self) -> bool {
        self.remaining() < LOW_LEAVES
    }

    /// The restore floor from the highest confirmed self-channel counter (07 §7.13):
    /// `highest + W_self/2 + 1`, rounded up to a multiple of 64.
    pub fn restore_floor(highest_confirmed_self_counter: u32) -> u32 {
        let f = highest_confirmed_self_counter.saturating_add(SELF_GAP + 1);
        f.div_ceil(FLOOR_ROUNDING).saturating_mul(FLOOR_ROUNDING)
    }

    /// After a restore from seed (07 §7.13): raises the leaf mark to the restore floor of the
    /// highest confirmed self counter (`None`: none confirmed, the floor of 0) and the counter
    /// mark to that counter + 1 (D190 as amended 2026-11-16: the step limit then admits the
    /// prover's next change counter, which it takes at or above the mark), never lowering
    /// either; persists both.
    pub fn restore(
        &mut self,
        highest_confirmed_self_counter: Option<u32>,
    ) -> Result<(), SignerError> {
        self.key.raise_floor(Self::restore_floor(
            highest_confirmed_self_counter.unwrap_or(0),
        ));
        if let Some(h) = highest_confirmed_self_counter {
            self.next_self = self.next_self.max(h.saturating_add(1));
        }
        self.persist()
    }

    /// Writes both marks (`next_leaf ‖ next_self`, 4-byte little-endian each) to a temporary
    /// file, `fsync`s it, renames it over the state file and `fsync`s the directory (D173).
    fn persist(&mut self) -> Result<(), SignerError> {
        if let Some(state) = &self.state {
            self.marks_pending = true;
            let mut b = [0u8; 8];
            b[..4].copy_from_slice(&self.key.next_leaf().to_le_bytes());
            b[4..].copy_from_slice(&self.next_self.to_le_bytes());
            write_marks(&state.path, &b).map_err(|error| SignerError::State(error.to_string()))?;
        }
        self.marks_pending = false;
        Ok(())
    }

    /// Checks a signing request (07 §7.14, D173, D183, D190) and returns what to show the user
    /// ([`summarize`]): every output's commitment against its opening, every payment's `pd`
    /// against the address shown and the payment output recomputed from that address and its
    /// channel ([`PaymentChannel`]: `kem_ct` of a first contact, `tag`, `rcm`, `enc_v`, `cm`;
    /// a contact channel is refused), every change output recomputed from `self_a` and its
    /// counter (`pd_int`, `tag`, `rcm`, `enc_v`, `cm`, no ciphertext); deposit and change
    /// counters below 2^20; at least one change output, its counters distinct and at or above
    /// the counter mark.
    pub fn check(&self, req: &SigningRequest) -> Result<Summary, SignerError> {
        if req.account != self.account {
            return Err(SignerError::Request(format!(
                "account {} (this signer holds account {})",
                req.account, self.account
            )));
        }
        let tx = Tx::decode(&req.tx).map_err(|e| SignerError::Request(e.to_string()))?;
        let nf0 = tx
            .nullifiers
            .first()
            .ok_or_else(|| SignerError::Request("no nullifier".into()))?;
        let nf0 = digest_fe(nf0).map_err(|e| SignerError::Request(e.to_string()))?;
        for (j, (o, op)) in tx.outputs.iter().zip(&req.outputs).enumerate() {
            let bad = |_| SignerError::Output(j);
            let pd = digest_fe(&op.pd).map_err(bad)?;
            let rcm = digest_fe(&op.rcm).map_err(bad)?;
            let j32 = u32::try_from(j).map_err(|_| SignerError::Output(j))?;
            let rho = output_rho(&nf0, j32).map_err(bad)?;
            let cm = note_commitment(&pd, op.value, &rho, &rcm).map_err(bad)?;
            if wide_bytes(&cm) != o.cm {
                return Err(SignerError::Output(j));
            }
            match &op.pays {
                Pays::Recipient(p) if *p == op.pd => {
                    // The payment as the payee's wallet derives it (03 §3.2–3.3, D183).
                    let ch = op.channel.as_ref().ok_or(SignerError::Output(j))?;
                    if ch.pd() != op.pd {
                        return Err(SignerError::Output(j));
                    }
                    let (k, n, ct) = match ch {
                        PaymentChannel::FirstContact { address, r } => {
                            let fc = first_contact_derand(&self.out, &nf0, j32, address, r)
                                .map_err(bad)?;
                            (fc.key.clone(), 0, Some(*fc.ct.as_bytes()))
                        }
                        // An authorized account pays a full address by first contact only
                        // (D183 as amended 2026-11-16): over a contact channel the signer
                        // cannot know that the payee holds the channel.
                        PaymentChannel::Contact { .. } => {
                            return Err(SignerError::Request(format!(
                                "output {j}: a payment over a contact channel (an authorized \
                                 account pays a full address by first contact only, D183)"
                            )));
                        }
                        PaymentChannel::Deposit { address, n } => {
                            check_counter(j, "deposit", *n)?;
                            (address.key(), *n, None)
                        }
                    };
                    let c = channel_output(&k, n, &pd, op.value, &rho).map_err(bad)?;
                    let ct_ok = match (&o.kem_ct, &ct) {
                        (None, None) => true,
                        (Some(a), Some(b)) => a.as_slice() == b.as_slice(),
                        _ => false,
                    };
                    let ok = ct_ok
                        && c.note.rcm == rcm
                        && c.tag == o.tag
                        && c.enc_v == o.enc_v
                        && c.note.commitment().map_err(bad)? == cm;
                    if !ok {
                        return Err(SignerError::Output(j));
                    }
                }
                Pays::Change { n } => {
                    if op.channel.is_some() {
                        return Err(SignerError::Output(j));
                    }
                    check_counter(j, "self", *n)?;
                    // The change as the account's own wallet derives it (03 §3.2).
                    let c = channel_output(&self.self_k, *n, &self.pd_int, op.value, &rho)
                        .map_err(bad)?;
                    let ok = pd == self.pd_int
                        && c.note.rcm == rcm
                        && c.tag == o.tag
                        && c.enc_v == o.enc_v
                        && o.kem_ct.is_none()
                        && c.note.commitment().map_err(bad)? == cm;
                    if !ok {
                        return Err(SignerError::Output(j));
                    }
                }
                Pays::Recipient(_) => return Err(SignerError::Output(j)),
            }
        }
        let counters = change_counters(req);
        if counters.is_empty() {
            return Err(SignerError::Request("no change output".into()));
        }
        // Each new (D173), at or above the counter mark and at most `W_self / 2` above it (the
        // step limit, D190 as amended 2026-11-16: one signature cannot exhaust the counters).
        let top = self.next_self.saturating_add(SELF_GAP);
        if counters.iter().any(|&n| n < self.next_self || n > top)
            || (1..counters.len()).any(|i| counters[..i].contains(&counters[i]))
        {
            return Err(SignerError::Request(format!(
                "self counters {counters:?}: each must be new and in {}..={top} (D173, D190)",
                self.next_self
            )));
        }
        summarize(req, &self.params)
    }

    /// Checks `req` and signs its `txid` with the next leaf. The high-water mark is advanced and
    /// persisted before the signature is returned. A caller that shows the summary to a user
    /// calls [`Self::check`] first and this only after the user confirmed.
    pub fn sign(&mut self, req: &SigningRequest) -> Result<(Summary, Signature), SignerError> {
        let summary = self.check(req)?;
        let sig = self.key.sign(&summary.txid)?;
        // Never again for these self counters (D173); `check` found at least one.
        if let Some(max) = change_counters(req).into_iter().max() {
            self.next_self = max.saturating_add(1);
        }
        self.persist()?;
        Ok((summary, sig))
    }
}

impl Signer for SoftwareSigner {
    fn auth_root(&self) -> D8 {
        SoftwareSigner::auth_root(self)
    }

    fn status(&self) -> SignerStatus {
        SignerStatus::new(self.key.height(), self.key.next_leaf())
    }

    fn restore(&mut self, highest_confirmed_self_counter: Option<u32>) -> Result<(), SignerError> {
        SoftwareSigner::restore(self, highest_confirmed_self_counter)
    }

    fn sign(&mut self, req: &SigningRequest) -> Result<(Summary, Signature), SignerError> {
        SoftwareSigner::sign(self, req)
    }

    fn next_self_counter(&self) -> Option<u32> {
        Some(self.next_self)
    }
}

/// The counter bound of 07 §7.3 (D190): the signer refuses an output on channel counter
/// `n ≥ MAX_CHANNEL_COUNTER` (2^20), which a deep scan of the payee (or of the account's own
/// self channel) would not reach.
fn check_counter(j: usize, kind: &str, n: u32) -> Result<(), SignerError> {
    if n >= MAX_CHANNEL_COUNTER {
        return Err(SignerError::Request(format!(
            "output {j}: {kind} channel counter {n} is not below 2^20 (07 §7.3, D190)"
        )));
    }
    Ok(())
}

/// The self-channel counters of a request's change outputs, in output order.
fn change_counters(req: &SigningRequest) -> Vec<u32> {
    req.outputs
        .iter()
        .filter_map(|o| match o.pays {
            Pays::Change { n } => Some(n),
            Pays::Recipient(_) => None,
        })
        .collect()
}

/// Publish both marks using a fresh sibling in the signer-controlled directory (D233).
fn write_marks(path: &Path, data: &[u8; 8]) -> std::io::Result<()> {
    use std::io::Write as _;

    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce)
        .map_err(|_| std::io::Error::other("no randomness for a signer staging file"))?;
    let tmp = dir.join(format!(".krado-signer-{}.tmp", hex::encode(nonce)));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    let rename = (|| -> std::io::Result<()> {
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)
    })();
    if let Err(error) = rename {
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }
    // A failed directory sync must not release a signature, even after the rename.
    std::fs::File::open(dir)?.sync_all()
}

/// The leaf high-water mark kept in a software signer's state file (`None` if there is no
/// file).
pub fn read_state(path: &Path) -> Result<Option<u32>, SignerError> {
    Ok(read_marks(path)?.map(|(leaf, _)| leaf))
}

/// Both marks of a software signer's state file: `(next_leaf, next_self)` (`None` if there is
/// no file). A 4-byte file (before D173) has only the leaf mark: `next_self` 0.
pub fn read_marks(path: &Path) -> Result<Option<(u32, u32)>, SignerError> {
    use std::io::Read as _;

    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return Err(SignerError::State("state is not a regular file".into())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(SignerError::State(error.to_string())),
    }
    // Only 4 and 8 bytes are valid; the ninth byte detects an oversized record.
    let mut b = Vec::with_capacity(9);
    std::fs::File::open(path)
        .and_then(|file| file.take(9).read_to_end(&mut b))
        .map_err(|error| SignerError::State(error.to_string()))?;
    let word = |i: usize| {
        b.get(i..i + 4)
            .and_then(|x| x.try_into().ok())
            .map(u32::from_le_bytes)
    };
    let leaf = word(0).ok_or_else(|| SignerError::State("short state file".into()))?;
    let next_self = match b.len() {
        4 => 0,
        8 => word(4).unwrap_or(0),
        _ => return Err(SignerError::State("state file of unknown length".into())),
    };
    Ok(Some((leaf, next_self)))
}

/// Key generation of height `h` (1 to [`H_MAX`]) with the leaves computed on all cores.
fn generate_key(ss: &D8, h: usize) -> Result<SigningKey, SignerError> {
    if !(1..=H_MAX).contains(&h) {
        return Err(SignerError::Key(authsig::AuthSigError::Height(h)));
    }
    let n: u32 = 1 << h;
    let threads = std::thread::available_parallelism()
        .map_or(1, std::num::NonZero::get)
        .clamp(1, 64);
    let threads = u32::try_from(threads).unwrap_or(1);
    let chunk = n.div_ceil(threads);
    let mut leaves = vec![[Fe::ZERO; 8]; n as usize];
    std::thread::scope(|s| {
        let mut start = 0u32;
        for part in leaves.chunks_mut(chunk as usize) {
            s.spawn(move || {
                for (q, l) in (start..).zip(part.iter_mut()) {
                    *l = authsig::leaf_of(ss, q);
                }
            });
            start = start.saturating_add(chunk);
        }
    });
    Ok(SigningKey::from_leaves(*ss, h, leaves)?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use kd_core::types::{Output, Shape};

    fn master(t: u8) -> [u8; 64] {
        [t; 64]
    }

    #[cfg(unix)]
    #[test]
    fn signer_writes_private_marks_without_touching_an_existing_sibling() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("fixture directory");
        let path = dir.path().join("fixture.marks");
        let sibling = path.with_extension("tmp");
        std::fs::write(&sibling, b"unrelated fixture").expect("existing sibling");
        let mut signer =
            SoftwareSigner::new(&master(31), 0, 4, Some(&path), &Params::devnet()).expect("signer");
        signer.raise_floor(6).expect("persist leaf floor");
        signer.raise_self_floor(7).expect("persist counter floor");
        assert_eq!(read_marks(&path).expect("read"), Some((6, 7)));
        assert_eq!(
            std::fs::read(&sibling).expect("sibling"),
            b"unrelated fixture"
        );
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);
        let lock_mode = std::fs::metadata(dir.path().join("fixture.marks.lock"))
            .expect("state lock")
            .permissions()
            .mode();
        assert_eq!(lock_mode & 0o077, 0);
        assert_eq!(std::fs::read_dir(dir.path()).expect("directory").count(), 3);
    }

    #[cfg(unix)]
    #[test]
    fn state_lock_excludes_a_second_process() {
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        const CHILD_STATE: &str = "KD_TEST_LOCKED_SIGNER_STATE";
        let params = Params::devnet();
        if let Some(state) = std::env::var_os(CHILD_STATE) {
            let state = PathBuf::from(state);
            assert_eq!(read_marks(&state).expect("fixture marks"), Some((6, 7)));
            assert!(matches!(
                SoftwareSigner::new(&master(31), 0, 4, Some(&state), &params),
                Err(SignerError::State(s)) if s == "another signer is using this state file"
            ));
            return;
        }
        let dir = tempfile::tempdir().expect("fixture directory");
        let state = dir.path().join("fixture.marks");
        let mut signer =
            SoftwareSigner::new(&master(31), 0, 4, Some(&state), &params).expect("first signer");
        signer.raise_floor(6).expect("persist leaf floor");
        signer.raise_self_floor(7).expect("persist counter floor");
        let mut child = Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "signer::tests::state_lock_excludes_a_second_process",
            ])
            .env(CHILD_STATE, dir.path().join(".").join("fixture.marks"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("second signer process");
        let deadline = Instant::now() + Duration::from_secs(15);
        while child.try_wait().expect("child status").is_none() {
            if Instant::now() >= deadline {
                let _ = child.kill();
                child.wait().expect("reap exact child");
                panic!("a competing signer did not fail promptly");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let output = child.wait_with_output().expect("child output");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("test result: ok. 1 passed"),
            "{stdout}"
        );
        assert_eq!(read_marks(&state).expect("state unchanged"), Some((6, 7)));
        drop(signer);
        assert!(dir.path().join("fixture.marks.lock").is_file());
        let next = SoftwareSigner::new(&master(31), 0, 4, Some(&state), &params)
            .expect("reopen after the owner closed");
        assert_eq!((next.next_leaf(), next.next_self()), (6, 7));
    }

    #[cfg(unix)]
    #[test]
    fn signer_lock_refuses_a_symbolic_link() {
        let dir = tempfile::tempdir().expect("fixture directory");
        let other = dir.path().join("unrelated");
        std::fs::write(&other, b"owned test data").expect("fixture bytes");
        let state = dir.path().join("fixture.marks");
        std::os::unix::fs::symlink(&other, dir.path().join("fixture.marks.lock"))
            .expect("lock alias fixture");
        assert!(matches!(
            SoftwareSigner::new(&master(31), 0, 4, Some(&state), &Params::devnet()),
            Err(SignerError::State(_))
        ));
        assert_eq!(
            std::fs::read(&other).expect("other file"),
            b"owned test data"
        );
        assert!(!state.exists());
    }

    #[cfg(unix)]
    #[test]
    fn reapplying_the_same_floor_retries_a_failed_mark_write() {
        let dir = tempfile::tempdir().expect("fixture directory");
        let active = dir.path().join("active");
        let detached = dir.path().join("detached");
        std::fs::create_dir(&active).expect("state directory");
        let path = active.join("marks");
        let mut signer =
            SoftwareSigner::new(&master(31), 0, 4, Some(&path), &Params::devnet()).expect("signer");
        signer.raise_floor(3).expect("baseline mark");
        for (leaf, self_counter) in [(6, 0), (6, 7)] {
            let before = read_marks(&path).expect("old marks");
            // Make the destination unavailable without touching the old record or lock.
            std::fs::rename(&active, &detached).expect("detach test directory");
            let advance = |s: &mut SoftwareSigner| {
                if self_counter == 0 {
                    s.raise_floor(leaf)
                } else {
                    s.raise_self_floor(self_counter)
                }
            };
            assert!(matches!(advance(&mut signer), Err(SignerError::State(_))));
            assert_eq!(
                read_marks(&detached.join("marks")).expect("preserved record"),
                before
            );
            std::fs::rename(&detached, &active).expect("restore directory");
            advance(&mut signer).expect("retry the same unacknowledged floor");
            assert_eq!(
                read_marks(&path).expect("persisted floor"),
                Some((leaf, self_counter))
            );
        }
        drop(signer);
        let reopened =
            SoftwareSigner::new(&master(31), 0, 4, Some(&path), &Params::devnet()).expect("reopen");
        assert_eq!((reopened.next_leaf(), reopened.next_self()), (6, 7));
    }

    #[test]
    fn only_absence_initializes_marks_and_records_have_a_fixed_size() {
        let dir = tempfile::tempdir().expect("fixture directory");
        let path = dir.path().join("fixture.marks");
        assert_eq!(read_marks(&path).expect("absent"), None);
        assert!(matches!(read_marks(dir.path()), Err(SignerError::State(_))));
        std::fs::write(&path, 3u32.to_le_bytes()).expect("legacy marks");
        assert_eq!(read_marks(&path).expect("legacy read"), Some((3, 0)));
        std::fs::write(&path, [0u8; 9]).expect("oversized fixture");
        assert!(matches!(read_marks(&path), Err(SignerError::State(_))));
    }

    /// The deposit address with destination `pd` used by the test requests.
    fn deposit(pd: D8) -> DepositAddress {
        DepositAddress {
            pd,
            secret: [42; 32],
        }
    }

    /// Deposit counter of the test requests' payments.
    const PAY_N: u32 = 7;

    /// A transaction whose output 0 pays `pd_r` (a deposit address, counter [`PAY_N`], its
    /// fields derived from the address, D183) and output 1 is the account's change on self
    /// counter `n`. `honest`: the change's `rcm`, `tag` and `enc_v` derived from `self_a`
    /// (D173); otherwise arbitrary ones (what the signer accepted before D173).
    fn request_with(s: &SoftwareSigner, pd_r: D8, n: u32, honest: bool) -> SigningRequest {
        let nf0: D8 = core::array::from_fn(|k| Fe::reduce_u32(900 + k as u32 + 10 * n));
        let nfs = vec![digest_bytes(&nf0), [3u8; 32]];
        let values = [1_000u64, 234];
        let rho0 = output_rho(&nf0, 0).unwrap();
        let rho1 = output_rho(&nf0, 1).unwrap();
        let dep = deposit(pd_r);
        let pc = channel_output(&dep.key(), PAY_N, &pd_r, values[0], &rho0).unwrap();
        let rcm_r = pc.note.rcm;
        let pay = Output {
            cm: wide_bytes(&pc.note.commitment().unwrap()),
            tag: pc.tag,
            enc_v: pc.enc_v,
            kem_ct: None,
        };
        let (change, rcm_c) = if honest {
            let c = channel_output(&s.self_k, n, &s.pd_int(), values[1], &rho1).unwrap();
            (
                Output {
                    cm: wide_bytes(&c.note.commitment().unwrap()),
                    tag: c.tag,
                    enc_v: c.enc_v,
                    kem_ct: None,
                },
                c.note.rcm,
            )
        } else {
            let cm = note_commitment(&s.pd_int(), values[1], &rho1, &rcm_r).unwrap();
            (
                Output {
                    cm: wide_bytes(&cm),
                    tag: [1; 8],
                    enc_v: [0; 8],
                    kem_ct: None,
                },
                rcm_r,
            )
        };
        let tx = Tx {
            shape: Shape::TwoToTwo,
            fee_tier: 1,
            anchor: 5,
            nullifiers: nfs,
            outputs: [pay, change],
        };
        SigningRequest {
            account: s.account(),
            tx: tx.encode(),
            f_min: 7,
            outputs: [
                OutputOpening {
                    pd: digest_bytes(&pd_r),
                    value: values[0],
                    rcm: digest_bytes(&rcm_r),
                    pays: Pays::Recipient(digest_bytes(&pd_r)),
                    channel: Some(PaymentChannel::Deposit {
                        address: dep,
                        n: PAY_N,
                    }),
                },
                OutputOpening {
                    pd: digest_bytes(&s.pd_int()),
                    value: values[1],
                    rcm: digest_bytes(&rcm_c),
                    pays: Pays::Change { n },
                    channel: None,
                },
            ],
        }
    }

    fn request(s: &SoftwareSigner, pd_r: D8, n: u32) -> SigningRequest {
        request_with(s, pd_r, n, true)
    }

    /// Replaces output `j` of `req`'s transaction.
    fn with_output(req: &SigningRequest, j: usize, f: impl FnOnce(&mut Output)) -> SigningRequest {
        let mut tx = Tx::decode(&req.tx).unwrap();
        f(&mut tx.outputs[j]);
        let mut r = req.clone();
        r.tx = tx.encode();
        r
    }

    fn pd_r() -> D8 {
        core::array::from_fn(|k| Fe::reduce_u32(500 + k as u32))
    }

    #[test]
    fn signs_checked_requests_and_keeps_state() {
        let dir = tempfile::tempdir().expect("signer fixture");
        let state = dir.path().join("signer.state");
        let mut s = SoftwareSigner::new(&master(1), 3, 2, Some(&state), &Params::devnet()).unwrap();
        let pd_r = pd_r();
        // A change output whose `rcm`, `tag` and `enc_v` are not derived from `self_a` (the
        // Q18 review's finding 2): refused (D173).
        let legacy = request_with(&s, pd_r, 0, false);
        assert!(matches!(s.check(&legacy), Err(SignerError::Output(1))));
        let req = request(&s, pd_r, 0);
        let (sum, sig) = s.sign(&req).unwrap();
        assert_eq!(sum.payments, vec![(0, digest_bytes(&pd_r), 1_000)]);
        assert_eq!(sum.change, 234);
        // Tier 1 (x5) of `F_min` 7 times the nominal weight of a plain 2->2.
        let p = Params::devnet();
        let len = req.tx.len() as u64;
        assert_eq!(sum.tier, 1);
        assert_eq!(
            u128::from(sum.fee),
            u128::from(p.fee_tiers[1]) * 7 * u128::from(nominal_weight(&p, len, p.witness_max[0]))
        );
        assert_eq!(summarize(&req, &p).unwrap(), sum);
        // The confirmation's breakdown of the same outputs (in either order) is the summary's.
        let outs = [
            (Pays::Change { n: 0 }, 234),
            (Pays::Recipient(digest_bytes(&pd_r)), 1_000),
        ];
        assert_eq!(Breakdown::of(&outs, 1, sum.fee), Some(sum.breakdown()));
        assert_eq!(sum.breakdown().amount(), 1_000);
        assert!(authsig::verify(&s.auth_root(), &sum.txid, &sig));
        assert_eq!(sig.q, 0);
        assert_eq!(s.next_self(), 1);
        // Both marks survive a restart: the same request (self counter 0) is refused, the next
        // one signs with leaf 1, never leaf 0 again.
        drop(s);
        let mut s2 =
            SoftwareSigner::new(&master(1), 3, 2, Some(&state), &Params::devnet()).unwrap();
        assert_eq!(read_marks(&state).unwrap(), Some((1, 1)));
        assert!(matches!(s2.sign(&req), Err(SignerError::Request(_))));
        let req = request(&s2, pd_r, 1);
        assert_eq!(s2.sign(&req).unwrap().1.q, 1);
        // Restore floor: rounded up past the self-channel gap.
        assert_eq!(SoftwareSigner::restore_floor(10), 512);
        // A wrong output opening, a destination that is not the shown one, a payment output
        // claimed as change.
        let req = request(&s2, pd_r, 2);
        let mut bad = req.clone();
        bad.outputs[0].value += 1;
        assert!(matches!(s2.check(&bad), Err(SignerError::Output(0))));
        let mut bad = req.clone();
        bad.outputs[0].pays = Pays::Recipient([9; 32]);
        assert!(matches!(s2.check(&bad), Err(SignerError::Output(0))));
        let mut bad = req.clone();
        bad.outputs[0].pays = Pays::Change { n: 7 };
        assert!(matches!(s2.check(&bad), Err(SignerError::Output(0))));
        let mut bad = req.clone();
        bad.tx.push(0);
        assert!(matches!(s2.check(&bad), Err(SignerError::Request(_))));
        let mut bad = req;
        bad.account += 1;
        assert!(matches!(s2.check(&bad), Err(SignerError::Request(_))));
        // Exhaustion: a height-2 key signs 4 times in all.
        s2.sign(&request(&s2, pd_r, 2)).unwrap();
        s2.sign(&request(&s2, pd_r, 3)).unwrap();
        assert!(matches!(
            s2.sign(&request(&s2, pd_r, 4)),
            Err(SignerError::Key(_))
        ));
        assert!(s2.low());
        assert_eq!(Signer::status(&s2), SignerStatus::new(2, 4));
        assert_eq!(Signer::status(&s2).remaining, 0);
    }

    /// D173: every field of a change output is checked against `self_a` and its counter.
    #[test]
    fn every_tampered_change_field_is_refused() {
        let s = SoftwareSigner::new(&master(5), 0, 3, None, &Params::devnet()).unwrap();
        let req = request(&s, pd_r(), 4);
        s.check(&req).unwrap();
        let refused = |r: &SigningRequest| matches!(s.check(r), Err(SignerError::Output(1)));
        // On-chain fields.
        assert!(refused(&with_output(&req, 1, |o| o.tag[0] ^= 1)));
        assert!(refused(&with_output(&req, 1, |o| o.enc_v[3] ^= 1)));
        assert!(refused(&with_output(&req, 1, |o| o.cm[0] ^= 1)));
        assert!(refused(&with_output(&req, 1, |o| {
            o.kem_ct = Some(Box::new([0; kd_core::types::KEM_CT_BYTES]));
        })));
        // The opening: another `rcm` (with a matching `cm`), `pd` or value.
        let tx = Tx::decode(&req.tx).unwrap();
        let nf0 = digest_fe(&tx.nullifiers[0]).unwrap();
        let rho1 = output_rho(&nf0, 1).unwrap();
        let other_rcm: D8 = core::array::from_fn(|k| Fe::reduce_u32(31 + k as u32));
        let cm = note_commitment(&s.pd_int(), 234, &rho1, &other_rcm).unwrap();
        let mut bad = with_output(&req, 1, |o| o.cm = wide_bytes(&cm));
        bad.outputs[1].rcm = digest_bytes(&other_rcm);
        assert!(refused(&bad));
        let pd_x: D8 = core::array::from_fn(|k| Fe::reduce_u32(61 + k as u32));
        let c = channel_output(&s.self_k, 4, &pd_x, 234, &rho1).unwrap();
        let mut bad = with_output(&req, 1, |o| {
            o.cm = wide_bytes(&c.note.commitment().unwrap());
        });
        bad.outputs[1].pd = digest_bytes(&pd_x);
        assert!(refused(&bad));
        let mut bad = req.clone();
        bad.outputs[1].value += 1;
        assert!(refused(&bad));
        // The right fields for another counter than the one claimed.
        let mut bad = req.clone();
        bad.outputs[1].pays = Pays::Change { n: 5 };
        assert!(refused(&bad));
        // A change output that claims a payment channel.
        let mut bad = req.clone();
        bad.outputs[1].channel = req.outputs[0].channel.clone();
        assert!(refused(&bad));
        // No change output at all: both outputs are valid payments to a deposit address.
        let pd_y: D8 = core::array::from_fn(|k| Fe::reduce_u32(81 + k as u32));
        let dep = deposit(pd_y);
        let c = channel_output(&dep.key(), 2, &pd_y, 234, &rho1).unwrap();
        let mut bad = with_output(&req, 1, |o| {
            o.cm = wide_bytes(&c.note.commitment().unwrap());
            o.tag = c.tag;
            o.enc_v = c.enc_v;
        });
        bad.outputs[1] = OutputOpening {
            pd: digest_bytes(&pd_y),
            value: 234,
            rcm: digest_bytes(&c.note.rcm),
            pays: Pays::Recipient(digest_bytes(&pd_y)),
            channel: Some(PaymentChannel::Deposit { address: dep, n: 2 }),
        };
        assert!(matches!(s.check(&bad), Err(SignerError::Request(_))));
    }

    /// The request of `request(s, pd_r(), n)` with output 0 paying `address` over `ch`
    /// instead, its fields made by the payer's side of 03 §3.2–3.3 (`fc`: the first contact
    /// whose ciphertext output 0 carries, if any).
    fn paying(
        s: &SoftwareSigner,
        n: u32,
        address: &FullAddress,
        key: &ChannelKey,
        n_pay: u32,
        ct: Option<&kd_crypto::kem::XWingCiphertext>,
        ch: PaymentChannel,
    ) -> SigningRequest {
        let req = request(s, pd_r(), n);
        let tx = Tx::decode(&req.tx).unwrap();
        let nf0 = digest_fe(&tx.nullifiers[0]).unwrap();
        let rho0 = output_rho(&nf0, 0).unwrap();
        let pd = digest_fe(&address.pd).unwrap();
        let c = channel_output(key, n_pay, &pd, 1_000, &rho0).unwrap();
        let mut r = with_output(&req, 0, |o| {
            o.cm = wide_bytes(&c.note.commitment().unwrap());
            o.tag = c.tag;
            o.enc_v = c.enc_v;
            o.kem_ct = ct.map(|ct| Box::new(*ct.as_bytes()));
        });
        r.outputs[0] = OutputOpening {
            pd: address.pd,
            value: 1_000,
            rcm: digest_bytes(&c.note.rcm),
            pays: Pays::Recipient(address.pd),
            channel: Some(ch),
        };
        r
    }

    /// D183: the payment output is recomputed from the recipient's address and its channel
    /// (first contact, contact channel, deposit); every tampered field is refused.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn every_tampered_payment_field_is_refused() {
        let s = SoftwareSigner::new(&master(7), 0, 3, None, &Params::devnet()).unwrap();
        let refused = |r: &SigningRequest| matches!(s.check(r), Err(SignerError::Output(0)));
        let payee = kd_core::keys::SpendingKey::from_master(&[2u8; 64], 0).unwrap();
        let addr = payee.ivk().full_address(3).unwrap();
        let other = payee.ivk().full_address(4).unwrap();
        let n = 40;
        let nf0 = {
            let req = request(&s, pd_r(), n);
            digest_fe(&Tx::decode(&req.tx).unwrap().nullifiers[0]).unwrap()
        };

        // Deposit (the requests of the other tests): the fields of the address's channel at
        // the claimed counter.
        let req = request(&s, pd_r(), n);
        s.check(&req).unwrap();
        assert!(refused(&with_output(&req, 0, |o| o.tag[1] ^= 1)));
        assert!(refused(&with_output(&req, 0, |o| o.enc_v[0] ^= 1)));
        assert!(refused(&with_output(&req, 0, |o| {
            o.kem_ct = Some(Box::new([0; kd_core::types::KEM_CT_BYTES]));
        })));
        let mut bad = req.clone();
        bad.outputs[0].channel = Some(PaymentChannel::Deposit {
            address: deposit(pd_r()),
            n: PAY_N + 1,
        });
        assert!(refused(&bad), "another counter");
        let mut bad = req.clone();
        bad.outputs[0].channel = Some(PaymentChannel::Deposit {
            address: DepositAddress {
                pd: pd_r(),
                secret: [43; 32],
            },
            n: PAY_N,
        });
        assert!(refused(&bad), "another channel key");
        let mut bad = req.clone();
        bad.outputs[0].channel = None;
        assert!(refused(&bad), "no channel");
        let mut bad = req.clone();
        bad.outputs[0].channel = Some(PaymentChannel::Deposit {
            address: deposit(core::array::from_fn(|k| Fe::reduce_u32(7 + k as u32))),
            n: PAY_N,
        });
        assert!(refused(&bad), "the channel of another address");

        // First contact: `eseed`, the ciphertext and `K` from `out_a`, `nf_0`, the output
        // index, the address and `r`.
        let r = [9u8; 32];
        let fc = first_contact_derand(&s.out, &nf0, 0, &addr, &r).unwrap();
        let first = |r: [u8; 32]| PaymentChannel::FirstContact {
            address: Box::new(addr.clone()),
            r: Zeroizing::new(r),
        };
        let req = paying(&s, n, &addr, &fc.key, 0, Some(&fc.ct), first(r));
        let sum = s.check(&req).unwrap();
        assert_eq!(sum.payments, vec![(0, addr.pd, 1_000)]);
        assert!(refused(&paying(
            &s,
            n,
            &addr,
            &fc.key,
            0,
            Some(&fc.ct),
            first([8; 32])
        )));
        assert!(refused(&paying(&s, n, &addr, &fc.key, 0, None, first(r))));
        assert!(refused(&with_output(&req, 0, |o| {
            if let Some(ct) = o.kem_ct.as_mut() {
                ct[5] ^= 1;
            }
        })));
        assert!(refused(&paying(
            &s,
            n,
            &addr,
            &fc.key,
            1,
            Some(&fc.ct),
            first(r)
        )));
        // A ciphertext for another address of the same payee (the shown one cannot find it).
        let fc_other = first_contact_derand(&s.out, &nf0, 0, &other, &r).unwrap();
        assert!(refused(&paying(
            &s,
            n,
            &addr,
            &fc_other.key,
            0,
            Some(&fc_other.ct),
            first(r)
        )));
        // `out_a` of another account.
        let wrong_out = [1u8; 32];
        let fc_x = first_contact_derand(&wrong_out, &nf0, 0, &addr, &r).unwrap();
        assert!(refused(&paying(
            &s,
            n,
            &addr,
            &fc_x.key,
            0,
            Some(&fc_x.ct),
            first(r)
        )));

        // A contact channel (D183 as amended 2026-11-16): refused even with every field
        // right, since an authorized account pays a full address by first contact only; see
        // `a_contact_channel_payment_is_refused`.
        let opened = first_contact_derand(&s.out, &nf0, 1, &addr, &[5u8; 32]).unwrap();
        let contact = PaymentChannel::Contact {
            address: Box::new(addr.clone()),
            eseed: Zeroizing::new(opened.eseed),
            n: 3,
        };
        let req = paying(&s, n, &addr, &opened.key, 3, None, contact);
        assert!(matches!(s.check(&req), Err(SignerError::Request(_))));
    }

    /// D183 as amended 2026-11-16: an authorized account pays a full address by first contact
    /// only, so the signer refuses a payment over an established contact channel, also one
    /// whose every field is right (before the amendment it signed it), and uses no leaf.
    #[test]
    fn a_contact_channel_payment_is_refused() {
        let mut s = SoftwareSigner::new(&master(8), 0, 3, None, &Params::devnet()).unwrap();
        let payee = kd_core::keys::SpendingKey::from_master(&[3u8; 64], 0).unwrap();
        let addr = payee.ivk().full_address(0).unwrap();
        let n = 12;
        let nf0 = {
            let req = request(&s, pd_r(), n);
            digest_fe(&Tx::decode(&req.tx).unwrap().nullifiers[0]).unwrap()
        };
        // The channel a first contact of this account opened, paid at counter 1 with the
        // fields the payee's wallet derives (it would find and open the note).
        let opened = first_contact_derand(&s.out, &nf0, 0, &addr, &[6u8; 32]).unwrap();
        let ch = PaymentChannel::Contact {
            address: Box::new(addr.clone()),
            eseed: Zeroizing::new(opened.eseed),
            n: 1,
        };
        let req = paying(&s, n, &addr, &opened.key, 1, None, ch);
        let leaf = s.next_leaf();
        assert!(matches!(s.check(&req), Err(SignerError::Request(_))));
        assert!(matches!(s.sign(&req), Err(SignerError::Request(_))));
        assert_eq!(s.next_leaf(), leaf);
        assert_eq!(s.next_self(), 0);
        // The same payment as a first contact is signed.
        let r = [6u8; 32];
        let fc = first_contact_derand(&s.out, &nf0, 0, &addr, &r).unwrap();
        let first = PaymentChannel::FirstContact {
            address: Box::new(addr.clone()),
            r: Zeroizing::new(r),
        };
        s.sign(&paying(&s, n, &addr, &fc.key, 0, Some(&fc.ct), first))
            .unwrap();
    }

    /// D190: the signer refuses a deposit or change output on a counter `n ≥ 2^20` (which a
    /// deep scan would not reach) and signs one at `2^20 − 1`.
    #[test]
    fn counters_at_the_bound_are_refused() {
        let mut s = SoftwareSigner::new(&master(9), 0, 3, None, &Params::devnet()).unwrap();
        let max = crate::MAX_CHANNEL_COUNTER;
        assert_eq!(max, 1 << 20);
        let pd = pd_r();
        let dep = deposit(pd);
        // The test request with its deposit payment moved to counter `n_pay`.
        let at = |s: &SoftwareSigner, n_self: u32, n_pay: u32| {
            let req = request(s, pd, n_self);
            let tx = Tx::decode(&req.tx).unwrap();
            let rho0 = output_rho(&digest_fe(&tx.nullifiers[0]).unwrap(), 0).unwrap();
            let c = channel_output(&dep.key(), n_pay, &pd, 1_000, &rho0).unwrap();
            let mut r = with_output(&req, 0, |o| {
                o.cm = wide_bytes(&c.note.commitment().unwrap());
                o.tag = c.tag;
                o.enc_v = c.enc_v;
            });
            r.outputs[0].rcm = digest_bytes(&c.note.rcm);
            r.outputs[0].channel = Some(PaymentChannel::Deposit {
                address: dep.clone(),
                n: n_pay,
            });
            r
        };
        let leaf = s.next_leaf();
        assert!(matches!(
            s.check(&at(&s, 5, max)),
            Err(SignerError::Request(_))
        ));
        assert!(matches!(
            s.check(&at(&s, 5, u32::MAX)),
            Err(SignerError::Request(_))
        ));
        assert!(matches!(
            s.check(&request(&s, pd, max)),
            Err(SignerError::Request(_))
        ));
        assert!(matches!(
            s.sign(&at(&s, max, 5)),
            Err(SignerError::Request(_))
        ));
        assert_eq!(s.next_leaf(), leaf);
        // Just below the bound, both: signed (the counter mark raised to it first: the step
        // limit admits counters up to `W_self / 2` above the mark).
        s.raise_self_floor(max - 1).unwrap();
        s.sign(&at(&s, max - 1, max - 1)).unwrap();
        assert_eq!(s.next_self(), max);
    }

    /// D173: one signature per self counter, also within one request and after a restart.
    #[test]
    fn a_self_counter_is_signed_for_once() {
        let mut s = SoftwareSigner::new(&master(6), 0, 3, None, &Params::devnet()).unwrap();
        let first = request(&s, pd_r(), 10);
        s.sign(&first).unwrap();
        assert_eq!(s.next_self(), 11);
        // The same request (the same `txid`) again, another transaction with the same counter,
        // a lower counter: refused, no leaf used.
        let leaf = s.next_leaf();
        assert!(matches!(s.sign(&first), Err(SignerError::Request(_))));
        let mut same_n = request(&s, pd_r(), 10);
        same_n.f_min = 8;
        assert!(matches!(s.sign(&same_n), Err(SignerError::Request(_))));
        assert!(matches!(
            s.sign(&request(&s, pd_r(), 3)),
            Err(SignerError::Request(_))
        ));
        assert_eq!(s.next_leaf(), leaf);
        // A higher counter is signed; the mark only rises.
        s.sign(&request(&s, pd_r(), 20)).unwrap();
        assert_eq!(s.next_self(), 21);
        s.raise_self_floor(5).unwrap();
        assert_eq!(s.next_self(), 21);
        assert_eq!(Signer::next_self_counter(&s), Some(21));
        // Two change outputs with the same counter in one request (a consolidation's two
        // self outputs must use two counters).
        let mut req = request(&s, pd_r(), 30);
        let tx = Tx::decode(&req.tx).unwrap();
        let nf0 = digest_fe(&tx.nullifiers[0]).unwrap();
        let rho0 = output_rho(&nf0, 0).unwrap();
        let c = channel_output(&s.self_k, 30, &s.pd_int(), 1_000, &rho0).unwrap();
        req = with_output(&req, 0, |o| {
            o.cm = wide_bytes(&c.note.commitment().unwrap());
            o.tag = c.tag;
            o.enc_v = c.enc_v;
        });
        req.outputs[0] = OutputOpening {
            pd: digest_bytes(&s.pd_int()),
            value: 1_000,
            rcm: digest_bytes(&c.note.rcm),
            pays: Pays::Change { n: 30 },
            channel: None,
        };
        assert!(matches!(s.check(&req), Err(SignerError::Request(_))));
        // With two counters it is a valid self-payment: no payments, all change.
        let c = channel_output(&s.self_k, 31, &s.pd_int(), 1_000, &rho0).unwrap();
        req = with_output(&req, 0, |o| {
            o.cm = wide_bytes(&c.note.commitment().unwrap());
            o.tag = c.tag;
            o.enc_v = c.enc_v;
        });
        req.outputs[0].rcm = digest_bytes(&c.note.rcm);
        req.outputs[0].pays = Pays::Change { n: 31 };
        let (sum, _) = s.sign(&req).unwrap();
        assert!(sum.payments.is_empty());
        assert_eq!(sum.change, 1_234);
        assert_eq!(s.next_self(), 32);
    }

    /// D190 as amended 2026-11-16: the signer accepts a change counter only in
    /// `[mark, mark + W_self / 2]`; one more is refused and uses no leaf (before, any counter
    /// at or above the mark was signed, and one signature near `2^20` ended the account's
    /// signing).
    #[test]
    fn the_step_limit_bounds_change_counters() {
        assert_eq!(SELF_GAP, crate::SELF_CHANNEL_WINDOW / 2);
        let mut s = SoftwareSigner::new(&master(10), 0, 3, None, &Params::devnet()).unwrap();
        s.raise_self_floor(100).unwrap();
        let leaf = s.next_leaf();
        assert!(matches!(
            s.sign(&request(&s, pd_r(), 100 + SELF_GAP + 1)),
            Err(SignerError::Request(_))
        ));
        assert!(matches!(
            s.check(&request(&s, pd_r(), crate::MAX_CHANNEL_COUNTER - 1)),
            Err(SignerError::Request(_))
        ));
        assert_eq!((s.next_leaf(), s.next_self()), (leaf, 100));
        s.sign(&request(&s, pd_r(), 100 + SELF_GAP)).unwrap();
        assert_eq!(s.next_self(), 101 + SELF_GAP);
        // The step is measured from the new mark.
        let m = s.next_self();
        assert!(matches!(
            s.check(&request(&s, pd_r(), m + SELF_GAP + 1)),
            Err(SignerError::Request(_))
        ));
        s.check(&request(&s, pd_r(), m + SELF_GAP)).unwrap();
    }

    /// D190 as amended 2026-11-16: a restore raises the counter mark to the highest confirmed
    /// self counter + 1 (never lowers it; nothing confirmed: unchanged) next to the leaf mark's
    /// restore floor, and persists both.
    #[test]
    fn a_restore_raises_the_counter_mark_from_the_chain() {
        let dir = tempfile::tempdir().expect("restore fixture");
        let state = dir.path().join("signer.state");
        let mut s =
            SoftwareSigner::new(&master(11), 0, 10, Some(&state), &Params::devnet()).unwrap();
        s.restore(None).unwrap();
        assert_eq!(
            (s.next_leaf(), s.next_self()),
            (SoftwareSigner::restore_floor(0), 0)
        );
        s.restore(Some(700)).unwrap();
        assert_eq!(s.next_self(), 701);
        assert_eq!(s.next_leaf(), SoftwareSigner::restore_floor(700));
        assert_eq!(
            read_marks(&state).unwrap(),
            Some((SoftwareSigner::restore_floor(700), 701))
        );
        s.restore(Some(5)).unwrap();
        assert_eq!(s.next_self(), 701, "never lowered");
        // The prover's next change counter (701) is admitted; a counter the old chain used is
        // not.
        s.check(&request(&s, pd_r(), 701)).unwrap();
        assert!(matches!(
            s.check(&request(&s, pd_r(), 700)),
            Err(SignerError::Request(_))
        ));
    }

    /// A state file written before D173 (4 bytes, the leaf mark only) is still read.
    #[test]
    fn a_leaf_only_state_file_is_read() {
        let dir = tempfile::tempdir().expect("legacy fixture");
        let state = dir.path().join("signer.state");
        std::fs::write(&state, 3u32.to_le_bytes()).unwrap();
        assert_eq!(read_marks(&state).unwrap(), Some((3, 0)));
        assert_eq!(read_state(&state).unwrap(), Some(3));
        let s = SoftwareSigner::new(&master(7), 0, 3, Some(&state), &Params::devnet()).unwrap();
        assert_eq!((s.next_leaf(), s.next_self()), (3, 0));
        drop(s);
        std::fs::write(&state, [0u8; 5]).unwrap();
        assert!(read_marks(&state).is_err());
    }

    #[test]
    fn parallel_key_generation_matches_the_reference() {
        let (_, ss) = authorized_secrets(&master(4), 0).unwrap();
        for h in [1, 3, 5] {
            let a = generate_key(&ss, h).unwrap();
            let b = SigningKey::generate(*ss, h).unwrap();
            assert_eq!(a.auth_root(), b.auth_root());
        }
        assert!(generate_key(&ss, 0).is_err());
        assert!(generate_key(&ss, H_MAX + 1).is_err());
        assert_eq!(SignerStatus::new(3, 5).remaining, 3);
        assert_eq!(SignerStatus::new(3, 9).remaining, 0);
    }

    #[test]
    fn accounts_and_owner_keys_are_distinct() {
        let a = SoftwareSigner::new(&master(2), 0, 1, None, &Params::devnet()).unwrap();
        let b = SoftwareSigner::new(&master(2), 1, 1, None, &Params::devnet()).unwrap();
        assert_ne!(a.auth_root(), b.auth_root());
        assert_ne!(a.nk(), b.nk());
        assert_ne!(a.pd_int(), b.pd_int());
    }
}
