//! Header-derived economics (spec 05 §5.7–5.8, D67): every economic quantity of a block is
//! computed from the header fields `weight`, `fees`, `generated`, `epochs_proven` of the chain
//! alone, together with the header records `rec_h`, the per-epoch record trees `P_E` and the
//! header accumulator `A_E` (04 §4.5.1, D70) and the generic payout split (the positional digest
//! `Y` and the split per payee position are in [`crate::payee`]; 04 §4.5.7, 05 §5.7, D76, D83).
//!
//! There is one implementation of header rules 2–5 of 05 §5.4, used by the node and by the
//! wallet: [`EconState::check_next`]. It evaluates the next header from a compact rolling
//! state, in two parts:
//!
//! * [`EconTip`]: `G`, `epochs_proven` and `AGG[E]` of every unclaimed epoch at the tip (a few
//!   dozen bytes while proofs keep up; one 32-byte entry per unclaimed epoch during a stall).
//!   It has a canonical byte encoding ([`EconTip::write`] / [`EconTip::read`]), so a store can
//!   persist it per block and rewind by reading an older block's copy (the wallet does).
//! * [`EconWindows`]: the two weight windows of the medians (05 §5.8; at most
//!   `SHORT_TERM_WINDOW + LONG_TERM_WINDOW` values in memory). They are not persisted: they
//!   are rebuilt from the per-block `(weight, LTW(h))` pairs of the last `LONG_TERM_WINDOW`
//!   blocks ([`EconWindows::from_values`]).
//!
//! [`Econ`] is the node's header-only chain state: an [`EconState`] plus what the epoch proofs
//! need beyond the rules — `F_min` and `rec_h` of the last `max(REC_SLOTS, ANCHOR_WINDOW +
//! EPOCH_LEN)` heights (the anchors' fee rates and the slots of `P_E`) and `(R_{last(E)}, A_E)`
//! of every completed epoch (96 bytes per epoch). It is advanced by headers ([`Econ::derive`]
//! checks header rules 2–5 through [`EconState::check_next`], [`Econ::commit`] applies them)
//! and needs no body and no per-height record of the whole chain.

use std::collections::VecDeque;

use kd_core::ids::Id;
use kd_core::statement::ChainStatement;
use kd_core::types::{Header, ProofDigest};
use kd_core::wire::{DecodeError, Reader, Writer, varint_len};
use kd_crypto::poseidon::{DS_HIST, DS_PREC, DS_PRECNODE};
use ruint::aliases::U256;

use crate::params::{LONG_TERM_WINDOW, Params, REC_SLOTS, SHORT_TERM_WINDOW, VK_C};
use crate::reward::{agg_accrual, base, base_full};
use crate::sigma::{elements, limbs16_u64, limbs16_u128};
use crate::state::{BlockError, ConsensusCrypto};
use crate::weight::{f_min, long_term_weight, penalty};
use crate::window::SortedWindow;

/// One claimed epoch of a block (05 §5.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Claim {
    /// The claimed epoch `E_i`.
    pub epoch: u64,
    /// `AGG[E_i]`.
    pub agg: U256,
    /// `incl_i = min(AGG[E_i], F_min(h) · EPOCH_PROOF_WEIGHT)`.
    pub incl: U256,
    /// `payout_i = AGG[E_i] − incl_i` (`< 2^64` by header rule 4).
    pub payout: u64,
}

/// The header-derived quantities of one block (05 §5.7–5.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderEcon {
    /// Height `h`.
    pub height: u64,
    /// `G(h)`: value in existence before the block.
    pub g: u128,
    /// `base_full(h)`.
    pub base_full: u128,
    /// `base(h)` (after slow start).
    pub base: u128,
    /// `base'(h)` (after the penalty).
    pub base_pen: u128,
    /// `M_L(h)`.
    pub m_l: u64,
    /// `M_S(h)`.
    pub m_s: u64,
    /// `LTW(h)`, the long-term weight of this block.
    pub ltw: u64,
    /// `F_min(h)`.
    pub f_min: u128,
    /// `fees(h)`.
    pub fees: u128,
    /// `agg(h)`.
    pub agg: u128,
    /// The claims `E_0 … E_{k_h − 1}`.
    pub claims: Vec<Claim>,
    /// `claimed(h) = Σ AGG[E_i]`.
    pub claimed: U256,
    /// `miner_cap(h)`.
    pub miner_cap: U256,
    /// `cb_total(h)` (only after [`EconState::check_next`]; 0 in previews).
    pub cb_total: u128,
    /// `W'_h` (only after [`EconState::check_next`]).
    pub w_prime: u64,
    /// `rec_h` (only after [`Econ::derive`]; the wallet does not compute it).
    pub rec: ProofDigest,
}

impl HeaderEcon {
    /// `k_h`.
    pub fn k(&self) -> u64 {
        self.claims.len() as u64
    }

    /// `Σ_i payout_i`.
    pub fn payout_sum(&self) -> u128 {
        self.claims.iter().map(|c| u128::from(c.payout)).sum()
    }

    /// `Σ_i incl_i`.
    pub fn incl_sum(&self) -> U256 {
        self.claims
            .iter()
            .map(|c| c.incl)
            .fold(U256::ZERO, |a, b| a + b)
    }
}

fn econ_err(reason: &'static str) -> BlockError {
    BlockError::Econ(reason)
}

/// `last(E) = (E + 1) · EPOCH_LEN − 1`.
pub fn last_of(params: &Params, epoch: u64) -> Option<u64> {
    epoch
        .checked_add(1)?
        .checked_mul(params.epoch_len)?
        .checked_sub(1)
}

/// `S12(DS_PREC, …)`: the header record of 04 §4.5.1 (77 elements; `pack_fixed(block_id)` is
/// 16 elements for the 48-byte SHA3-384 id, D340).
#[allow(clippy::too_many_arguments)]
pub fn header_record(
    c: &impl ConsensusCrypto,
    h: u64,
    block_id: &Id,
    state_root: &ProofDigest,
    f_min: u128,
    w_prime: u64,
    fees: u128,
    cb_total: u128,
    payouts: &[u64],
) -> ProofDigest {
    let mut x = Vec::with_capacity(77);
    x.extend_from_slice(&limbs16_u64(h));
    x.extend(kd_crypto::encoding::pack_bytes_fixed(block_id));
    x.extend(elements(state_root));
    x.extend_from_slice(&limbs16_u128(f_min));
    x.extend_from_slice(&limbs16_u64(w_prime));
    x.extend_from_slice(&limbs16_u128(fees));
    x.extend_from_slice(&limbs16_u128(cb_total));
    x.push(u32::try_from(payouts.len()).unwrap_or(u32::MAX));
    for i in 0..4 {
        x.extend_from_slice(&limbs16_u64(payouts.get(i).copied().unwrap_or(0)));
    }
    c.s12(DS_PREC, &x)
}

/// `P_E` (04 §4.5.1): the Merkle root over `REC_SLOTS` slots with nodes
/// `S12(DS_PRECNODE, left ‖ right)`; slot `j` holds `rec(first(E) − ANCHOR_WINDOW + j)` if that
/// height is in `0 … last(E)`, else `0^12`. `rec(h)` must return the record of every such
/// height.
pub fn record_root(
    c: &impl ConsensusCrypto,
    params: &Params,
    epoch: u64,
    rec: impl Fn(u64) -> Option<ProofDigest>,
) -> Option<ProofDigest> {
    let first = i128::from(epoch) * i128::from(params.epoch_len);
    let last = i128::from(last_of(params, epoch)?);
    let start = first - i128::from(params.anchor_window);
    let mut level: Vec<ProofDigest> = Vec::with_capacity(REC_SLOTS);
    for j in 0..REC_SLOTS {
        let hj = start + j as i128;
        if hj < 0 || hj > last {
            level.push([0; 52]);
        } else {
            level.push(rec(u64::try_from(hj).ok()?)?);
        }
    }
    // Hash all-zero subtrees once per level.
    let mut zero = [0u8; 52];
    while level.len() > 1 {
        let zero_node = node(c, DS_PRECNODE, &zero, &zero);
        level = level
            .chunks(2)
            .map(|p| {
                if p[0] == zero && p[1] == zero {
                    zero_node
                } else {
                    node(c, DS_PRECNODE, &p[0], &p[1])
                }
            })
            .collect();
        zero = zero_node;
    }
    Some(level[0])
}

fn node(c: &impl ConsensusCrypto, ds: u32, l: &ProofDigest, r: &ProofDigest) -> ProofDigest {
    let mut x: Vec<u32> = elements(l).collect();
    x.extend(elements(r));
    c.s12(ds, &x)
}

/// `A_E = S12(DS_HIST, A_{E−1} ‖ P_E ‖ limbs16_u64(E))`, `A_{−1} = 0^12`.
pub fn accumulate(
    c: &impl ConsensusCrypto,
    prev: &ProofDigest,
    p_e: &ProofDigest,
    epoch: u64,
) -> ProofDigest {
    let mut x: Vec<u32> = elements(prev).collect();
    x.extend(elements(p_e));
    x.extend_from_slice(&limbs16_u64(epoch));
    c.s12(DS_HIST, &x)
}

/// The split of a payout among a units list (05 §5.7, D81): `v_j = floor(payout · u_j / U)`,
/// the remainder `payout − Σ v_j` added to the first entry with the most units. `None` for an
/// empty list or a zero total. The positional split of a claim is
/// [`crate::payee::split`] (the units of the payee positions of `n`, 04 §4.5.7).
pub fn split_payout(payout: u64, units: &[u64]) -> Option<Vec<u64>> {
    let total: u128 = units.iter().map(|&u| u128::from(u)).sum();
    if total == 0 {
        return None;
    }
    let mut v: Vec<u64> = units
        .iter()
        .map(|&u| {
            // payout < 2^64, u < 2^30: the product fits u128; the quotient is ≤ payout.
            u64::try_from(u128::from(payout) * u128::from(u) / total).unwrap_or(u64::MAX)
        })
        .collect();
    let sum: u128 = v.iter().map(|&x| u128::from(x)).sum();
    let r = u128::from(payout).checked_sub(sum)?;
    let max = units.iter().copied().max()?;
    let j = units.iter().position(|&u| u == max)?;
    v[j] = u64::try_from(u128::from(v[j]) + r).ok()?;
    Some(v)
}

/// `block_weight(b)` (05 §5.8): `PERM_MULT · (|Header| + |Coinbase| − |payee section|) +
/// Σ nominal_weight + k · EPOCH_PROOF_WEIGHT`. `None` on overflow.
pub fn block_weight(
    params: &Params,
    header_len: usize,
    coinbase_len: usize,
    payee_section_len: usize,
    nominal_sum: u64,
    k: u64,
) -> Option<u64> {
    let perm = (header_len as u64)
        .checked_add(coinbase_len as u64)?
        .checked_sub(payee_section_len as u64)?;
    params
        .perm_mult
        .checked_mul(perm)?
        .checked_add(nominal_sum)?
        .checked_add(k.checked_mul(params.epoch_proof_weight)?)
}

/// `W'_h = weight_h − PERM_MULT · (|Header_h| + 2 + varint_len(h)) − k_h · EPOCH_PROOF_WEIGHT`
/// (signed; 05 §5.8).
pub fn w_prime(params: &Params, header: &Header, k: u64) -> i128 {
    let fixed = i128::from(params.perm_mult)
        * (header.encode().len() as i128 + 2 + varint_len(header.height) as i128);
    i128::from(header.weight) - fixed - i128::from(k) * i128::from(params.epoch_proof_weight)
}

/// The compact rolling state of the header economics at a tip: everything header rules 2–5
/// of the next header need besides the two weight medians ([`EconWindows`]).
///
/// `agg[i]` is `AGG[epochs_proven + i]` for the unclaimed epochs `epochs_proven … epoch(tip)`
/// (the last one, the tip's epoch, is a partial sum). Claims are in epoch order and an epoch
/// is claimable only after its last block (05 §5.10), so `epochs_proven ≤ epoch(tip)` and the
/// list is never empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EconTip {
    height: u64,
    generated: u128,
    epochs_proven: u64,
    agg: Vec<U256>,
}

impl EconTip {
    /// The state after the genesis block.
    pub fn genesis() -> Self {
        Self {
            height: 0,
            generated: 0,
            epochs_proven: 0,
            agg: vec![U256::ZERO],
        }
    }

    /// Height of the tip.
    pub fn height(&self) -> u64 {
        self.height
    }

    /// `generated` of the tip, i.e. `G(tip + 1)`.
    pub fn generated(&self) -> u128 {
        self.generated
    }

    /// `epochs_proven` of the tip.
    pub fn epochs_proven(&self) -> u64 {
        self.epochs_proven
    }

    /// `AGG[E]` of an unclaimed epoch (the tip's epoch: its partial sum); 0 for claimed
    /// epochs and epochs after the tip's.
    pub fn agg(&self, epoch: u64) -> U256 {
        epoch
            .checked_sub(self.epochs_proven)
            .and_then(|i| usize::try_from(i).ok())
            .and_then(|i| self.agg.get(i).copied())
            .unwrap_or(U256::ZERO)
    }

    /// Whether the list of unclaimed epochs has the length the parameters imply
    /// (`epoch(tip) − epochs_proven + 1`): true for every state this module produces; a
    /// decoded state from a store is checked with this.
    pub fn is_consistent(&self, params: &Params) -> bool {
        let epoch = self.height / params.epoch_len.max(1);
        epoch
            .checked_sub(self.epochs_proven)
            .and_then(|d| d.checked_add(1))
            .is_some_and(|n| n == self.agg.len() as u64)
    }

    /// The state after the block `header` whose quantities `e` were checked on this state
    /// ([`EconState::check_next`]): the claimed epochs leave the list, `agg(h)` is added to
    /// the epoch of `h` (05 §5.7).
    pub fn next(&self, params: &Params, header: &Header, e: &HeaderEcon) -> Self {
        let k = usize::try_from(e.k()).unwrap_or(usize::MAX);
        let mut agg: Vec<U256> = self.agg.iter().skip(k).copied().collect();
        let epoch = e.height / params.epoch_len.max(1);
        let want = epoch
            .checked_sub(header.epochs_proven)
            .and_then(|d| usize::try_from(d).ok())
            .and_then(|d| d.checked_add(1))
            .unwrap_or(0);
        if agg.len() < want {
            agg.resize(want, U256::ZERO);
        }
        if let Some(cur) = want.checked_sub(1).and_then(|i| agg.get_mut(i)) {
            *cur += U256::from(e.agg);
        }
        Self {
            height: e.height,
            generated: header.generated,
            epochs_proven: header.epochs_proven,
            agg,
        }
    }

    /// Canonical encoding: `height ‖ generated ‖ epochs_proven ‖ n ‖ n × AGG` (varints as in
    /// 01 §1.1, `generated` as a u128 varint, each `AGG` 32 bytes little-endian).
    pub fn write(&self, w: &mut Writer) {
        w.varint(self.height);
        w.varint_u128(self.generated);
        w.varint(self.epochs_proven);
        w.varint(self.agg.len() as u64);
        for a in &self.agg {
            w.bytes(&a.to_le_bytes::<32>());
        }
    }

    /// [`EconTip::write`] into a new buffer.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.write(&mut w);
        w.into_bytes()
    }

    /// Decode the encoding of [`EconTip::write`] (canonical: varints are canonical, at most
    /// `height + 1` entries, checked against the remaining bytes before allocating). Whether
    /// the state fits the parameters is [`EconTip::is_consistent`].
    pub fn read(r: &mut Reader<'_>) -> kd_core::wire::Result<Self> {
        let height = r.varint()?;
        let generated = r.varint_u128()?;
        let epochs_proven = r.varint()?;
        let n = r.varint_max("unclaimed epochs", height.saturating_add(1))?;
        let n = usize::try_from(n).map_err(|_| DecodeError::Invalid("unclaimed epochs"))?;
        if n == 0 || r.remaining() / 32 < n {
            return Err(DecodeError::Invalid("unclaimed epochs"));
        }
        let mut agg = Vec::with_capacity(n);
        for _ in 0..n {
            agg.push(U256::from_le_bytes(r.array::<32>()?));
        }
        Ok(Self {
            height,
            generated,
            epochs_proven,
            agg,
        })
    }
}

/// The weight windows of the medians (05 §5.8): the last `SHORT_TERM_WINDOW` block weights
/// (`M_S`) and the last `LONG_TERM_WINDOW` long-term weights (`M_L`). Bounded; rebuilt from
/// the per-block values instead of being persisted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EconWindows {
    weights: SortedWindow,
    ltw: SortedWindow,
}

impl Default for EconWindows {
    fn default() -> Self {
        Self::new()
    }
}

impl EconWindows {
    /// Empty windows (before genesis).
    pub fn new() -> Self {
        Self {
            weights: SortedWindow::new(SHORT_TERM_WINDOW),
            ltw: SortedWindow::new(LONG_TERM_WINDOW),
        }
    }

    /// The windows after the blocks whose `(weight, LTW(h))` are `values`, oldest first: at
    /// least the last `LONG_TERM_WINDOW` blocks up to the tip, or all from genesis.
    pub fn from_values(values: impl IntoIterator<Item = (u64, u64)>) -> Self {
        let values: Vec<(u64, u64)> = values.into_iter().collect();
        let short = values.len().saturating_sub(SHORT_TERM_WINDOW);
        Self {
            weights: SortedWindow::from_values(
                SHORT_TERM_WINDOW,
                values[short..].iter().map(|v| v.0),
            ),
            ltw: SortedWindow::from_values(LONG_TERM_WINDOW, values.iter().map(|v| v.1)),
        }
    }

    /// The two rolling input sequences, oldest first, for a local replay cursor.
    pub fn ordered_values(
        &self,
    ) -> (
        impl Iterator<Item = u64> + '_,
        impl Iterator<Item = u64> + '_,
    ) {
        (self.weights.values(), self.ltw.values())
    }

    /// Rebuild the windows from independently stored short and long input sequences.
    pub fn from_ordered_windows(
        short: impl IntoIterator<Item = u64>,
        long: impl IntoIterator<Item = u64>,
    ) -> Self {
        Self {
            weights: SortedWindow::from_values(SHORT_TERM_WINDOW, short),
            ltw: SortedWindow::from_values(LONG_TERM_WINDOW, long),
        }
    }

    /// `(M_L, M_S)` for the next block (05 §5.8): `M_S ≤ SHORT_TERM_CAP · M_L` (D149).
    pub fn medians(&self, params: &Params) -> (u64, u64) {
        let z = params.full_reward_zone;
        let m_l = self.ltw.median_padded(z).max(z);
        let m_s = self
            .weights
            .median_padded(z)
            .max(z)
            .min(crate::weight::short_term_cap(params, m_l));
        (m_l, m_s)
    }

    fn push(&mut self, weight: u64, ltw: u64) -> (Option<u64>, Option<u64>) {
        (self.weights.push(weight), self.ltw.push(ltw))
    }

    fn unpush(&mut self, evicted: (Option<u64>, Option<u64>)) {
        self.weights.unpush(evicted.0);
        self.ltw.unpush(evicted.1);
    }
}

/// The rolling state of header rules 2–5: [`EconTip`] and [`EconWindows`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EconState {
    tip: EconTip,
    windows: EconWindows,
}

/// Undo record of [`EconState::push`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EconStateUndo {
    tip: EconTip,
    evicted: (Option<u64>, Option<u64>),
}

impl EconState {
    /// The state after the genesis header (exempt from the header rules, 05 §5.11), and the
    /// genesis block's quantities (`rec` left zero).
    pub fn genesis(params: &Params, header: &Header) -> Result<(Self, HeaderEcon), BlockError> {
        if header.height != 0 || header.fees != 0 || header.generated != 0 {
            return Err(econ_err("genesis header fields"));
        }
        if header.epochs_proven != 0 {
            return Err(econ_err("genesis header fields"));
        }
        let z = params.full_reward_zone;
        let wp = u64::try_from(w_prime(params, header, 0))
            .map_err(|_| econ_err("genesis weight below its fixed part"))?;
        let e = HeaderEcon {
            height: 0,
            g: 0,
            base_full: base_full(0),
            base: 0,
            base_pen: 0,
            m_l: z,
            m_s: z,
            ltw: long_term_weight(header.weight, z),
            f_min: f_min(params, 0, z),
            fees: 0,
            agg: 0,
            claims: Vec::new(),
            claimed: U256::ZERO,
            miner_cap: U256::ZERO,
            cb_total: 0,
            w_prime: wp,
            rec: [0; 52],
        };
        let mut s = Self {
            tip: EconTip::genesis(),
            windows: EconWindows::new(),
        };
        s.windows.push(header.weight, e.ltw);
        Ok((s, e))
    }

    /// The state from its parts (e.g. a stored [`EconTip`] and windows rebuilt from stored
    /// per-block values).
    pub fn from_parts(tip: EconTip, windows: EconWindows) -> Self {
        Self { tip, windows }
    }

    /// The compact part.
    pub fn tip(&self) -> &EconTip {
        &self.tip
    }

    /// The weight windows.
    pub fn windows(&self) -> &EconWindows {
        &self.windows
    }

    /// `(M_L, M_S)` for the next block (05 §5.8).
    pub fn medians(&self, params: &Params) -> (u64, u64) {
        self.windows.medians(params)
    }

    /// Compact checked inputs for a historical next-header query (D239). The rule can
    /// claim at most this many epochs, so later accruals need not be copied or stored.
    pub fn historical_inputs(&self, params: &Params) -> HistoricalEconInputs {
        HistoricalEconInputs {
            medians: self.medians(params),
            tip: EconTip {
                height: self.tip.height,
                generated: self.tip.generated,
                epochs_proven: self.tip.epochs_proven,
                agg: self
                    .tip
                    .agg
                    .iter()
                    .take(params.max_epoch_proofs_per_block.max(1))
                    .copied()
                    .collect(),
            },
        }
    }

    /// `F_min` of the next block.
    pub fn next_f_min(&self, params: &Params) -> u128 {
        let (m_l, _) = self.medians(params);
        f_min(params, self.tip.generated, m_l)
    }

    /// The quantities of a block at the next height with the given `weight`, `fees` and
    /// `epochs_proven`: header rules 2 and 3, the claims (with `payout_i < 2^64` of rule 4)
    /// and `miner_cap`. `cb_total`, `W'` and `rec` are left zero (see
    /// [`EconState::check_next`]).
    pub fn economics(
        &self,
        params: &Params,
        weight: u64,
        fees: u128,
        epochs_proven: u64,
    ) -> Result<HeaderEcon, BlockError> {
        Self::economics_with_medians(
            params,
            &self.tip,
            self.medians(params),
            weight,
            fees,
            epochs_proven,
        )
    }

    fn economics_with_medians(
        params: &Params,
        t: &EconTip,
        (m_l, m_s): (u64, u64),
        weight: u64,
        fees: u128,
        epochs_proven: u64,
    ) -> Result<HeaderEcon, BlockError> {
        let h = t.height.saturating_add(1);
        // Rule 2, before any reward computation.
        let mut max = m_s.saturating_mul(2);
        if h < params.slow_start {
            max = max.min(params.full_reward_zone);
        }
        if weight > max {
            return Err(BlockError::Weight { weight, max });
        }
        // Rules 3 and 4 in the order of 05 §5.4 (all of rule 3 before any check of rule 4).
        // Rule 3.
        let k = epochs_proven
            .checked_sub(t.epochs_proven)
            .ok_or(econ_err("epochs_proven decreases"))?;
        if k > params.max_epoch_proofs_per_block as u64 {
            return Err(econ_err("too many claims"));
        }
        for i in 0..k {
            let last = t
                .epochs_proven
                .checked_add(i)
                .and_then(|e| last_of(params, e))
                .ok_or(econ_err("epoch out of range"))?;
            if last.saturating_add(params.epoch_min_depth) > h {
                return Err(econ_err("epoch claimed before EPOCH_MIN_DEPTH"));
            }
        }
        let g = t.generated;
        // Rule 4, first part (D82): the fees are paid from notes created before the block.
        if fees > g {
            return Err(econ_err("fees above G(h)"));
        }
        let bf = base_full(g);
        let b = base(params, h, g);
        let bp = penalty(b, weight, m_s);
        let fmin = f_min(params, g, m_l);
        let agg = agg_accrual(bp, fees);
        // Rule 4, second part: every payout_i < 2^64.
        let cap = U256::from(fmin) * U256::from(params.epoch_proof_weight);
        let mut claims = Vec::new();
        for i in 0..k {
            // `t.epochs_proven + i` does not overflow: rule 3 computed `last_of` of it.
            let epoch = t.epochs_proven + i;
            let total = t.agg(epoch);
            let incl = total.min(cap);
            let payout = u64::try_from(total - incl).map_err(|_| econ_err("payout >= 2^64"))?;
            claims.push(Claim {
                epoch,
                agg: total,
                incl,
                payout,
            });
        }
        let claimed = claims.iter().fold(U256::ZERO, |a, c| a + c.agg);
        let incl_sum = claims.iter().fold(U256::ZERO, |a, c| a + c.incl);
        // base' + fees − agg ≥ 0: agg ≤ 3 · base'/100 + fees/2 (D367).
        let miner_cap = U256::from(bp) + U256::from(fees) - U256::from(agg) + incl_sum;
        Ok(HeaderEcon {
            height: h,
            g,
            base_full: bf,
            base: b,
            base_pen: bp,
            m_l,
            m_s,
            ltw: long_term_weight(weight, m_l),
            f_min: fmin,
            fees,
            agg,
            claims,
            claimed,
            miner_cap,
            cb_total: 0,
            w_prime: 0,
            rec: [0; 52],
        })
    }

    /// Header rules 2–5 of 05 §5.4 for `header` at the next height, in the order listed (rule
    /// 1 — encoding, height, parent, timestamps, PoW — is the caller's), and every
    /// header-derived quantity except `rec` (see [`Econ::derive`]). The one implementation
    /// of these rules, for the node and the wallet.
    pub fn check_next(&self, params: &Params, header: &Header) -> Result<HeaderEcon, BlockError> {
        Self::check_next_with_medians(params, &self.tip, self.medians(params), header)
    }

    fn check_next_with_medians(
        params: &Params,
        tip: &EconTip,
        medians: (u64, u64),
        header: &Header,
    ) -> Result<HeaderEcon, BlockError> {
        let mut e = Self::economics_with_medians(
            params,
            tip,
            medians,
            header.weight,
            header.fees,
            header.epochs_proven,
        )?;
        // Rule 4: Σ payout ≤ cb_total ≤ Σ payout + miner_cap, with
        // cb_total = G(h + 1) − G(h) + fees − agg + claimed (signed).
        let plus = U256::from(header.generated) + U256::from(header.fees) + e.claimed;
        let minus = U256::from(e.g) + U256::from(e.agg);
        let payouts = U256::from(e.payout_sum());
        if plus < minus + payouts {
            return Err(econ_err("coinbase total below the payouts"));
        }
        if plus > minus + payouts + e.miner_cap {
            return Err(econ_err("coinbase total above the payouts plus miner_cap"));
        }
        e.cb_total =
            u128::try_from(plus - minus).map_err(|_| econ_err("coinbase total >= 2^128"))?;
        // Rule 5.
        e.w_prime =
            u64::try_from(w_prime(params, header, e.k())).map_err(|_| econ_err("W' negative"))?;
        Ok(e)
    }

    /// Advance to the block with tip state `tip` (from [`EconTip::next`]), `weight` and
    /// `LTW(h) = ltw`.
    pub fn push(&mut self, tip: EconTip, weight: u64, ltw: u64) -> EconStateUndo {
        EconStateUndo {
            tip: std::mem::replace(&mut self.tip, tip),
            evicted: self.windows.push(weight, ltw),
        }
    }

    /// Apply `header`, whose quantities `e` were checked on this state.
    pub fn apply(&mut self, params: &Params, header: &Header, e: &HeaderEcon) -> EconStateUndo {
        let next = self.tip.next(params, header, e);
        self.push(next, header.weight, e.ltw)
    }

    /// Revert the last [`EconState::push`].
    pub fn undo(&mut self, u: EconStateUndo) {
        self.tip = u.tip;
        self.windows.unpush(u.evicted);
    }
}

/// Canonical historical inputs for one next-header check (D239), separate from any rolling
/// state used to advance the chain. Contains only the accruals a single header can claim.
#[derive(Clone, Debug)]
pub struct HistoricalEconInputs {
    tip: EconTip,
    medians: (u64, u64),
}

impl HistoricalEconInputs {
    /// Canonical encoding in a local derived index; the caller binds it to a parent id too.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.varint(self.medians.0);
        w.varint(self.medians.1);
        self.tip.write(&mut w);
        w.into_bytes()
    }

    /// Read only the bounded, canonical historical representation.
    pub fn decode(bytes: &[u8], params: &Params) -> kd_core::wire::Result<Self> {
        let max = params.max_epoch_proofs_per_block.max(1);
        if bytes.len() > 64usize.saturating_add(max.saturating_mul(32)) {
            return Err(DecodeError::Invalid("historical economics length"));
        }
        let mut r = Reader::new(bytes);
        let medians = (r.varint()?, r.varint()?);
        let tip = EconTip::read(&mut r)?;
        r.finish()?;
        let expected = (tip.height / params.epoch_len.max(1))
            .checked_sub(tip.epochs_proven)
            .and_then(|n| n.checked_add(1))
            .ok_or(DecodeError::Invalid("historical economics tip"))?;
        if tip.agg.len() as u64 != expected.min(max as u64)
            || medians.0 < params.full_reward_zone
            || medians.1 < params.full_reward_zone
        {
            return Err(DecodeError::Invalid("historical economics inputs"));
        }
        Ok(Self { tip, medians })
    }

    /// The check must use the same parent the caller indexed, including its economic fields.
    pub fn matches_parent(&self, parent: &Header) -> bool {
        self.tip.height == parent.height
            && self.tip.generated == parent.generated
            && self.tip.epochs_proven == parent.epochs_proven
    }

    /// The same rules 2–5 as [`EconState::check_next`], not an alternate validation rule.
    pub fn check_next(&self, params: &Params, header: &Header) -> Result<HeaderEcon, BlockError> {
        EconState::check_next_with_medians(params, &self.tip, self.medians, header)
    }
}

/// The node's header-only chain state: [`EconState`] plus the per-height values the epoch
/// proofs and the anchors need (bounded) and the commitments of the completed epochs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Econ {
    state: EconState,
    /// `(F_min(h), rec_h)` of the last `recent_cap` heights up to the tip, oldest first.
    recent: VecDeque<(u128, ProofDigest)>,
    /// `max(REC_SLOTS, ANCHOR_WINDOW + EPOCH_LEN)`: covers the slots of `P_E` and the anchors.
    recent_cap: usize,
    /// `(R_{last(E)}, A_E)` of every completed epoch.
    epochs: Vec<(ProofDigest, ProofDigest)>,
}

/// Undo record of [`Econ::commit`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EconUndo {
    state: EconStateUndo,
    evicted: Option<(u128, ProofDigest)>,
    completed: bool,
}

impl Econ {
    /// The state after the genesis header (exempt from the header rules, 05 §5.11).
    pub fn genesis(
        params: &Params,
        c: &impl ConsensusCrypto,
        header: &Header,
        block_id: &Id,
    ) -> Result<Self, BlockError> {
        let (state, mut e) = EconState::genesis(params, header)?;
        e.rec = header_record(
            c,
            0,
            block_id,
            &header.state_root,
            e.f_min,
            e.w_prime,
            0,
            0,
            &[],
        );
        let recent_cap = usize::try_from(params.anchor_window.saturating_add(params.epoch_len))
            .unwrap_or(usize::MAX)
            .max(REC_SLOTS);
        let mut econ = Self {
            state,
            recent: VecDeque::new(),
            recent_cap,
            epochs: Vec::new(),
        };
        econ.push_recent(params, c, header, &e);
        Ok(econ)
    }

    /// The header-only state after `headers` (heights `1, 2, …` in order, each the child of
    /// the previous one, the first the child of `genesis`): header rules 2–5 are checked on
    /// every header (rule 1 — encoding, linkage, timestamps, proof of work — is the caller's).
    /// On failure, the height of the first header that breaks a rule.
    pub fn from_headers<'a>(
        params: &Params,
        c: &impl ConsensusCrypto,
        genesis: &Header,
        headers: impl IntoIterator<Item = &'a Header>,
    ) -> Result<Self, (u64, BlockError)> {
        let gid = kd_core::ids::block_id(genesis);
        let mut e = Self::genesis(params, c, genesis, &gid).map_err(|x| (0, x))?;
        for h in headers {
            e.advance(params, c, h).map_err(|x| (h.height, x))?;
        }
        Ok(e)
    }

    /// [`Econ::derive`] and [`Econ::commit`] of the next header.
    pub fn advance(
        &mut self,
        params: &Params,
        c: &impl ConsensusCrypto,
        header: &Header,
    ) -> Result<EconUndo, BlockError> {
        if Some(header.height) != self.tip_height().checked_add(1) {
            return Err(econ_err("header height does not follow"));
        }
        let d = self.derive(params, c, header, &kd_core::ids::block_id(header))?;
        Ok(self.commit(params, c, header, &d))
    }

    /// The rolling state of the header rules.
    pub fn state(&self) -> &EconState {
        &self.state
    }

    /// Height of the last committed header.
    pub fn tip_height(&self) -> u64 {
        self.state.tip.height
    }

    /// `G(tip + 1)`: `generated` of the tip.
    pub fn generated(&self) -> u128 {
        self.state.tip.generated
    }

    /// `epochs_proven` of the tip.
    pub fn epochs_proven(&self) -> u64 {
        self.state.tip.epochs_proven
    }

    /// `AGG[E]` of an unclaimed epoch (the current epoch: its partial sum); 0 otherwise.
    pub fn agg(&self, epoch: u64) -> U256 {
        self.state.tip.agg(epoch)
    }

    /// Index into `recent` of height `h`, if it is still kept.
    fn recent_index(&self, h: u64) -> Option<usize> {
        let back = self.tip_height().checked_sub(h)?;
        let back = usize::try_from(back).ok()?;
        self.recent.len().checked_sub(1)?.checked_sub(back)
    }

    /// `F_min(h)` of one of the last `max(REC_SLOTS, ANCHOR_WINDOW + EPOCH_LEN)` heights up to
    /// the tip (every anchor height is among them).
    pub fn f_min_at(&self, h: u64) -> Option<u128> {
        self.recent.get(self.recent_index(h)?).map(|r| r.0)
    }

    /// `rec_h` of one of the last `max(REC_SLOTS, ANCHOR_WINDOW + EPOCH_LEN)` heights up to
    /// the tip.
    pub fn record(&self, h: u64) -> Option<ProofDigest> {
        self.recent.get(self.recent_index(h)?).map(|r| r.1)
    }

    /// `(R_{last(E)}, A_E)` of a completed epoch.
    pub fn epoch_commitment(&self, epoch: u64) -> Option<(ProofDigest, ProofDigest)> {
        self.epochs.get(usize::try_from(epoch).ok()?).copied()
    }

    /// The chain statement of an epoch proof for `epoch` with positional payee digest `y` and
    /// leaf count `n_leaves` (05 §5.10); `None` if the epoch is not complete on this chain.
    pub fn chain_statement(
        &self,
        epoch: u64,
        y: ProofDigest,
        n_leaves: u64,
    ) -> Option<ChainStatement> {
        let (state_root, accumulator) = self.epoch_commitment(epoch)?;
        Some(ChainStatement {
            epoch,
            state_root,
            accumulator,
            vk: VK_C,
            payees: y,
            n_leaves,
        })
    }

    /// `(M_L, M_S)` for the next block (05 §5.8).
    pub fn medians(&self, params: &Params) -> (u64, u64) {
        self.state.medians(params)
    }

    /// `F_min` of the next block.
    pub fn next_f_min(&self, params: &Params) -> u128 {
        self.state.next_f_min(params)
    }

    /// [`EconState::economics`] on this state.
    pub fn economics(
        &self,
        params: &Params,
        weight: u64,
        fees: u128,
        epochs_proven: u64,
    ) -> Result<HeaderEcon, BlockError> {
        self.state.economics(params, weight, fees, epochs_proven)
    }

    /// Header rules 2–5 of 05 §5.4 for `header` at the next height ([`EconState::check_next`];
    /// rule 1 — encoding, height, parent, timestamps, PoW — is the caller's), and every
    /// header-derived quantity including the header record `rec_h`.
    pub fn derive(
        &self,
        params: &Params,
        c: &impl ConsensusCrypto,
        header: &Header,
        block_id: &Id,
    ) -> Result<HeaderEcon, BlockError> {
        let mut e = self.state.check_next(params, header)?;
        let payouts: Vec<u64> = e.claims.iter().map(|c| c.payout).collect();
        e.rec = header_record(
            c,
            e.height,
            block_id,
            &header.state_root,
            e.f_min,
            e.w_prime,
            header.fees,
            e.cb_total,
            &payouts,
        );
        Ok(e)
    }

    /// Record `(F_min, rec)` of the block just applied to `state` and complete its epoch's
    /// commitment if it is the epoch's last block. Returns the evicted entry and whether an
    /// epoch was completed.
    fn push_recent(
        &mut self,
        params: &Params,
        c: &impl ConsensusCrypto,
        header: &Header,
        e: &HeaderEcon,
    ) -> (Option<(u128, ProofDigest)>, bool) {
        self.recent.push_back((e.f_min, e.rec));
        let evicted = if self.recent.len() > self.recent_cap {
            self.recent.pop_front()
        } else {
            None
        };
        let epoch = e.height / params.epoch_len.max(1);
        if last_of(params, epoch) != Some(e.height) {
            return (evicted, false);
        }
        let prev = epoch
            .checked_sub(1)
            .and_then(|p| self.epoch_commitment(p))
            .map_or([0; 52], |x| x.1);
        let p_e = record_root(c, params, epoch, |h| self.record(h)).unwrap_or([0; 52]);
        self.epochs
            .push((header.state_root, accumulate(c, &prev, &p_e, epoch)));
        (evicted, true)
    }

    /// Apply a derived header (from [`Econ::derive`] on this state).
    pub fn commit(
        &mut self,
        params: &Params,
        c: &impl ConsensusCrypto,
        header: &Header,
        e: &HeaderEcon,
    ) -> EconUndo {
        let state = self.state.apply(params, header, e);
        let (evicted, completed) = self.push_recent(params, c, header, e);
        EconUndo {
            state,
            evicted,
            completed,
        }
    }

    /// Revert the last [`Econ::commit`].
    pub fn undo(&mut self, u: EconUndo) {
        if u.completed {
            self.epochs.pop();
        }
        self.recent.pop_back();
        if let Some(r) = u.evicted {
            self.recent.push_front(r);
        }
        self.state.undo(u.state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_rule() {
        assert_eq!(split_payout(100, &[1, 1, 1]), Some(vec![34, 33, 33]));
        assert_eq!(split_payout(100, &[1, 2, 2]), Some(vec![20, 40, 40]));
        assert_eq!(split_payout(101, &[1, 2, 2]), Some(vec![20, 41, 40]));
        assert_eq!(split_payout(0, &[5, 7]), Some(vec![0, 0]));
        assert_eq!(split_payout(7, &[3]), Some(vec![7]));
        assert_eq!(split_payout(u64::MAX, &[1, (1 << 30) - 2]), {
            let a = u64::try_from(u128::from(u64::MAX) / ((1 << 30) - 1)).unwrap_or(0);
            let b = u64::MAX - a;
            Some(vec![a, b])
        });
        assert_eq!(split_payout(5, &[]), None);
        for (p, u) in [(999_999u64, vec![2u64, 5, 5, 2, 7]), (1, vec![2, 2])] {
            let v = split_payout(p, &u).unwrap_or_default();
            assert_eq!(v.iter().sum::<u64>(), p);
        }
    }

    /// The state after genesis, moved to tip height `tip` without headers (only the height
    /// and the unclaimed epochs matter to the rule-order checks below).
    fn econ_at(params: &Params, tip: u64) -> EconState {
        let c = crate::crypto::PoseidonCrypto;
        let (g, _) = crate::state::genesis_block(params, &c, [0; 32]);
        let (mut e, _) = EconState::genesis(params, &g).expect("genesis econ");
        e.tip.height = tip;
        e.tip.agg = vec![U256::ZERO; usize::try_from(tip / params.epoch_len + 1).expect("n")];
        assert!(e.tip.is_consistent(params));
        e
    }

    /// 05 §5.4: "the checks of rules 2–5 are evaluated in the order listed". A header that
    /// breaks rule 3 and rule 4 reports rule 3 (as the Python reference does).
    #[test]
    fn rule_3_is_reported_before_rule_4() {
        let p = Params::devnet();
        assert_eq!((p.epoch_len, p.epoch_min_depth), (20, 3));
        // h = 21: epoch 0 (last 19) is claimable from 22 on; and fees > G(h) = 0.
        let e = econ_at(&p, 20);
        assert_eq!(
            e.economics(&p, 1000, 1, 1),
            Err(econ_err("epoch claimed before EPOCH_MIN_DEPTH"))
        );
        // Each rule alone.
        assert_eq!(
            e.economics(&p, 1000, 0, 1),
            Err(econ_err("epoch claimed before EPOCH_MIN_DEPTH"))
        );
        assert_eq!(
            e.economics(&p, 1000, 1, 0),
            Err(econ_err("fees above G(h)"))
        );
        // h = 41: epoch 0 is claimable with a payout ≥ 2^64 (rule 4), epoch 1 (last 39) is
        // claimed too early (rule 3): rule 3 is reported, not the payout of the first claim.
        let mut e = econ_at(&p, 40);
        e.tip.agg[0] = U256::from(1u8) << 100;
        assert_eq!(
            e.economics(&p, 1000, 0, 2),
            Err(econ_err("epoch claimed before EPOCH_MIN_DEPTH"))
        );
        assert_eq!(e.economics(&p, 1000, 0, 1), Err(econ_err("payout >= 2^64")));
    }

    /// D149: header rule 2 bounds a block by `2 · M_S` with `M_S ≤ SHORT_TERM_CAP · M_L`, so a
    /// block heavier than `20 · M_L` is rejected however heavy the recent blocks are; with
    /// Monero's cap 50 the same window would admit `80 · Z`.
    #[test]
    fn block_over_the_short_term_cap_is_rejected() {
        let p = Params::mainnet();
        let z = p.full_reward_zone;
        let mut e = econ_at(&p, p.slow_start);
        for _ in 0..crate::params::SHORT_TERM_WINDOW {
            e.windows.push(40 * z, z);
        }
        assert_eq!(e.medians(&p), (z, 10 * z));
        assert!(e.economics(&p, 20 * z, 0, 0).is_ok());
        assert_eq!(
            e.economics(&p, 20 * z + 1, 0, 0),
            Err(BlockError::Weight {
                weight: 20 * z + 1,
                max: 20 * z
            })
        );
        let old = Params {
            short_term_cap: 50,
            ..p.clone()
        };
        assert_eq!(e.medians(&old), (z, 40 * z));
        assert!(e.economics(&old, 80 * z, 0, 0).is_ok());
        // The cap follows the long-term median: M_L = 3·Z allows M_S = 30·Z.
        let mut e = econ_at(&p, p.slow_start);
        for _ in 0..crate::params::LONG_TERM_WINDOW / 2 + 1 {
            e.windows.push(40 * z, 3 * z);
        }
        assert_eq!(e.medians(&p), (3 * z, 30 * z));
        assert!(e.economics(&p, 60 * z, 0, 0).is_ok());
        assert!(matches!(
            e.economics(&p, 60 * z + 1, 0, 0),
            Err(BlockError::Weight { .. })
        ));
    }

    /// D148: the next block's minimum fee per weight unit is `⌈10 · base_full · Z / (1000 ·
    /// M_L²)⌉`.
    #[test]
    fn next_minimum_fee_uses_ten_per_mille() {
        let p = Params::mainnet();
        let z = u128::from(p.full_reward_zone);
        let e = econ_at(&p, 0);
        let bf = base_full(0);
        assert_eq!(e.next_f_min(&p), (10 * bf * z).div_ceil(1000 * z * z));
    }

    #[test]
    fn last_of_epochs() {
        let p = Params::devnet();
        assert_eq!(last_of(&p, 0), Some(p.epoch_len - 1));
        assert_eq!(last_of(&p, 2), Some(3 * p.epoch_len - 1));
        assert_eq!(last_of(&p, u64::MAX), None);
    }

    /// Past `max(REC_SLOTS, ANCHOR_WINDOW + EPOCH_LEN)` heights the node's state forgets the
    /// oldest `F_min`/`rec` values; undoing blocks across that bound restores exactly the
    /// state built from the headers alone, and the epoch commitments match too.
    #[test]
    fn recent_values_are_bounded_and_undo_is_exact() {
        let p = Params::devnet();
        let c = crate::crypto::PoseidonCrypto;
        let (g, _) = crate::state::genesis_block(&p, &c, [0; 32]);
        let mut econ = Econ::genesis(&p, &c, &g, &kd_core::ids::block_id(&g)).expect("genesis");
        let mut headers = vec![g];
        let mut undos = Vec::new();
        let n = REC_SLOTS as u64 + 3 * p.epoch_len + 7;
        for _ in 0..n {
            let prev = headers.last().expect("prev").clone();
            let h = prev.height + 1;
            let mut ep = econ.epochs_proven();
            if last_of(&p, ep).expect("last") + p.epoch_min_depth <= h {
                ep += 1;
            }
            // Each claim weighs EPOCH_PROOF_WEIGHT (W' ≥ 0, rule 5).
            let weight = 5_000 + (ep - econ.epochs_proven()) * p.epoch_proof_weight;
            let e = econ.economics(&p, weight, 0, ep).expect("economics");
            let gmax =
                U256::from(e.g) + U256::from(e.agg) + U256::from(e.payout_sum()) + e.miner_cap
                    - e.claimed;
            let hd = Header {
                height: h,
                timestamp: prev.timestamp + 120,
                prev_id: kd_core::ids::block_id(&prev),
                tx_root: [0; 48],
                witness_root: [0; 48],
                state_root: [h.to_le_bytes()[0] & 0x0f; 52],
                epoch_root: [0; 48],
                weight,
                fees: 0,
                generated: u128::try_from(gmax).expect("G"),
                epochs_proven: ep,
                nonce: 0,
            };
            undos.push(econ.advance(&p, &c, &hd).expect("honest header"));
            headers.push(hd);
        }
        assert!(econ.epochs_proven() > 50);
        assert_eq!(econ.recent.len(), REC_SLOTS);
        assert_eq!(econ.f_min_at(n - REC_SLOTS as u64), None);
        assert!(econ.f_min_at(n - REC_SLOTS as u64 + 1).is_some());
        assert!(econ.record(n).is_some() && econ.record(n + 1).is_none());
        // Undo 3 epochs and a bit: back below the first eviction.
        for _ in 0..(3 * p.epoch_len + 9) {
            econ.undo(undos.pop().expect("undo"));
            headers.pop();
            let tip = headers.len() - 1;
            if tip % 13 == 0 || tip < REC_SLOTS {
                let fresh = Econ::from_headers(&p, &c, &headers[0], &headers[1..]).expect("fresh");
                assert_eq!(econ, fresh, "tip {tip}");
            }
        }
        assert!(econ.tip_height() < REC_SLOTS as u64);
        assert_eq!(econ.f_min_at(0), Some(f_min(&p, 0, p.full_reward_zone)));
    }

    /// The tip encoding round-trips, is canonical and refuses truncated, over-long and
    /// inconsistent inputs without panicking.
    #[test]
    fn tip_encoding() {
        let p = Params::devnet();
        let t = EconTip {
            height: 45,
            generated: u128::MAX,
            epochs_proven: 1,
            agg: vec![U256::from(7u8), U256::MAX],
        };
        assert!(t.is_consistent(&p));
        let b = t.encode();
        let mut r = Reader::new(&b);
        assert_eq!(EconTip::read(&mut r).as_ref(), Ok(&t));
        assert!(r.finish().is_ok());
        for cut in 0..b.len() {
            let mut r = Reader::new(&b[..cut]);
            assert!(
                EconTip::read(&mut r).and_then(|_| r.finish()).is_err(),
                "cut {cut}"
            );
        }
        // A count above height + 1, a zero count, and a count beyond the remaining bytes.
        for (n, extra) in [(47u64, 0usize), (0, 0), (3, 64)] {
            let mut w = Writer::new();
            w.varint(45);
            w.varint_u128(1);
            w.varint(1);
            w.varint(n);
            w.bytes(&vec![0; extra]);
            assert!(
                EconTip::read(&mut Reader::new(&w.into_bytes())).is_err(),
                "n {n}"
            );
        }
        // Consistency with the parameters: epoch(45) = 2, so epochs 1 … 2.
        let short = EconTip {
            agg: vec![U256::ZERO],
            ..t.clone()
        };
        assert!(!short.is_consistent(&p));
        let ahead = EconTip {
            epochs_proven: 3,
            ..t
        };
        assert!(!ahead.is_consistent(&p));
    }
}
