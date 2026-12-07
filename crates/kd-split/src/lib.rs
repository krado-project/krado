//! `kd-split` — the P2Pool payout split (spec 06 §6.12.5, D166; non-consensus).
//!
//! A miner total `M` (atomic units) is split among weighted payout destinations:
//!
//! - **exact mode** when there are at most `Q_eff = min(Q, ⌊M / MIN_COINBASE_OUTPUT⌋)` entries
//!   and every exact amount `v_i = ⌊C_i·M/T⌋ − ⌊C_{i−1}·M/T⌋` is at least
//!   `MIN_COINBASE_OUTPUT`;
//! - otherwise **sampled mode**: systematic sampling of `Q_eff` quanta of `q = ⌊M / Q_eff⌋`
//!   with the offset `u = int_le(seed) mod T`, the remainder `r = M − Q_eff·q` added to the
//!   entry with the most quanta (the lowest index among equals).
//!
//! The function is shared by `kradod` (template option `miner_split`, 07 §7.8) and
//! `krado-p2pool` (share rule 5, 06 §6.12.3), so both compute byte-identical coinbases. It is
//! pure, integer-only and never panics on its inputs.

use std::collections::BTreeMap;

use ruint::aliases::U256;

/// A payment destination (canonical 52-byte wide digest, 02 §2.2, D338, D369).
pub type Pd = [u8; 52];

/// Most entries a split accepts (the PPLNS window has at most `W_MAX · (1 + MAX_UNCLES)` =
/// 10 800 contributions; the bound leaves room for other chains' parameters).
pub const MAX_ENTRIES: usize = 16_384;

/// Bit bound on the total weight `T` (so that `Q·C_i` and `C_i·M` fit 256 bits with room).
pub const MAX_TOTAL_BITS: usize = 192;

/// One entry of the split: a destination and its summed weight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Payment destination.
    pub pd: Pd,
    /// Summed weight (any non-negative integer; the total is bounded by [`MAX_TOTAL_BITS`]).
    pub weight: U256,
}

/// Which mode produced the outputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// `M = 0`: no miner output.
    None,
    /// Exact proportional amounts.
    Exact,
    /// Systematic sampling of `Q_eff` quanta.
    Sampled,
}

/// A computed split: the mode and the miner outputs in entry order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Split {
    /// The mode.
    pub mode: Mode,
    /// `(pd, value)` per entry that gets an output, in entry order.
    pub outputs: Vec<(Pd, u64)>,
}

/// Errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SplitError {
    /// No entries, or more than [`MAX_ENTRIES`].
    #[error("entry count out of range")]
    EntryCount,
    /// Entries are not strictly ascending by `pd`.
    #[error("entries not strictly ascending by pd")]
    Order,
    /// The total weight is zero or not below `2^MAX_TOTAL_BITS`.
    #[error("total weight out of range")]
    Total,
    /// `M > 0` but `Q_eff = 0`: no split pays every output at least `MIN_COINBASE_OUTPUT`.
    #[error("miner total below the minimum coinbase output")]
    NoValidSplit,
    /// `Q = 0`.
    #[error("zero quanta")]
    ZeroQ,
}

/// Sums contributions per `pd` into entries sorted by `pd` ascending (as 32-byte strings).
/// Fails on more than [`MAX_ENTRIES`] distinct destinations or a total of [`MAX_TOTAL_BITS`]
/// bits or more.
pub fn aggregate<I>(contributions: I) -> Result<Vec<Entry>, SplitError>
where
    I: IntoIterator<Item = (Pd, U256)>,
{
    let mut m: BTreeMap<Pd, U256> = BTreeMap::new();
    let mut total = U256::ZERO;
    for (pd, w) in contributions {
        total = total.checked_add(w).ok_or(SplitError::Total)?;
        if total.bit_len() > MAX_TOTAL_BITS {
            return Err(SplitError::Total);
        }
        let e = m.entry(pd).or_insert(U256::ZERO);
        *e += w;
        if m.len() > MAX_ENTRIES {
            return Err(SplitError::EntryCount);
        }
    }
    Ok(m.into_iter()
        .map(|(pd, weight)| Entry { pd, weight })
        .collect())
}

/// `Q_eff = min(q, ⌊m / min_out⌋)` (`min_out = 0`: `q`).
pub fn q_eff(m: u64, q: u32, min_out: u64) -> u64 {
    let by_min = m.checked_div(min_out).unwrap_or(u64::MAX);
    u64::from(q).min(by_min)
}

/// The split of `m` among `entries` (strictly ascending by `pd`) with `q` quanta, the
/// minimum output `min_out` and the 32-byte `seed` (06 §6.12.5).
pub fn split(
    m: u64,
    entries: &[Entry],
    seed: &[u8; 32],
    q: u32,
    min_out: u64,
) -> Result<Split, SplitError> {
    if entries.is_empty() || entries.len() > MAX_ENTRIES {
        return Err(SplitError::EntryCount);
    }
    if entries.windows(2).any(|w| w[0].pd >= w[1].pd) {
        return Err(SplitError::Order);
    }
    if q == 0 {
        return Err(SplitError::ZeroQ);
    }
    let mut total = U256::ZERO;
    for e in entries {
        total = total.checked_add(e.weight).ok_or(SplitError::Total)?;
    }
    if total.is_zero() || total.bit_len() > MAX_TOTAL_BITS {
        return Err(SplitError::Total);
    }
    if m == 0 {
        return Ok(Split {
            mode: Mode::None,
            outputs: Vec::new(),
        });
    }
    let qe = q_eff(m, q, min_out);
    if qe == 0 {
        return Err(SplitError::NoValidSplit);
    }
    let mu = U256::from(m);
    // Exact mode.
    if entries.len() as u64 <= qe {
        let mut out = Vec::with_capacity(entries.len());
        let mut prev = U256::ZERO;
        let mut c = U256::ZERO;
        let mut ok = true;
        for e in entries {
            c += e.weight;
            // C_i · M < 2^192 · 2^64: fits.
            let cur = c * mu / total;
            let v = u64::try_from(cur - prev).unwrap_or(u64::MAX);
            prev = cur;
            if v < min_out {
                ok = false;
                break;
            }
            out.push((e.pd, v));
        }
        if ok {
            return Ok(Split {
                mode: Mode::Exact,
                outputs: out,
            });
        }
    }
    // Sampled mode.
    let quantum = m / qe;
    let rem = m - qe * quantum;
    let u = U256::from_le_bytes(*seed) % total;
    let qe_u = U256::from(qe);
    // #{ j ∈ [0, qe) : u + j·T < x }.
    let below = |x: U256| -> u64 {
        if x <= u {
            return 0;
        }
        let n = (x - u).div_ceil(total);
        u64::try_from(n.min(qe_u)).unwrap_or(qe)
    };
    let mut counts = Vec::with_capacity(entries.len());
    let mut c = U256::ZERO;
    let mut lo = 0u64;
    for e in entries {
        c += e.weight;
        let hi = below(qe_u * c);
        counts.push(hi.saturating_sub(lo));
        lo = hi;
    }
    // The entry with the most quanta, the lowest index among equals.
    let mut best = 0usize;
    for (i, &n) in counts.iter().enumerate() {
        if n > counts[best] {
            best = i;
        }
    }
    let mut out = Vec::new();
    for (i, (e, &n)) in entries.iter().zip(&counts).enumerate() {
        if n == 0 {
            continue;
        }
        // n · quantum ≤ qe · quantum ≤ m.
        let mut v = n * quantum;
        if i == best {
            v += rem;
        }
        out.push((e.pd, v));
    }
    Ok(Split {
        mode: Mode::Sampled,
        outputs: out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pd(b: u8) -> Pd {
        [b; 52]
    }

    fn entries(ws: &[(u8, u64)]) -> Vec<Entry> {
        ws.iter()
            .map(|&(b, w)| Entry {
                pd: pd(b),
                weight: U256::from(w),
            })
            .collect()
    }

    #[test]
    fn exact_split_sums_to_m() {
        let e = entries(&[(1, 3), (2, 5), (3, 7)]);
        let s = split(15_000_000, &e, &[0; 32], 256, 1_000_000).expect("split");
        assert_eq!(s.mode, Mode::Exact);
        assert_eq!(
            s.outputs,
            vec![(pd(1), 3_000_000), (pd(2), 5_000_000), (pd(3), 7_000_000)]
        );
        let s = split(10_000_001, &e, &[0; 32], 256, 1_000_000).expect("split");
        assert_eq!(s.outputs.iter().map(|o| o.1).sum::<u64>(), 10_000_001);
    }

    #[test]
    fn small_entry_forces_sampling() {
        let e = entries(&[(1, 1), (2, 1_000_000)]);
        let s = split(100_000_000, &e, &[7; 32], 256, 1_000_000).expect("split");
        assert_eq!(s.mode, Mode::Sampled);
        assert_eq!(s.outputs.iter().map(|o| o.1).sum::<u64>(), 100_000_000);
        assert!(s.outputs.len() <= 2);
    }

    #[test]
    fn q_eff_fallback_and_errors() {
        let e = entries(&[(1, 1), (2, 1)]);
        // M = 1.5 · MIN: Q_eff = 1, one quantum to one entry.
        let s = split(1_500_000, &e, &[3; 32], 256, 1_000_000).expect("split");
        assert_eq!(s.mode, Mode::Sampled);
        assert_eq!(s.outputs.len(), 1);
        assert_eq!(s.outputs[0].1, 1_500_000);
        assert_eq!(
            split(999_999, &e, &[3; 32], 256, 1_000_000),
            Err(SplitError::NoValidSplit)
        );
        assert_eq!(
            split(0, &e, &[3; 32], 256, 1_000_000).map(|s| s.mode),
            Ok(Mode::None)
        );
        assert_eq!(split(5, &[], &[0; 32], 256, 1), Err(SplitError::EntryCount));
        let bad = entries(&[(2, 1), (1, 1)]);
        assert_eq!(split(5, &bad, &[0; 32], 256, 1), Err(SplitError::Order));
        let zero = entries(&[(1, 0)]);
        assert_eq!(split(5, &zero, &[0; 32], 256, 1), Err(SplitError::Total));
        assert_eq!(split(5, &e, &[0; 32], 0, 1), Err(SplitError::ZeroQ));
    }

    #[test]
    fn aggregate_sums_and_sorts() {
        let a = aggregate([
            (pd(3), U256::from(1u8)),
            (pd(1), U256::from(2u8)),
            (pd(3), U256::from(4u8)),
        ])
        .expect("aggregate");
        assert_eq!(a, entries(&[(1, 2), (3, 5)]));
        let huge = U256::from(1u8) << 191;
        assert!(aggregate([(pd(1), huge), (pd(2), huge)]).is_err());
    }

    #[test]
    fn sampled_counts_are_within_one_quantum() {
        // 300 entries (more than Q): sampled. Every count is ⌊Q·w/T⌋ or ⌈Q·w/T⌉.
        let e: Vec<Entry> = (0..300u32)
            .map(|i| {
                let mut p = [0u8; 52];
                p[..4].copy_from_slice(&i.to_be_bytes());
                Entry {
                    pd: p,
                    weight: U256::from(1 + (i % 7) * 1000),
                }
            })
            .collect();
        let t: u64 = e.iter().map(|x| x.weight.to::<u64>()).sum();
        for s in 0..20u8 {
            let m = 256 * 1_000_003u64 + 17;
            let out = split(m, &e, &[s; 32], 256, 1_000_000).expect("split");
            assert_eq!(out.mode, Mode::Sampled);
            assert_eq!(out.outputs.iter().map(|o| o.1).sum::<u64>(), m);
            let quantum = m / 256;
            let mut idx = 0;
            for x in &e {
                let w = x.weight.to::<u64>();
                let n = match out.outputs.get(idx) {
                    Some(o) if o.0 == x.pd => {
                        idx += 1;
                        o.1 / quantum
                    }
                    _ => 0,
                };
                let lo = 256 * w / t;
                let hi = (256 * w).div_ceil(t);
                assert!(n >= lo && n <= hi, "count {n} not in [{lo}, {hi}]");
            }
        }
    }

    proptest::proptest! {
        #[test]
        fn split_always_pays_exactly_m(
            ws in proptest::collection::vec(0u64..1_000_000_000, 1..400),
            m in 0u64..u64::MAX,
            seed in proptest::array::uniform32(proptest::prelude::any::<u8>()),
            q in 1u32..600,
        ) {
            let e: Vec<Entry> = ws.iter().enumerate().map(|(i, &w)| {
                let mut p = [0u8; 52];
                p[..2].copy_from_slice(&u16::try_from(i).unwrap_or(0).to_be_bytes());
                Entry { pd: p, weight: U256::from(w) }
            }).collect();
            let total: u64 = ws.iter().sum();
            match split(m, &e, &seed, q, 1_000_000) {
                Ok(s) => {
                    proptest::prop_assert!(total > 0);
                    proptest::prop_assert_eq!(s.outputs.iter().map(|o| u128::from(o.1)).sum::<u128>(), u128::from(m));
                    proptest::prop_assert!(s.outputs.len() as u64 <= u64::from(q));
                    if s.mode != Mode::None {
                        proptest::prop_assert!(s.outputs.iter().all(|o| o.1 >= 1_000_000));
                    }
                }
                Err(SplitError::Total) => proptest::prop_assert_eq!(total, 0),
                Err(SplitError::NoValidSplit) => proptest::prop_assert!(m > 0 && m < 1_000_000),
                Err(e) => proptest::prop_assert!(false, "unexpected {e:?}"),
            }
        }
    }
}
