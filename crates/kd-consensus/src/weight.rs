//! Block weight, medians, penalty and fees (spec 05 §5.8).

use ruint::aliases::U256;

use crate::params::{LONG_TERM_WINDOW, Params, SHORT_TERM_WINDOW};
use crate::reward::base_full;

/// Median as defined in spec 05 §5.8: odd length → middle element, even length → floor of the
/// mean of the two middle elements. Returns `None` for an empty list.
pub fn median(values: &[u64]) -> Option<u64> {
    if values.is_empty() {
        return None;
    }
    let mut v = values.to_vec();
    v.sort_unstable();
    let n = v.len();
    if n % 2 == 1 {
        Some(v[n / 2])
    } else {
        let a = u128::from(v[n / 2 - 1]);
        let b = u128::from(v[n / 2]);
        u64::try_from((a + b) / 2).ok()
    }
}

/// Median over a window of `window` values, where `recent` holds the values of the blocks
/// immediately before the current block (oldest first, at most `window` of them) and missing
/// positions before genesis are filled with `fill`.
pub fn padded_window_median(recent: &[u64], window: usize, fill: u64) -> u64 {
    let start = recent.len().saturating_sub(window);
    let mut v: Vec<u64> = recent[start..].to_vec();
    v.resize(window.max(v.len()), fill);
    median(&v).unwrap_or(fill)
}

/// `M_L(h) = max(Z, median(LTW over the 100 000 blocks before h))`.
pub fn long_term_median(params: &Params, recent_ltw: &[u64]) -> u64 {
    let z = params.full_reward_zone;
    padded_window_median(recent_ltw, LONG_TERM_WINDOW, z).max(z)
}

/// Long-term weight of a block: `min(block_weight, floor(14 · M_L(b) / 10))`, where `M_L(b)` is
/// the long-term median for that block.
pub fn long_term_weight(block_weight: u64, m_l: u64) -> u64 {
    let cap = u128::from(m_l) * 14 / 10;
    let cap = u64::try_from(cap).unwrap_or(u64::MAX);
    block_weight.min(cap)
}

/// `M_S(h) = min(max(Z, median(weights over the 100 blocks before h)), SHORT_TERM_CAP · M_L(h))`
/// (D149).
pub fn short_term_median(params: &Params, recent_weights: &[u64], m_l: u64) -> u64 {
    let z = params.full_reward_zone;
    let m = padded_window_median(recent_weights, SHORT_TERM_WINDOW, z).max(z);
    m.min(short_term_cap(params, m_l))
}

/// The largest short-term median while the long-term median is `m_l`:
/// `SHORT_TERM_CAP · M_L` (05 §5.8, D149), saturating at `u64::MAX`.
pub fn short_term_cap(params: &Params, m_l: u64) -> u64 {
    u64::try_from(u128::from(m_l) * u128::from(params.short_term_cap)).unwrap_or(u64::MAX)
}

/// Maximum block weight at `height`: `2 · M_S`, and `Z` during slow start.
pub fn max_block_weight(params: &Params, height: u64, m_s: u64) -> u64 {
    if height < params.slow_start {
        params.full_reward_zone.min(m_s.saturating_mul(2))
    } else {
        m_s.saturating_mul(2)
    }
}

/// Largest maximum block weight reachable while the long-term median is `m_l`:
/// `M_S ≤ SHORT_TERM_CAP · M_L`, so `2 · SHORT_TERM_CAP · M_L` (spec 05 §5.8).
pub fn max_block_weight_bound(params: &Params, m_l: u64) -> u64 {
    m_l.saturating_mul(params.short_term_cap.saturating_mul(2))
}

/// Upper bound on the encoded size in bytes of a block (header, permanent body, witnesses) of
/// weight at most `max_weight`. Header and coinbase cost `PERM_MULT` units per byte, epoch
/// proofs one unit per byte, and a transaction of nominal weight `n` carries at most
/// `tx_bytes + WITNESS_MAX ≤ n · WITNESS_DISCOUNT` bytes; one more byte per unit covers the
/// length prefixes (every transaction weighs at least 211 units). Not a consensus rule: used
/// to size buffers (RPC bodies).
pub fn max_block_bytes(params: &Params, max_weight: u64) -> u64 {
    if params.perm_mult == 0 {
        return u64::MAX;
    }
    let per_unit = params.witness_discount.max(1).saturating_add(1);
    max_weight.saturating_mul(per_unit)
}

/// Reward penalty: `floor(R · (2·M·W − W²) / M²)` if `W > M`, else `R`. For `W ≥ 2M` the result
/// is 0 (such blocks are invalid anyway).
pub fn penalty(reward: u128, weight: u64, m: u64) -> u128 {
    if weight <= m || m == 0 {
        return reward;
    }
    let w = U256::from(weight);
    let m = U256::from(m);
    let two_mw = U256::from(2u8) * m * w;
    let w2 = w * w;
    if w2 >= two_mw {
        return 0;
    }
    let num = U256::from(reward) * (two_mw - w2);
    let r = num / (m * m);
    u128::try_from(r).unwrap_or(0)
}

/// Minimum fee per weight unit: `max(1, ceil(FEE_NUM · base_full(G) · Z / (FEE_DEN · M_L²)))`.
pub fn f_min(params: &Params, generated: u128, m_l: u64) -> u128 {
    let num = U256::from(params.fee_num)
        * U256::from(base_full(generated))
        * U256::from(params.full_reward_zone);
    let m_l = U256::from(m_l.max(1));
    let den = U256::from(params.fee_den.max(1)) * m_l * m_l;
    let q = num.div_ceil(den);
    u128::try_from(q).unwrap_or(u128::MAX).max(1)
}

/// Nominal weight of a transaction (05 §5.8): `PERM_MULT · tx_bytes + ceil(WITNESS_MAX /
/// WITNESS_DISCOUNT)`.
pub fn nominal_weight(params: &Params, tx_bytes: u64, witness_max: u64) -> u64 {
    let perm = tx_bytes.saturating_mul(params.perm_mult);
    let wit = witness_max.div_ceil(params.witness_discount.max(1));
    perm.saturating_add(wit)
}

/// Implied fee: `FEE_TIERS[tier] · F_min(anchor) · nominal_weight`. `None` on an invalid tier or
/// overflow.
pub fn implied_fee(params: &Params, tier: usize, f_min_anchor: u128, nominal: u64) -> Option<u128> {
    let mult = u128::from(*params.fee_tiers.get(tier)?);
    mult.checked_mul(f_min_anchor)?
        .checked_mul(u128::from(nominal))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn block_byte_bound_covers_every_weight_unit_as_witness_bytes() {
        let p = Params::mainnet();
        let z = p.full_reward_zone;
        assert_eq!(max_block_weight_bound(&p, z), 20 * z);
        assert_eq!(max_block_weight_bound(&p, u64::MAX), u64::MAX);
        // A transaction at its nominal weight with a witness of exactly WITNESS_MAX (the
        // smallest and the largest transaction of 03 §3.5).
        let n = nominal_weight(&p, 211, p.witness_max[0]);
        assert!(max_block_bytes(&p, n) >= 211 + p.witness_max[0] + 10);
        let r = nominal_weight(&p, 2667, p.witness_max[1]);
        assert!(max_block_bytes(&p, r) >= 2667 + p.witness_max[1] + 10);
        // Epoch proofs and header bytes weigh at least one unit per byte.
        assert!(max_block_bytes(&p, 1000) >= 1000);
        assert_eq!(max_block_bytes(&p, u64::MAX), u64::MAX);
    }

    /// The nominal weights of 03 §3.5 (05 §5.8; Q128 proofs, D351, D392), and the transactions of
    /// one kind that fit a block of weight `Z` (D352). D385 (with the slot): 167 831 / 185 751 /
    /// 187 056, 23 / 21 / 21 per Z; D374 (285 queries): 298 493 / 316 413 / 331 236, 13 / 12 / 12.
    #[test]
    fn nominal_weights_of_the_spec() {
        let p = Params::mainnet();
        let z = p.full_reward_zone;
        for (bytes, shape, nominal, per_z) in [
            (211, 0, 138_544, 28),
            (1331, 0, 156_464, 25),
            (427, 1, 170_160, 23),
        ] {
            let w = nominal_weight(&p, bytes, p.witness_max[shape]);
            assert_eq!(w, nominal, "{bytes}-byte transaction");
            assert_eq!(z / w, per_z, "{bytes}-byte transactions per Z");
        }
        // V1 (D154) with the same transactions: 82 224 / 100 144 / 92 439, 48 / 39 / 43 per Z.
        let v1 = Params {
            witness_max: [315_392, 342_426],
            ..p
        };
        for (bytes, shape, nominal, per_z) in [
            (211, 0, 82_224, 48),
            (1331, 0, 100_144, 39),
            (427, 1, 92_439, 43),
        ] {
            let w = nominal_weight(&v1, bytes, v1.witness_max[shape]);
            assert_eq!(w, nominal, "V1, {bytes}-byte transaction");
            assert_eq!(z / w, per_z, "V1, {bytes}-byte transactions per Z");
        }
    }

    /// D352: the bytes a block can carry per weight unit do not depend on `WITNESS_MAX`, so a
    /// block of weight `2 · Z` (the largest at the minimum median) still fits one frame of the
    /// peer protocol (`MAX_FRAME_LEN` = 32 MiB, 06 §6.2): its witnesses take at most
    /// `WITNESS_DISCOUNT` bytes per unit.
    #[test]
    fn a_block_at_twice_z_fits_one_frame() {
        let p = Params::mainnet();
        let max_frame: u64 = 32 * 1024 * 1024;
        let witness_bytes = 2 * p.full_reward_zone * p.witness_discount;
        assert_eq!(witness_bytes, 32_000_000);
        assert!(witness_bytes < max_frame);
        // Every whole transaction carries less than WITNESS_DISCOUNT + 1 bytes per unit.
        for (bytes, shape) in [(211, 0), (1331, 0), (427, 1), (2667, 1)] {
            let w = nominal_weight(&p, bytes, p.witness_max[shape]);
            assert!(bytes + p.witness_max[shape] <= w * p.witness_discount);
        }
        // D363: a claim (epoch-proof object, payee section included) also carries at most
        // WITNESS_DISCOUNT bytes per unit, so a block made of claims fits one frame as well.
        let claim = kd_core::types::MAX_EPOCH_PROOF_OBJECT_BYTES as u64;
        assert!(claim <= p.epoch_proof_weight * p.witness_discount);
        // D388: 2Z / EPOCH_PROOF_WEIGHT = 6 claims by weight; MAX_EPOCH_PROOFS_PER_BLOCK caps a
        // block at 4, and even 6 maximal claims fit one frame.
        let claims = 2 * p.full_reward_zone / p.epoch_proof_weight;
        assert_eq!(claims, 6);
        assert!(claims * claim < max_frame);
        // One claim fits a slow-start block (weight Z) with room for transactions.
        assert!(p.epoch_proof_weight < p.full_reward_zone);
    }

    #[test]
    fn median_rules() {
        assert_eq!(median(&[]), None);
        assert_eq!(median(&[5]), Some(5));
        assert_eq!(median(&[1, 4]), Some(2));
        assert_eq!(median(&[3, 1, 2]), Some(2));
        assert_eq!(median(&[u64::MAX, u64::MAX]), Some(u64::MAX));
    }

    #[test]
    fn window_padding_with_z() {
        let p = Params::mainnet();
        let z = p.full_reward_zone;
        // A few huge early blocks cannot move the median: the window is padded with Z.
        let recent = vec![z * 8; 49];
        assert_eq!(short_term_median(&p, &recent, z), z);
        let recent = vec![z * 8; 51];
        assert_eq!(short_term_median(&p, &recent, z), z * 8);
    }

    /// D149: `M_S ≤ SHORT_TERM_CAP · M_L` (10, Monero's 50 before), so a block weighs at most
    /// `20 · M_L` however heavy the recent blocks are.
    #[test]
    fn short_term_median_is_capped_at_ten_long_term_medians() {
        let p = Params::mainnet();
        let z = p.full_reward_zone;
        assert_eq!(p.short_term_cap, 10);
        let heavy = vec![z * 40; 100];
        assert_eq!(short_term_median(&p, &heavy, z), 10 * z);
        assert_eq!(short_term_median(&p, &heavy, 3 * z), 30 * z);
        assert_eq!(short_term_median(&p, &heavy, 5 * z), 40 * z);
        let at_cap = vec![10 * z; 100];
        assert_eq!(short_term_median(&p, &at_cap, z), 10 * z);
        let above = vec![10 * z + 1; 100];
        assert_eq!(short_term_median(&p, &above, z), 10 * z);
        let m_s = short_term_median(&p, &heavy, z);
        assert_eq!(max_block_weight(&p, p.slow_start, m_s), 20 * z);
        assert_eq!(max_block_weight_bound(&p, z), 20 * z);
        // The cap saturates instead of overflowing; the old cap is one parameter away.
        assert_eq!(short_term_median(&p, &[u64::MAX; 100], u64::MAX), u64::MAX);
        let old = Params {
            short_term_cap: 50,
            ..p
        };
        assert_eq!(short_term_median(&old, &heavy, z), 40 * z);
    }

    /// D148: `F_min = ⌈10 · base_full · Z / (1000 · M_L²)⌉`: at `M_L = Z` a full block at tier 1
    /// pays 1 % of the full reward (it paid 0.4 % with 4/1000).
    #[test]
    fn minimum_fee_factor_is_ten_per_mille() {
        let p = Params::mainnet();
        let z = p.full_reward_zone;
        let g = 0u128;
        let bf = crate::reward::base_full(g);
        let f = f_min(&p, g, z);
        assert_eq!(f, (10 * bf).div_ceil(1000 * u128::from(z)));
        let old = Params {
            fee_num: 4,
            ..p.clone()
        };
        assert_eq!(f_min(&old, g, z), (4 * bf).div_ceil(1000 * u128::from(z)));
        assert!(f > 2 * f_min(&old, g, z));
        // A plain 2→2 at tier 1 pays at least 10/1000 · base_full · w / Z.
        let w = nominal_weight(&p, 195, p.witness_max[0]);
        let fee = implied_fee(&p, 0, f, w).expect("fits");
        assert!(fee * 1000 * u128::from(z) >= 10 * bf * u128::from(w));
    }

    #[test]
    fn penalty_shape() {
        assert_eq!(penalty(1000, 100, 100), 1000);
        assert_eq!(penalty(1000, 150, 100), 750);
        assert_eq!(penalty(1000, 200, 100), 0);
        assert_eq!(penalty(1000, 300, 100), 0);
    }

    #[test]
    fn slow_start_caps_weight_at_z() {
        let p = Params::mainnet();
        assert_eq!(
            max_block_weight(&p, 5, 10 * p.full_reward_zone),
            p.full_reward_zone
        );
        assert_eq!(
            max_block_weight(&p, p.slow_start, p.full_reward_zone),
            2 * p.full_reward_zone
        );
    }

    #[test]
    fn fee_is_positive_and_scales_down_with_median() {
        let p = Params::mainnet();
        let z = p.full_reward_zone;
        let f1 = f_min(&p, 0, z);
        let f2 = f_min(&p, 0, 2 * z);
        assert!(f1 > 0 && f2 > 0 && f2 < f1);
        assert!(f_min(&p, crate::params::MONEY_SUPPLY, u64::MAX) >= 1);
    }

    #[test]
    fn implied_fee_rejects_bad_tier() {
        let p = Params::mainnet();
        assert_eq!(implied_fee(&p, 4, 10, 10), None);
        assert_eq!(implied_fee(&p, 1, 10, 10), Some(500));
    }

    proptest! {
        #[test]
        fn penalty_never_exceeds_reward(r in 0u128..(1u128 << 80), w in 0u64..u64::MAX, m in 1u64..u64::MAX) {
            prop_assert!(penalty(r, w, m) <= r);
        }

        #[test]
        fn penalty_monotone_in_weight(r in 0u128..(1u128 << 64), m in 1u64..(1u64 << 40), a in 0u64..(1u64 << 41), b in 0u64..(1u64 << 41)) {
            let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
            prop_assert!(penalty(r, hi, m) <= penalty(r, lo, m));
        }

        #[test]
        fn median_is_an_order_statistic_bound(v in proptest::collection::vec(any::<u64>(), 1..50)) {
            let m = median(&v).unwrap_or(0);
            let min = *v.iter().min().unwrap_or(&0);
            let max = *v.iter().max().unwrap_or(&0);
            prop_assert!(min <= m && m <= max);
        }
    }
}
