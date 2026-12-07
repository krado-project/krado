//! Emission, block reward split and supply accounting (spec 05 §5.7).

use crate::params::{
    AGG_EMISSION_SHARE_PERCENT, AGG_FEE_SHARE_DIVISOR, EMISSION_SPEED_FACTOR, MONEY_SUPPLY, Params,
    TAIL_REWARD,
};
use crate::weight::penalty;

/// Base reward before slow start and penalty: `max(TAIL_REWARD, (MONEY_SUPPLY − min(G, MONEY_SUPPLY)) >> 19)`.
pub fn base_full(generated: u128) -> u128 {
    let remaining = MONEY_SUPPLY - generated.min(MONEY_SUPPLY);
    (remaining >> EMISSION_SPEED_FACTOR).max(TAIL_REWARD)
}

/// Base reward after slow start (before penalty).
pub fn base(params: &Params, height: u64, generated: u128) -> u128 {
    let full = base_full(generated);
    if params.slow_start == 0 || height >= params.slow_start {
        return full;
    }
    full * u128::from(height) / u128::from(params.slow_start)
}

/// Aggregator accrual of one block, `agg(h) = floor(3 · base'(h) / 100) + floor(fees(h) / 2)`
/// (spec 05 §5.7, D367).
///
/// No overflow: `base'` ≤ `base_full` ≤ `max(TAIL_REWARD, MONEY_SUPPLY >> 19)` < 2^45, so
/// `3 · base'` < 2^47 (the clamp to `MONEY_SUPPLY` never binds on such values and only keeps the
/// product below 2^66 for arbitrary input); the fee part only divides. The sum is < 2^128.
pub fn agg_accrual(base_after_penalty: u128, fees: u128) -> u128 {
    let emission = base_after_penalty.min(MONEY_SUPPLY) * AGG_EMISSION_SHARE_PERCENT / 100;
    emission + fees / AGG_FEE_SHARE_DIVISOR
}

/// Reward split of one block (spec 05 §5.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RewardSplit {
    /// Base reward after slow start and penalty (`base'`).
    pub base_after_penalty: u128,
    /// Accrual to the epoch's aggregator reward (`agg`).
    pub agg: u128,
    /// Upper bound on the sum of miner (non-payout) coinbase outputs (`miner`).
    pub miner: u128,
}

/// Compute `base'`, `agg` and `miner` for a block.
///
/// `fees` is the sum of the implied fees of the block's transactions, `incl` the sum of the
/// epoch-proof inclusion fees, `weight` the block weight and `m_s` the short-term median.
pub fn reward_split(
    params: &Params,
    height: u64,
    generated: u128,
    fees: u128,
    incl: u128,
    weight: u64,
    m_s: u64,
) -> RewardSplit {
    let b = base(params, height, generated);
    let b_pen = penalty(b, weight, m_s);
    let agg = agg_accrual(b_pen, fees);
    let miner = b_pen + fees - agg + incl;
    RewardSplit {
        base_after_penalty: b_pen,
        agg,
        miner,
    }
}

/// Supply update `G(h+1) = G(h) + Σ coinbase v − fees + agg − Σ AGG_before[E_i]`, computed with
/// a signed delta. Returns `None` if the result would be negative or overflow (invalid block).
pub fn next_generated(
    generated: u128,
    coinbase_total: u128,
    fees: u128,
    agg: u128,
    claimed_agg: u128,
) -> Option<u128> {
    let plus = generated.checked_add(coinbase_total)?.checked_add(agg)?;
    let minus = fees.checked_add(claimed_agg)?;
    plus.checked_sub(minus)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_reward_matches_monero_two_minute_curve() {
        // (2^64 − 1) >> 19 = 35_184_372_088_831 atomic ≈ 35.18 coin.
        assert_eq!(base_full(0), 35_184_372_088_831);
    }

    #[test]
    fn tail_emission_floor() {
        assert_eq!(base_full(MONEY_SUPPLY), TAIL_REWARD);
        assert_eq!(base_full(u128::MAX), TAIL_REWARD);
    }

    #[test]
    fn tail_starts_after_about_eight_years() {
        // Simulate the main emission with full claims and no penalty.
        let p = Params {
            slow_start: 0,
            ..Params::mainnet()
        };
        let mut g: u128 = 0;
        let mut h: u64 = 0;
        while base(&p, h, g) > TAIL_REWARD {
            g += base(&p, h, g);
            h += 1;
        }
        let years = h as u128 * 120 / (365 * 86_400);
        assert!((7..=9).contains(&years), "tail after {h} blocks");
    }

    #[test]
    fn slow_start_scales_linearly() {
        let p = Params::mainnet();
        assert_eq!(base(&p, 0, 0), 0);
        assert_eq!(base(&p, p.slow_start / 2, 0), base_full(0) / 2);
        assert_eq!(base(&p, p.slow_start, 0), base_full(0));
    }

    #[test]
    fn full_claim_grows_supply_by_base() {
        let p = Params {
            slow_start: 0,
            ..Params::mainnet()
        };
        let s = reward_split(&p, 100, 0, 1_000, 10, 1, 4_000_000);
        // Miner claims everything, one epoch payout of AGG_before = 500 minus inclusion fee 10.
        let payout = 500 - 10;
        let total = s.miner + payout;
        let g = next_generated(0, total, 1_000, s.agg, 500).expect("valid");
        assert_eq!(g, s.base_after_penalty);
    }

    #[test]
    fn agg_accrual_is_three_percent_plus_half_the_fees() {
        // D367: floor(3 · 1_000 / 100) + floor(7 / 2) = 30 + 3.
        assert_eq!(agg_accrual(1_000, 7), 33);
        assert_eq!(agg_accrual(33, 1), 0);
        assert_eq!(agg_accrual(34, 2), 2);
        let b = base_full(0);
        assert_eq!(agg_accrual(b, 0), b * 3 / 100);
        assert_eq!(agg_accrual(0, u128::MAX), u128::MAX / 2);
    }

    #[test]
    fn negative_supply_delta_is_rejected() {
        assert_eq!(next_generated(0, 0, 10, 0, 0), None);
    }
}
