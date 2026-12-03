//! ASERT difficulty (spec 05 §5.6), bit-compatible with the `aserti3-2d` reference algorithm
//! of Bitcoin Cash except that targets are full 256-bit integers.

use ruint::aliases::{U256, U512};

use crate::params::{BLOCK_TIME, MAX_TARGET, Params};

/// Target of block `parent_height + 1`.
///
/// * `anchor_target` — target `T_A` of block 1 (the ASERT anchor is genesis);
/// * `genesis_time` — timestamp of genesis; the anchor parent time is `genesis_time − BLOCK_TIME`;
/// * `parent_height`, `parent_time` — height and timestamp of the parent block;
/// * `half_life` — ASERT half-life in seconds (must be > 0).
pub fn next_target(
    anchor_target: U256,
    genesis_time: i64,
    half_life: i64,
    parent_height: u64,
    parent_time: i64,
) -> U256 {
    debug_assert!(half_life > 0);
    let anchor_parent_time = i128::from(genesis_time) - i128::from(BLOCK_TIME);
    let time_diff = i128::from(parent_time) - anchor_parent_time;
    let ideal = i128::from(BLOCK_TIME) * (i128::from(parent_height) + 1);
    // Truncating signed division, as in the C++ reference.
    let exponent = ((time_diff - ideal) * 65_536) / i128::from(half_life);
    let shifts = exponent >> 16; // arithmetic shift = floor division by 65536
    let frac = u128::try_from(exponent - shifts * 65_536).unwrap_or(0); // 0 <= frac < 65536
    let factor: u128 = 65_536
        + ((195_766_423_245_049u128 * frac
            + 971_821_376u128 * frac * frac
            + 5_127u128 * frac * frac * frac
            + (1u128 << 47))
            >> 48);

    if shifts >= 256 {
        return MAX_TARGET;
    }
    if shifts <= -256 {
        return U256::from(1u8);
    }
    // next = floor(T_A * factor * 2^(shifts - 16)); T_A * factor < 2^273.
    let num = U512::from_limbs_slice(anchor_target.as_limbs()) * U512::from(factor);
    let exp = shifts - 16; // in [-272, 239]
    let next = if exp >= 0 {
        let exp = usize::try_from(exp).unwrap_or(usize::MAX);
        if num.bit_len() + exp > 256 {
            return MAX_TARGET;
        }
        num << exp
    } else {
        let exp = usize::try_from(-exp).unwrap_or(usize::MAX);
        num >> exp
    };
    if next.bit_len() > 256 {
        return MAX_TARGET;
    }
    let next = U256::from_limbs_slice(&next.as_limbs()[..4]);
    if next.is_zero() {
        U256::from(1u8)
    } else {
        next
    }
}

/// Target of block `parent_height + 1` whose parent has timestamp `parent_time` (05 §5.6):
/// the ASERT target of [`next_target`] with the anchor, genesis time and half-life of
/// `params`, capped at `params.pow_limit` (D118; no cap on mainnet and testnet, where
/// `pow_limit = MAX_TARGET`). Every consensus and wallet target computation goes through here.
pub fn target_after(params: &Params, parent_height: u64, parent_time: u64) -> U256 {
    next_target(
        params.initial_target,
        params.genesis_time,
        params.asert_half_life,
        parent_height,
        i64::try_from(parent_time).unwrap_or(i64::MAX),
    )
    .min(params.pow_limit)
}

/// Work contributed by a block with the given target: `floor(2^256 / (target + 1))`.
pub fn work(target: U256) -> U256 {
    let numerator: U512 = U512::from(1u8) << 256usize;
    let denominator = U512::from_limbs_slice(target.as_limbs()) + U512::from(1u8);
    let w: U512 = numerator / denominator;
    // w <= 2^256 / 1; the only value that does not fit is target = 0, which is never valid.
    if w.bit_len() > 256 {
        U256::MAX
    } else {
        U256::from_limbs_slice(&w.as_limbs()[..4])
    }
}

/// Proof-of-work check (05 §5.5): the 32-byte proof-of-work value (the RandomX v2 commitment)
/// read as a little-endian integer must not exceed the target.
pub fn meets_target(pow_hash: &[u8; 32], target: U256) -> bool {
    U256::from_le_bytes(*pow_hash) <= target
}

#[cfg(test)]
mod tests {
    use super::*;

    const HL: i64 = 17_280;
    const G: i64 = 1_800_000_000;

    fn ta() -> U256 {
        U256::MAX >> 20
    }

    #[test]
    fn on_schedule_keeps_anchor_target() {
        // Block 1: parent = genesis at its scheduled time.
        assert_eq!(next_target(ta(), G, HL, 0, G), ta());
        // Block 1001 with parent exactly on schedule.
        assert_eq!(next_target(ta(), G, HL, 1000, G + 1000 * BLOCK_TIME), ta());
    }

    #[test]
    fn one_half_life_late_doubles_target() {
        let t = next_target(ta(), G, HL, 1000, G + 1000 * BLOCK_TIME + HL);
        assert_eq!(t, ta() * U256::from(2u8));
    }

    #[test]
    fn one_half_life_early_halves_target() {
        let t = next_target(ta(), G, HL, 1000, G + 1000 * BLOCK_TIME - HL);
        assert_eq!(t, ta() >> 1);
    }

    #[test]
    fn clamps_after_long_stall_and_burst() {
        // ~50 days without blocks: target saturates instead of overflowing.
        assert_eq!(next_target(ta(), G, HL, 10, G + 60 * 86_400), MAX_TARGET);
        // Blocks far ahead of schedule: target saturates at 1.
        assert_eq!(next_target(ta(), G, HL, 10_000_000, G), U256::from(1u8));
    }

    #[test]
    fn monotonic_in_time() {
        let mut prev = U256::ZERO;
        for dt in (-200_000i64..200_000).step_by(997) {
            let t = next_target(ta(), G, HL, 5000, G + 5000 * BLOCK_TIME + dt);
            assert!(t >= prev, "target decreased at dt={dt}");
            prev = t;
        }
    }

    #[test]
    fn mainnet_and_testnet_targets_are_uncapped() {
        // `pow_limit = MAX_TARGET`: `target_after` is exactly the ASERT target.
        let p = Params {
            genesis_time: G,
            ..Params::mainnet()
        };
        assert_eq!(p.pow_limit, MAX_TARGET);
        for (h, t) in [
            (0u64, G),
            (1000, G + 1000 * BLOCK_TIME),
            (1000, G + 1000 * BLOCK_TIME + 5 * HL),
            (10, G + 60 * 86_400),
            (10_000_000, G),
        ] {
            let parent_time = u64::try_from(t).expect("in range");
            assert_eq!(
                target_after(&p, h, parent_time),
                next_target(p.initial_target, G, HL, h, t)
            );
        }
        assert_eq!(
            target_after(&p, 10, u64::try_from(G + 60 * 86_400).expect("in range")),
            MAX_TARGET
        );
    }

    #[test]
    fn devnet_target_never_easier_than_pow_limit() {
        let p = Params::devnet();
        assert_eq!(p.pow_limit, crate::params::DEVNET_POW_LIMIT);
        assert_eq!(p.initial_target, p.pow_limit);
        assert!(p.pow_limit < MAX_TARGET);
        p.validate().expect("valid devnet params");
        let g = p.genesis_time;
        // Far behind schedule (the devnet genesis lies years in the past): ASERT alone
        // saturates at MAX_TARGET, the devnet target stays at its limit.
        let late = u64::try_from(g + 3 * 365 * 86_400).expect("in range");
        assert_eq!(
            next_target(
                p.initial_target,
                g,
                p.asert_half_life,
                10,
                i64::try_from(late).expect("in range")
            ),
            MAX_TARGET
        );
        assert_eq!(target_after(&p, 10, late), p.pow_limit);
        // Any parent time: never easier than the limit; ahead of schedule ASERT still raises
        // the difficulty below it.
        for dt in (-400_000i64..400_000).step_by(4999) {
            let t = u64::try_from(g + 5000 * BLOCK_TIME + dt).expect("in range");
            assert!(target_after(&p, 5000, t) <= p.pow_limit);
        }
        let early = u64::try_from(g + 5000 * BLOCK_TIME - p.asert_half_life).expect("in range");
        assert_eq!(target_after(&p, 5000, early), p.pow_limit >> 1);
    }

    #[test]
    fn pow_limit_must_cover_the_initial_target() {
        let p = Params {
            initial_target: MAX_TARGET,
            ..Params::devnet()
        };
        assert!(p.validate().is_err());
        assert!(Params::mainnet().validate().is_ok());
    }

    #[test]
    fn work_of_max_target_is_one() {
        assert_eq!(work(U256::MAX), U256::from(1u8));
        assert_eq!(work(U256::MAX >> 1), U256::from(2u8));
    }

    #[test]
    fn pow_comparison_is_little_endian() {
        let mut h = [0u8; 32];
        h[0] = 5;
        assert!(meets_target(&h, U256::from(5u8)));
        assert!(!meets_target(&h, U256::from(4u8)));
    }
}
