//! Consensus parameters (spec 05 §5.1).
//!
//! Values marked provisional in the spec live in [`Params`] so that devnet and testnet can
//! override them; fixed values are constants.

use ruint::aliases::U256;

/// Target block interval in seconds.
pub const BLOCK_TIME: i64 = 120;
/// Atomic units per coin.
pub const ATOMIC_PER_COIN: u64 = 1_000_000_000_000;
/// Supply bound of the main emission curve, in atomic units.
pub const MONEY_SUPPLY: u128 = u64::MAX as u128;
/// Right shift applied to the remaining supply to obtain the base reward.
pub const EMISSION_SPEED_FACTOR: u32 = 19;
/// Perpetual minimum base reward (0.6 coin).
pub const TAIL_REWARD: u128 = 600_000_000_000;
/// `AGG_EMISSION_SHARE` in percent of the post-penalty base reward (05 §5.1, §5.7; D18, D367).
pub const AGG_EMISSION_SHARE_PERCENT: u128 = 3;
/// `AGG_FEE_SHARE` as a divisor of the fees: `floor(fees / 2)` = 50 % (05 §5.1, §5.7; D18, D367).
pub const AGG_FEE_SHARE_DIVISOR: u128 = 2;
/// Blocks before a coinbase output is inserted into the note tree.
pub const COINBASE_MATURITY: u64 = 60;
/// Maximum number of coinbase outputs.
pub const MAX_COINBASE_OUTPUTS: usize = 1024;
/// Depth of the note commitment tree.
pub const NOTE_TREE_DEPTH: usize = 32;
/// Depth of the nullifier tree (05 §5.3, D69).
pub const NF_TREE_DEPTH: usize = crate::imt::NF_TREE_DEPTH;
/// Slots of the coinbase-maturity queue (05 §5.3, D68).
pub const CBQ_SLOTS: usize = crate::cbq::CBQ_SLOTS;
/// Slots of the per-epoch header-record tree `P_E` (04 §4.5.1, D70).
pub const REC_SLOTS: usize = 1024;
/// `MAX_EPOCH_PAYEES` (05 §5.1, D79).
pub const MAX_EPOCH_PAYEES: usize = kd_core::types::MAX_EPOCH_PAYEES;
/// `VK_C = S12(DS_VK, commit(C))`, the digest of the pinned preprocessing commitment of the chain
/// relation `C` (04 §4.5.4–4.5.5, D360), now a 13-element proof digest (D370).
///
///
/// Pinned by the one keygen of the D393 profiles (D394: `epoch-tool keygen --set v1` on the
/// build box, 29 relations; `vk` and `VK_C` are 13 elements / 52 bytes, D377).
pub const VK_C: [u8; 52] = [
    0xda, 0xa8, 0x0e, 0x3d, 0x08, 0x54, 0x55, 0x6c, 0x37, 0xf4, 0xde, 0x4f, 0xe5, 0x73, 0xf9, 0x09,
    0xa7, 0x2d, 0xd2, 0x4c, 0x5f, 0xe5, 0x17, 0x50, 0x33, 0x96, 0xde, 0x2e, 0xc8, 0x3a, 0x00, 0x0a,
    0x54, 0x3f, 0xc9, 0x12, 0xfc, 0x7b, 0x60, 0x3e, 0xd6, 0x02, 0x31, 0x7e, 0xbf, 0xd5, 0xfd, 0x11,
    0xab, 0x5d, 0x2f, 0x71,
];
/// Largest transaction proof, in bytes, of the D48 sample (1 000 proofs per shape `[2→2, 8→2]`)
/// of the consensus proof system Q128 (04 §4.1, D350, D351) with the parameters of D384 (rate
/// 1/16, 133 queries) on the transaction AIR without the signature slot (D390, D391: heights
/// 2^10 / 2^12, final polynomials 2^9 / 2^10), measured 2026-12-06 with 12 threads,
/// `crates/kd-circuit/scripts/witness_max.sh`, `docs/benchmarks/q128.md` §9, D392 (D385 with the
/// slot: 596 782 / 651 635). A change of the AIR or of the proof parameters needs a new sample.
pub const LARGEST_SAMPLED_PROOF: [u64; 2] = [487_730, 590_530];
/// `WITNESS_MAX(shape)` in bytes for `[2→2, 8→2]` (05 §5.1): the D48 procedure
/// ([`witness_max_d48`]) on the one-proof witnesses of [`LARGEST_SAMPLED_PROOF`] (D351).
pub const WITNESS_MAX: [u64; 2] = [
    witness_max_d48(witness_bytes(LARGEST_SAMPLED_PROOF[0])),
    witness_max_d48(witness_bytes(LARGEST_SAMPLED_PROOF[1])),
];

/// Encoded length of a witness that holds one proof of `proof_bytes` bytes (03 §3.5): the proof
/// count, the system id, the length as a canonical varint and the proof (5 bytes of framing for
/// proofs of 16 KiB to 2 MiB).
pub const fn witness_bytes(proof_bytes: u64) -> u64 {
    2 + kd_core::wire::varint_len(proof_bytes) as u64 + proof_bytes
}

/// The D48 procedure (05 §5.1): the largest measured witness `largest` rounded up to a multiple
/// of 4 KiB, plus 10 %, rounded up to a whole byte.
pub const fn witness_max_d48(largest: u64) -> u64 {
    (largest.div_ceil(4096) * 4096 * 11).div_ceil(10)
}

/// Number of previous timestamps whose median bounds a new timestamp from below.
pub const MTP_WINDOW: usize = 11;
/// Long-term weight median window.
pub const LONG_TERM_WINDOW: usize = 100_000;
/// Short-term weight median window.
pub const SHORT_TERM_WINDOW: usize = 100;
/// RandomX seed epoch length.
pub const RX_EPOCH: u64 = 2048;
/// RandomX seed lag.
pub const RX_LAG: u64 = 64;
/// Largest valid target.
pub const MAX_TARGET: U256 = U256::MAX;
/// Devnet difficulty: `2^DEVNET_POW_SHIFT` expected hashes per block at the devnet's
/// `POW_LIMIT` (05 §5.1, D118).
pub const DEVNET_POW_SHIFT: usize = 9;
/// Devnet `POW_LIMIT` and ASERT anchor target, `MAX_TARGET >> DEVNET_POW_SHIFT` (D118).
pub const DEVNET_POW_LIMIT: U256 = MAX_TARGET.wrapping_shr(DEVNET_POW_SHIFT);
/// Smallest initial difficulty a private devnet may choose: the devnet `POW_LIMIT`'s
/// `2^DEVNET_POW_SHIFT` expected hashes per block (D129).
pub const DEVNET_MIN_INITIAL_DIFFICULTY: u64 = 1 << DEVNET_POW_SHIFT;

/// Whether the mainnet parameters are final (05 §5.1, §5.11): `false` while
/// [`Params::mainnet`] still has the placeholder `GENESIS_TIME` (0) and initial target and the
/// genesis Bitcoin block hash is a placeholder. The launch release sets them and this flag;
/// until then nodes refuse to run the mainnet (audit consensus L3), so that no chain can start
/// from a 1970 genesis by accident.
pub const MAINNET_FINAL: bool = false;

/// What every krado program says when it is started on the mainnet before the launch
/// ([`MAINNET_FINAL`] still `false`; D189): the programs default to the mainnet, as Monero's
/// do, and refuse it with this message until the launch release.
pub const MAINNET_NOT_LAUNCHED: &str =
    "krado mainnet has not launched yet; run with --testnet (or --devnet)";

/// Refuses the network named `network` if it is the mainnet and the mainnet has not launched
/// ([`MAINNET_FINAL`]); every other network (and the mainnet after the launch) passes.
pub fn check_launched(network: &str) -> Result<(), &'static str> {
    if network == "mainnet" && !MAINNET_FINAL {
        Err(MAINNET_NOT_LAUNCHED)
    } else {
        Ok(())
    }
}

/// Testnet initial difficulty `N`: expected hashes per block at the ASERT anchor, 120 s × the
/// hash rate of the miners committed to mine from `GENESIS_TIME` (05 §5.1, D146). The default
/// `2^22` (≈ 35 kH/s) stands until the launch miners are measured just before the release.
pub const TESTNET_DIFFICULTY: u64 = 1 << 22;
/// Divisor of the testnet minimum difficulty: `POW_LIMIT = ⌊MAX_TARGET / ⌊N / 16⌋⌋` (D147).
pub const TESTNET_MIN_DIFFICULTY_DIVISOR: u64 = 16;

/// The target of `difficulty` expected hashes per block, `⌊MAX_TARGET / difficulty⌋`
/// (`None` for 0). The testnet's and a private devnet's ASERT anchor `T_A` (D129, D146).
pub fn target_for_difficulty(difficulty: u64) -> Option<U256> {
    MAX_TARGET.checked_div(U256::from(difficulty))
}

/// Parameters that the spec marks provisional, plus network-specific values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Params {
    /// Slow-start length in blocks.
    pub slow_start: u64,
    /// Minimum value of a miner coinbase output (atomic units).
    pub min_coinbase_output: u64,
    /// Anchor window in blocks; must be < 256.
    pub anchor_window: u64,
    /// Epoch length in blocks.
    pub epoch_len: u64,
    /// Minimum depth of the last block of an epoch before its proof may be included.
    pub epoch_min_depth: u64,
    /// Maximum epoch proofs per block.
    pub max_epoch_proofs_per_block: usize,
    /// Depth after which witnesses of a proven epoch may be pruned.
    pub prune_depth: u64,
    /// Weight units per permanent byte.
    pub perm_mult: u64,
    /// Witness bytes per weight unit.
    pub witness_discount: u64,
    /// Full reward zone (weight units).
    pub full_reward_zone: u64,
    /// Fee factor numerator.
    pub fee_num: u64,
    /// Fee factor denominator.
    pub fee_den: u64,
    /// Fee tier multipliers.
    pub fee_tiers: [u64; 4],
    /// `SHORT_TERM_CAP`: `M_S ≤ SHORT_TERM_CAP · M_L` (05 §5.8, D149).
    pub short_term_cap: u64,
    /// ASERT half-life in seconds.
    pub asert_half_life: i64,
    /// Future time limit in seconds.
    pub ftl: i64,
    /// Genesis timestamp (seconds since Unix epoch).
    pub genesis_time: i64,
    /// ASERT anchor target (target of block 1).
    pub initial_target: U256,
    /// `POW_LIMIT`: the easiest target a block may have; the ASERT target is capped at it
    /// (05 §5.6, D118). `MAX_TARGET` (no cap) on mainnet; a minimum difficulty on the testnet
    /// (D147) and the devnet.
    pub pow_limit: U256,
    /// `EPOCH_PROOF_WEIGHT`: weight units per claimed epoch (05 §5.1, D71, D80, D126, D363): the
    /// proof bytes weighed like witness bytes, `⌈MAX_EPOCH_PROOF_BYTES / WITNESS_DISCOUNT⌉`, plus
    /// a maximum payee section at `PERM_MULT`, rounded up.
    pub epoch_proof_weight: u64,
    /// `MAX_EPOCH_LEAVES`: leaf slots per epoch, 2→2 = 1, 8→2 = 2 (05 §5.10, D75, D84).
    pub max_epoch_leaves: u64,
    /// `WITNESS_MAX(shape)` in bytes for [2→2, 8→2]: the largest witness over 1 000 measured
    /// proofs per shape rounded up to 4 KiB, plus 10% (D48 procedure, [`witness_max_d48`]).
    pub witness_max: [u64; 2],
}

impl Params {
    /// Check internal consistency (spec 05 §5.1 constraints).
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.anchor_window == 0 || self.anchor_window >= 256 {
            return Err("anchor_window must be in 1..=255");
        }
        // Epoch 0 starts at block 1 (block 0 is not a transition, 05 §5.10), so it needs at
        // least two blocks to contain a transition.
        if self.epoch_len < 2 {
            return Err("epoch_len must be >= 2");
        }
        if self.epoch_min_depth == 0 {
            return Err("epoch_min_depth must be > 0");
        }
        if self.witness_discount == 0 || self.fee_den == 0 || self.full_reward_zone == 0 {
            return Err("divisors must be > 0");
        }
        if self.asert_half_life <= 0 {
            return Err("asert_half_life must be > 0");
        }
        if self.initial_target.is_zero() {
            return Err("initial_target must be > 0");
        }
        if self.initial_target > self.pow_limit {
            return Err("initial_target must be <= pow_limit");
        }
        if self.max_epoch_proofs_per_block > usize::from(kd_core::types::MAX_COINBASE_CLAIMS) {
            return Err("max_epoch_proofs_per_block must be <= MAX_COINBASE_CLAIMS (4)");
        }
        if self.anchor_window.saturating_add(self.epoch_len) > REC_SLOTS as u64 {
            return Err("anchor_window + epoch_len must be <= REC_SLOTS");
        }
        if self.perm_mult == 0 {
            return Err("perm_mult must be > 0");
        }
        if self.short_term_cap == 0 {
            return Err("short_term_cap must be > 0");
        }
        // A reorg that a node accepts (at most `reorg_horizon` blocks) must never disconnect
        // the block carrying the proof of an epoch whose witnesses were pruned (05 §5.10).
        if self.prune_depth < self.reorg_horizon() {
            return Err(
                "prune_depth must be >= max(anchor_window, COINBASE_MATURITY, 2*epoch_len)",
            );
        }
        Ok(())
    }

    /// Deepest reorganisation a node accepts (its undo horizon, 06 §6.8):
    /// `max(anchor_window, COINBASE_MATURITY, 2·epoch_len)`.
    pub fn reorg_horizon(&self) -> u64 {
        self.anchor_window
            .max(COINBASE_MATURITY)
            .max(self.epoch_len.saturating_mul(2))
    }

    /// Provisional mainnet values from spec 05 §5.1 (genesis time and initial target are
    /// placeholders until launch).
    pub fn mainnet() -> Self {
        Self {
            slow_start: 10_080,
            min_coinbase_output: 1_000_000,
            anchor_window: 100,
            epoch_len: 720,
            epoch_min_depth: 60,
            max_epoch_proofs_per_block: 4,
            prune_depth: 1440,
            epoch_proof_weight: 1_200_000,
            max_epoch_leaves: 12_000_000,
            perm_mult: 16,
            witness_discount: 4,
            full_reward_zone: 4_000_000,
            fee_num: 10,
            fee_den: 1000,
            fee_tiers: [1, 5, 25, 1000],
            short_term_cap: 10,
            asert_half_life: 17_280,
            ftl: 900,
            genesis_time: 0,
            initial_target: U256::MAX >> 20,
            pow_limit: MAX_TARGET,
            witness_max: WITNESS_MAX,
        }
    }

    /// Testnet values (05 §5.1): the mainnet's, except the difficulty, which is compiled in
    /// (no override): `T_A = ⌊MAX_TARGET / N⌋` for `N = TESTNET_DIFFICULTY` (D146) and a
    /// minimum difficulty of `N / 16`, `POW_LIMIT = ⌊MAX_TARGET / ⌊N / 16⌋⌋` (D147). The genesis
    /// time is the network's (`kd-node` config).
    pub fn testnet() -> Self {
        let n = TESTNET_DIFFICULTY;
        Self {
            initial_target: target_for_difficulty(n).unwrap_or(MAX_TARGET),
            pow_limit: target_for_difficulty(n / TESTNET_MIN_DIFFICULTY_DIVISOR)
                .unwrap_or(MAX_TARGET),
            ..Self::mainnet()
        }
    }

    /// Fast parameters for local devnets and tests (05 §5.1 devnet table): short epochs and a
    /// fixed minimum difficulty of `2^DEVNET_POW_SHIFT` expected hashes per block, which the
    /// ASERT target never undercuts (D118), so that one CPU core finds a block every second or
    /// two however far the devnet lags behind the 120 s schedule.
    pub fn devnet() -> Self {
        Self {
            slow_start: 10,
            epoch_len: 20,
            epoch_min_depth: 3,
            prune_depth: 100,
            initial_target: DEVNET_POW_LIMIT,
            pow_limit: DEVNET_POW_LIMIT,
            ..Self::mainnet()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_for_difficulty_matches_the_shifts() {
        assert_eq!(target_for_difficulty(0), None);
        assert_eq!(target_for_difficulty(1), Some(MAX_TARGET));
        assert_eq!(
            target_for_difficulty(DEVNET_MIN_INITIAL_DIFFICULTY),
            Some(DEVNET_POW_LIMIT)
        );
        assert_eq!(
            target_for_difficulty(1 << 20),
            Some(Params::mainnet().initial_target)
        );
        assert_eq!(
            target_for_difficulty(TESTNET_DIFFICULTY),
            Some(Params::testnet().initial_target)
        );
        // Not a power of two: the floor of the quotient, inside the devnet limit.
        let t = target_for_difficulty(100_000).expect("non-zero");
        assert!(t < DEVNET_POW_LIMIT && t * U256::from(100_000u64) <= MAX_TARGET);
        assert!(MAX_TARGET - t * U256::from(100_000u64) < U256::from(100_000u64));
    }

    /// D146/D147: the testnet anchor is `2^234 − 1` (`N = 2^22`) and its limit `2^238 − 1`
    /// (`N / 16 = 2^18`); every other value is the mainnet's, and the set is consistent.
    #[test]
    fn testnet_difficulty() {
        let t = Params::testnet();
        assert_eq!(t.initial_target, MAX_TARGET >> 22);
        assert_eq!(t.pow_limit, MAX_TARGET >> 18);
        assert_eq!(
            t.pow_limit,
            target_for_difficulty(TESTNET_DIFFICULTY / 16).expect("non-zero")
        );
        assert!(t.validate().is_ok());
        let m = Params::mainnet();
        assert_eq!(m.pow_limit, MAX_TARGET);
        assert_eq!(
            Params {
                initial_target: m.initial_target,
                pow_limit: m.pow_limit,
                ..t
            },
            m
        );
    }

    /// Audit L3: the mainnet parameters are marked final exactly when the placeholder
    /// genesis time is replaced.
    #[test]
    fn mainnet_is_final_only_with_a_genesis_time() {
        assert_eq!(MAINNET_FINAL, Params::mainnet().genesis_time != 0);
    }

    /// D189: the programs refuse the mainnet with one message until the launch release.
    #[test]
    fn only_the_mainnet_is_refused_before_the_launch() {
        assert_eq!(check_launched("mainnet").is_err(), !MAINNET_FINAL);
        assert_eq!(check_launched("testnet"), Ok(()));
        assert_eq!(check_launched("devnet"), Ok(()));
        assert!(MAINNET_NOT_LAUNCHED.contains("--testnet (or --devnet)"));
    }

    /// D351: `WITNESS_MAX` follows from the sampled maxima by the D48 procedure, which
    /// reproduces the values D48 and D154 derived for the earlier proof systems.
    #[test]
    fn witness_max_is_the_d48_procedure() {
        // D392 (D385 with the slot: 657 818 / 720 896; D374: 1 180 468 / 1 297 613).
        assert_eq!(WITNESS_MAX, [540_672, 653_312]);
        // `MAX_PROOF_BYTES` (1 MiB, D385) keeps a margin over every WITNESS_MAX.
        assert!(WITNESS_MAX[1] < kd_core::types::MAX_PROOF_BYTES * 7 / 10);
        assert_eq!(kd_core::types::MAX_PROOF_BYTES, 1 << 20);
        assert_eq!(Params::mainnet().witness_max, WITNESS_MAX);
        assert_eq!(Params::testnet().witness_max, WITNESS_MAX);
        assert_eq!(Params::devnet().witness_max, WITNESS_MAX);
        // D154 (V1 with the signature slot, largest proofs 282 839 / 309 927 bytes) and D48
        // (largest witnesses 229 116 / 276 428 bytes).
        assert_eq!(witness_max_d48(witness_bytes(282_839)), 315_392);
        assert_eq!(witness_max_d48(witness_bytes(309_927)), 342_426);
        assert_eq!(witness_max_d48(229_116), 252_314);
        assert_eq!(witness_max_d48(276_428), 306_381);
        assert_eq!(witness_bytes(1_069_598), 1_069_603);
        assert_eq!(witness_bytes(127), 130);
        assert_eq!(witness_bytes(1 << 21), (1 << 21) + 6);
    }

    /// D148/D149: the fee factor and the short-term cap; a zero cap is refused.
    #[test]
    fn fee_and_short_term_cap() {
        let m = Params::mainnet();
        assert_eq!((m.fee_num, m.fee_den, m.short_term_cap), (10, 1000, 10));
        assert_eq!(Params::devnet().short_term_cap, 10);
        let bad = Params {
            short_term_cap: 0,
            ..m
        };
        assert_eq!(bad.validate(), Err("short_term_cap must be > 0"));
    }
}
