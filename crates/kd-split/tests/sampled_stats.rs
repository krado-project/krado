//! Statistical test of the sampled split (06 §6.12.5, D166; `docs/design/p2pool.md` §12.2).
//!
//! Derivation. In sampled mode entry `i` gets `n_i = #{ j ∈ [0, Q) : Q·C_{i−1} ≤ u + j·T <
//! Q·C_i }` quanta of `q = ⌊M / Q⌋` (`Q` = `Q_eff`). The points `u + j·T`, `j < Q`, are one
//! residue class modulo `T` of `[0, Q·T)`, so as `u` runs over `[0, T)` every integer of the
//! entry's interval `[Q·C_{i−1}, Q·C_i)` (length `Q·w_i`) is hit exactly once: with `u`
//! uniform, `E[n_i] = Q·w_i / T` exactly. The interval holds either `⌊Q·w_i/T⌋` or
//! `⌈Q·w_i/T⌉` points, so `n_i = k_i + X_i` with `k_i = ⌊Q·w_i/T⌋` and `X_i` Bernoulli with
//! `p_i = frac(Q·w_i / T)`: `Var[n_i] = p_i (1 − p_i)`. With `r = M − Q·q = 0` the payout is
//! `v_i = q·n_i`, so
//!
//! - `E[v_i] = q·Q·w_i / T = M·w_i / T`, the exact share, and
//! - `Var[v_i] = q²·p_i (1 − p_i)`; for a sub-quantum entry (`Q·w_i < T`) `p_i = Q·w_i/T`, the
//!   design's `q²·p(1−p)`.
//!
//! With `r > 0` the remainder goes to the entry with the most quanta, so `E[v_i]` differs from
//! the exact share `M·w_i/T = q·Q·w_i/T + r·w_i/T` by less than `r`.
//!
//! `u = int_le(seed) mod T` with a uniform 256-bit seed (a SHA3 output in the protocol) is
//! uniform on `[0, T)` up to a bias below `T / 2^256`. The seeds here come from a fixed
//! SplitMix64 stream, so each run is deterministic.
//!
//! Tolerances over `N` seeds: the sample mean of `v_i` is within `Z·q·√(p(1−p)/N)` of the exact
//! share; the sample variance (`Y = (X − p)²` has variance `p(1−p)(1−2p)²`, and the estimated
//! mean adds at most `(Z·σ_mean)²`) within `q²·(Z·√(p(1−p))·|1−2p| / √N + Z²·p(1−p) / N)`.
//! `Z = 3` for the ten designated entries (the design's 3σ), `Z = 5` for every one of the ≈ 300
//! entries (a 3σ bound on all of them would fail about once per run by chance).
//!
//! `cargo test --release -p kd-split --test sampled_stats -- --include-ignored --nocapture`
//! runs the 10⁶-seed version as well (result in `docs/design/p2pool.md` §12.2).
#![allow(
    clippy::unwrap_used,
    clippy::float_arithmetic,
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation
)]

use kd_split::{Entry, Mode, Pd, split};
use ruint::aliases::U256;

const Q: u32 = 256;
const MIN_OUT: u64 = 1_000_000;
/// Quantum of the tests: `q = 10⁹` atomic units.
const QUANTUM: u64 = 1_000_000_000;
/// Weights are `p · 10⁶ · SCALE` (`p` in quanta, a multiple of 10⁻⁶), so that `T = Q · 10⁶ ·
/// SCALE` and the fractions are exact; `SCALE` pushes the weights above 64 bits.
const SCALE: u128 = (1u128 << 80) + 13;
const UNIT: u128 = 1_000_000;

/// The ten designated entries: their quanta `Q·w/T` in millionths.
const DESIGNATED: [u128; 10] = [
    1_000,      // 0.001
    10_000,     // 0.01
    100_000,    // 0.1
    250_000,    // 0.25
    500_000,    // 0.5
    770_000,    // 0.77
    999_000,    // 0.999
    1_000_000,  // exactly one quantum: deterministic
    3_300_000,  // 3.3
    12_500_000, // 12.5
];

struct Setup {
    /// Entry weights in quanta-millionths (`Q·w/T · 10⁶`).
    micro: Vec<u128>,
    /// Indices of the designated entries.
    designated: Vec<usize>,
    entries: Vec<Entry>,
}

fn pd_of(i: usize) -> Pd {
    let mut p = [0u8; 32];
    p[..4].copy_from_slice(&u32::try_from(i).unwrap().to_be_bytes());
    p[31] = 0x5a;
    p
}

fn index_of(pd: &Pd) -> usize {
    u32::from_be_bytes(pd[..4].try_into().unwrap()) as usize
}

/// 300 small entries (0.001 … 0.097 quanta), the designated entries spread over the order, and
/// one balancing entry in the middle that makes `Q·T_total/T = Q` exactly.
fn setup() -> Setup {
    let mut micro: Vec<u128> = (0..300u128).map(|i| (i % 97 + 1) * 1_000).collect();
    let mut designated = Vec::new();
    for (k, &d) in DESIGNATED.iter().enumerate() {
        let at = k * 31;
        micro.insert(at, d);
        designated.push(at);
    }
    let sum: u128 = micro.iter().sum();
    let total = u128::from(Q) * UNIT;
    assert!(sum < total);
    let mid = micro.len() / 2;
    micro.insert(mid, total - sum);
    for d in &mut designated {
        if *d >= mid {
            *d += 1;
        }
    }
    let entries = micro
        .iter()
        .enumerate()
        .map(|(i, &m)| Entry {
            pd: pd_of(i),
            weight: U256::from(m * SCALE),
        })
        .collect();
    Setup {
        micro,
        designated,
        entries,
    }
}

struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn seed(&mut self) -> [u8; 32] {
        let mut s = [0u8; 32];
        for c in s.chunks_mut(8) {
            c.copy_from_slice(&self.next().to_le_bytes());
        }
        s
    }
}

/// Per-entry sums of the payouts over the seeds.
struct Stats {
    n: u64,
    sum: Vec<u128>,
    sum_sq: Vec<u128>,
}

fn run(s: &Setup, m: u64, seeds: u64, rng_seed: u64) -> Stats {
    let mut rng = SplitMix(rng_seed);
    let len = s.entries.len();
    let mut st = Stats {
        n: seeds,
        sum: vec![0; len],
        sum_sq: vec![0; len],
    };
    let r = m - u64::from(Q) * QUANTUM;
    for _ in 0..seeds {
        let out = split(m, &s.entries, &rng.seed(), Q, MIN_OUT).unwrap();
        assert_eq!(out.mode, Mode::Sampled);
        assert_eq!(out.outputs.iter().map(|o| o.1).sum::<u64>(), m);
        let mut quanta = 0u64;
        let mut with_rem = 0;
        let mut prev = None;
        for &(pd, v) in &out.outputs {
            let i = index_of(&pd);
            assert!(prev < Some(i), "outputs in entry order");
            prev = Some(i);
            let n = v / QUANTUM;
            if v % QUANTUM != 0 {
                assert_eq!(v % QUANTUM, r);
                with_rem += 1;
            }
            // n ∈ {⌊Q·w/T⌋, ⌈Q·w/T⌉}.
            let lo = s.micro[i] / UNIT;
            let hi = s.micro[i].div_ceil(UNIT);
            assert!(
                u128::from(n) >= lo && u128::from(n) <= hi,
                "entry {i}: {n} quanta"
            );
            quanta += n;
            st.sum[i] += u128::from(v);
            st.sum_sq[i] += u128::from(v) * u128::from(v);
        }
        assert_eq!(quanta, u64::from(Q));
        assert_eq!(with_rem, usize::from(r > 0));
        // Entries without an output had n = 0, allowed only for sub-quantum entries.
        let mut got = vec![false; len];
        for o in &out.outputs {
            got[index_of(&o.0)] = true;
        }
        for (i, &mi) in s.micro.iter().enumerate() {
            if !got[i] {
                assert!(mi < UNIT, "entry {i} of {mi} µquanta got nothing");
            }
        }
    }
    st
}

struct Check {
    max_z_designated: f64,
    max_z_all: f64,
    mean_z2: f64,
    max_var_dev_designated: f64,
}

/// Checks means (within `Z·σ/√N`, plus `r` if `r > 0`) and, for `r = 0`, variances.
fn check(s: &Setup, st: &Stats, m: u64, label: &str) -> Check {
    let r = m - u64::from(Q) * QUANTUM;
    let n = st.n as f64;
    let q = QUANTUM as f64;
    let mut c = Check {
        max_z_designated: 0.0,
        max_z_all: 0.0,
        mean_z2: 0.0,
        max_var_dev_designated: 0.0,
    };
    let mut counted = 0usize;
    for (i, &mi) in s.micro.iter().enumerate() {
        let z_bound = if s.designated.contains(&i) { 3.0 } else { 5.0 };
        // Exact share M·w/T = M·mi / (Q·10⁶).
        let share = m as f64 * mi as f64 / (f64::from(Q) * UNIT as f64);
        let p = (mi % UNIT) as f64 / UNIT as f64;
        let mean = st.sum[i] as f64 / n;
        // Centred second moment from exact integer sums.
        let var = {
            let nn = u128::from(st.n);
            let num = nn * st.sum_sq[i] - st.sum[i] * st.sum[i];
            num as f64 / (n * n)
        };
        let sd_mean = q * (p * (1.0 - p) / n).sqrt();
        if mi % UNIT == 0 {
            // Deterministic count: every payout is the share (r = 0) or share ± r.
            assert!(var == 0.0 || r > 0, "{label} entry {i}: variance {var}");
            assert!((mean - share).abs() <= r as f64 + 1e-3, "{label} entry {i}");
            continue;
        }
        let z = (mean - share).abs() / sd_mean;
        let slack = r as f64 / sd_mean;
        assert!(
            z <= z_bound + slack,
            "{label} entry {i} (p = {p}): mean {mean} vs share {share}, z = {z:.2}"
        );
        if r == 0 {
            let want = q * q * p * (1.0 - p);
            let tol = q
                * q
                * (z_bound * (p * (1.0 - p)).sqrt() * (1.0 - 2.0 * p).abs() / n.sqrt()
                    + z_bound * z_bound * p * (1.0 - p) / n);
            assert!(
                (var - want).abs() <= tol + 1e-6 * want,
                "{label} entry {i} (p = {p}): variance {var} vs q²p(1−p) = {want} (tol {tol})"
            );
            if s.designated.contains(&i) {
                c.max_var_dev_designated = c.max_var_dev_designated.max((var / want - 1.0).abs());
                eprintln!(
                    "  {label} Q·w/T = {:.3}: mean/share − 1 = {:+.2e}, z = {z:.2}; \
                     variance/(q²p(1−p)) = {:.4}",
                    mi as f64 / UNIT as f64,
                    mean / share - 1.0,
                    var / want
                );
            }
        }
        if s.designated.contains(&i) {
            c.max_z_designated = c.max_z_designated.max(z);
        }
        c.max_z_all = c.max_z_all.max(z);
        c.mean_z2 += z * z;
        counted += 1;
    }
    c.mean_z2 /= counted as f64;
    eprintln!(
        "{label}: {} seeds, {} entries ({} random): max |z| designated {:.2}, all {:.2}, \
         mean z² {:.3}; max relative variance deviation (designated) {:.4}",
        st.n,
        s.micro.len(),
        counted,
        c.max_z_designated,
        c.max_z_all,
        c.mean_z2,
        c.max_var_dev_designated
    );
    c
}

fn statistical(seeds: u64) {
    let s = setup();
    assert!(s.entries.len() > Q as usize);
    // r = 0: means and variances.
    let m = u64::from(Q) * QUANTUM;
    let st = run(&s, m, seeds, 0x6b72_6164_6f00_0001);
    check(&s, &st, m, "r = 0");
    // r = 255: means within 3σ + r.
    let m = u64::from(Q) * QUANTUM + 255;
    let st = run(&s, m, seeds, 0x6b72_6164_6f00_0002);
    check(&s, &st, m, "r = 255");
}

#[test]
fn sampled_split_statistics_10k_seeds() {
    statistical(10_000);
}

#[test]
#[ignore = "slow: 10^6 seeds (≈ 1 min in release)"]
fn sampled_split_statistics_1m_seeds() {
    statistical(1_000_000);
}
