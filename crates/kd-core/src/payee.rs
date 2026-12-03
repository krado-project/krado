//! Shape of the canonical transition tree and its payee positions (spec 04 §4.5.3, §4.5.7;
//! D76 amended, D83).
//!
//! Everything here is a function of the leaf count `n` of an epoch's transition tree: the
//! root level `d(n)`, the task level `K`, the payee positions in level-major order and their
//! work units. Pure integer arithmetic; no hashing (the positional digest `Y` and the split
//! live in `kd-consensus`). `n` must satisfy `1 ≤ n ≤ MAX_LEAF_COUNT`; the functions
//! saturate or return `None` outside that range and never panic.

/// `MAX_DEPTH`: the highest inner relation `I_24` (04 §4.5.3).
pub const MAX_DEPTH: u32 = 24;
/// Largest leaf count of a transition tree: `I_24` covers `2^23` leaves (leaves are level 1;
/// 05 §5.10 `1 ≤ n_leaves ≤ 2^23`). A larger count is a decoding failure.
pub const MAX_LEAF_COUNT: u64 = 1 << (MAX_DEPTH - 1);
/// `PAYEE_DEPTH` (05 §5.1, D83): the task level is `max(1, d − PAYEE_DEPTH)`.
pub const PAYEE_DEPTH: u32 = 6;
/// `MAX_EPOCH_PAYEES` (05 §5.1, D79): `P(n) ≤ 64 + 63` by construction (D145: the chain step is
/// not a payee position). It stays 128: it is also the payee-group bound of the leaf relations.
pub const MAX_EPOCH_PAYEES: usize = 128;
/// The longest positional list, `P(2^23) = 2^(PAYEE_DEPTH + 1) − 1 = 127` (64 tasks and the 63
/// positions above them, D145): the decoding bounds of an `EpochProof` are reached with it.
pub const MAX_PAYEE_POSITIONS: usize = (1 << (PAYEE_DEPTH + 1)) - 1;
/// `U_LEAF`: work units of a leaf proof (05 §5.1, D78).
pub const U_LEAF: u64 = 2;
/// `U_INNER`: work units of an inner node proof (05 §5.1, D78).
pub const U_INNER: u64 = 5;
/// `U_CHAIN`: work units of the chain step `C` / `B` (05 §5.1, D78), credited to the root
/// position (D145).
pub const U_CHAIN: u64 = 5;

/// Whether `n` is a valid leaf count (`1 ≤ n ≤ 2^23`).
pub const fn valid_leaf_count(n: u64) -> bool {
    n >= 1 && n <= MAX_LEAF_COUNT
}

/// `⌈x / 2^s⌉` for `s < 64`.
const fn ceil_shr(x: u64, s: u32) -> u64 {
    if s == 0 {
        return x;
    }
    let q = x >> s;
    if x & ((1u64 << s) - 1) == 0 { q } else { q + 1 }
}

/// `⌈log2 n⌉` for `n ≥ 1` (0 for `n ≤ 1`).
const fn ceil_log2(n: u64) -> u32 {
    if n <= 1 {
        0
    } else {
        64 - (n - 1).leading_zeros()
    }
}

/// `d(n) = max(2, 1 + ⌈log2 n⌉)`: the level of the root of the canonical tree of `n` leaves.
pub const fn root_level(n: u64) -> u32 {
    let d = 1 + ceil_log2(n);
    if d < 2 { 2 } else { d }
}

/// The task level `K = max(1, d(n) − PAYEE_DEPTH)`.
pub const fn task_level(n: u64) -> u32 {
    let d = root_level(n);
    if d > PAYEE_DEPTH + 1 {
        d - PAYEE_DEPTH
    } else {
        1
    }
}

/// Number of positions of level `k ≥ 1` of the canonical tree: `⌈n / 2^(k−1)⌉`.
pub const fn level_width(n: u64, k: u32) -> u64 {
    if k == 0 || k > 64 {
        return 0;
    }
    ceil_shr(n, k - 1)
}

/// Whether position `(k, i)` exists: `i · 2^(k−1) < n`.
pub const fn exists(n: u64, k: u32, i: u64) -> bool {
    i < level_width(n, k)
}

/// The number of payee positions `P(n) = Σ_{k=K}^{d} ⌈n / 2^(k−1)⌉` (04 §4.5.7; the chain step
/// is not a payee position, D145); 0 for an invalid leaf count.
pub fn payee_count(n: u64) -> usize {
    if !valid_leaf_count(n) {
        return 0;
    }
    let total: u64 = (task_level(n)..=root_level(n))
        .map(|k| level_width(n, k))
        .sum::<u64>();
    // ≤ 127 < MAX_EPOCH_PAYEES by construction.
    usize::try_from(total).unwrap_or(usize::MAX)
}

/// A payee position (04 §4.5.7): a node of the canonical tree at or above the task level. The
/// chain step (`C` or `B`) is not a payee position: its units go to the root position and the
/// chain statement reuses the root's `pd` (D145).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Position {
    /// Node `(level, index)` of the canonical tree, `K ≤ level ≤ d`.
    Node {
        /// Level `k` (leaves are level 1).
        level: u32,
        /// Index `i` within the level, from the left.
        index: u64,
    },
}

/// The payee positions of the canonical tree of `n` leaves in level-major order: the task
/// positions `(K, 0) … (K, S − 1)`, then each higher level left to right up to the root
/// `(d, 0)`, which is last. Empty for an invalid leaf count.
pub fn positions(n: u64) -> Vec<Position> {
    if !valid_leaf_count(n) {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(payee_count(n));
    for level in task_level(n)..=root_level(n) {
        for index in 0..level_width(n, level) {
            out.push(Position::Node { level, index });
        }
    }
    out
}

/// Index of a position in the positional list: `Σ_{k'=K}^{k−1} ⌈n / 2^(k'−1)⌉ + i` (the root
/// `P(n) − 1`). `None` if the position is not a payee position of `n`.
pub fn position_index(n: u64, p: Position) -> Option<usize> {
    if !valid_leaf_count(n) {
        return None;
    }
    match p {
        Position::Node { level, index } => {
            if level < task_level(n) || level > root_level(n) || !exists(n, level, index) {
                return None;
            }
            let before: u64 = (task_level(n)..level).map(|k| level_width(n, k)).sum();
            usize::try_from(before + index).ok()
        }
    }
}

/// Leaves under position `(k, i)`: `min(2^(k−1), n − i · 2^(k−1))` (0 if it does not exist).
pub fn leaves_under(n: u64, k: u32, i: u64) -> u64 {
    if k == 0 || k > MAX_DEPTH || !exists(n, k, i) {
        return 0;
    }
    let span = 1u64 << (k - 1);
    span.min(n - i * span)
}

/// Work units of the whole canonical subtree of position `(k, i)` (its `c` real leaves and every
/// inner node below and including it, padded nodes included):
/// `U_LEAF · c + U_INNER · Σ_{j=1}^{k−1} ⌈c / 2^j⌉`; 0 if the position does not exist. This is
/// the credit of a task position (04 §4.5.7) and the work of any subtree (aggregator overlay).
pub fn subtree_units(n: u64, k: u32, i: u64) -> u64 {
    let c = leaves_under(n, k, i);
    if c == 0 {
        return 0;
    }
    let inner: u64 = (1..k).map(|j| ceil_shr(c, j)).sum();
    U_LEAF * c + U_INNER * inner
}

/// Work units of a position (04 §4.5.7, D78 as amended by D83 and D145): a task position
/// `(K, i)` with `c` leaves is credited `U_LEAF · c + U_INNER · Σ_{j=1}^{K−1} ⌈c / 2^j⌉` (its
/// whole canonical subtree, padded nodes included), an upper position `U_INNER`, the root
/// position `(d, 0)` `U_INNER + U_CHAIN` (its node and the chain step). 0 for a position that
/// is not a payee position of `n`.
pub fn position_units(n: u64, p: Position) -> u64 {
    if position_index(n, p).is_none() {
        return 0;
    }
    match p {
        Position::Node { level, index } => {
            if level == root_level(n) {
                return U_INNER + U_CHAIN;
            }
            if level > task_level(n) {
                return U_INNER;
            }
            subtree_units(n, level, index)
        }
    }
}

/// The units of every payee position in positional order (`P(n)` values, the root last).
pub fn units(n: u64) -> Vec<u64> {
    positions(n)
        .into_iter()
        .map(|p| position_units(n, p))
        .collect()
}

/// `U(n) = U_LEAF · n + U_INNER · Σ_{k=2}^{d} ⌈n / 2^(k−1)⌉ + U_CHAIN`: the work of every node
/// of the canonical tree plus the chain step (`< 2^26` for every valid `n`). 0 for an invalid
/// leaf count.
pub fn total_units(n: u64) -> u64 {
    if !valid_leaf_count(n) {
        return 0;
    }
    let inner: u64 = (2..=root_level(n)).map(|k| level_width(n, k)).sum();
    U_LEAF * n + U_INNER * inner + U_CHAIN
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_shapes() {
        // n = 1: d = 2, K = 1, positions (1,0) and the padded root (2,0), which also carries
        // the chain step (D145).
        assert_eq!((root_level(1), task_level(1), payee_count(1)), (2, 1, 2));
        assert_eq!(units(1), vec![2, 10]);
        assert_eq!(total_units(1), 12);
        assert_eq!((root_level(2), task_level(2), payee_count(2)), (2, 1, 3));
        assert_eq!(units(2), vec![2, 2, 10]);
        assert_eq!((root_level(3), payee_count(3)), (3, 3 + 2 + 1));
        assert_eq!(units(3), vec![2, 2, 2, 5, 5, 10]);
        // n = 64: d = 7, K = 1: 64 + 32 + … + 1 = 127.
        assert_eq!(
            (root_level(64), task_level(64), payee_count(64)),
            (7, 1, 127)
        );
        // n = 65: d = 8, K = 2: 33 + 17 + 9 + 5 + 3 + 2 + 1 = 70.
        assert_eq!(
            (root_level(65), task_level(65), payee_count(65)),
            (8, 2, 70)
        );
        // n = 2^23: d = 24, K = 18: 64 + 32 + … + 1 = 127.
        assert_eq!(root_level(MAX_LEAF_COUNT), 24);
        assert_eq!(task_level(MAX_LEAF_COUNT), 18);
        assert_eq!(payee_count(MAX_LEAF_COUNT), MAX_PAYEE_POSITIONS);
        assert_eq!(MAX_PAYEE_POSITIONS, MAX_EPOCH_PAYEES - 1);
        // Full task of level K: 7 · 2^(K−1) − 5.
        assert_eq!(units(MAX_LEAF_COUNT)[0], 7 * (1 << 17) - 5);
        assert_eq!(payee_count(0), 0);
        assert_eq!(payee_count(MAX_LEAF_COUNT + 1), 0);
        assert!(positions(0).is_empty());
    }

    /// Brute force: the canonical tree of `n` leaves built top-down (a node of level `k ≥ 2`
    /// covering `c` leaves has a complete left child of `2^(k−2)` leaves and a right child iff
    /// `c > 2^(k−2)`), its nodes per level, and the work under each task position.
    fn brute(n: u64) -> (Vec<u64>, Vec<u64>) {
        fn walk(k: u32, c: u64, per_level: &mut [u64], kt: u32, task: &mut Vec<u64>) {
            per_level[k as usize] += 1;
            if k == kt {
                let mut w = 0;
                count(k, c, &mut w);
                task.push(w);
            }
            if k > 1 {
                let half = 1u64 << (k - 2);
                walk(k - 1, c.min(half), per_level, kt, task);
                if c > half {
                    walk(k - 1, c - half, per_level, kt, task);
                }
            }
        }
        fn count(k: u32, c: u64, w: &mut u64) {
            if k == 1 {
                *w += U_LEAF;
                return;
            }
            *w += U_INNER;
            let half = 1u64 << (k - 2);
            count(k - 1, c.min(half), w);
            if c > half {
                count(k - 1, c - half, w);
            }
        }
        let d = root_level(n);
        let mut per_level = vec![0u64; d as usize + 1];
        let mut task = Vec::new();
        walk(d, n, &mut per_level, task_level(n), &mut task);
        (per_level, task)
    }

    #[test]
    fn brute_force_and_powers_of_two() {
        let mut ns: Vec<u64> = (1..=200).collect();
        for e in 1..=23u32 {
            let p = 1u64 << e;
            ns.extend([p - 1, p, p + 1]);
        }
        for n in ns {
            if !valid_leaf_count(n) {
                assert_eq!(payee_count(n), 0);
                continue;
            }
            let d = root_level(n);
            assert!(n <= 1 << (d - 1) && (d == 2 || n > 1 << (d - 2)), "n={n}");
            if n <= 5000 {
                let (per_level, task) = brute(n);
                for k in 1..=d {
                    assert_eq!(per_level[k as usize], level_width(n, k), "n={n} k={k}");
                }
                let u = units(n);
                let s = task.len();
                assert_eq!(u64::try_from(s).ok(), Some(level_width(n, task_level(n))));
                assert_eq!(&u[..s], &task[..], "n={n}");
                assert!(u[s..u.len() - 1].iter().all(|&x| x == U_INNER));
                assert_eq!(u.last(), Some(&(U_INNER + U_CHAIN)), "n={n}");
            }
            assert!(payee_count(n) <= MAX_PAYEE_POSITIONS);
            assert_eq!(units(n).iter().sum::<u64>(), total_units(n), "n={n}");
        }
    }

    #[test]
    fn indices_and_sums() {
        for n in (1..=300u64).chain([511, 512, 513, 1 << 20, (1 << 23) - 1, 1 << 23]) {
            let ps = positions(n);
            assert_eq!(ps.len(), payee_count(n));
            assert!(ps.len() < MAX_EPOCH_PAYEES);
            assert!(level_width(n, task_level(n)) <= 64);
            assert_eq!(
                ps.last(),
                Some(&Position::Node {
                    level: root_level(n),
                    index: 0
                })
            );
            for (j, p) in ps.iter().enumerate() {
                assert_eq!(position_index(n, *p), Some(j), "n={n} {p:?}");
            }
            assert_eq!(units(n).iter().sum::<u64>(), total_units(n), "n={n}");
            assert!(total_units(n) < 1 << 26);
        }
    }
}
