//! Positional payees (spec 04 §4.5.7, 05 §5.7; D76 amended, D81, D83): the payee digest `Y`
//! of a positional list and the split of a claim's payout among its payee positions.
//!
//! The shape functions (root level `d(n)`, task level `K`, positions in level-major order,
//! `P(n)`, work units) are those of [`kd_core::payee`], re-exported here; this module adds
//! the field hashing and the split. Every function is a pure function of the leaf count `n`
//! and the list.

pub use kd_core::payee::*;
use kd_core::types::{ProofDigest, WideDigest};
use kd_crypto::poseidon::DS_PAYEE;

use crate::econ::split_payout;
use crate::sigma::elements;
use crate::state::ConsensusCrypto;

/// The digests of every payee position of the canonical tree of `n` leaves, in positional
/// order, followed by the chain statement's `Y` (04 §4.5.7 "Native computation";
/// `P(n) + 1` values): `Y(K, i) = S12(DS_PAYEE, pd(K, i))`, then level by level
/// `Y(k, i) = S12(DS_PAYEE, pd(k, i) ‖ Y(k − 1, 2i) ‖ Y(k − 1, 2i + 1))` if position
/// `(k − 1, 2i + 1)` exists, else `S12(DS_PAYEE, pd(k, i) ‖ Y(k − 1, 2i))` (padded), up to the
/// root `Y(d, 0)`, and last `Y = S12(DS_PAYEE, pd(d, 0) ‖ Y(d, 0))`: the chain step reuses the
/// root position's `pd` (D145), so a chain proof made with any other `pd` matches no list.
/// `None` unless `1 ≤ n ≤ 2^23` and `pds.len() = P(n)`. The `pd` must be canonical wide
/// digests (decoded data; 13 elements, D338, D369).
pub fn position_digests(
    c: &impl ConsensusCrypto,
    n: u64,
    pds: &[WideDigest],
) -> Option<Vec<ProofDigest>> {
    if !valid_leaf_count(n) || pds.len() != payee_count(n) {
        return None;
    }
    let (kt, d) = (task_level(n), root_level(n));
    let mut out: Vec<ProofDigest> = Vec::with_capacity(pds.len());
    // Task level.
    let s = usize::try_from(level_width(n, kt)).ok()?;
    for pd in &pds[..s] {
        let x: Vec<u32> = elements(pd).collect();
        out.push(c.s12(DS_PAYEE, &x));
    }
    // Upper levels: the children of (k, i) are (k − 1, 2i) and (k − 1, 2i + 1) of the level
    // before, which starts at `prev` in `out`.
    let mut prev = 0usize;
    let mut prev_w = s;
    for k in kt + 1..=d {
        let w = usize::try_from(level_width(n, k)).ok()?;
        let start = out.len();
        for i in 0..w {
            let pd = pds.get(start + i)?;
            let mut x: Vec<u32> = elements(pd).collect();
            x.extend(elements(out.get(prev + 2 * i)?));
            if 2 * i + 1 < prev_w {
                x.extend(elements(out.get(prev + 2 * i + 1)?));
            }
            out.push(c.s12(DS_PAYEE, &x));
        }
        prev = start;
        prev_w = w;
    }
    // Chain statement: the root's pd again ‖ Y(d, 0) (D145).
    let root = *out.last()?;
    let mut x: Vec<u32> = elements(pds.last()?).collect();
    x.extend(elements(&root));
    out.push(c.s12(DS_PAYEE, &x));
    Some(out)
}

/// The positional payee digest `Y` of the chain statement (04 §4.5.7): the last of
/// [`position_digests`]. `None` for an invalid leaf count or a list of the wrong length.
pub fn payee_digest(c: &impl ConsensusCrypto, n: u64, pds: &[WideDigest]) -> Option<ProofDigest> {
    position_digests(c, n, pds)?.last().copied()
}

/// The split of `payout` among the `P(n)` payee positions (05 §5.7, D81 as amended by D83):
/// `v_p = floor(payout · u_p / U(n))`, the remainder added to the position with the most
/// units (the lowest index on ties), so that `Σ v_p = payout`. One value per position, in
/// positional order. `None` for an invalid leaf count.
pub fn split(payout: u64, n: u64) -> Option<Vec<u64>> {
    if !valid_leaf_count(n) {
        return None;
    }
    split_payout(payout, &units(n))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::PoseidonCrypto;

    fn pd(i: u32) -> WideDigest {
        let mut d = [0u8; 52];
        d[..4].copy_from_slice(&i.to_le_bytes());
        d[48..].copy_from_slice(&(i * 7 + 1).to_le_bytes());
        d
    }

    #[test]
    fn digest_shape_and_binding() {
        let c = PoseidonCrypto;
        for n in [1u64, 2, 3, 4, 5, 63, 64, 65, 127, 128, 129, 1000] {
            let p = payee_count(n);
            let pds: Vec<WideDigest> = (0..p).map(|i| pd(u32::try_from(i).unwrap_or(0))).collect();
            let all = position_digests(&c, n, &pds).expect("valid");
            assert_eq!(all.len(), p + 1);
            let y = payee_digest(&c, n, &pds).expect("valid");
            assert_eq!(Some(&y), all.last());
            // Changing any pd changes Y.
            for j in 0..p {
                let mut q = pds.clone();
                q[j] = pd(10_000 + u32::try_from(j).unwrap_or(0));
                assert_ne!(payee_digest(&c, n, &q), Some(y), "n={n} j={j}");
            }
            // The wrong length is rejected. (`Y` depends on `n` only through the shape above
            // the task level, e.g. n = 65 and 66 give the same `Y`; the chain statement binds `n`
            // itself through `[n]`.)
            assert_eq!(payee_digest(&c, n, &pds[..p - 1]), None);
        }
        assert_eq!(payee_digest(&c, 0, &[]), None);
    }

    #[test]
    fn digest_of_one_leaf_by_hand() {
        // n = 1: (1, 0) task, (2, 0) padded root; the chain step reuses the root's pd (D145).
        let c = PoseidonCrypto;
        let pds = [pd(1), pd(2)];
        let e = |d: &[u8]| elements(d).collect::<Vec<u32>>();
        let y1 = c.s12(DS_PAYEE, &e(&pds[0]));
        let y2 = c.s12(DS_PAYEE, &[e(&pds[1]), e(&y1)].concat());
        let y = c.s12(DS_PAYEE, &[e(&pds[1]), e(&y2)].concat());
        assert_eq!(position_digests(&c, 1, &pds), Some(vec![y1, y2, y]));
        // A chain statement made with another pd than the root's matches no list with the same
        // root digest: the former chain position is gone.
        let other = c.s12(DS_PAYEE, &[e(&pd(3)), e(&y2)].concat());
        assert_ne!(Some(other), payee_digest(&c, 1, &pds));
        assert_eq!(payee_digest(&c, 1, &[pd(1), pd(2), pd(3)]), None);
        // n = 2: two tasks, an unpadded root.
        let pds = [pd(1), pd(2), pd(3)];
        let a = c.s12(DS_PAYEE, &e(&pds[0]));
        let b = c.s12(DS_PAYEE, &e(&pds[1]));
        let r = c.s12(DS_PAYEE, &[e(&pds[2]), e(&a), e(&b)].concat());
        let y = c.s12(DS_PAYEE, &[e(&pds[2]), e(&r)].concat());
        assert_eq!(payee_digest(&c, 2, &pds), Some(y));
    }

    #[test]
    fn split_rounding() {
        // n = 1: units 2, 10 (U = 12: the root carries the chain step, D145).
        assert_eq!(split(100, 1), Some(vec![16, 84]));
        assert_eq!(split(0, 1), Some(vec![0, 0]));
        // n = 3: units 2, 2, 2, 5, 5, 10 (U = 26); remainder to the root (most units).
        assert_eq!(split(100, 3), Some(vec![7, 7, 7, 19, 19, 41]));
        for n in [1u64, 2, 7, 64, 65, 200, 4097, MAX_LEAF_COUNT] {
            for payout in [0u64, 1, 11, 12_345_678_901, u64::MAX] {
                let v = split(payout, n).expect("valid");
                assert_eq!(v.len(), payee_count(n));
                assert_eq!(
                    v.iter().map(|&x| u128::from(x)).sum::<u128>(),
                    u128::from(payout)
                );
            }
        }
        assert_eq!(split(5, 0), None);
    }
}
