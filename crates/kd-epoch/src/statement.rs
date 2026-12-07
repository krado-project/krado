//! Statements of the D65 epoch relations (spec 04 §4.5.3, §4.5.4, §4.5.7), the native protocol
//! hashes they use, field encodings, and the shape of the canonical transition tree.
//!
//! ```text
//! node statement   D_in (13) ‖ D_out (13) ‖ P (13) ‖ limbs16_u64(E) (4) ‖ Y (13) ‖ [c] ‖ [d]
//! chain statement  limbs16_u64(E) (4) ‖ R (13) ‖ A (13) ‖ vk (13) ‖ Y (13) ‖ [n] ‖ [d]
//! ```
//!
//! Every relation of the epoch circuit exports 58 elements in one of these layouts (13-element
//! proof digests, D370; no zero tail, D376: the `0^2` of the 12-element layout was the remainder
//! of former zero elements, two of which became `[c] ‖ [d]` (D83); the recursion takes any
//! public-value count).

use p3_field::{PrimeCharacteristicRing, PrimeField32};

use kd_crypto::poseidon::{DS_PAYEE, Fe};

use crate::config::{DIGEST, F};

/// A 13-element proof digest (spec 01 §1.1, D370).
pub type Digest = [F; DIGEST];
/// A wide digest (note commitments, note- and nullifier-tree nodes, `pd`; 13 elements, D369).
pub type Wide = [F; WIDE];
/// A digest (nullifiers, `rho`, `rcm`; 9 elements). The name is historical.
pub type Dig8 = [F; DIG8];
/// A payment destination (a wide digest, D338).
pub type Pd = Wide;

/// Elements of a wide digest (13, D369).
pub const WIDE: usize = kd_crypto::poseidon::WIDE_LEN;
/// Elements of a digest (9, D337).
pub const DIG8: usize = kd_crypto::poseidon::DIGEST_LEN;
/// Elements of a payment destination.
pub const PD: usize = WIDE;
/// The zero proof digest.
pub const ZERO: Digest = [F::ZERO; DIGEST];
/// Length of every node and chain statement (`4 · 13 + 4 + 2`, D376).
pub const STATEMENT_LEN: usize = 4 * DIGEST + 4 + 2;
const _: () =
    assert!(STATEMENT_LEN == 58 && STATEMENT_LEN == kd_core::statement::CHAIN_STATEMENT_LEN);

/// `MAX_DEPTH`: the highest inner relation `I_24` (04 §4.5.3).
pub const MAX_DEPTH: u32 = 24;
/// Largest leaf count of a transition tree (`I_24` covers `2^23` leaves).
pub const MAX_LEAF_COUNT: u64 = 1 << (MAX_DEPTH - 1);
/// `PAYEE_DEPTH` (05 §5.1, D83).
pub const PAYEE_DEPTH: u32 = 6;

/// Offsets of the node statement (transition relations: leaves and `I_k`).
pub mod node {
    use super::DIGEST;
    /// `D_in`.
    pub const D_IN: usize = 0;
    /// `D_out`.
    pub const D_OUT: usize = DIGEST;
    /// `P` (the epoch's header-record root `P_E`).
    pub const P: usize = 2 * DIGEST;
    /// `limbs16_u64(E)`.
    pub const E: usize = 3 * DIGEST;
    /// The positional payee digest `Y`.
    pub const Y: usize = E + 4;
    /// `[c]`: leaves under the node.
    pub const C: usize = Y + DIGEST;
    /// `[d]`: level of the root of the node's tree.
    pub const D: usize = C + 1;
    /// Length.
    pub const LEN: usize = D + 1;
    const _: () = assert!(LEN == super::STATEMENT_LEN);
}

/// Offsets of the chain statement (`B`, `C`).
pub mod chain {
    use super::DIGEST;
    /// `limbs16_u64(E)`.
    pub const E: usize = 0;
    /// `R = R_{last(E)}`.
    pub const R: usize = 4;
    /// `A = A_E`.
    pub const A: usize = R + DIGEST;
    /// `vk` (pinned to `VK_C` by the verifier).
    pub const VK: usize = A + DIGEST;
    /// `Y` (positional payee digest; the chain step bound to the root position's `pd`, D145).
    pub const Y: usize = VK + DIGEST;
    /// `[n]`: leaf count of the transition tree.
    pub const N: usize = Y + DIGEST;
    /// `[d]`: root level of the transition tree.
    pub const D: usize = N + 1;
    /// Length.
    pub const LEN: usize = D + 1;
    const _: () = assert!(LEN == super::STATEMENT_LEN);
}

// ---------------------------------------------------------------------------- native hashes

fn fe(x: &[F]) -> Vec<Fe> {
    x.iter()
        .map(|v| Fe::reduce_u32(v.as_canonical_u32()))
        .collect()
}

fn of_fe<const N: usize>(x: &[Fe]) -> [F; N] {
    core::array::from_fn(|i| F::from_u32(x[i].value()))
}

/// `H(ds, x)` with a 13-element (proof-digest) output: `Sponge11([ds, len(x)] ‖ x)` and the
/// squeeze (spec 01 §1.2, D368). The historical name `S12` of 04/05 now denotes this function.
pub fn s12(ds: u32, x: &[F]) -> Digest {
    let out = kd_crypto::poseidon::sponge_proof(ds, &fe(x))
        .expect("protocol domain and input length below 2^24");
    of_fe(&out)
}

/// `H(ds, x)` with output width `W ∈ {9, 13}` (spec 01 §1.2).
pub fn h<const W: usize>(ds: u32, x: &[F]) -> [F; W] {
    let out = kd_crypto::poseidon::sponge(ds, &fe(x), W)
        .expect("protocol domain, output width 9 or 13, input length below 2^24");
    of_fe(&out)
}

/// The MD2 tree node `node(a, b)` of two wide digests (spec 01 §1.2, D371): note-tree and
/// nullifier-tree nodes.
pub fn h2(a: &Wide, b: &Wide) -> Wide {
    let a: [Fe; WIDE] = fe(a).try_into().expect("13 elements");
    let b: [Fe; WIDE] = fe(b).try_into().expect("13 elements");
    of_fe(&kd_crypto::poseidon::node(&a, &b))
}

/// The nullifier-tree leaf `f(v ‖ [DS_NFLEAF] ‖ u ‖ 0^5)` (05 §5.3, D371).
pub fn nf_leaf(v: &Dig8, u: &Dig8) -> Wide {
    let v: [Fe; DIG8] = fe(v).try_into().expect("9 elements");
    let u: [Fe; DIG8] = fe(u).try_into().expect("9 elements");
    of_fe(&kd_crypto::poseidon::nf_leaf(&v, &u))
}

// ---------------------------------------------------------------------------- encodings

/// `limbs16_u64(x)`.
pub fn limbs16_u64(x: u64) -> [F; 4] {
    core::array::from_fn(|i| F::from_u64((x >> (16 * i)) & 0xffff))
}

/// `limbs16_u128(x)`.
pub fn limbs16_u128(x: u128) -> [F; 8] {
    core::array::from_fn(|i| F::from_u64(u64::try_from((x >> (16 * i)) & 0xffff).unwrap_or(0)))
}

/// The value of 16-bit limbs (`None` if a limb is `≥ 2^16` or the value overflows `u64`).
pub fn u64_of_limbs(l: &[F]) -> Option<u64> {
    if l.len() > 4 {
        return None;
    }
    let mut v = 0u64;
    for (i, x) in l.iter().enumerate() {
        let x = u64::from(x.as_canonical_u32());
        if x >= 1 << 16 {
            return None;
        }
        v |= x << (16 * i);
    }
    Some(v)
}

/// Field elements of a byte string made of canonical 4-byte little-endian words (`None` if a
/// word is `≥ p` or the length is not a multiple of 4).
pub fn elements(bytes: &[u8]) -> Option<Vec<F>> {
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    bytes
        .chunks_exact(4)
        .map(|c| {
            let v = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
            (v < F::ORDER_U32).then(|| F::from_u32(v))
        })
        .collect()
}

/// `N` field elements of a canonical byte digest (`None` if non-canonical or of another
/// length).
pub fn elements_n<const N: usize>(bytes: &[u8]) -> Option<[F; N]> {
    if bytes.len() != 4 * N {
        return None;
    }
    elements(bytes)?.try_into().ok()
}

/// The bytes of field elements (4 bytes little-endian each).
pub fn bytes_of(e: &[F]) -> Vec<u8> {
    e.iter()
        .flat_map(|x| x.as_canonical_u32().to_le_bytes())
        .collect()
}

/// A proof digest as 52 bytes.
pub fn digest_bytes(d: &Digest) -> [u8; 4 * DIGEST] {
    let mut out = [0u8; 4 * DIGEST];
    out.copy_from_slice(&bytes_of(d));
    out
}

// ---------------------------------------------------------------------------- statements

/// The 58-element node statement of a transition relation (04 §4.5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeStatement {
    /// `D_in`.
    pub d_in: Digest,
    /// `D_out`.
    pub d_out: Digest,
    /// `P`.
    pub p: Digest,
    /// `E`.
    pub epoch: u64,
    /// `Y`.
    pub y: Digest,
    /// `c` (leaves under the node).
    pub c: u32,
    /// `d` (root level of the node's tree).
    pub d: u32,
}

impl NodeStatement {
    /// The 58 elements.
    pub fn to_elements(&self) -> Vec<F> {
        let mut v = Vec::with_capacity(STATEMENT_LEN);
        v.extend_from_slice(&self.d_in);
        v.extend_from_slice(&self.d_out);
        v.extend_from_slice(&self.p);
        v.extend_from_slice(&limbs16_u64(self.epoch));
        v.extend_from_slice(&self.y);
        v.push(F::from_u32(self.c));
        v.push(F::from_u32(self.d));
        v
    }

    /// Parses 58 elements (`None` unless the layout is canonical: limbs `< 2^16`).
    pub fn from_elements(e: &[F]) -> Option<Self> {
        if e.len() != STATEMENT_LEN {
            return None;
        }
        Some(Self {
            d_in: digest_at(e, node::D_IN)?,
            d_out: digest_at(e, node::D_OUT)?,
            p: digest_at(e, node::P)?,
            epoch: u64_of_limbs(&e[node::E..node::E + 4])?,
            y: digest_at(e, node::Y)?,
            c: e[node::C].as_canonical_u32(),
            d: e[node::D].as_canonical_u32(),
        })
    }
}

/// The 58-element chain statement of `B` and `C` (04 §4.5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainStmt {
    /// `E`.
    pub epoch: u64,
    /// `R = R_{last(E)}`.
    pub r: Digest,
    /// `A = A_E`.
    pub a: Digest,
    /// `vk`.
    pub vk: Digest,
    /// `Y`.
    pub y: Digest,
    /// `n`.
    pub n: u32,
    /// `d`.
    pub d: u32,
}

impl ChainStmt {
    /// The 58 elements.
    pub fn to_elements(&self) -> Vec<F> {
        let mut v = Vec::with_capacity(STATEMENT_LEN);
        v.extend_from_slice(&limbs16_u64(self.epoch));
        v.extend_from_slice(&self.r);
        v.extend_from_slice(&self.a);
        v.extend_from_slice(&self.vk);
        v.extend_from_slice(&self.y);
        v.push(F::from_u32(self.n));
        v.push(F::from_u32(self.d));
        v
    }

    /// Parses 58 elements (`None` unless the layout is canonical).
    pub fn from_elements(e: &[F]) -> Option<Self> {
        if e.len() != STATEMENT_LEN {
            return None;
        }
        Some(Self {
            epoch: u64_of_limbs(&e[chain::E..chain::E + 4])?,
            r: digest_at(e, chain::R)?,
            a: digest_at(e, chain::A)?,
            vk: digest_at(e, chain::VK)?,
            y: digest_at(e, chain::Y)?,
            n: e[chain::N].as_canonical_u32(),
            d: e[chain::D].as_canonical_u32(),
        })
    }
}

/// The digest at `off` of a statement.
pub fn digest_at(st: &[F], off: usize) -> Option<Digest> {
    st.get(off..off + DIGEST)?.try_into().ok()
}

/// `A_E = S12(DS_HIST, A_{E−1} ‖ P_E ‖ limbs16_u64(E))`, `A_{−1} = 0^13`.
pub fn history(prev: &Digest, p: &Digest, epoch: u64) -> Digest {
    let mut x = prev.to_vec();
    x.extend_from_slice(p);
    x.extend_from_slice(&limbs16_u64(epoch));
    s12(kd_crypto::poseidon::DS_HIST, &x)
}

// ---------------------------------------------------------------------------- tree shape

/// `⌈log2 n⌉` (0 for `n ≤ 1`).
const fn ceil_log2(n: u64) -> u32 {
    if n <= 1 {
        0
    } else {
        64 - (n - 1).leading_zeros()
    }
}

/// `d(n) = max(2, 1 + ⌈log2 n⌉)`: the root level of the canonical tree of `n` leaves.
pub const fn root_level(n: u64) -> u32 {
    let d = 1 + ceil_log2(n);
    if d < 2 { 2 } else { d }
}

/// The task level `K = max(1, d − PAYEE_DEPTH)` for root level `d`.
pub const fn task_level_of(d: u32) -> u32 {
    if d > PAYEE_DEPTH + 1 {
        d - PAYEE_DEPTH
    } else {
        1
    }
}

/// Number of positions of level `k ≥ 1`: `⌈n / 2^(k−1)⌉`.
pub const fn level_width(n: u64, k: u32) -> u64 {
    if k == 0 || k > 64 {
        return 0;
    }
    let s = k - 1;
    if s == 0 {
        return n;
    }
    let q = n >> s;
    if n & ((1u64 << s) - 1) == 0 { q } else { q + 1 }
}

/// Whether `n` is a valid leaf count (`1 ≤ n ≤ 2^23`).
pub const fn valid_leaf_count(n: u64) -> bool {
    n >= 1 && n <= MAX_LEAF_COUNT
}

/// The class of a node of level `k` (leaves `k = 1`) in a tree of root level `d` (04 §4.5.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayeeClass {
    /// Below the task level: `Y = 0^13`, `pd = 0^13`.
    Below,
    /// A task position: `Y = S12(DS_PAYEE, pd)`.
    Task,
    /// An upper position: `Y = S12(DS_PAYEE, pd ‖ L.Y ‖ R.Y)` (padded: `pd ‖ L.Y`).
    Upper,
}

/// The payee class of level `k` under root level `d` (`k ≤ d`).
pub const fn payee_class(k: u32, d: u32) -> PayeeClass {
    let t = task_level_of(d);
    if k < t {
        PayeeClass::Below
    } else if k == t {
        PayeeClass::Task
    } else {
        PayeeClass::Upper
    }
}

/// `Y` of a task position.
pub fn y_task(pd: &Pd) -> Digest {
    s12(DS_PAYEE, pd)
}

/// `Y` of an upper position: `S12(DS_PAYEE, pd ‖ L.Y ‖ R.Y)`, or `S12(DS_PAYEE, pd ‖ L.Y)` when
/// the right child does not exist (`r = None`).
pub fn y_upper(pd: &Pd, l: &Digest, r: Option<&Digest>) -> Digest {
    let mut x = pd.to_vec();
    x.extend_from_slice(l);
    if let Some(r) = r {
        x.extend_from_slice(r);
    }
    s12(DS_PAYEE, &x)
}

/// `Y` of a chain statement: `S12(DS_PAYEE, pd ‖ t.Y)`.
pub fn y_chain(pd: &Pd, t_y: &Digest) -> Digest {
    let mut x = pd.to_vec();
    x.extend_from_slice(t_y);
    s12(DS_PAYEE, &x)
}

/// Number of payee positions `P(n)` (04 §4.5.7; the chain step is not a payee position, D145);
/// 0 for an invalid leaf count.
pub fn payee_count(n: u64) -> usize {
    if !valid_leaf_count(n) {
        return 0;
    }
    let d = root_level(n);
    let total: u64 = (task_level_of(d)..=d)
        .map(|k| level_width(n, k))
        .sum::<u64>();
    usize::try_from(total).unwrap_or(usize::MAX)
}

/// Index of position `(k, i)` in the positional list (level-major from the task level);
/// `None` below the task level or outside the tree.
pub fn position_index(n: u64, k: u32, i: u64) -> Option<usize> {
    let d = root_level(n);
    let t = task_level_of(d);
    if !valid_leaf_count(n) || k < t || k > d || i >= level_width(n, k) {
        return None;
    }
    let before: u64 = (t..k).map(|j| level_width(n, j)).sum();
    usize::try_from(before + i).ok()
}

/// The chain statement's `Y` for `n` leaves and a positional list of `P(n)` payout
/// destinations (04 §4.5.7, native computation): `y_chain` with the root position's `pd`, the
/// list's last entry (D145). `None` if the list has the wrong length.
pub fn positional_y(n: u64, pds: &[Pd]) -> Option<Digest> {
    if !valid_leaf_count(n) || pds.len() != payee_count(n) {
        return None;
    }
    let d = root_level(n);
    let t = task_level_of(d);
    let mut level: Vec<Digest> = (0..level_width(n, t))
        .map(|i| y_task(&pds[position_index(n, t, i).unwrap_or(0)]))
        .collect();
    for k in t + 1..=d {
        let next: Vec<Digest> = (0..level_width(n, k))
            .map(|i| {
                let pd = &pds[position_index(n, k, i).unwrap_or(0)];
                let l = usize::try_from(2 * i).unwrap_or(usize::MAX);
                y_upper(pd, &level[l], level.get(l + 1))
            })
            .collect();
        level = next;
    }
    let root = level.first().copied()?;
    Some(y_chain(pds.last()?, &root))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shape_and_positions() {
        assert_eq!(root_level(1), 2);
        assert_eq!(root_level(2), 2);
        assert_eq!(root_level(3), 3);
        assert_eq!(root_level(1000), 11);
        assert_eq!(root_level(MAX_LEAF_COUNT), 24);
        assert_eq!(task_level_of(7), 1);
        assert_eq!(task_level_of(8), 2);
        // n = 1: positions (1, 0), (2, 0), chain.
        // n = 1: positions (1, 0), (2, 0); the chain step is the root's (D145).
        assert_eq!(payee_count(1), 2);
        assert_eq!(payee_count(1000), 63 + 32 + 16 + 8 + 4 + 2 + 1);
        for n in [1u64, 2, 3, 63, 64, 65, 1000, MAX_LEAF_COUNT] {
            assert!(payee_count(n) <= 127, "n = {n}");
        }
        assert_eq!(position_index(1000, 5, 0), Some(0));
        assert_eq!(position_index(1000, 11, 0), Some(125));
        assert_eq!(position_index(1000, 4, 0), None);
        assert_eq!(payee_class(1, 2), PayeeClass::Task);
        assert_eq!(payee_class(2, 2), PayeeClass::Upper);
        assert_eq!(payee_class(1, 8), PayeeClass::Below);
        assert_eq!(payee_class(2, 8), PayeeClass::Task);
    }

    #[test]
    fn statements_round_trip() {
        let d = core::array::from_fn(|i| F::from_usize(i + 1));
        let s = NodeStatement {
            d_in: d,
            d_out: ZERO,
            p: d,
            epoch: 0x0001_0002_0003_0004,
            y: ZERO,
            c: 5,
            d: 4,
        };
        let e = s.to_elements();
        assert_eq!(e.len(), STATEMENT_LEN);
        assert_eq!(NodeStatement::from_elements(&e), Some(s));
        let c = ChainStmt {
            epoch: 3,
            r: d,
            a: ZERO,
            vk: d,
            y: d,
            n: 1,
            d: 2,
        };
        assert_eq!(ChainStmt::from_elements(&c.to_elements()), Some(c));
    }

    #[test]
    fn hashes_match_kd_crypto() {
        use kd_crypto::poseidon::{Fe, node, sponge_wide};
        let a: Wide = core::array::from_fn(|i| F::from_usize(1000 + i));
        let b: Wide = core::array::from_fn(|i| F::from_usize(77 * i + 5));
        let fe13 = |w: &Wide| -> [Fe; WIDE] {
            core::array::from_fn(|i| Fe::new(w[i].as_canonical_u32()).expect("canonical"))
        };
        let r = node(&fe13(&a), &fe13(&b));
        let ours = h2(&a, &b);
        let s = sponge_wide(DS_PAYEE, &fe13(&a)).expect("sponge");
        let y = y_task(&a);
        for i in 0..WIDE {
            assert_eq!(r[i].value(), ours[i].as_canonical_u32());
            assert_eq!(s[i].value(), y[i].as_canonical_u32());
        }
    }
}
