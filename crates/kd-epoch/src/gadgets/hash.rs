//! In-circuit protocol hashes of the BHT profile (spec 01 §1.2, D368–D371; D376), on the
//! width-24 D=1 Poseidon1 table (`Poseidon1Config::KOALA_BEAR_D1_W24`):
//!
//! * `H(ds, x)`: the rate-11 / capacity-13 sponge over `[ds, len(x)] ‖ x` with 9 or 13 outputs
//!   (13: one squeeze row) — the rate-squeeze gadget of vendored patches 0015/0020, the same rows
//!   as the node proofs' Merkle leaf hash (no second implementation);
//! * `f(x) = first13(π(x) + x)`: one capacity-fed row (patch 0019) + 13 ALU additions;
//! * `node(a, b) = f(f(a ‖ b[0..11]) ‖ b[11..13] ‖ [DS_NODE] ‖ 0^8)` (MD2, two rows);
//! * `nf_leaf(v, u) = f(v ‖ [DS_NFLEAF] ‖ u ‖ 0^5)` (one row).
//!
//! What pins what: `ds`, `len(x)`, `DS_NODE`, `DS_NFLEAF` are circuit constants; every lane of an
//! `f` row is a bus read (unset lanes are fed the constant zero by the gadget), so the permutation
//! input is exactly the encoded block; sponge chain starts feed all 12 table rate lanes (lane 11
//! with zero) and the AIR zero-pins lanes 12..24; outputs are bus-checked post-state lanes.
//!
//! This file is self-contained (generic over the circuit field) so that the native-vs-circuit
//! tests can include it without the rest of the crate.

use p3_circuit::ops::Poseidon1Config;
use p3_circuit::{CircuitBuilder, CircuitBuilderError, ExprId};
use p3_field::Field;
use p3_recursion::pcs::rate_squeeze::{add_rate_squeeze_hash_out, add_truncated_ff_compress};

/// The table the gadgets run on.
const CFG: Poseidon1Config = Poseidon1Config::KOALA_BEAR_D1_W24;
/// Table width (`π` of spec 01 §1.2 has width 24).
pub const WIDTH: usize = 24;
/// Elements of a digest (`nf`, `rho`, `rcm`, leaf values `v`, `u`).
pub const DIGEST: usize = kd_crypto::poseidon::DIGEST_LEN;
/// Elements of a wide digest and of a proof digest (13, D369/D370).
pub const WIDE: usize = kd_crypto::poseidon::WIDE_LEN;
/// Elements of the first `f` block of `node` taken from the right child.
const SPLIT: usize = kd_crypto::poseidon::NODE_SPLIT;

const _: () = assert!(WIDE == 13 && DIGEST == 9 && SPLIT == WIDTH - WIDE);

fn dim(expected: usize, actual: usize) -> CircuitBuilderError {
    CircuitBuilderError::InvalidDimension { expected, actual }
}

/// In-circuit `H(ds, x)` with `out_len ∈ {9, 13}` outputs (spec 01 §1.2, D368).
///
/// Rows: `ceil((len + 2) / 11)` (+ 1 squeeze row for 13 outputs). ALU: none.
pub fn h_circuit<EF: Field>(
    cb: &mut CircuitBuilder<EF>,
    ds: u32,
    x: &[ExprId],
    out_len: usize,
) -> Result<Vec<ExprId>, CircuitBuilderError> {
    if out_len != DIGEST && out_len != WIDE {
        return Err(dim(WIDE, out_len));
    }
    if x.len() >= kd_crypto::poseidon::MAX_INPUT_LEN {
        return Err(dim(kd_crypto::poseidon::MAX_INPUT_LEN - 1, x.len()));
    }
    let mut v = Vec::with_capacity(x.len() + 2);
    v.push(cb.define_const(EF::from_u32(ds)));
    v.push(cb.define_const(EF::from_usize(x.len())));
    v.extend_from_slice(x);
    add_rate_squeeze_hash_out(cb, CFG, &v, out_len)
}

/// [`h_circuit`] with a 13-element (wide or proof digest) output.
pub fn h13_circuit<EF: Field>(
    cb: &mut CircuitBuilder<EF>,
    ds: u32,
    x: &[ExprId],
) -> Result<Vec<ExprId>, CircuitBuilderError> {
    h_circuit(cb, ds, x, WIDE)
}

/// [`h_circuit`] with a 9-element digest output.
pub fn h9_circuit<EF: Field>(
    cb: &mut CircuitBuilder<EF>,
    ds: u32,
    x: &[ExprId],
) -> Result<Vec<ExprId>, CircuitBuilderError> {
    h_circuit(cb, ds, x, DIGEST)
}

/// In-circuit `f(x) = first13(π(x) + x)` over a 24-lane block (`None` = a zero lane).
/// Rows: 1. ALU: 13 additions.
pub fn f_circuit<EF: Field>(
    cb: &mut CircuitBuilder<EF>,
    x: &[Option<ExprId>],
) -> Result<Vec<ExprId>, CircuitBuilderError> {
    if x.len() != WIDTH {
        return Err(dim(WIDTH, x.len()));
    }
    add_truncated_ff_compress(cb, CFG, x)
}

/// In-circuit MD2 tree node `node(a, b)` of two wide digests (D371). Rows: 2. ALU: 26.
pub fn node_circuit<EF: Field>(
    cb: &mut CircuitBuilder<EF>,
    a: &[ExprId],
    b: &[ExprId],
) -> Result<Vec<ExprId>, CircuitBuilderError> {
    for s in [a, b] {
        if s.len() != WIDE {
            return Err(dim(WIDE, s.len()));
        }
    }
    let first: Vec<Option<ExprId>> = a.iter().chain(&b[..SPLIT]).map(|&t| Some(t)).collect();
    let h1 = f_circuit(cb, &first)?;
    let ds = cb.define_const(EF::from_u32(kd_crypto::poseidon::DS_NODE));
    let mut second: Vec<Option<ExprId>> = h1.iter().chain(&b[SPLIT..]).map(|&t| Some(t)).collect();
    second.push(Some(ds));
    second.resize(WIDTH, None);
    f_circuit(cb, &second)
}

/// In-circuit nullifier-tree leaf `f(v ‖ [DS_NFLEAF] ‖ u ‖ 0^5)` (D371). Rows: 1. ALU: 13.
pub fn nf_leaf_circuit<EF: Field>(
    cb: &mut CircuitBuilder<EF>,
    v: &[ExprId],
    u: &[ExprId],
) -> Result<Vec<ExprId>, CircuitBuilderError> {
    for s in [v, u] {
        if s.len() != DIGEST {
            return Err(dim(DIGEST, s.len()));
        }
    }
    let ds = cb.define_const(EF::from_u32(kd_crypto::poseidon::DS_NFLEAF));
    let mut x: Vec<Option<ExprId>> = v.iter().map(|&t| Some(t)).collect();
    x.push(Some(ds));
    x.extend(u.iter().map(|&t| Some(t)));
    x.resize(WIDTH, None);
    f_circuit(cb, &x)
}
