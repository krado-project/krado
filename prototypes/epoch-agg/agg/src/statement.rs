//! Statement commitment of an aggregation node (prototype of spec 04 §4.5).
//!
//! Spec 04 §4.5 defines `s_i = Hs(DS_STMT, statement)` (additive-absorb sponge, rate 14) and an
//! `H2` Merkle tree. The D=1 Poseidon2 table of Plonky3-recursion can only chain permutations
//! with `rate = capacity = 12` (lanes 12..24 are carried, never fed), so neither `Hs` (rate 14)
//! nor `H2` (inputs in lanes 0..20, feed-forward) maps onto it. The prototype therefore uses the
//! proof system's own sponge, which the table supports natively (one row per permutation):
//!
//! ```text
//! s_i  = Sponge12([DS_STMT, len] ‖ statement(t_i))       PaddingFreeSponge<π, 24, 12, 12>
//! node = Sponge12(left ‖ right)                           two permutations
//! ```
//!
//! 12-element digests (≈ 372 bits). This changes the definition in 04 §4.5 (an M8 spec item).

use p3_circuit::{CircuitBuilder, StatementExport, StatementSchema};
use p3_recursion::Target;
use p3_symmetric::CryptographicHasher;
use plonky3_tx::config::MerkleHash;

use crate::geometry::{P2_CONFIG, PCS_DIGEST, pcs_perm};
use crate::{Challenge, F};
use p3_field::PrimeCharacteristicRing;

pub const DS_STMT: u32 = 16;
pub const DS_STMTROOT: u32 = 17;

/// Root binding of an epoch proof (spec 04 §4.5 public inputs `E`, `S_E'`, `pd_agg`).
#[derive(Clone, Copy, Debug)]
pub struct RootBinding {
    pub epoch: u64,
    /// Number of transactions `m` (hashed into `S_E'`, not exported).
    pub m: u32,
    pub pd_agg: [u8; 32],
}

/// 16-bit little-endian limbs (canonical field elements).
fn limbs16(bytes: &[u8]) -> Vec<F> {
    bytes
        .chunks(2)
        .map(|c| F::from_u32(u32::from(c[0]) | (u32::from(*c.get(1).unwrap_or(&0)) << 8)))
        .collect()
}

pub const EPOCH_LIMBS: usize = 4;
pub const PD_LIMBS: usize = 16;

/// Native `S_E' = Sponge12([DS_STMTROOT] ‖ S_E ‖ [m])`.
pub fn statement_root(s_e: &Digest, m: u32) -> Digest {
    let mut input = vec![F::from_u32(DS_STMTROOT)];
    input.extend_from_slice(s_e);
    input.push(F::from_u32(m));
    sponge().hash_iter(input)
}

/// The epoch proof's exported statement: `limbs(E) ‖ S_E' ‖ limbs(pd_agg)`.
pub fn epoch_statement(s_e: &Digest, b: &RootBinding) -> Vec<F> {
    let mut v = limbs16(&b.epoch.to_le_bytes());
    v.extend_from_slice(&statement_root(s_e, b.m));
    v.extend(limbs16(&b.pd_agg));
    v
}

/// Circuit inputs of the root binding, in allocation order: `limbs(E) ‖ [m] ‖ limbs(pd_agg)`.
pub fn root_inputs(b: &RootBinding) -> Vec<F> {
    let mut v = limbs16(&b.epoch.to_le_bytes());
    v.push(F::from_u32(b.m));
    v.extend(limbs16(&b.pd_agg));
    v
}

/// In-circuit root binding over the tree root `s_e`; returns the targets to export.
pub fn root_binding_circuit(cb: &mut CircuitBuilder<Challenge>, s_e: &[Target]) -> Vec<Target> {
    let epoch: Vec<Target> = (0..EPOCH_LIMBS).map(|_| cb.public_input()).collect();
    let m = cb.public_input();
    let pd: Vec<Target> = (0..PD_LIMBS).map(|_| cb.public_input()).collect();
    let mut input = vec![cb.define_const(Challenge::from_u32(DS_STMTROOT))];
    input.extend_from_slice(s_e);
    input.push(m);
    let root = cb
        .add_hash_slice(&P2_CONFIG, &input, true)
        .expect("root hash");
    let mut out = epoch;
    out.extend(root);
    out.extend(pd);
    out
}

pub type Digest = [F; PCS_DIGEST];

fn sponge() -> MerkleHash {
    MerkleHash::new(pcs_perm())
}

/// Native statement hash `s_i`.
pub fn statement_hash(statement: &[F]) -> Digest {
    let mut input = Vec::with_capacity(statement.len() + 2);
    input.push(F::from_u32(DS_STMT));
    input.push(F::from_usize(statement.len()));
    input.extend_from_slice(statement);
    sponge().hash_iter(input)
}

/// Native internal-node hash.
pub fn node_hash(left: &Digest, right: &Digest) -> Digest {
    sponge().hash_iter(left.iter().chain(right.iter()).copied())
}

/// Native commitment of a leaf node: `node(s_L, s_R)`.
pub fn leaf_commitment(left: &[F], right: &[F]) -> Digest {
    node_hash(&statement_hash(left), &statement_hash(right))
}

/// In-circuit `s_i` over the child's public-value targets.
pub fn statement_hash_circuit(
    cb: &mut CircuitBuilder<Challenge>,
    statement: &[Target],
) -> Vec<Target> {
    let mut input = Vec::with_capacity(statement.len() + 2);
    input.push(cb.define_const(Challenge::from_u32(DS_STMT)));
    input.push(cb.define_const(Challenge::from_usize(statement.len())));
    input.extend_from_slice(statement);
    let out = cb
        .add_hash_slice(&P2_CONFIG, &input, true)
        .expect("statement hash");
    assert_eq!(out.len(), PCS_DIGEST);
    out
}

/// In-circuit internal-node hash.
pub fn node_hash_circuit(
    cb: &mut CircuitBuilder<Challenge>,
    left: &[Target],
    right: &[Target],
) -> Vec<Target> {
    let input: Vec<Target> = left.iter().chain(right.iter()).copied().collect();
    let out = cb
        .add_hash_slice(&P2_CONFIG, &input, true)
        .expect("node hash");
    assert_eq!(out.len(), PCS_DIGEST);
    out
}

/// Hash both child statements, combine them and export the result as the node's statement.
pub fn bind_statements(
    cb: &mut CircuitBuilder<Challenge>,
    left: &[Target],
    right: &[Target],
) -> StatementSchema {
    let sl = statement_hash_circuit(cb, left);
    let sr = statement_hash_circuit(cb, right);
    let node = node_hash_circuit(cb, &sl, &sr);
    export(cb, &node)
}

/// Export targets (base-field values) as the circuit statement.
pub fn export(cb: &mut CircuitBuilder<Challenge>, targets: &[Target]) -> StatementSchema {
    let exports: Vec<StatementExport> = targets.iter().map(|&t| StatementExport::Base(t)).collect();
    cb.set_statement_exports::<F>(&exports)
        .expect("statement exports")
}
