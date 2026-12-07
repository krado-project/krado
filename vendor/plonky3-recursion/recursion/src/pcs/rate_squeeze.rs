//! krado (pq128 §2.3): in-circuit verification of MMCS openings under the rate-squeeze Merkle
//! hasher of the Q128 profile.
//!
//! Native objects (`kd_circuit::q128`): leaves `RateSqueezeSponge<π, 24, 11, 13>`, nodes
//! `CompressionFunctionFromHasher<_, 2, 13>` (the same sponge over `left(13) ++ right(13)`),
//! inside `MerkleTreeMmcs` / `MerkleTreeHidingMmcs<…, 2, 13[, salts]>` (p3-merkle-tree 0.9).
//!
//! No new table: the sponge (rate 11, capacity 13) runs on the compact D=1 width-24 Poseidon1
//! table (`Poseidon1Config::KOALA_BEAR_D1_W24`, table rate 12, capacity 12). Table lane 11 is the
//! sponge's 13th capacity lane:
//! - chain start: every table rate lane 0..12 is fed over the bus (lane 11 with the constant
//!   zero); the AIR pins lanes 12..24 to zero (`absorb_len` stays 0);
//! - continuation absorb row: only the absorbed lanes are fed; every other rate lane (including
//!   lane 11) is left unfed, so the AIR rate chain carries the previous output (overwrite mode);
//!   lanes 12..24 chain through `cap_chain_enable`;
//! - squeeze row: nothing fed, the whole state chains; its outputs 0..2 are digest elements 11..13.
//!
//! The rows of one sponge are added consecutively and nothing between them adds a row to the same
//! table, so they are adjacent in the table (the AIR chains adjacent rows) and the executor's
//! per-op-type last output is the previous row of the same sponge.
//!
//! Every value fed to a table lane is a lifted base-field element: the D=1 lookup sends zero
//! higher coefficients. That binds opened values, salts and siblings to the base field.

use alloc::vec::Vec;
use alloc::{format, vec};
use core::cmp::Reverse;

use itertools::Itertools;
use p3_circuit::ops::{PermCall, PermConfig};
use p3_circuit::{CircuitBuilder, CircuitBuilderError};
use p3_field::{BasedVectorSpace, ExtensionField, Field, PrimeField64};
use p3_matrix::Dimensions;

use crate::Target;
use crate::pcs::mmcs::{FriQueryPaths, select_cap_entry, validate_commitment_cap};

/// Sponge rate of the rate-squeeze hasher.
pub const RATE_SQUEEZE_RATE: usize = 11;
/// Digest length (= sponge capacity) of the rate-squeeze hasher.
pub const RATE_SQUEEZE_DIGEST: usize = 13;
/// Table rate / width of the compact D=1 width-24 Poseidon1 table.
const TABLE_RATE: usize = 12;
const TABLE_WIDTH: usize = 24;

/// Hash geometry of an in-circuit MMCS.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum MmcsHashGeometry {
    /// The table's own Merkle mode: `PaddingFreeSponge` leaves at the table rate and
    /// `TruncatedPermutation` nodes, digest = table rate (V1: 12 elements on width 24).
    #[default]
    TableMerkle,
    /// `RateSqueezeSponge<π, 24, 11, 13>` leaves and nodes (Q128).
    RateSqueeze,
}

impl MmcsHashGeometry {
    /// Digest length (base elements) under `permutation_config`.
    pub const fn digest_elems(self, permutation_config: PermConfig) -> usize {
        match self {
            Self::TableMerkle => permutation_config.rate(),
            Self::RateSqueeze => RATE_SQUEEZE_DIGEST,
        }
    }
}

/// Merkle siblings of every FRI MMCS opening under [`MmcsHashGeometry::RateSqueeze`]: circuit
/// private inputs, [`RATE_SQUEEZE_DIGEST`] lifted base targets per tree level.
///
/// Allocation order (= the value order of [`rate_squeeze_fri_private_values`]): query by query;
/// within a query every input batch in commitment order, then every commit-phase round; within a
/// path the levels leaf first; within a level the digest elements. Each element is claimed (bus
/// creator) by its first ALU use, the child ordering of [`verify_batch_rate_squeeze_circuit`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FriMmcsSiblingTargets {
    /// `[query][batch][level]` digests of the input-batch paths.
    pub input: Vec<Vec<Vec<Vec<Target>>>>,
    /// `[query][round][level]` digests of the commit-phase paths.
    pub commit_phase: Vec<Vec<Vec<Vec<Target>>>>,
}

fn alloc_path<EF: Field>(circuit: &mut CircuitBuilder<EF>, depth: usize) -> Vec<Vec<Target>> {
    (0..depth)
        .map(|_| circuit.alloc_private_inputs(RATE_SQUEEZE_DIGEST, "rate-squeeze MMCS sibling"))
        .collect()
}

impl FriMmcsSiblingTargets {
    /// Allocates the siblings of `num_queries` queries. `input_depths[b]` / `phase_depths[r]`:
    /// path length (`log2` tree height − cap height) of input batch `b` / commit-phase round `r`:
    /// `log2(max LDE height of batch b) − cap_height` and
    /// `log_max_height − (log_arity_0 + … + log_arity_r) − cap_height`.
    pub fn alloc<EF: Field>(
        circuit: &mut CircuitBuilder<EF>,
        num_queries: usize,
        input_depths: &[usize],
        phase_depths: &[usize],
    ) -> Self {
        let mut out = Self::default();
        for _ in 0..num_queries {
            let input = input_depths
                .iter()
                .map(|&d| alloc_path(circuit, d))
                .collect();
            out.input.push(input);
            let phases = phase_depths
                .iter()
                .map(|&d| alloc_path(circuit, d))
                .collect();
            out.commit_phase.push(phases);
        }
        out
    }

    /// Whether these targets have exactly the shape [`Self::alloc`] gives for the arguments.
    pub fn has_shape(
        &self,
        num_queries: usize,
        input_depths: &[usize],
        phase_depths: &[usize],
    ) -> bool {
        let fits = |paths: &Vec<Vec<Vec<Target>>>, depths: &[usize]| {
            paths.len() == depths.len()
                && paths
                    .iter()
                    .zip(depths)
                    .all(|(p, &d)| p.len() == d && p.iter().all(|s| s.len() == RATE_SQUEEZE_DIGEST))
        };
        self.input.len() == num_queries
            && self.commit_phase.len() == num_queries
            && self.input.iter().all(|q| fits(q, input_depths))
            && self.commit_phase.iter().all(|q| fits(q, phase_depths))
    }
}

/// Private-input values of [`FriMmcsSiblingTargets`] (lifted), from the per-query paths
/// [`crate::pcs::restore_fri_query_paths`] / [`crate::pcs::restore_hiding_fri_query_paths`]
/// restore, in the allocation order.
pub fn rate_squeeze_fri_private_values<F, EF, const DIGEST_ELEMS: usize>(
    paths: &[FriQueryPaths<F, DIGEST_ELEMS>],
) -> Vec<EF>
where
    F: Field,
    EF: ExtensionField<F>,
{
    paths
        .iter()
        .flat_map(|q| q.input.iter().chain(&q.commit_phase))
        .flatten()
        .flatten()
        .map(|&x| EF::from(x))
        .collect()
}

/// Rejects every table but the compact D=1 width-24 Poseidon1 MMCS table.
pub fn check_rate_squeeze_config(cfg: PermConfig) -> Result<(), CircuitBuilderError> {
    let ok = cfg.d() == 1
        && cfg.width_ext() == TABLE_WIDTH
        && cfg.rate_ext() == TABLE_RATE
        && cfg.as_poseidon1().is_some_and(|c| !c.is_challenger());
    if ok {
        Ok(())
    } else {
        Err(CircuitBuilderError::Poseidon1ConfigMismatch {
            expected: "Poseidon1 D=1 width-24 non-challenger table (rate-squeeze MMCS)".into(),
            got: format!("{cfg:?}"),
        })
    }
}

fn add_row<EF: Field>(
    circuit: &mut CircuitBuilder<EF>,
    cfg: PermConfig,
    new_start: bool,
    inputs: Vec<Option<Target>>,
    exposed: usize,
) -> Result<Vec<Target>, CircuitBuilderError> {
    let (_, outputs) = circuit.add_perm(
        cfg,
        &PermCall {
            new_start,
            merkle_path: false,
            mmcs_bit: None,
            mmcs_bit2: None,
            inputs,
            out_ctl: (0..TABLE_RATE).map(|lane| lane < exposed).collect(),
            return_all_outputs: false,
        },
    )?;
    outputs
        .into_iter()
        .take(exposed)
        .map(|o| o.ok_or(CircuitBuilderError::MissingOutput))
        .collect()
}

/// `RateSqueezeSponge<π, 24, 11, 13>::hash_iter(input)` on lifted base targets.
///
/// Rows: `ceil(len / 11)` absorb rows + 1 squeeze row (an empty input: the squeeze row only, a
/// chain start fed zeros). ALU: none.
pub fn add_rate_squeeze_hash<EF: Field>(
    circuit: &mut CircuitBuilder<EF>,
    permutation_config: impl Into<PermConfig>,
    input: &[Target],
) -> Result<Vec<Target>, CircuitBuilderError> {
    let cfg: PermConfig = permutation_config.into();
    if !input.is_empty() {
        return add_rate_squeeze_hash_out(circuit, cfg, input, RATE_SQUEEZE_DIGEST);
    }
    check_rate_squeeze_config(cfg)?;
    // Squeeze of the zero state: a chain start whose lanes the builder feeds with zero.
    let zero = circuit.define_const(EF::ZERO);
    let mut digest = vec![zero; RATE_SQUEEZE_RATE];
    let squeezed = add_row(
        circuit,
        cfg,
        true,
        vec![None; TABLE_WIDTH],
        RATE_SQUEEZE_DIGEST - RATE_SQUEEZE_RATE,
    )?;
    digest.extend(squeezed);
    Ok(digest)
}

/// krado patch 0020 (PQ128 BHT D376): the rate-11 / capacity-13 sponge of
/// [`add_rate_squeeze_hash`] with `out_len` outputs, `1 <= out_len <= 22`, on a non-empty
/// input: `state[0..min(out_len, 11)]` after absorbing, then (only if `out_len > 11`) one squeeze
/// row and its first `out_len - 11` lanes. This is also the protocol hash `H` of spec 01 §1.2
/// (D368) when the caller prepends `[ds, len(x)]`: 9-element digests need no squeeze row,
/// 13-element ones are exactly [`add_rate_squeeze_hash`].
///
/// Rows: `ceil(len / 11)` absorb rows (+ 1 squeeze row if `out_len > 11`). ALU: none.
pub fn add_rate_squeeze_hash_out<EF: Field>(
    circuit: &mut CircuitBuilder<EF>,
    permutation_config: impl Into<PermConfig>,
    input: &[Target],
    out_len: usize,
) -> Result<Vec<Target>, CircuitBuilderError> {
    let cfg: PermConfig = permutation_config.into();
    check_rate_squeeze_config(cfg)?;
    if input.is_empty() {
        return Err(CircuitBuilderError::InvalidDimension {
            expected: 1,
            actual: 0,
        });
    }
    if out_len == 0 || out_len > 2 * RATE_SQUEEZE_RATE {
        return Err(CircuitBuilderError::InvalidDimension {
            expected: RATE_SQUEEZE_DIGEST,
            actual: out_len,
        });
    }
    let zero = circuit.define_const(EF::ZERO);
    let mut digest = Vec::new();
    let num_chunks = input.len().div_ceil(RATE_SQUEEZE_RATE);
    for (k, chunk) in input.chunks(RATE_SQUEEZE_RATE).enumerate() {
        let mut inputs = vec![None; TABLE_WIDTH];
        for (lane, &t) in chunk.iter().enumerate() {
            inputs[lane] = Some(t);
        }
        if k == 0 {
            // Chain start: feed every table rate lane, lane 11 (capacity) included.
            for lane in inputs.iter_mut().take(TABLE_RATE).skip(chunk.len()) {
                *lane = Some(zero);
            }
        }
        let last = k + 1 == num_chunks;
        let exposed = if last {
            out_len.min(RATE_SQUEEZE_RATE)
        } else {
            0
        };
        let outs = add_row(circuit, cfg, k == 0, inputs, exposed)?;
        if last {
            digest = outs;
        }
    }
    if out_len > RATE_SQUEEZE_RATE {
        // Squeeze: one more permutation of the whole state.
        let squeezed = add_row(
            circuit,
            cfg,
            false,
            vec![None; TABLE_WIDTH],
            out_len - RATE_SQUEEZE_RATE,
        )?;
        digest.extend(squeezed);
    }
    Ok(digest)
}

/// krado patch 0020 (PQ128 BHT D371, D376): the truncated feed-forward compression
/// `f(x) = first13(π(x) + x)` over 24 lifted base targets (`x[i] = None` is a zero lane), on one
/// row of the width-24 table (patch 0019: a capacity-fed sponge chain start takes all 24 lanes from
/// the bus and exposes 13 output lanes).
///
/// What pins what: every input lane is a bus read (the builder feeds unset lanes with the constant
/// zero on a capacity-fed chain start), so the permutation input is exactly `x`; the 13 outputs are
/// bus-checked post-state lanes 0..13; the feed-forward is 13 ALU additions of the same targets.
/// If every capacity lane is unset the row is an ordinary rate-only chain start and the AIR
/// zero-pins lanes 12..24, which is the same value.
///
/// Rows: 1. ALU: 13 additions.
pub fn add_truncated_ff_compress<EF: Field>(
    circuit: &mut CircuitBuilder<EF>,
    permutation_config: impl Into<PermConfig>,
    x: &[Option<Target>],
) -> Result<Vec<Target>, CircuitBuilderError> {
    let cfg: PermConfig = permutation_config.into();
    check_rate_squeeze_config(cfg)?;
    if x.len() != TABLE_WIDTH {
        return Err(CircuitBuilderError::InvalidDimension {
            expected: TABLE_WIDTH,
            actual: x.len(),
        });
    }
    let zero = circuit.define_const(EF::ZERO);
    let mut inputs: Vec<Option<Target>> = x.to_vec();
    // Feed every lane explicitly (unset lanes with the constant zero over the bus).
    for lane in &mut inputs {
        lane.get_or_insert(zero);
    }
    let (_, outputs) = circuit.add_perm(
        cfg,
        &PermCall {
            new_start: true,
            merkle_path: false,
            mmcs_bit: None,
            mmcs_bit2: None,
            inputs: inputs.clone(),
            out_ctl: (0..RATE_SQUEEZE_DIGEST).map(|_| true).collect(),
            return_all_outputs: false,
        },
    )?;
    outputs
        .into_iter()
        .take(RATE_SQUEEZE_DIGEST)
        .zip(inputs)
        .map(|(o, i)| {
            let o = o.ok_or(CircuitBuilderError::MissingOutput)?;
            Ok(circuit.add(o, i.unwrap_or(zero)))
        })
        .collect()
}

/// `CompressionFunctionFromHasher<RateSqueezeSponge, 2, 13>::compress([left, right])`.
///
/// Rows: 4 (absorb 11, 11, 4 + squeeze). ALU: none.
pub fn add_rate_squeeze_compress<EF: Field>(
    circuit: &mut CircuitBuilder<EF>,
    permutation_config: impl Into<PermConfig>,
    left: &[Target],
    right: &[Target],
) -> Result<Vec<Target>, CircuitBuilderError> {
    for half in [left, right] {
        if half.len() != RATE_SQUEEZE_DIGEST {
            return Err(CircuitBuilderError::InvalidDimension {
                expected: RATE_SQUEEZE_DIGEST,
                actual: half.len(),
            });
        }
    }
    let input: Vec<Target> = left.iter().chain(right).copied().collect();
    add_rate_squeeze_hash(circuit, permutation_config, &input)
}

/// Orders `(cur, sib)` by the direction bit: `(cur, sib)` when `bit = 0`, `(sib, cur)` when
/// `bit = 1`. `bit` must be boolean (FRI query bits come from `decompose_to_bits`, which asserts
/// it). ALU: 1 + 3 per element (40 for 13 elements).
fn order_children<EF: Field>(
    circuit: &mut CircuitBuilder<EF>,
    bit: Target,
    cur: &[Target],
    sib: &[Target],
) -> (Vec<Target>, Vec<Target>) {
    let zero = circuit.define_const(EF::ZERO);
    let neg_bit = circuit.sub(zero, bit);
    cur.iter()
        .zip(sib)
        .map(|(&c, &s)| {
            let diff = circuit.sub(s, c);
            // left = c + bit·(s − c), right = s − bit·(s − c).
            (
                circuit.mul_add(bit, diff, c),
                circuit.mul_add(neg_bit, diff, s),
            )
        })
        .unzip()
}

/// Recursive `MerkleTreeMmcs::verify_batch` (`MerkleTreeHidingMmcs` with `salts`) under the
/// rate-squeeze hasher, arity 2.
///
/// - `commitment_cap`: cap entries of 13 lifted base targets each;
/// - `index_bits`: little-endian index bits, `log2_ceil(max_height)` of them. They must be
///   boolean (the FRI query bits come from `decompose_to_bits`, which asserts it and binds them to
///   the sampled index); this function does not re-check them;
/// - `opened_base_coeffs[m]`: the opened row of matrix `m` (lifted base targets);
/// - `salts[m]`: the row's salt (hiding MMCS: the leaf of `m` is `row ++ salt`);
/// - `siblings[l]`: the 13 sibling digest targets of level `l` (leaf level first).
///
/// The leaf digest hashes every matrix whose padded height is the tallest one; after each
/// compression the next tallest group is injected as `compress(digest, hash(rows))` when its
/// padded height is the next layer's, taking every matrix of exactly the first such height
/// (p3-merkle-tree 0.9 `verify_batch`). The final digest is connected to the cap entry the
/// upper index bits select.
///
/// Cost per level: 4 table rows (compression) + 40 ALU ops (child ordering); per injected
/// height group: `ceil(len / 11) + 1` rows (hash) + 4 rows (compression); cap selection as V1.
#[allow(clippy::too_many_arguments)]
pub fn verify_batch_rate_squeeze_circuit<EF: Field>(
    circuit: &mut CircuitBuilder<EF>,
    permutation_config: impl Into<PermConfig>,
    commitment_cap: &[Vec<Target>],
    dimensions: &[Dimensions],
    index_bits: &[Target],
    opened_base_coeffs: &[Vec<Target>],
    salts: Option<&[Vec<Target>]>,
    siblings: &[Vec<Target>],
) -> Result<(), CircuitBuilderError> {
    let cfg: PermConfig = permutation_config.into();
    check_rate_squeeze_config(cfg)?;
    if dimensions.is_empty() || dimensions.len() != opened_base_coeffs.len() {
        return Err(CircuitBuilderError::WrongBatchSize {
            expected: dimensions.len(),
            got: opened_base_coeffs.len(),
        });
    }
    if let Some(salts) = salts
        && salts.len() != opened_base_coeffs.len()
    {
        return Err(CircuitBuilderError::WrongBatchSize {
            expected: opened_base_coeffs.len(),
            got: salts.len(),
        });
    }
    for (dims, row) in dimensions.iter().zip(opened_base_coeffs) {
        if dims.width != row.len() {
            return Err(CircuitBuilderError::InvalidDimension {
                expected: dims.width,
                actual: row.len(),
            });
        }
    }
    for entry in commitment_cap.iter().chain(siblings) {
        if entry.len() != RATE_SQUEEZE_DIGEST {
            return Err(CircuitBuilderError::InvalidDimension {
                expected: RATE_SQUEEZE_DIGEST,
                actual: entry.len(),
            });
        }
    }
    let max_height = dimensions.iter().map(|d| d.height).max().unwrap_or(0);
    let log_max_height = max_height.next_power_of_two().trailing_zeros() as usize;
    if index_bits.len() != log_max_height {
        return Err(CircuitBuilderError::InvalidDimension {
            expected: log_max_height,
            actual: index_bits.len(),
        });
    }
    let cap_height = validate_commitment_cap(commitment_cap, index_bits.len())?;
    let path_depth = log_max_height - cap_height;
    if siblings.len() != path_depth {
        return Err(CircuitBuilderError::WrongBatchSize {
            expected: path_depth,
            got: siblings.len(),
        });
    }
    let (path_bits, cap_index_bits) = index_bits.split_at(path_depth);
    let selected_root = select_cap_entry(circuit, commitment_cap, cap_index_bits);

    let leaf_of = |m: usize| -> Vec<Target> {
        let mut leaf = opened_base_coeffs[m].clone();
        if let Some(salts) = salts {
            leaf.extend(salts[m].iter().copied());
        }
        leaf
    };
    let mut tallest_first = dimensions
        .iter()
        .enumerate()
        .sorted_by_key(|(_, dims)| Reverse(dims.height))
        .peekable();

    let leaf_npt = max_height.next_power_of_two();
    let leaf: Vec<Target> = tallest_first
        .peeking_take_while(|(_, dims)| dims.height.next_power_of_two() == leaf_npt)
        .flat_map(|(m, _)| leaf_of(m))
        .collect();
    let mut digest = add_rate_squeeze_hash(circuit, cfg, &leaf)?;

    for (level, (&bit, sibling)) in path_bits.iter().zip(siblings).enumerate() {
        let (left, right) = order_children(circuit, bit, &digest, sibling);
        digest = add_rate_squeeze_compress(circuit, cfg, &left, &right)?;
        let next_npt = leaf_npt >> (level + 1);
        let next_height = tallest_first
            .peek()
            .map(|(_, dims)| dims.height)
            .filter(|h| h.next_power_of_two() == next_npt);
        if let Some(next_height) = next_height {
            let rows: Vec<Target> = tallest_first
                .peeking_take_while(|(_, dims)| dims.height == next_height)
                .flat_map(|(m, _)| leaf_of(m))
                .collect();
            let injected = add_rate_squeeze_hash(circuit, cfg, &rows)?;
            digest = add_rate_squeeze_compress(circuit, cfg, &digest, &injected)?;
        }
    }

    for (&d, &r) in digest.iter().zip(&selected_root) {
        circuit.connect(d, r);
    }
    Ok(())
}

/// [`verify_batch_rate_squeeze_circuit`] for rows of extension elements (`ExtensionMmcs`): each
/// element is flattened to its base coefficients (fresh hint + ALU recomposition, 2·D − 1 ALU
/// ops per element) before hashing, as the native `ExtensionMmcs` flattens rows; the table
/// lookups then bind every coefficient to the base field. `dimensions` are the extension ones.
#[allow(clippy::too_many_arguments)]
pub fn verify_batch_rate_squeeze_from_extension_opened<F, EF>(
    circuit: &mut CircuitBuilder<EF>,
    permutation_config: impl Into<PermConfig>,
    commitment_cap: &[Vec<Target>],
    dimensions: &[Dimensions],
    index_bits: &[Target],
    opened_extension_values: &[Vec<Target>],
    salts: Option<&[Vec<Target>]>,
    siblings: &[Vec<Target>],
) -> Result<(), CircuitBuilderError>
where
    F: Field + PrimeField64,
    EF: ExtensionField<F>,
{
    let degree = <EF as BasedVectorSpace<F>>::DIMENSION;
    let mut base_rows = Vec::with_capacity(opened_extension_values.len());
    for row in opened_extension_values {
        let mut base = Vec::with_capacity(row.len() * degree);
        for &x in row {
            base.extend(circuit.decompose_ext_to_base_coeffs_fresh_via_alu::<F>(x)?);
        }
        base_rows.push(base);
    }
    let base_dims: Vec<Dimensions> = dimensions
        .iter()
        .map(|d| Dimensions {
            width: d.width * degree,
            height: d.height,
        })
        .collect();
    verify_batch_rate_squeeze_circuit(
        circuit,
        permutation_config,
        commitment_cap,
        &base_dims,
        index_bits,
        &base_rows,
        salts,
        siblings,
    )
}
