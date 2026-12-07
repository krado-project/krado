use alloc::vec::Vec;
use core::borrow::Borrow;
use core::mem::MaybeUninit;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;
use p3_maybe_rayon::prelude::*;
use p3_poseidon1_air::{
    FullRoundConstants, PartialRoundConstants, Poseidon1Air, Poseidon1Cols,
    generate_trace_rows_for_perm,
};
use p3_uni_stark::SubAirBuilder;
use tracing::instrument;

use crate::columns::{
    Poseidon1CircuitRow, Poseidon1PrepInputLimb, Poseidon1PrepOutputLimb, Poseidon1PreprocessedRow,
    poseidon1_d1_compact_capacity_fed_col, poseidon1_d1_compact_capacity_input_lanes,
    poseidon1_d1_compact_output_lanes, poseidon1_d1_compact_preprocessed_header_cols,
    poseidon1_d1_compact_tail_col, poseidon1_preprocessed_row_width_for_air,
    poseidon1_uses_compact_d1_preprocessed,
};
use crate::{Poseidon1CircuitCols, num_cols};

/// Poseidon1 circuit AIR for recursive proof composition.
///
/// Wraps the upstream permutation AIR and adds three groups of constraints:
///
/// - Sponge chaining.
/// - Merkle-path chaining.
/// - Cross-table lookup interactions.
///
/// # Const Generic Parameters
///
/// - **D** — extension degree.
///   Number of base-field elements per extension-field element.
///
/// - **WIDTH** — state width in base-field elements.
///   Equals the rate plus capacity, counted in base-field elements.
///
/// - **WIDTH_EXT** — state width in extension-field elements.
///   Must satisfy `WIDTH_EXT × D = WIDTH`.
///
/// - **RATE_EXT / CAPACITY_EXT** — rate and capacity in extension elements.
///   Their sum must equal WIDTH_EXT.
///
/// - **SBOX_DEGREE** — algebraic degree of the S-box polynomial.
///   For example, 7 for BabyBear, 3 for KoalaBear.
///
/// - **SBOX_REGISTERS** — number of intermediate registers.
///   Used to decompose the high-degree S-box into lower-degree steps.
///
/// - **HALF_FULL_ROUNDS** — full rounds per half.
///   Applied at the beginning and again at the end of the permutation.
///
/// - **PARTIAL_ROUNDS** — number of partial rounds.
///   The S-box is applied to only one state element in each partial round.
///
/// # Invariants
///
/// Checked at compile time during construction:
///
/// ```text
///     WIDTH_EXT × D = WIDTH
///     RATE_EXT + CAPACITY_EXT = WIDTH_EXT
/// ```
#[derive(Debug)]
pub struct Poseidon1CircuitAir<
    F: PrimeCharacteristicRing,
    const D: usize,
    const WIDTH: usize,
    const WIDTH_EXT: usize,
    const RATE_EXT: usize,
    const CAPACITY_EXT: usize,
    const SBOX_DEGREE: u64,
    const SBOX_REGISTERS: usize,
    const HALF_FULL_ROUNDS: usize,
    const PARTIAL_ROUNDS: usize,
    const WITNESS_EXT_D: usize,
> {
    /// The inner permutation AIR.
    ///
    /// Stores the round constants.
    ///
    /// Enforces the core constraint:
    /// - The output state must equal the Poseidon1 permutation of the input state.
    ///
    /// All circuit-level constraints (chaining, cross-table lookups) are
    /// layered on top by this crate.
    p3_poseidon1:
        Poseidon1Air<F, WIDTH, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL_ROUNDS, PARTIAL_ROUNDS>,

    /// Flat preprocessed trace data in row-major order.
    ///
    /// Only needed by the prover.
    ///
    /// The verifier works with the committed digest instead, so this
    /// vector may be empty for verification-only instances.
    preprocessed: Vec<F>,

    /// Minimum trace height for FRI compatibility.
    ///
    /// Some FRI configurations require a minimum domain size.
    ///
    /// The actual height is the maximum of the natural row count (rounded
    /// up to a power of two) and this value.
    min_height: usize,

    /// Whether this table holds nothing but challenger duplex-sponge rows.
    ///
    /// Such a table's `new_start` rows are always sponge chain starts, so the AIR can pin
    /// their capacity to the sponge's initial state. On a table that also carries Merkle,
    /// compression or caller-supplied permutation rows, a `new_start` row's capacity is
    /// whatever the caller fed it, so the constraint is not emitted.
    challenger: bool,
}

impl<
    F: PrimeField,
    const D: usize,
    const WIDTH: usize,
    const WIDTH_EXT: usize,
    const RATE_EXT: usize,
    const CAPACITY_EXT: usize,
    const SBOX_DEGREE: u64,
    const SBOX_REGISTERS: usize,
    const HALF_FULL_ROUNDS: usize,
    const PARTIAL_ROUNDS: usize,
    const WITNESS_EXT_D: usize,
> Clone
    for Poseidon1CircuitAir<
        F,
        D,
        WIDTH,
        WIDTH_EXT,
        RATE_EXT,
        CAPACITY_EXT,
        SBOX_DEGREE,
        SBOX_REGISTERS,
        HALF_FULL_ROUNDS,
        PARTIAL_ROUNDS,
        WITNESS_EXT_D,
    >
{
    fn clone(&self) -> Self {
        Self {
            p3_poseidon1: self.p3_poseidon1.clone(),
            preprocessed: self.preprocessed.clone(),
            min_height: self.min_height,
            challenger: self.challenger,
        }
    }
}

impl<
    F: PrimeField,
    const D: usize,
    const WIDTH: usize,
    const WIDTH_EXT: usize,
    const RATE_EXT: usize,
    const CAPACITY_EXT: usize,
    const SBOX_DEGREE: u64,
    const SBOX_REGISTERS: usize,
    const HALF_FULL_ROUNDS: usize,
    const PARTIAL_ROUNDS: usize,
    const WITNESS_EXT_D: usize,
>
    Poseidon1CircuitAir<
        F,
        D,
        WIDTH,
        WIDTH_EXT,
        RATE_EXT,
        CAPACITY_EXT,
        SBOX_DEGREE,
        SBOX_REGISTERS,
        HALF_FULL_ROUNDS,
        PARTIAL_ROUNDS,
        WITNESS_EXT_D,
    >
{
    /// Create a new AIR with the given round constants.
    ///
    /// The preprocessed trace starts empty.
    ///
    /// You can supply it later via the preprocessed constructor variant,
    /// or by building it from circuit rows with the extraction helper.
    ///
    /// Two compile-time assertions fire if the generic invariants are violated:
    /// - The rate plus capacity must equal the extension width,
    /// - The extension width times the degree must equal the state width.
    pub const fn new(
        full_constants: FullRoundConstants<F, WIDTH>,
        partial_constants: PartialRoundConstants<F, WIDTH>,
    ) -> Self {
        const {
            assert!(CAPACITY_EXT + RATE_EXT == WIDTH_EXT);
            assert!(WIDTH_EXT * D == WIDTH);
            assert!(WITNESS_EXT_D >= D);
        }

        Self {
            p3_poseidon1: Poseidon1Air::new(full_constants, partial_constants),
            preprocessed: Vec::new(),
            min_height: 1,
            challenger: false,
        }
    }

    /// Declare that this table holds nothing but challenger duplex-sponge rows.
    ///
    /// Set it from the table's own configuration (`Poseidon{1,2}Config::is_challenger`). It
    /// turns on the sponge chain-start constraint that pins a `new_start` row's capacity to
    /// the sponge's initial state, which is only sound on a table whose every row is a
    /// challenger duplex.
    pub const fn with_challenger_role(mut self, challenger: bool) -> Self {
        self.challenger = challenger;
        self
    }

    /// Set the minimum trace height.
    ///
    /// The value is rounded up to a power of two.
    ///
    /// Use this when FRI requires a domain larger than the natural number
    /// of permutation rows.
    pub fn with_min_height(mut self, min_height: usize) -> Self {
        self.min_height = min_height.next_power_of_two().max(1);
        self
    }

    /// Create a new AIR with pre-populated preprocessed trace data.
    ///
    /// The preprocessed vector must be flat and row-major.
    ///
    /// Its length must be a multiple of the preprocessed width.
    ///
    /// For verification-only instances an empty vector is fine — the
    /// verifier only needs the committed digest.
    ///
    /// The same compile-time invariant checks apply as for the basic
    /// constructor.
    pub const fn new_with_preprocessed(
        full_constants: FullRoundConstants<F, WIDTH>,
        partial_constants: PartialRoundConstants<F, WIDTH>,
        preprocessed: Vec<F>,
    ) -> Self {
        const {
            assert!(CAPACITY_EXT + RATE_EXT == WIDTH_EXT);
            assert!(WIDTH_EXT * D == WIDTH);
            assert!(WITNESS_EXT_D >= D);
        }

        Self {
            p3_poseidon1: Poseidon1Air::new(full_constants, partial_constants),
            preprocessed,
            min_height: 1,
            challenger: false,
        }
    }

    /// Return the number of preprocessed columns per row.
    pub const fn preprocessed_width() -> usize {
        poseidon1_preprocessed_row_width_for_air(D, WIDTH_EXT, RATE_EXT)
    }

    /// Return the number of main-trace columns per row.
    pub const fn main_width() -> usize {
        num_cols::<
            Poseidon1Cols<u8, WIDTH, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL_ROUNDS, PARTIAL_ROUNDS>,
        >()
    }

    /// Generate the execution trace matrix from a sequence of circuit rows.
    ///
    /// # Two-Pass Strategy
    ///
    /// ```text
    ///     Pass 1
    ///         Write the direction bit and the Poseidon1 input state into
    ///         uninitialized trace memory.
    ///
    ///     Pass 2 (parallel)
    ///         Read the inputs back.
    ///         Compute the full Poseidon1 permutation for every row.
    /// ```
    ///
    /// Pass 2 is parallel because each permutation is independent.
    ///
    /// # Panics
    ///
    /// - If the number of rows is not a power of two.
    /// - If any row's input state has the wrong number of elements.
    #[instrument(skip_all, name = "Poseidon1CircuitAir::build_trace")]
    pub fn generate_trace_rows(
        &self,
        sponge_ops: &[Poseidon1CircuitRow<F>],
        full_constants: &FullRoundConstants<F, WIDTH>,
        partial_constants: &PartialRoundConstants<F, WIDTH>,
        extra_capacity_bits: usize,
    ) -> RowMajorMatrix<F> {
        let n = sponge_ops.len();
        assert!(
            n.is_power_of_two(),
            "Callers expected to pad inputs to a power of two"
        );

        // Each row has two segments:
        //
        //     [ --- permutation columns --- | direction bit ]
        //
        // The permutation segment holds the full Poseidon1 state.
        //
        // That includes the 16 input elements, all intermediate values
        // produced during the rounds, and the 16 output elements.
        //
        // After the permutation block comes one circuit-specific column.
        //
        // The direction bit says whether the current node is a left or
        // right child in a Merkle tree (only meaningful in Merkle mode).

        let p1_ncols = p3_poseidon1_air::num_cols::<
            WIDTH,
            SBOX_DEGREE,
            SBOX_REGISTERS,
            HALF_FULL_ROUNDS,
            PARTIAL_ROUNDS,
        >();
        let ncols = self.width();
        let circuit_ncols = ncols - p1_ncols;

        // Allocate the final trace as uninitialized memory.
        //
        // We use uninitialized memory because both passes will write
        // every element before it is read.
        //
        // The extra capacity bits enlarge only the permutation segment.
        //
        // The circuit column is the direction bit.
        let mut trace_vec: Vec<F> =
            Vec::with_capacity(n * ((p1_ncols << extra_capacity_bits) + circuit_ncols));
        let trace_slice = trace_vec.spare_capacity_mut();

        // Pass 1
        //
        // For each row we write two things into the uninitialized memory:
        //
        //   1. The Poseidon1 input state — the 16 field elements that will
        //      be fed into the permutation. These come directly from the
        //      operation struct provided by the caller.
        //
        //   2. The direction bit — zero or one, indicating left or right
        //      child in a Merkle tree.

        // View the flat allocation as individual rows, each with the
        // right number of columns.
        let rows = trace_slice[..n * ncols].chunks_exact_mut(ncols);

        for (op, row) in sponge_ops.iter().zip(rows) {
            let Poseidon1CircuitRow {
                mmcs_bit,
                input_values,
                ..
            } = op;

            assert_eq!(
                input_values.len(),
                WIDTH,
                "Trace row input_values must have length WIDTH"
            );

            // Write the 16 input field elements into the first 16 slots
            // of the row. These will be read back in pass 2 when the
            // permutation is computed.
            for (i, &val) in input_values.iter().enumerate() {
                row[i].write(val);
            }

            // Write the circuit column at the end of the row: the direction
            // bit (0 = left, 1 = right).
            let (_p2_part, circuit_part) = row.split_at_mut(p1_ncols);
            circuit_part[0].write(F::from_bool(*mmcs_bit));
        }

        // Pass 2: Parallel
        //
        // Each row's permutation is independent of every other row.
        //
        // That means we can compute all of them in parallel.
        //
        // For each row:
        //
        //   1. Read back the 16 input elements written during pass 1.
        //
        //   2. Run the full Poseidon1 permutation: external rounds (S-box
        //      applied to all 16 elements), then partial rounds (S-box
        //      applied to just one element), then external rounds again.
        //
        //   3. Write all intermediate round states and the 16 output
        //      elements into the remaining permutation columns.

        // First column of the circulant MDS matrix, derived from the dense form.
        let circ_col: [F; WIDTH] = core::array::from_fn(|i| full_constants.dense_mds[i][0]);

        trace_slice[..n * ncols]
            .par_chunks_exact_mut(ncols)
            .for_each(|row| {
                // Split the row into permutation columns and circuit columns.
                //
                // We only need the permutation part here. The circuit
                // columns were already finalized in pass 1.
                let (p1_part, _circuit_part) = row.split_at_mut(p1_ncols);

                // Read back the 16 input elements that pass 1 wrote.
                //
                // SAFETY: Pass 1 initialized exactly these positions.
                let input: [F; WIDTH] =
                    core::array::from_fn(|i| unsafe { p1_part[i].assume_init() });

                // Reinterpret the flat slice as the typed permutation column struct.
                //
                // This is a zero-copy cast. The struct is `#[repr(C)]`
                // and the slice has exactly the right number of elements.
                let (prefix, p1_cols, suffix) = unsafe {
                    p1_part.align_to_mut::<Poseidon1Cols<
                        MaybeUninit<F>,
                        WIDTH,
                        SBOX_DEGREE,
                        SBOX_REGISTERS,
                        HALF_FULL_ROUNDS,
                        PARTIAL_ROUNDS,
                    >>()
                };

                // Verify the cast produced exactly one struct with no
                // leftover bytes on either side.
                debug_assert!(prefix.is_empty(), "Alignment mismatch");
                debug_assert!(suffix.is_empty(), "Alignment mismatch");
                debug_assert_eq!(p1_cols.len(), 1);

                // Run the Poseidon1 permutation on the input.
                //
                // This fills in every column of the permutation struct:
                // - the beginning full rounds,
                // - the partial rounds,
                // - the ending full rounds,
                // - the final output state.
                generate_trace_rows_for_perm::<
                    F,
                    WIDTH,
                    SBOX_DEGREE,
                    SBOX_REGISTERS,
                    HALF_FULL_ROUNDS,
                    PARTIAL_ROUNDS,
                >(
                    &mut p1_cols[0],
                    input,
                    full_constants,
                    partial_constants,
                    &circ_col,
                );
            });

        // SAFETY: At this point every element has been initialized.
        //
        // Pass 1 wrote the input state and direction bit.
        //
        // Pass 2 wrote all intermediate round states and the output.
        //
        // We can now safely tell the allocator that these bytes are live.
        unsafe {
            trace_vec.set_len(n * ncols);
        }

        RowMajorMatrix::new(trace_vec, ncols)
    }
}

impl<
    F: PrimeField + Sync,
    const D: usize,
    const WIDTH: usize,
    const WIDTH_EXT: usize,
    const RATE_EXT: usize,
    const CAPACITY_EXT: usize,
    const SBOX_DEGREE: u64,
    const SBOX_REGISTERS: usize,
    const HALF_FULL_ROUNDS: usize,
    const PARTIAL_ROUNDS: usize,
    const WITNESS_EXT_D: usize,
> BaseAir<F>
    for Poseidon1CircuitAir<
        F,
        D,
        WIDTH,
        WIDTH_EXT,
        RATE_EXT,
        CAPACITY_EXT,
        SBOX_DEGREE,
        SBOX_REGISTERS,
        HALF_FULL_ROUNDS,
        PARTIAL_ROUNDS,
        WITNESS_EXT_D,
    >
{
    /// Total number of value columns per row.
    ///
    /// Includes all Poseidon1 permutation columns (input, round
    /// intermediates, output).
    ///
    /// Also includes the circuit-specific direction bit column.
    fn width(&self) -> usize {
        Self::main_width()
    }

    fn preprocessed_width(&self) -> usize {
        Self::preprocessed_width()
    }

    /// Build the preprocessed trace matrix.
    ///
    /// Pads to a power-of-two height.
    ///
    /// # Padding Strategy
    ///
    /// ```text
    ///     Row 0 .. n-1        actual preprocessed data
    ///     Row n (first pad)   chain boundary flag = 1, rest zero
    ///     Row n+1 .. end      all zeros
    /// ```
    ///
    /// The first padding row marks a chain boundary.
    ///
    /// This prevents chaining constraints from firing across the
    /// real-to-padding boundary.
    ///
    /// All subsequent padding rows are fully zero. Every selector is
    /// inactive, so every constraint is trivially satisfied.
    ///
    /// The chain boundary flag is the second-to-last field in each
    /// preprocessed row (compact D=1 rows: tail column 2, krado patch 0019).
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        let width = Self::preprocessed_width();
        let len = self.preprocessed.len();

        debug_assert!(
            len.is_multiple_of(width),
            "Preprocessed trace length {len} is not a multiple of preprocessed width {width}."
        );

        let natural_rows = len / width;

        // The minimum height is already rounded to a power of two in
        // the builder method, so we can use it directly here.
        let padded_rows = natural_rows.next_power_of_two().max(self.min_height);

        // Clone the existing preprocessed data.
        let mut data = self.preprocessed.clone();

        // Pad with zeros up to the required power-of-two height.
        //
        // All-zero padding rows have every selector inactive, so
        // every constraint is trivially satisfied on those rows.
        data.resize(padded_rows * width, F::ZERO);

        // Mark the first padding row as a chain boundary.
        //
        // Without this, the chaining constraint would try to connect
        // the last real row to the first padding row. Setting the
        // chain-start flag to one disables that connection.
        //
        // The flag is the second-to-last field in each row; on compact D=1 rows it is tail column
        // 2 (krado patch 0019: the width-24 row ends with the `capacity_fed_sponge` column).
        let new_start_col = if poseidon1_uses_compact_d1_preprocessed(D, WIDTH_EXT, RATE_EXT) {
            poseidon1_d1_compact_tail_col(D, WIDTH_EXT, RATE_EXT) + 2
        } else {
            width - 2
        };
        if padded_rows > natural_rows {
            data[len + new_start_col] = F::ONE;
        }

        Some(RowMajorMatrix::new(data, width))
    }
}

/// Build the preprocessed trace from a sequence of circuit operations.
///
/// Each operation becomes one preprocessed row. The results are flattened
/// into a single vector in row-major order.
///
/// # Index Scaling
///
/// All witness indices are multiplied by the extension degree.
///
/// This way the CTL keys directly index into the flattened witness table.
/// For example, with extension degree 4 and logical index 5, the stored
/// value is 20.
///
/// # Grouped D=1 CTL
///
/// When `poseidon_extension_degree == 1` (base-field Poseidon1 slots) and `witness_bus_value_slots`
/// divides `IL` / `OL`, each pack uses **all-or-nothing** `in_ctl` / `out_ctl`, and witness indices
/// within a pack must be consecutive. `witness_bus_value_slots` is the AIR's `WITNESS_EXT_D`
/// (e.g. 5 for WitnessBus5). `d` scales stored indices and must match the circuit's extension degree.
///
/// # Compact D=1 width-16 / rate-8 layout
///
/// When `IL == 16`, `OL == 8`, and `poseidon_extension_degree == 1`, rows use a compact layout:
/// `OL` per-rate-limb `in_ctl`, the prefix-free duplex length tag, `cap_chain_enable`,
/// `OL` sponge chain helpers `(1 − new_start)(1 − merkle_path)(1 − in_ctl_i)`, `OL` Merkle chain helpers
/// `(1 − new_start)(merkle_path)(1 − in_ctl_i)`, then `IL` input indices, `OL` output indices,
/// `OL` per-limb `out_ctl`, then four tail flags. Rate `in_ctl` may vary (e.g. partial-chunk overwrite).
/// Only rate-indexed inputs are looked up; sponge `new_start` rows enforce zero capacity in `eval`.
/// A Merkle row whose witnesses feed the capacity half (an injected digest) carries them in the
/// rate-indexed `in_ctl` / index columns and sets the capacity-side tail flag.
///
/// krado patches 0007 / 0019: on the width-24 / rate-12 shape a sponge chain-start row may also
/// feed all [`poseidon1_d1_compact_capacity_input_lanes`] (12) capacity lanes: their witness
/// indices go into the capacity input index columns and the `capacity_fed_sponge` flag sits in its
/// own column after the tail ([`poseidon1_d1_compact_capacity_fed_col`]); both are zero on every
/// other row. The shape exposes [`poseidon1_d1_compact_output_lanes`] (13) output lanes, so the
/// output index / `out_ctl` blocks have 13 columns and the row is 93 columns wide.
///
/// # Precomputed Selectors
///
/// Several boolean products are precomputed here to keep the constraint
/// degree at 3 during evaluation.
///
/// - The **sponge chain selector** is true when the row is not a chain
///   boundary, not a Merkle row, and the limb is not looked up via CTL.
///
/// - The **Merkle chain selector** is true when the row is not a chain
///   boundary, is a Merkle row, and the limb is not looked up via CTL.
///
/// - The second MMCS tail column is the capacity-side flag of a compact D=1
///   Merkle row, and zero in the general layout.
///
/// Computing these products at setup time avoids degree-4 expressions
/// in the constraint polynomial.
///
/// # Errors
///
/// krado patch 0008: returns [`Poseidon1CapacityLayoutError`] for a compact D=1 sponge row
/// whose capacity feeding the table cannot represent.
pub fn extract_preprocessed_from_operations<
    const IL: usize,
    const OL: usize,
    F: Field,
    OF: Field,
>(
    operations: &[Poseidon1CircuitRow<OF>],
    d: u32,
    poseidon_extension_degree: usize,
    challenger: bool,
) -> Result<Vec<F>, Poseidon1CapacityLayoutError> {
    let row_width = poseidon1_preprocessed_row_width_for_air(poseidon_extension_degree, IL, OL);
    let mut preprocessed = Vec::with_capacity(operations.len() * row_width);

    let compact_d1 = poseidon1_uses_compact_d1_preprocessed(poseidon_extension_degree, IL, OL);

    for (row_index, operation) in operations.iter().enumerate() {
        let Poseidon1CircuitRow {
            in_ctl,
            input_indices,
            out_ctl,
            output_indices,
            mmcs_bit_idx,
            new_start,
            merkle_path,
            absorb_len,
            ..
        } = operation;

        debug_assert_eq!(in_ctl.len(), IL);
        debug_assert_eq!(input_indices.len(), IL);
        // Compact rows may carry `OL` or the shape's output-lane count of output slots (patch
        // 0019); missing slots are unexposed.
        let out_lanes = poseidon1_d1_compact_output_lanes(poseidon_extension_degree, IL, OL);
        if !compact_d1 {
            debug_assert_eq!(out_ctl.len(), OL);
            debug_assert_eq!(output_indices.len(), OL);
        }

        if compact_d1 {
            // A capacity-fed Merkle row carries its witnesses in the rate-indexed columns.
            let capacity_fed = *merkle_path && in_ctl.iter().take(IL).skip(OL).any(|&ctl| ctl);
            let fed = if capacity_fed { OL } else { 0 };
            for ctl in in_ctl.iter().skip(fed).take(OL) {
                preprocessed.push(F::from_bool(*ctl));
            }
            // krado patch 0007: a sponge chain start may feed the leading capacity lanes.
            let cap_lanes =
                poseidon1_d1_compact_capacity_input_lanes(poseidon_extension_degree, IL, OL);
            let fed_cap_lanes = in_ctl
                .iter()
                .take(IL)
                .skip(OL)
                .take(cap_lanes)
                .filter(|&&ctl| ctl)
                .count();
            let sponge_capacity_fed = !*merkle_path && fed_cap_lanes > 0;
            // Hard checks (patch 0008; the executor's preprocessing refuses these layouts first):
            // the row cannot represent them, and a dropped capacity input would desynchronise
            // the preprocessed columns from the trace.
            if !*merkle_path {
                if in_ctl.iter().take(IL).skip(OL + cap_lanes).any(|&ctl| ctl) {
                    return Err(Poseidon1CapacityLayoutError {
                        row: row_index,
                        rule: "capacity lanes without an input slot must not be witness-fed on \
                               sponge rows",
                    });
                }
                if sponge_capacity_fed
                    && (!*new_start
                        || *absorb_len != 0
                        || fed_cap_lanes != cap_lanes
                        || input_indices.len() < OL + cap_lanes)
                {
                    return Err(Poseidon1CapacityLayoutError {
                        row: row_index,
                        rule: "capacity inputs need a chain start, no length tag and every \
                               capacity input lane",
                    });
                }
            }
            let cap_chain_enable = !*new_start;
            preprocessed.push(F::from_u8(*absorb_len as u8));
            preprocessed.push(F::from_bool(cap_chain_enable));
            for ctl in in_ctl.iter().take(OL) {
                preprocessed.push(F::from_bool(!*new_start && !*merkle_path && !ctl));
            }
            for ctl in in_ctl.iter().take(OL) {
                preprocessed.push(F::from_bool(!*new_start && *merkle_path && !ctl));
            }
            for input_index in input_indices.iter().skip(fed).take(OL) {
                preprocessed.push(F::from_u32(input_index * d));
            }
            // Capacity index columns: the capacity inputs' witness indices on a capacity-fed
            // chain start (patches 0007 / 0019), else zero.
            let cap_idx_cols = if sponge_capacity_fed { cap_lanes } else { 0 };
            if sponge_capacity_fed {
                for input_index in input_indices.iter().skip(OL).take(cap_lanes) {
                    preprocessed.push(F::from_u32(input_index * d));
                }
            }
            preprocessed.extend(core::iter::repeat_n(F::ZERO, IL - OL - cap_idx_cols));
            for i in 0..out_lanes {
                let output_index = output_indices.get(i).copied().unwrap_or(0);
                preprocessed.push(F::from_u32(output_index * d));
            }
            for i in 0..out_lanes {
                preprocessed.push(F::from_bool(out_ctl.get(i).copied().unwrap_or(false)));
            }
            let bit_source_idx = if *merkle_path { *mmcs_bit_idx } else { 0 };
            preprocessed.push(F::from_u64(bit_source_idx as u64 * d as u64));
            preprocessed.push(F::from_bool(capacity_fed));
            preprocessed.push(F::from_bool(*new_start));
            preprocessed.push(F::from_bool(*merkle_path));
            // Patch 0019: the `capacity_fed_sponge` flag in its own column.
            if cap_lanes > 0 {
                preprocessed.push(F::from_bool(sponge_capacity_fed));
            }
        } else {
            let row = Poseidon1PreprocessedRow::<IL, OL, F> {
                input_limbs: core::array::from_fn(|i| {
                    let ctl = in_ctl[i];
                    // A challenger row's capacity is chained on every continuation row,
                    // including a limb that is also fed over CTL, so the selector is not
                    // inferred from an empty slot.
                    let capacity_chain = challenger && i >= OL;
                    Poseidon1PrepInputLimb {
                        idx: F::from_u32(input_indices[i] * d),
                        in_ctl: F::from_bool(ctl),
                        normal_chain_sel: F::from_bool(
                            !*new_start && !*merkle_path && (capacity_chain || !ctl),
                        ),
                        // Sponge rows have no Merkle selector, so the first capacity limb's slot
                        // carries the prefix-free length tag the chain constraint re-applies.
                        // Only a challenger row sets a non-zero tag; every other caller passes
                        // `absorb_len = 0`, which leaves that slot at zero exactly as before.
                        merkle_chain_sel: if *merkle_path {
                            F::from_bool(!*new_start && !ctl)
                        } else if i == OL {
                            F::from_u8(*absorb_len as u8)
                        } else {
                            F::ZERO
                        },
                    }
                }),

                output_limbs: core::array::from_fn(|i| Poseidon1PrepOutputLimb {
                    idx: F::from_u32(output_indices[i] * d),
                    out_ctl: F::from_bool(out_ctl[i]),
                }),

                mmcs_bit_idx: F::from_u64(if *merkle_path {
                    *mmcs_bit_idx as u64 * d as u64
                } else {
                    0
                }),

                mmcs_bit2_idx: F::ZERO,

                new_start: F::from_bool(*new_start),

                merkle_path: F::from_bool(*merkle_path),
            };
            row.write_into(&mut preprocessed);
        }
    }

    Ok(preprocessed)
}

/// A compact D=1 sponge row whose capacity feeding the Poseidon1 table cannot represent
/// (krado patches 0007 / 0008): a witness-fed capacity lane outside the capacity input lanes
/// of the shape (every capacity lane of the upstream width-16 shape, lanes 22..24 of the
/// width-24 one since patch 0018), or capacity inputs on a continuation row, with a length tag, or on only some of
/// the capacity input lanes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Poseidon1CapacityLayoutError {
    /// Index of the offending row in the operations.
    pub row: usize,
    /// The violated layout rule.
    pub rule: &'static str,
}

impl core::fmt::Display for Poseidon1CapacityLayoutError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "compact D=1 Poseidon1 row {}: {}", self.row, self.rule)
    }
}

impl core::error::Error for Poseidon1CapacityLayoutError {}

/// Evaluate all circuit-level constraints for one pair of adjacent rows.
///
/// This is the core constraint function.
///
/// It enforces four groups of constraints on the builder.
///
/// 1. **Boolean** — the direction bit must be 0 or 1.
///
/// 2. **Sponge chaining** — when the sponge chain selector is active,
///    the next row's input equals the current row's output for that limb.
///    Checked element by element across the extension degree. The first
///    capacity element additionally absorbs the row's prefix-free duplex
///    length tag.
///
/// 3. **Merkle-path chaining** — when the Merkle chain selector is
///    active, the chaining direction depends on the direction bit:
///
///    ```text
///        bit = 0 (left child)    next input limbs 0-1 ← current output 0-1
///        bit = 1 (right child)   next input limbs 2-3 ← current output 0-1
///    ```
///
///    Only the first two limbs carry the Merkle selector.
///    Limbs 2-3 reuse the same selectors gated on the opposite direction.
///
/// 4. **Poseidon1 permutation** — delegated to the inner permutation AIR
///    via a sub-builder restricted to the permutation columns.
///    Unconditional on every row.
///
/// Chain selectors and the Merkle flag are preprocessed columns. They are
/// known to the verifier and do not need boolean assertions.
///
/// The direction bit is a prover-supplied value column. It must be
/// explicitly constrained to be boolean.
#[unroll::unroll_for_loops]
pub(crate) fn eval<
    AB: AirBuilder,
    const D: usize,
    const WIDTH: usize,
    const WIDTH_EXT: usize,
    const RATE_EXT: usize,
    const CAPACITY_EXT: usize,
    const SBOX_DEGREE: u64,
    const SBOX_REGISTERS: usize,
    const HALF_FULL_ROUNDS: usize,
    const PARTIAL_ROUNDS: usize,
    const WITNESS_EXT_D: usize,
>(
    air: &Poseidon1CircuitAir<
        AB::F,
        D,
        WIDTH,
        WIDTH_EXT,
        RATE_EXT,
        CAPACITY_EXT,
        SBOX_DEGREE,
        SBOX_REGISTERS,
        HALF_FULL_ROUNDS,
        PARTIAL_ROUNDS,
        WITNESS_EXT_D,
    >,
    builder: &mut AB,
    local: &Poseidon1CircuitCols<
        AB::Var,
        Poseidon1Cols<
            AB::Var,
            WIDTH,
            SBOX_DEGREE,
            SBOX_REGISTERS,
            HALF_FULL_ROUNDS,
            PARTIAL_ROUNDS,
        >,
    >,
    next: &Poseidon1CircuitCols<
        AB::Var,
        Poseidon1Cols<
            AB::Var,
            WIDTH,
            SBOX_DEGREE,
            SBOX_REGISTERS,
            HALF_FULL_ROUNDS,
            PARTIAL_ROUNDS,
        >,
    >,
    next_preprocessed: &[AB::Var],
) {
    // Extract the three things we'll reference repeatedly:
    //
    //   - The direction bit from the next row (left vs right child).
    //
    //   - The current row's output state — the 16 field elements
    //     produced by the Poseidon1 permutation on this row. Located
    //     in the last full-round's post-state.
    //
    //   - The next row's input state — the 16 field elements that
    //     will be fed into the next permutation. Chaining constraints
    //     tie these to the current output.
    let next_bit = next.mmcs_bit;
    let local_out = &local.perm.ending_full_rounds[HALF_FULL_ROUNDS - 1].post;
    let next_in = &next.perm.inputs;

    // Boolean constraint
    //
    // The direction bit is a value column filled by the prover at
    // runtime. A cheating prover could put any field element here.
    //
    // We constrain it to be 0 or 1 by asserting:
    //
    //     bit × (1 − bit) = 0
    //
    // Preprocessed flags don't need this check — they were committed
    // at setup time and cannot be changed.

    builder.assert_bool(local.mmcs_bit);

    if poseidon1_uses_compact_d1_preprocessed(D, WIDTH_EXT, RATE_EXT) {
        // krado patches 0007 / 0019: capacity inputs of a sponge chain start (width-24 shape only).
        let cap_lanes = poseidon1_d1_compact_capacity_input_lanes(D, WIDTH_EXT, RATE_EXT);
        let cap_flag_col = poseidon1_d1_compact_capacity_fed_col(D, WIDTH_EXT, RATE_EXT);
        debug_assert_eq!(
            next_preprocessed.len(),
            poseidon1_preprocessed_row_width_for_air(D, WIDTH_EXT, RATE_EXT)
        );
        let s = next_preprocessed;
        let cap_chain_enable = s[RATE_EXT + 1];
        let rate_sponge_base = RATE_EXT + 2;
        let rate_merkle_base = rate_sponge_base + RATE_EXT;
        let tail = poseidon1_d1_compact_tail_col(D, WIDTH_EXT, RATE_EXT);
        let next_new_start = s[tail + 2];
        let next_merkle_path = s[tail + 3];

        // Sponge chaining (compact): rate uses precomputed `(1−ns)(1−merkle)(1−ctl_i)`; capacity shares `cap_chain_enable`.
        for limb in 0..RATE_EXT {
            let chain_en = s[rate_sponge_base + limb];
            for d in 0..D {
                builder
                    .when_transition()
                    .when(chain_en)
                    .assert_zero(next_in[limb * D + d] - local_out[limb * D + d]);
            }
        }
        let not_merkle = AB::Expr::ONE - next_merkle_path.into();
        // Prefix-free sponge length tag. The first
        // capacity element absorbs `+= cap_tag` on each chained sponge row; every other capacity
        // element chains unchanged.
        let cap_tag = s[RATE_EXT];
        for limb in RATE_EXT..WIDTH_EXT {
            let chain_en = cap_chain_enable * not_merkle.clone();
            for d in 0..D {
                let tag = if limb == RATE_EXT && d == 0 {
                    cap_tag.into()
                } else {
                    AB::Expr::ZERO
                };
                builder
                    .when_transition()
                    .when(chain_en.clone())
                    .assert_zero(next_in[limb * D + d] - local_out[limb * D + d] - tag);
            }
        }

        // Merkle-path chaining (compact): precomputed `(1−ns)(merkle)(1−ctl_i)` × direction bit (degree 3).
        let is_left = AB::Expr::ONE - next_bit.into();
        for i in 0..RATE_EXT {
            let merkle_chain_i = s[rate_merkle_base + i];
            let gate_left_i = merkle_chain_i * is_left.clone();
            let gate_right_i = merkle_chain_i * next_bit;

            for d in 0..D {
                builder
                    .when_transition()
                    .when(gate_left_i.clone())
                    .assert_zero(next_in[i * D + d] - local_out[i * D + d]);

                builder
                    .when_transition()
                    .when(gate_right_i.clone())
                    .assert_zero(next_in[(RATE_EXT + i) * D + d] - local_out[i * D + d]);
            }
        }

        // Sponge chain starts (new_start row, not Merkle): capacity is never witness-fed.
        // The first capacity element starts at the length tag (fresh capacity 0 `+= cap_tag`); the
        // rest stay zero. Gate and state both come from the `next` row, so the constraint is
        // row-local and carries no transition selector: the wrap-around window reaches row 0,
        // the row that opens the table's first chain and has no predecessor to reset against.
        //
        // krado patches 0007 / 0019: on the width-24 shape a chain start that sets
        // `capacity_fed_sponge` (its own last preprocessed column, patch 0019) takes its first
        // `cap_lanes` (patch 0019: all 12) capacity lanes from the witness bus (the sends in `eval_interactions`)
        // instead; for those lanes the gate is `new_start · (1 − merkle_path) −
        // capacity_fed_sponge` (degree 2, so the constraint stays degree 3). Preprocessing sets
        // the flag only on sponge chain starts, where the gate is then 0; any other value would
        // leave a non-zero gate and only over-constrain the row. On rows without the flag the
        // gate is the upstream one. The lanes from `cap_lanes` on keep the zero pin.
        for slot in RATE_EXT..WIDTH_EXT {
            for d in 0..D {
                let tag = if slot == RATE_EXT && d == 0 {
                    cap_tag.into()
                } else {
                    AB::Expr::ZERO
                };
                if slot < RATE_EXT + cap_lanes {
                    let capacity_fed_sponge: AB::Expr = s[cap_flag_col].into();
                    let new_start: AB::Expr = next_new_start.into();
                    let gate = not_merkle.clone() * new_start - capacity_fed_sponge;
                    builder.when(gate).assert_zero(next_in[slot * D + d] - tag);
                } else {
                    builder
                        .when(next_new_start)
                        .when(not_merkle.clone())
                        .assert_zero(next_in[slot * D + d] - tag);
                }
            }
        }

        // The rate input lookups read the half `mmcs_bit + capacity_fed` selects, so the direction
        // bit must be zero wherever it is not a bound Merkle direction (sponge rows) and on
        // capacity-fed Merkle rows, keeping the selector boolean. Row-local on the `next` row, so
        // the wrap-around window covers row 0.
        let next_capacity_fed = s[tail + 1];
        builder.when(not_merkle).assert_zero(next.mmcs_bit);
        builder.when(next_capacity_fed).assert_zero(next.mmcs_bit);
    } else {
        let next_prep: &Poseidon1PreprocessedRow<WIDTH_EXT, RATE_EXT, AB::Var> =
            next_preprocessed.borrow();

        // Sponge chaining
        //
        // In sponge mode the output of one permutation feeds directly
        // into the input of the next permutation.
        //
        // For example, if row 0 outputs [a, b, c, ...] then row 1 must
        // have input [a, b, c, ...].
        //
        // We check this element by element. Each limb has D base-field
        // elements (the extension degree), so we loop over all of them.
        //
        // The sponge chain selector gates the constraint. It is only
        // active on continuation rows in sponge mode. On chain boundaries and
        // Merkle rows the selector is zero and the constraint is trivially
        // satisfied. It is also zero on a limb whose value arrives over CTL,
        // except on the challenger's own table, where the capacity is chained
        // even when it is also looked up.

        // Prefix-free sponge length tag, carried in the first capacity limb's Merkle-chain
        // slot (Merkle rows never take the sponge chain selector). Only a challenger row
        // sets it; on every other row it is zero — including the MMCS leaf hash, which is a
        // duplex sponge too — so the term below drops out and the chain constraint is the
        // plain `next_in == local_out` it was without the tag.
        let cap_tag = next_prep.input_limbs[RATE_EXT.min(WIDTH_EXT - 1)].merkle_chain_sel;

        for limb in 0..WIDTH_EXT {
            for d in 0..D {
                let gate = next_prep.input_limbs[limb].normal_chain_sel;
                let tag = if limb == RATE_EXT && d == 0 {
                    cap_tag.into()
                } else {
                    AB::Expr::ZERO
                };
                builder
                    .when_transition()
                    .when(gate)
                    .assert_zero(next_in[limb * D + d] - local_out[limb * D + d] - tag);
            }
        }

        // Sponge chain starts on the challenger's own table. Every row there is a duplex step,
        // so a `new_start` row opens a fresh sponge: its capacity is the sponge's initial state,
        // zero everywhere except the prefix-free length tag on the first capacity element. Gate
        // and state both come from the `next` row, so the constraint is row-local and carries no
        // transition selector: the wrap-around window reaches row 0, the row that opens the
        // table's first chain and has no predecessor to chain against.
        if air.challenger {
            eval_challenger_chain_start::<AB, D, WIDTH_EXT, RATE_EXT>(
                builder,
                next_prep.new_start,
                next_in,
                cap_tag,
            );
        }

        // Merkle-path chaining: first `RATE_EXT` logical limbs of the output
        // form our digest; the sibling occupies the next `RATE_EXT` limbs of
        // the next row's input. The direction bit selects left vs right placement.
        // Binary Merkle chaining needs both child digests to fit in equal halves of the
        // state; an unequal shape (W24) rejects any trusted Merkle flag on the shifted row.
        // This row-local assertion has no transition or enabled-row gate, so wraparound
        // covers the first, last, and one-row traces as well.
        if RATE_EXT == CAPACITY_EXT {
            let is_left = AB::Expr::ONE - next_bit.into();

            for i in 0..RATE_EXT {
                let gate_left_i = next_prep.input_limbs[i].merkle_chain_sel * is_left.clone();
                for d in 0..D {
                    builder
                        .when_transition()
                        .when(gate_left_i.clone())
                        .assert_zero(next_in[i * D + d] - local_out[i * D + d]);
                }
            }
            for i in 0..RATE_EXT {
                let gate_right_i = next_prep.input_limbs[i].merkle_chain_sel * next_bit;
                for d in 0..D {
                    builder
                        .when_transition()
                        .when(gate_right_i.clone())
                        .assert_zero(next_in[(RATE_EXT + i) * D + d] - local_out[i * D + d]);
                }
            }
        } else {
            builder.assert_zero(next_prep.merkle_path.into());
        }

        // The input lookups read the half `mmcs_bit` selects, so the bit must be zero wherever it
        // is not a bound Merkle direction. Row-local on the `next` row, so the wrap-around window
        // covers row 0.
        builder
            .when(AB::Expr::ONE - next_prep.merkle_path.into())
            .assert_zero(next.mmcs_bit);
    }

    // Poseidon1 permutation
    //
    // Every row must satisfy the Poseidon1 permutation constraint:
    // the output state must be the correct hash of the input state.
    //
    // This is unconditional — it applies regardless of whether the
    // row is sponge, Merkle, padding, or anything else.
    //
    // The permutation constraint is handled by a separate AIR. We
    // give it a sub-builder that only sees the permutation columns
    // (not the circuit column at the end of the row).

    let p3_poseidon1_num_cols = p3_poseidon1_air::num_cols::<
        WIDTH,
        SBOX_DEGREE,
        SBOX_REGISTERS,
        HALF_FULL_ROUNDS,
        PARTIAL_ROUNDS,
    >();
    let mut sub_builder = SubAirBuilder::<
        AB,
        Poseidon1Air<AB::F, WIDTH, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL_ROUNDS, PARTIAL_ROUNDS>,
        AB::Var,
    >::new(builder, 0..p3_poseidon1_num_cols);

    air.p3_poseidon1.eval(&mut sub_builder);
}

/// Sponge chain start on the challenger's own table: pin a fresh `new_start` row's capacity to
/// the sponge's initial state (zero, plus the prefix-free length tag on the first capacity
/// element). Kept out of `eval`'s body (`#[inline(never)]`) so this challenger-only branch
/// doesn't get duplicated into every field/width monomorphization of the much hotter shared path.
#[inline(never)]
fn eval_challenger_chain_start<
    AB: AirBuilder,
    const D: usize,
    const WIDTH_EXT: usize,
    const RATE_EXT: usize,
>(
    builder: &mut AB,
    new_start: AB::Var,
    next_in: &[AB::Var],
    cap_tag: AB::Var,
) {
    for limb in RATE_EXT..WIDTH_EXT {
        for d in 0..D {
            let tag = if limb == RATE_EXT && d == 0 {
                cap_tag.into()
            } else {
                AB::Expr::ZERO
            };
            builder
                .when(new_start)
                .assert_zero(next_in[limb * D + d] - tag);
        }
    }
}

/// Unchecked constraint evaluation with a concrete builder type.
///
/// Exists to support the batch prover.
///
/// In the batch prover the constraint evaluation dispatch erases the
/// concrete builder type behind a trait object. The caller provides two
/// builder types: the erased one and a concrete one that carries the
/// required field bounds.
///
/// At runtime both must be the same type with the same field.
///
/// All five arguments are transmuted from the erased types to the
/// concrete types before calling the main evaluation function.
///
/// This is sound only if the types are truly identical at runtime.
///
/// # Safety
///
/// The caller must guarantee:
///
/// - The AIR's field type, the erased builder's field type, and the
///   concrete builder's field type are all the same.
///
/// - The erased and concrete builder types have identical memory layout.
#[allow(clippy::missing_transmute_annotations)]
pub unsafe fn eval_unchecked_with_concrete<
    F: PrimeField,
    AB: AirBuilder,
    ABConcrete: AirBuilder,
    const D: usize,
    const WIDTH: usize,
    const WIDTH_EXT: usize,
    const RATE_EXT: usize,
    const CAPACITY_EXT: usize,
    const SBOX_DEGREE: u64,
    const SBOX_REGISTERS: usize,
    const HALF_FULL_ROUNDS: usize,
    const PARTIAL_ROUNDS: usize,
    const WITNESS_EXT_D: usize,
>(
    air: &Poseidon1CircuitAir<
        F,
        D,
        WIDTH,
        WIDTH_EXT,
        RATE_EXT,
        CAPACITY_EXT,
        SBOX_DEGREE,
        SBOX_REGISTERS,
        HALF_FULL_ROUNDS,
        PARTIAL_ROUNDS,
        WITNESS_EXT_D,
    >,
    builder: &mut AB,
    local: &Poseidon1CircuitCols<
        AB::Var,
        Poseidon1Cols<
            AB::Var,
            WIDTH,
            SBOX_DEGREE,
            SBOX_REGISTERS,
            HALF_FULL_ROUNDS,
            PARTIAL_ROUNDS,
        >,
    >,
    next: &Poseidon1CircuitCols<
        AB::Var,
        Poseidon1Cols<
            AB::Var,
            WIDTH,
            SBOX_DEGREE,
            SBOX_REGISTERS,
            HALF_FULL_ROUNDS,
            PARTIAL_ROUNDS,
        >,
    >,
    next_preprocessed: &[AB::Var],
) where
    ABConcrete::F: PrimeField,
{
    // SAFETY: The caller guarantees all erased types are identical to
    // their concrete counterparts at runtime.
    //
    // Each transmute reinterprets the same memory under the concrete
    // type so the main evaluation function can be called with proper
    // trait bounds.
    unsafe {
        let builder_c = core::mem::transmute(builder);
        let local_c = core::mem::transmute(local);
        let next_c = core::mem::transmute(next);
        let next_preprocessed_c = core::mem::transmute(next_preprocessed);
        let air_c = core::mem::transmute(air);
        eval::<
            ABConcrete,
            D,
            WIDTH,
            WIDTH_EXT,
            RATE_EXT,
            CAPACITY_EXT,
            SBOX_DEGREE,
            SBOX_REGISTERS,
            HALF_FULL_ROUNDS,
            PARTIAL_ROUNDS,
            WITNESS_EXT_D,
        >(air_c, builder_c, local_c, next_c, next_preprocessed_c);
    }
}

/// Unchecked constraint evaluation with a field type mismatch.
///
/// The AIR's field type may differ from the builder's field type at
/// compile time. At runtime they must be the same.
///
/// This function transmutes the AIR reference so its field matches the
/// builder, then calls the main evaluation function.
///
/// Simpler than the concrete-builder variant above: only the AIR needs
/// to be transmuted. The builder already has the correct associated types.
///
/// # Safety
///
/// The caller must guarantee that the AIR's field type and the builder's
/// field type are the same at runtime.
///
/// Violating this leads to undefined behavior.
#[allow(clippy::missing_transmute_annotations)]
pub unsafe fn eval_unchecked<
    F: PrimeField,
    AB: AirBuilder,
    const D: usize,
    const WIDTH: usize,
    const WIDTH_EXT: usize,
    const RATE_EXT: usize,
    const CAPACITY_EXT: usize,
    const SBOX_DEGREE: u64,
    const SBOX_REGISTERS: usize,
    const HALF_FULL_ROUNDS: usize,
    const PARTIAL_ROUNDS: usize,
    const WITNESS_EXT_D: usize,
>(
    air: &Poseidon1CircuitAir<
        F,
        D,
        WIDTH,
        WIDTH_EXT,
        RATE_EXT,
        CAPACITY_EXT,
        SBOX_DEGREE,
        SBOX_REGISTERS,
        HALF_FULL_ROUNDS,
        PARTIAL_ROUNDS,
        WITNESS_EXT_D,
    >,
    builder: &mut AB,
    local: &Poseidon1CircuitCols<
        AB::Var,
        Poseidon1Cols<
            AB::Var,
            WIDTH,
            SBOX_DEGREE,
            SBOX_REGISTERS,
            HALF_FULL_ROUNDS,
            PARTIAL_ROUNDS,
        >,
    >,
    next: &Poseidon1CircuitCols<
        AB::Var,
        Poseidon1Cols<
            AB::Var,
            WIDTH,
            SBOX_DEGREE,
            SBOX_REGISTERS,
            HALF_FULL_ROUNDS,
            PARTIAL_ROUNDS,
        >,
    >,
    next_preprocessed: &[AB::Var],
) where
    AB::F: PrimeField,
{
    // SAFETY: The caller guarantees the two field types are identical at
    // runtime, so the AIR struct has the same memory layout under both.
    unsafe {
        let air_transmuted = core::mem::transmute(air);

        eval::<
            AB,
            D,
            WIDTH,
            WIDTH_EXT,
            RATE_EXT,
            CAPACITY_EXT,
            SBOX_DEGREE,
            SBOX_REGISTERS,
            HALF_FULL_ROUNDS,
            PARTIAL_ROUNDS,
            WITNESS_EXT_D,
        >(air_transmuted, builder, local, next, next_preprocessed);
    }
}

impl<
    AB: AirBuilder + InteractionBuilder,
    const D: usize,
    const WIDTH: usize,
    const WIDTH_EXT: usize,
    const RATE_EXT: usize,
    const CAPACITY_EXT: usize,
    const SBOX_DEGREE: u64,
    const SBOX_REGISTERS: usize,
    const HALF_FULL_ROUNDS: usize,
    const PARTIAL_ROUNDS: usize,
    const WITNESS_EXT_D: usize,
> Air<AB>
    for Poseidon1CircuitAir<
        AB::F,
        D,
        WIDTH,
        WIDTH_EXT,
        RATE_EXT,
        CAPACITY_EXT,
        SBOX_DEGREE,
        SBOX_REGISTERS,
        HALF_FULL_ROUNDS,
        PARTIAL_ROUNDS,
        WITNESS_EXT_D,
    >
where
    AB::F: PrimeField,
{
    #[inline]
    fn eval(&self, builder: &mut AB) {
        // Get the main trace window.
        //
        // It provides the current row and the next row as flat slices.
        let main = builder.main();

        // Reinterpret the flat slices as typed column structs.
        //
        // This is a zero-copy cast enabled by the `#[repr(C)]` layout
        // and the `Borrow` implementations in the columns module.
        let local = main.current_slice().borrow();
        let next = main.next_slice().borrow();

        // Get the preprocessed trace window and extract both rows.
        //
        // The clone here copies a small window struct (two slice
        // pointers), not the full preprocessed matrix.
        let preprocessed = builder.preprocessed().clone();
        let local_preprocessed = preprocessed.current_slice();
        let next_preprocessed = preprocessed.next_slice();

        // Record cross-table interactions on the WitnessChecks bus before the
        // borrow checker locks `builder` to the constraint methods.
        eval_interactions::<
            AB,
            D,
            WIDTH,
            WIDTH_EXT,
            RATE_EXT,
            CAPACITY_EXT,
            SBOX_DEGREE,
            SBOX_REGISTERS,
            HALF_FULL_ROUNDS,
            PARTIAL_ROUNDS,
            WITNESS_EXT_D,
        >(builder, local, local_preprocessed, next_preprocessed);

        // Delegate to the core constraint function, which enforces all
        // four constraint groups.
        eval::<
            _,
            D,
            WIDTH,
            WIDTH_EXT,
            RATE_EXT,
            CAPACITY_EXT,
            SBOX_DEGREE,
            SBOX_REGISTERS,
            HALF_FULL_ROUNDS,
            PARTIAL_ROUNDS,
            WITNESS_EXT_D,
        >(self, builder, local, next, next_preprocessed);
    }
}

/// Push the WitnessChecks CTL interactions for one row of the Poseidon1 circuit AIR: input
/// limb sends, output limb receives, and the direction-bit send of each Merkle row.
fn eval_interactions<
    AB: AirBuilder + InteractionBuilder,
    const D: usize,
    const WIDTH: usize,
    const WIDTH_EXT: usize,
    const RATE_EXT: usize,
    const CAPACITY_EXT: usize,
    const SBOX_DEGREE: u64,
    const SBOX_REGISTERS: usize,
    const HALF_FULL_ROUNDS: usize,
    const PARTIAL_ROUNDS: usize,
    const WITNESS_EXT_D: usize,
>(
    builder: &mut AB,
    local: &Poseidon1CircuitCols<
        AB::Var,
        Poseidon1Cols<
            AB::Var,
            WIDTH,
            SBOX_DEGREE,
            SBOX_REGISTERS,
            HALF_FULL_ROUNDS,
            PARTIAL_ROUNDS,
        >,
    >,
    local_preprocessed: &[AB::Var],
    next_preprocessed: &[AB::Var],
) where
    AB::F: PrimeField,
{
    let compact_d1 = poseidon1_uses_compact_d1_preprocessed(D, WIDTH_EXT, RATE_EXT);

    if compact_d1 {
        let hdr = poseidon1_d1_compact_preprocessed_header_cols(RATE_EXT);
        let cap_lanes = poseidon1_d1_compact_capacity_input_lanes(D, WIDTH_EXT, RATE_EXT);
        let cap_flag_col = poseidon1_d1_compact_capacity_fed_col(D, WIDTH_EXT, RATE_EXT);
        let tail = poseidon1_d1_compact_tail_col(D, WIDTH_EXT, RATE_EXT);
        let row_width = poseidon1_preprocessed_row_width_for_air(D, WIDTH_EXT, RATE_EXT);
        debug_assert_eq!(local_preprocessed.len(), row_width);
        debug_assert_eq!(next_preprocessed.len(), row_width);

        let merkle_path_p: AB::Expr = local_preprocessed[tail + 3].into();
        let idx_base = hdr;

        // Input limb sends (rate-indexed; sponge capacity is zero-asserted in eval). A Merkle row
        // swaps its halves when `mmcs_bit = 1`, and a capacity-fed Merkle row (an injected digest)
        // carries its witnesses in these rate-indexed slots, so each send reads the half selected
        // by `mmcs_bit + capacity_fed`. Eval keeps that selector boolean and zero on sponge rows,
        // and the bit send below binds `mmcs_bit` on Merkle rows.
        let half_sel: AB::Expr = local.mmcs_bit.into() + local_preprocessed[tail + 1].into();
        for limb_idx in 0..RATE_EXT {
            let idx: AB::Expr = local_preprocessed[idx_base + limb_idx].into();
            let in_ctl: AB::Expr = local_preprocessed[limb_idx].into();
            let mut input_idx_limb: Vec<AB::Expr> = Vec::with_capacity(WITNESS_EXT_D + 1);
            input_idx_limb.push(idx);
            for d in 0..D {
                let left: AB::Expr = local.perm.inputs[limb_idx * D + d].into();
                let right: AB::Expr = local.perm.inputs[(RATE_EXT + limb_idx) * D + d].into();
                input_idx_limb.push(left.clone() + half_sel.clone() * (right - left));
            }
            for _ in 0..(WITNESS_EXT_D - D) {
                input_idx_limb.push(AB::Expr::ZERO);
            }
            builder.push_interaction("WitnessChecks", input_idx_limb, Count::bounded(-in_ctl, 1));
        }

        // krado patch 0007: capacity input sends of a capacity-fed sponge chain start
        // (width-24 shape). Each reads its own capacity lane (sponge rows never swap halves) at
        // the witness index in its own index column; all of them share the `capacity_fed_sponge`
        // multiplicity. Eval drops the zero pin of exactly these lanes on such a row. On every
        // row without the flag the multiplicity is zero.
        if cap_lanes > 0 {
            let capacity_fed_sponge: AB::Expr = local_preprocessed[cap_flag_col].into();
            for lane in RATE_EXT..RATE_EXT + cap_lanes {
                let mut input_idx_limb: Vec<AB::Expr> = Vec::with_capacity(WITNESS_EXT_D + 1);
                input_idx_limb.push(local_preprocessed[idx_base + lane].into());
                for d in 0..D {
                    input_idx_limb.push(local.perm.inputs[lane * D + d].into());
                }
                for _ in 0..(WITNESS_EXT_D - D) {
                    input_idx_limb.push(AB::Expr::ZERO);
                }
                builder.push_interaction(
                    "WitnessChecks",
                    input_idx_limb,
                    Count::bounded(-capacity_fed_sponge.clone(), 1),
                );
            }
        }

        // Output limb receives
        // Patch 0019: the width-24 shape also exposes lane `RATE_EXT` (a capacity lane), so that
        // one row yields the 13 output lanes of `f`.
        let out_lanes = poseidon1_d1_compact_output_lanes(D, WIDTH_EXT, RATE_EXT);
        let out_idx_base = idx_base + WIDTH_EXT;
        let out_ctl_base = out_idx_base + out_lanes;
        for limb_idx in 0..out_lanes {
            let idx: AB::Expr = local_preprocessed[out_idx_base + limb_idx].into();
            let out_ctl: AB::Expr = local_preprocessed[out_ctl_base + limb_idx].into();
            let mut output_idx_limb: Vec<AB::Expr> = Vec::with_capacity(WITNESS_EXT_D + 1);
            output_idx_limb.push(idx);
            for d in 0..D {
                output_idx_limb.push(
                    local.perm.ending_full_rounds[HALF_FULL_ROUNDS - 1].post[limb_idx * D + d]
                        .into(),
                );
            }
            for _ in 0..(WITNESS_EXT_D - D) {
                output_idx_limb.push(AB::Expr::ZERO);
            }
            builder.push_interaction("WitnessChecks", output_idx_limb, Count::bounded(out_ctl, 1));
        }

        // Direction-bit send: every Merkle row reads its bit from the witness it was sourced from.
        let mut bit_lookup: Vec<AB::Expr> = Vec::with_capacity(WITNESS_EXT_D + 1);
        bit_lookup.push(local_preprocessed[tail].into());
        bit_lookup.push(local.mmcs_bit.into());
        for _ in 0..(WITNESS_EXT_D - 1) {
            bit_lookup.push(AB::Expr::ZERO);
        }
        builder.push_interaction(
            "WitnessChecks",
            bit_lookup,
            Count::bounded(-merkle_path_p, 1),
        );
    } else {
        let local_pre: &Poseidon1PreprocessedRow<WIDTH_EXT, RATE_EXT, AB::Var> =
            local_preprocessed.borrow();

        // Input limb sends. A Merkle row swaps its halves when `mmcs_bit = 1`, so each send reads
        // the slot its witness occupies after the swap. Eval keeps `mmcs_bit` zero on every
        // non-Merkle row and the bit send below binds it on Merkle rows.
        let swaps_halves = 2 * RATE_EXT == WIDTH_EXT;
        for limb_idx in 0..WIDTH_EXT {
            let limb = &local_pre.input_limbs[limb_idx];
            let swapped_idx = (limb_idx + RATE_EXT) % WIDTH_EXT;

            let mut input_idx_limb: Vec<AB::Expr> = Vec::with_capacity(WITNESS_EXT_D + 1);
            input_idx_limb.push(limb.idx.into());
            for d in 0..D {
                let own: AB::Expr = local.perm.inputs[limb_idx * D + d].into();
                if swaps_halves {
                    let other: AB::Expr = local.perm.inputs[swapped_idx * D + d].into();
                    input_idx_limb.push(own.clone() + local.mmcs_bit.into() * (other - own));
                } else {
                    input_idx_limb.push(own);
                }
            }
            for _ in 0..(WITNESS_EXT_D - D) {
                input_idx_limb.push(AB::Expr::ZERO);
            }

            builder.push_interaction(
                "WitnessChecks",
                input_idx_limb,
                Count::bounded(-limb.in_ctl.into(), 1),
            );
        }

        // Output limb receives.
        for limb_idx in 0..RATE_EXT {
            let limb = &local_pre.output_limbs[limb_idx];

            let mut output_idx_limb: Vec<AB::Expr> = Vec::with_capacity(WITNESS_EXT_D + 1);
            output_idx_limb.push(limb.idx.into());
            for d in 0..D {
                output_idx_limb.push(
                    local.perm.ending_full_rounds[HALF_FULL_ROUNDS - 1].post[limb_idx * D + d]
                        .into(),
                );
            }
            for _ in 0..(WITNESS_EXT_D - D) {
                output_idx_limb.push(AB::Expr::ZERO);
            }

            builder.push_interaction(
                "WitnessChecks",
                output_idx_limb,
                Count::bounded(limb.out_ctl.into(), 1),
            );
        }

        // Direction-bit send: every Merkle row reads its bit from the witness it was sourced
        // from.
        let mut bit_lookup: Vec<AB::Expr> = Vec::with_capacity(WITNESS_EXT_D + 1);
        bit_lookup.push(local_pre.mmcs_bit_idx.into());
        bit_lookup.push(local.mmcs_bit.into());
        for _ in 0..(WITNESS_EXT_D - 1) {
            bit_lookup.push(AB::Expr::ZERO);
        }
        builder.push_interaction(
            "WitnessChecks",
            bit_lookup,
            Count::bounded(-local_pre.merkle_path.into(), 1),
        );
    }
}

#[cfg(test)]
mod test {
    use alloc::vec;

    use p3_baby_bear::{BabyBear, Poseidon1BabyBear, default_babybear_poseidon1_16};
    use p3_field::extension::BinomialExtensionField;
    use p3_matrix::Matrix;
    use p3_symmetric::Permutation;
    use p3_test_utils::air_satisfaction::{assert_air_rejects, assert_air_satisfies};
    use rand::rngs::SmallRng;
    use rand::{RngExt, SeedableRng};

    use super::*;
    use crate::columns::{POSEIDON2_LIMBS, POSEIDON2_PUBLIC_OUTPUT_LIMBS};
    use crate::{
        BabyBearD4Width16, BabyBearD4Width24, OptimizedConstants,
        Poseidon1CircuitAirBabyBearD4Width16, Poseidon1CircuitAirBabyBearD4Width24,
    };

    const WIDTH: usize = 16;
    type Val = BabyBear;
    type EF = BinomialExtensionField<Val, 4>;

    /// Canonical BabyBear Poseidon1 constants plus the matching native permutation; the same
    /// constants drive both the AIR and the reference outputs.
    fn make_constants_and_perm() -> (OptimizedConstants<Val, WIDTH>, Poseidon1BabyBear<WIDTH>) {
        (
            BabyBearD4Width16::round_constants(),
            default_babybear_poseidon1_16(),
        )
    }

    /// Pad a row list to `1 << degree_bits` rows with `new_start=true` fillers so the chaining
    /// constraints don't fire across the boundary, then build the AIR with its preprocessed
    /// trace and the materialized main trace, and assert constraint satisfaction.
    fn check_rows(rows: Vec<Poseidon1CircuitRow<Val>>, constants: &OptimizedConstants<Val, WIDTH>) {
        let degree_bits = 5;
        let target_rows = 1usize << degree_bits;
        let mut padded = rows;
        if padded.len() < target_rows {
            let filler = Poseidon1CircuitRow {
                new_start: true,
                merkle_path: false,
                mmcs_bit: false,
                input_values: Val::zero_vec(WIDTH),
                in_ctl: vec![false; POSEIDON2_LIMBS],
                input_indices: vec![0; POSEIDON2_LIMBS],
                out_ctl: vec![false; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
                output_indices: vec![0; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
                mmcs_bit_idx: 0,
                absorb_len: 0,
            };
            padded.resize(target_rows, filler);
        }

        let preprocessed =
            extract_preprocessed_from_operations::<4, 2, Val, Val>(&padded, 4, 4, false)
                .expect("preprocessed layout");
        let (full, partial) = constants;
        let air = Poseidon1CircuitAirBabyBearD4Width16::new_with_preprocessed(
            full.clone(),
            partial.clone(),
            preprocessed,
        );
        let trace = air.generate_trace_rows(&padded, full, partial, 0);
        assert_air_satisfies::<Val, EF, _>(&air, &trace);
    }

    /// Two challenger duplex rows: a chain start absorbing `ABSORB_LEN` rate elements from a
    /// capacity of `[ABSORB_LEN, 0, ...]`, then a squeeze chaining the whole state forward.
    /// `capacity_shift` opens the sponge from a different initial state, as a prover choosing
    /// its own Fiat-Shamir IV would; every later row still follows from it honestly.
    fn challenger_duplex_rows(
        rng: &mut SmallRng,
        perm: &Poseidon1BabyBear<WIDTH>,
        capacity_shift: Val,
    ) -> Vec<Poseidon1CircuitRow<Val>> {
        const D: usize = 4;
        const RATE: usize = 2 * D;
        const ABSORB_LEN: usize = 5;

        let mut start = [Val::ZERO; WIDTH];
        for slot in start.iter_mut().take(ABSORB_LEN) {
            *slot = rng.random();
        }
        // The capacity the row opens from: the sponge's initial state plus the prefix-free
        // length tag, shifted by whatever the prover picked. Everything downstream follows
        // from it honestly, so the opening itself is the only thing left to catch.
        let mut opened = start;
        opened[RATE] = Val::from_usize(ABSORB_LEN) + capacity_shift;
        let squeezed = perm.permute(opened);

        // The squeeze overwrites nothing, so it chains the full state forward with no tag.
        let row =
            |new_start: bool, input_values: [Val; WIDTH], absorb_len: usize| Poseidon1CircuitRow {
                new_start,
                merkle_path: false,
                mmcs_bit: false,
                input_values: input_values.to_vec(),
                in_ctl: vec![true; POSEIDON2_LIMBS],
                input_indices: vec![0; POSEIDON2_LIMBS],
                out_ctl: vec![false; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
                output_indices: vec![0; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
                mmcs_bit_idx: 0,
                absorb_len,
            };

        vec![row(true, opened, ABSORB_LEN), row(false, squeezed, 0)]
    }

    /// Pad, build the preprocessed trace and the AIR for a table keyed to the given role, and
    /// materialize the main trace.
    fn challenger_air_and_trace(
        rows: Vec<Poseidon1CircuitRow<Val>>,
        constants: &OptimizedConstants<Val, WIDTH>,
        challenger: bool,
    ) -> (
        Poseidon1CircuitAirBabyBearD4Width16,
        p3_matrix::dense::RowMajorMatrix<Val>,
    ) {
        let target_rows = 1usize << 5;
        let mut padded = rows;
        let filler = Poseidon1CircuitRow {
            new_start: true,
            merkle_path: false,
            mmcs_bit: false,
            input_values: Val::zero_vec(WIDTH),
            in_ctl: vec![false; POSEIDON2_LIMBS],
            input_indices: vec![0; POSEIDON2_LIMBS],
            out_ctl: vec![false; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
            output_indices: vec![0; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
            mmcs_bit_idx: 0,
            absorb_len: 0,
        };
        padded.resize(target_rows, filler);

        let preprocessed =
            extract_preprocessed_from_operations::<4, 2, Val, Val>(&padded, 4, 4, challenger)
                .expect("preprocessed layout");
        let (full, partial) = constants;
        let air = Poseidon1CircuitAirBabyBearD4Width16::new_with_preprocessed(
            full.clone(),
            partial.clone(),
            preprocessed,
        )
        .with_challenger_role(challenger);
        let trace = air.generate_trace_rows(&padded, full, partial, 0);
        (air, trace)
    }

    #[test]
    fn satisfies_challenger_sponge_chain_start() {
        let mut rng = SmallRng::seed_from_u64(7);
        let (constants, perm) = make_constants_and_perm();
        let rows = challenger_duplex_rows(&mut rng, &perm, Val::ZERO);
        let (air, trace) = challenger_air_and_trace(rows, &constants, true);
        assert_air_satisfies::<Val, EF, _>(&air, &trace);
    }

    /// The sponge IV is the one the AIR fixes, on the row that opens the chain as much as on
    /// any later one — including row 0, which no transition window has a predecessor for.
    #[test]
    fn rejects_challenger_sponge_opened_from_a_chosen_capacity() {
        let mut rng = SmallRng::seed_from_u64(7);
        let (constants, perm) = make_constants_and_perm();
        let rows = challenger_duplex_rows(&mut rng, &perm, Val::ONE);
        let (air, trace) = challenger_air_and_trace(rows, &constants, true);
        assert_air_rejects::<Val, EF, _>(&air, &trace);
    }

    /// A table that also carries Merkle, compression or caller-supplied permutation rows keeps
    /// its old contract: a chain start's capacity is whatever the caller fed it.
    #[test]
    fn a_non_challenger_table_leaves_its_chain_start_capacity_free() {
        let mut rng = SmallRng::seed_from_u64(7);
        let (constants, perm) = make_constants_and_perm();
        let rows = challenger_duplex_rows(&mut rng, &perm, Val::ONE);
        let (air, trace) = challenger_air_and_trace(rows, &constants, false);
        assert_air_satisfies::<Val, EF, _>(&air, &trace);
    }

    #[test]
    fn satisfies_poseidon1_sponge() {
        let mut rng = SmallRng::seed_from_u64(1);
        let (constants, perm) = make_constants_and_perm();

        // Row A: new_start=true, sponge mode - use random initial state.
        let state_a: [Val; WIDTH] = core::array::from_fn(|_| rng.random());
        let output_a = perm.permute(state_a);
        let sponge_a = Poseidon1CircuitRow {
            new_start: true,
            merkle_path: false,
            mmcs_bit: false,
            input_values: state_a.to_vec(),
            in_ctl: vec![false; POSEIDON2_LIMBS],
            input_indices: vec![0; POSEIDON2_LIMBS],
            out_ctl: vec![false; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
            output_indices: vec![0; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
            mmcs_bit_idx: 0,
            absorb_len: 0,
        };

        // Row B: new_start=false, sponge mode - chain from output_a.
        let state_b = output_a;
        let output_b = perm.permute(state_b);
        let sponge_b = Poseidon1CircuitRow {
            new_start: false,
            merkle_path: false,
            mmcs_bit: false,
            input_values: state_b.to_vec(),
            in_ctl: vec![false; POSEIDON2_LIMBS],
            input_indices: vec![0; POSEIDON2_LIMBS],
            out_ctl: vec![false; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
            output_indices: vec![0; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
            mmcs_bit_idx: 0,
            absorb_len: 0,
        };

        // Row C: merkle mode, mmcs_bit=false. Prev digest chains into limbs 0..1; sibling
        // (limbs 2..3) zeros are fine.
        const D: usize = 4;
        let mut state_c = [Val::ZERO; WIDTH];
        state_c[0..2 * D].copy_from_slice(&output_b[0..2 * D]);
        let output_c = perm.permute(state_c);
        let sponge_c = Poseidon1CircuitRow {
            new_start: false,
            merkle_path: true,
            mmcs_bit: false,
            input_values: state_c.to_vec(),
            in_ctl: vec![false; POSEIDON2_LIMBS],
            input_indices: vec![0; POSEIDON2_LIMBS],
            out_ctl: vec![false; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
            output_indices: vec![0; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
            mmcs_bit_idx: 0,
            absorb_len: 0,
        };

        // Row D: sponge mode chaining from output_c.
        let state_d = output_c;
        let sponge_d = Poseidon1CircuitRow {
            new_start: false,
            merkle_path: false,
            mmcs_bit: false,
            input_values: state_d.to_vec(),
            in_ctl: vec![false; POSEIDON2_LIMBS],
            input_indices: vec![0; POSEIDON2_LIMBS],
            out_ctl: vec![false; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
            output_indices: vec![0; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
            mmcs_bit_idx: 0,
            absorb_len: 0,
        };

        check_rows(vec![sponge_a, sponge_b, sponge_c, sponge_d], &constants);
    }

    #[test]
    fn satisfies_poseidon1_merkle_right() {
        const D: usize = 4;
        let mut rng = SmallRng::seed_from_u64(42);
        let (constants, perm) = make_constants_and_perm();

        // Row A: new_start, random state.
        let state_a: [Val; WIDTH] = core::array::from_fn(|_| rng.random());
        let output_a = perm.permute(state_a);
        let row_a = Poseidon1CircuitRow {
            new_start: true,
            merkle_path: false,
            mmcs_bit: false,
            input_values: state_a.to_vec(),
            in_ctl: vec![false; POSEIDON2_LIMBS],
            input_indices: vec![0; POSEIDON2_LIMBS],
            out_ctl: vec![false; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
            output_indices: vec![0; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
            mmcs_bit_idx: 0,
            absorb_len: 0,
        };

        // Row B: merkle mode, mmcs_bit=true (right child).
        // With mmcs_bit=1: prev output[0..D] → input[2D..3D], output[D..2D] → input[3D..4D];
        // limbs 0-1 hold the sibling.
        let sibling: [Val; 2 * D] = core::array::from_fn(|_| rng.random());
        let mut state_b = [Val::ZERO; WIDTH];
        state_b[0..2 * D].copy_from_slice(&sibling);
        state_b[2 * D..3 * D].copy_from_slice(&output_a[0..D]);
        state_b[3 * D..4 * D].copy_from_slice(&output_a[D..2 * D]);
        let output_b = perm.permute(state_b);
        let row_b = Poseidon1CircuitRow {
            new_start: false,
            merkle_path: true,
            mmcs_bit: true,
            input_values: state_b.to_vec(),
            in_ctl: vec![false; POSEIDON2_LIMBS],
            input_indices: vec![0; POSEIDON2_LIMBS],
            out_ctl: vec![false; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
            output_indices: vec![0; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
            mmcs_bit_idx: 0,
            absorb_len: 0,
        };

        // Row C: sponge chaining from output_b.
        let row_c = Poseidon1CircuitRow {
            new_start: false,
            merkle_path: false,
            mmcs_bit: false,
            input_values: output_b.to_vec(),
            in_ctl: vec![false; POSEIDON2_LIMBS],
            input_indices: vec![0; POSEIDON2_LIMBS],
            out_ctl: vec![false; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
            output_indices: vec![0; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
            mmcs_bit_idx: 0,
            absorb_len: 0,
        };

        check_rows(vec![row_a, row_b, row_c], &constants);
    }

    #[test]
    fn satisfies_poseidon1_merkle_chain() {
        const D: usize = 4;
        let mut rng = SmallRng::seed_from_u64(99);
        let (constants, perm) = make_constants_and_perm();

        // 3-row Merkle chain whose direction bits place each digest on both sides.
        //   Row 0: new_start=true,  merkle, mmcs_bit=1
        //   Row 1: new_start=false, merkle, mmcs_bit=0 (digest chains left)
        //   Row 2: new_start=false, merkle, mmcs_bit=1 (digest chains right)
        let bits = [true, false, true];

        let state_0: [Val; WIDTH] = core::array::from_fn(|_| rng.random());
        let output_0 = perm.permute(state_0);
        let row_0 = Poseidon1CircuitRow {
            new_start: true,
            merkle_path: true,
            mmcs_bit: bits[0],
            input_values: state_0.to_vec(),
            in_ctl: vec![false; POSEIDON2_LIMBS],
            input_indices: vec![0; POSEIDON2_LIMBS],
            out_ctl: vec![false; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
            output_indices: vec![0; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
            mmcs_bit_idx: 0,
            absorb_len: 0,
        };

        // Row 1: left child (mmcs_bit=0), chain output[0..2D] → input[0..2D].
        let mut state_1 = [Val::ZERO; WIDTH];
        state_1[0..D].copy_from_slice(&output_0[0..D]);
        state_1[D..2 * D].copy_from_slice(&output_0[D..2 * D]);
        let output_1 = perm.permute(state_1);
        let row_1 = Poseidon1CircuitRow {
            new_start: false,
            merkle_path: true,
            mmcs_bit: bits[1],
            input_values: state_1.to_vec(),
            in_ctl: vec![false; POSEIDON2_LIMBS],
            input_indices: vec![0; POSEIDON2_LIMBS],
            out_ctl: vec![false; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
            output_indices: vec![0; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
            mmcs_bit_idx: 0,
            absorb_len: 0,
        };

        // Row 2: right child (mmcs_bit=1), output[0..D]→input[2D..3D], output[D..2D]→input[3D..4D].
        let sibling: [Val; 2 * D] = core::array::from_fn(|_| rng.random());
        let mut state_2 = [Val::ZERO; WIDTH];
        state_2[0..2 * D].copy_from_slice(&sibling);
        state_2[2 * D..3 * D].copy_from_slice(&output_1[0..D]);
        state_2[3 * D..4 * D].copy_from_slice(&output_1[D..2 * D]);
        let _output_2 = perm.permute(state_2);
        let row_2 = Poseidon1CircuitRow {
            new_start: false,
            merkle_path: true,
            mmcs_bit: bits[2],
            input_values: state_2.to_vec(),
            in_ctl: vec![false; POSEIDON2_LIMBS],
            input_indices: vec![0; POSEIDON2_LIMBS],
            out_ctl: vec![false; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
            output_indices: vec![0; POSEIDON2_PUBLIC_OUTPUT_LIMBS],
            mmcs_bit_idx: 0,
            absorb_len: 0,
        };

        check_rows(vec![row_0, row_1, row_2], &constants);
    }

    fn w24_rows(merkle_row: Option<usize>, row_count: usize) -> Vec<Poseidon1CircuitRow<Val>> {
        (0..row_count)
            .map(|row_index| Poseidon1CircuitRow {
                new_start: true,
                merkle_path: merkle_row == Some(row_index),
                mmcs_bit: false,
                input_values: Val::zero_vec(24),
                in_ctl: vec![false; 6],
                input_indices: vec![0; 6],
                out_ctl: vec![false; 4],
                output_indices: vec![0; 4],
                mmcs_bit_idx: 0,
                absorb_len: 0,
            })
            .collect()
    }

    fn w24_air_and_trace(
        rows: &[Poseidon1CircuitRow<Val>],
    ) -> (
        Poseidon1CircuitAirBabyBearD4Width24,
        p3_matrix::dense::RowMajorMatrix<Val>,
    ) {
        let preprocessed =
            extract_preprocessed_from_operations::<6, 4, Val, Val>(rows, 4, 4, false)
                .expect("preprocessed layout");
        let (full, partial) = BabyBearD4Width24::round_constants();
        let air = Poseidon1CircuitAirBabyBearD4Width24::new_with_preprocessed(
            full.clone(),
            partial.clone(),
            preprocessed,
        );
        let trace = air.generate_trace_rows(rows, &full, &partial, 0);
        (air, trace)
    }

    /// The W24 state does not split into two equal halves, so a Merkle flag on any row,
    /// including the first and last (wrap-around) rows, must be rejected.
    #[test]
    fn rejects_w24_merkle_flag_at_one_first_and_last_rows() {
        for rows in [
            w24_rows(Some(0), 1),
            w24_rows(Some(0), 4),
            w24_rows(Some(3), 4),
        ] {
            let (air, trace) = w24_air_and_trace(&rows);
            assert_air_rejects::<Val, EF, _>(&air, &trace);
        }
    }

    #[test]
    fn accepts_w24_all_sponge_rows() {
        let rows = w24_rows(None, 4);
        let (air, trace) = w24_air_and_trace(&rows);
        assert_air_satisfies::<Val, EF, _>(&air, &trace);
    }

    #[test]
    fn test_air_constraint_degree() {
        let (full, partial) = BabyBearD4Width16::round_constants();
        let air = Poseidon1CircuitAirBabyBearD4Width16::new(full, partial);
        p3_test_utils::assert_air_constraint_degree!(air, "Poseidon1CircuitAir");
    }

    #[test]
    fn test_air_constraint_degree_compact_d1() {
        // The compact layout's rate input sends read the half `mmcs_bit + capacity_fed` selects,
        // a degree-2 payload whose lookup must stay within degree 3.
        let air = crate::BabyBearD1Width16::default_air();
        p3_test_utils::assert_air_constraint_degree!(air, "Poseidon1CircuitAirBabyBearD1Width16");
    }

    /// Build an AIR with the given preprocessed data and optional minimum
    /// height, then return the materialized preprocessed trace matrix.
    fn build_preprocessed_trace(
        preprocessed: Vec<BabyBear>,
        min_height: usize,
    ) -> RowMajorMatrix<BabyBear> {
        let (full, partial) = BabyBearD4Width16::round_constants();
        Poseidon1CircuitAirBabyBearD4Width16::new_with_preprocessed(full, partial, preprocessed)
            .with_min_height(min_height)
            .preprocessed_trace()
            .expect("preprocessed_trace returned None")
    }

    /// The preprocessed width for BabyBear width-16 is 24 columns.
    ///
    /// 4 input limbs × 4 fields each  = 16
    /// 2 output limbs × 2 fields each =  4
    /// 4 scalar fields                =  4
    ///                           total = 24
    const PREP_WIDTH: usize = 24;

    #[test]
    fn preprocessed_trace_pads_to_power_of_two() {
        // Feed 3 rows of data. That's 3 × 24 = 72 field elements.
        //
        // 3 is not a power of two, so the method must round up to 4 rows.
        let three_rows = vec![BabyBear::ONE; 3 * PREP_WIDTH];
        let trace = build_preprocessed_trace(three_rows, 1);

        // The matrix should have 4 rows and 24 columns.
        assert_eq!(trace.height(), 4);
        assert_eq!(trace.width(), PREP_WIDTH);
    }

    #[test]
    fn preprocessed_trace_respects_min_height() {
        // Feed 2 rows of data (already a power of two).
        //
        // But request a minimum height of 8.
        //
        // The result must have 8 rows, not 2.
        let two_rows = vec![BabyBear::ONE; 2 * PREP_WIDTH];
        let trace = build_preprocessed_trace(two_rows, 8);

        assert_eq!(trace.height(), 8);
        assert_eq!(trace.width(), PREP_WIDTH);
    }

    #[test]
    fn preprocessed_trace_preserves_original_data() {
        // Fill one row with all-twos.
        //
        // After padding the result must still have those values in the
        // first row.
        let one_row = vec![BabyBear::TWO; PREP_WIDTH];
        let trace = build_preprocessed_trace(one_row.clone(), 1);

        // The first row should be exactly what we put in.
        let values = trace.values.as_slice();
        assert_eq!(&values[..PREP_WIDTH], &one_row[..]);
    }

    #[test]
    fn preprocessed_trace_sets_chain_boundary_on_first_padding_row() {
        // Feed 3 rows. The method pads to 4 rows (next power of two).
        //
        // The first padding row (row index 3) must have its chain-start
        // flag set to one. That flag is the second-to-last column.
        //
        // This prevents the chaining constraint from connecting the
        // last real row to the first padding row.
        let three_rows = vec![BabyBear::ZERO; 3 * PREP_WIDTH];
        let trace = build_preprocessed_trace(three_rows, 1);

        assert_eq!(trace.height(), 4);

        // Row 3 (first padding row): second-to-last column = 1.
        let values = trace.values.as_slice();
        let padding_row = &values[3 * PREP_WIDTH..4 * PREP_WIDTH];
        let chain_start_flag = padding_row[PREP_WIDTH - 2];
        assert_eq!(chain_start_flag, BabyBear::ONE);

        // All other columns in the padding row should be zero.
        for (i, &val) in padding_row.iter().enumerate() {
            if i != PREP_WIDTH - 2 {
                assert_eq!(val, BabyBear::ZERO, "padding row column {i} should be zero");
            }
        }
    }

    #[test]
    fn preprocessed_trace_no_padding_when_exact_power_of_two() {
        // Feed exactly 4 rows. Already a power of two.
        //
        // No padding should occur, so no chain-boundary flag is set on
        // any extra row.
        let four_rows = vec![BabyBear::ONE; 4 * PREP_WIDTH];
        let trace = build_preprocessed_trace(four_rows, 1);

        // Height should be exactly 4 — no extra rows.
        assert_eq!(trace.height(), 4);

        // All 4 rows should contain the original data (all ones).
        let values = trace.values.as_slice();
        for row_idx in 0..4 {
            let start = row_idx * PREP_WIDTH;
            let row = &values[start..start + PREP_WIDTH];
            assert!(
                row.iter().all(|&v| v == BabyBear::ONE),
                "row {row_idx} should be all ones"
            );
        }
    }

    #[test]
    fn preprocessed_trace_padding_rows_beyond_first_are_all_zero() {
        // Feed 1 row. Request minimum height of 8.
        //
        // Rows 1..8 are padding. Row 1 has the chain-boundary flag.
        // Rows 2..8 should be entirely zero.
        let one_row = vec![BabyBear::ONE; PREP_WIDTH];
        let trace = build_preprocessed_trace(one_row, 8);

        assert_eq!(trace.height(), 8);

        // Rows 2 through 7 should be completely zero.
        let values = trace.values.as_slice();
        for row_idx in 2..8 {
            let start = row_idx * PREP_WIDTH;
            let row = &values[start..start + PREP_WIDTH];
            assert!(
                row.iter().all(|&v| v == BabyBear::ZERO),
                "padding row {row_idx} should be all zeros"
            );
        }
    }

    /// Assert that every symbolic constraint of `air` (base and extension) stays within
    /// `MAX_TEST_CONSTRAINT_DEGREE` (krado patch; the shared degree macro is pinned to BabyBear)
    /// and return the maximum.
    fn assert_constraint_degree_within_max<
        F: p3_field::Field,
        ExtF: p3_field::ExtensionField<F>,
        A,
    >(
        air: &A,
        label: &str,
    ) -> usize
    where
        A: p3_air::BaseAir<F> + p3_air::Air<p3_lookup::InteractionSymbolicBuilder<F, ExtF>>,
        p3_air::symbolic::SymbolicExpressionExt<F, ExtF>: p3_field::Algebra<ExtF>,
    {
        use p3_air::AirLayout;
        use p3_batch_stark::symbolic::get_symbolic_constraints;
        use p3_lookup::Lookups;
        use p3_lookup::logup::LogUpGadget;

        let preprocessed_width = air.preprocessed_trace().map(|m| m.width()).unwrap_or(0);
        let lookups: Lookups<F> = Lookups::from_air::<ExtF, _>(air);
        let lookup_gadget = LogUpGadget::new();
        let layout = AirLayout {
            preprocessed_width,
            main_width: BaseAir::<F>::width(air),
            num_public_values: BaseAir::<F>::num_public_values(air),
            permutation_width: 0,
            num_permutation_challenges: 0,
            num_permutation_values: 0,
            num_periodic_columns: 0,
        };
        let (base_constraints, extension_constraints) =
            get_symbolic_constraints::<F, ExtF, _, _>(air, layout, &lookups, &lookup_gadget);
        let mut max_degree = 0;
        for (i, constraint) in base_constraints.iter().enumerate() {
            let degree = constraint.degree_multiple();
            max_degree = max_degree.max(degree);
            assert!(
                degree <= p3_test_utils::MAX_TEST_CONSTRAINT_DEGREE,
                "{label} base constraint {i} has degree {degree} exceeding maximum"
            );
        }
        for (i, constraint) in extension_constraints.iter().enumerate() {
            let degree = constraint.degree_multiple();
            max_degree = max_degree.max(degree);
            assert!(
                degree <= p3_test_utils::MAX_TEST_CONSTRAINT_DEGREE,
                "{label} extension constraint {i} has degree {degree} exceeding maximum"
            );
        }
        max_degree
    }

    /// krado patches 0007 / 0019: the width-24 compact layout with capacity inputs stays degree
    /// 3 and has 12 capacity sends on top of 12 rate sends, 13 output receives (lane 12 is a
    /// capacity lane: the 13 output lanes of `f`) and the bit send.
    #[test]
    fn w24_d1_capacity_inputs_keep_degree_and_count_sends() {
        use p3_koala_bear::KoalaBear;
        type KbEF = BinomialExtensionField<KoalaBear, 4>;
        let air = crate::KoalaBearD1Width24::default_air();
        let max_degree =
            assert_constraint_degree_within_max::<KoalaBear, KbEF, _>(&air, "KoalaBearD1Width24");
        assert_eq!(max_degree, p3_test_utils::MAX_TEST_CONSTRAINT_DEGREE);
        let lookups: p3_lookup::Lookups<KoalaBear> = p3_lookup::Lookups::from_air::<KbEF, _>(&air);
        let tuples: usize = lookups.iter().map(|l| l.elements.len()).sum();
        assert_eq!(tuples, 12 + 12 + 13 + 1);
        // Patch 0019: header 38, 24 input indices, 13 output indices and CTLs, 4 tail, the flag.
        assert_eq!(
            crate::Poseidon1CircuitAirKoalaBearD1Width24::preprocessed_width(),
            38 + 24 + 13 + 13 + 4 + 1
        );
    }

    fn w24_d1_row(
        values: [p3_koala_bear::KoalaBear; 24],
        fed_lanes: usize,
    ) -> Poseidon1CircuitRow<p3_koala_bear::KoalaBear> {
        Poseidon1CircuitRow {
            new_start: true,
            merkle_path: false,
            mmcs_bit: false,
            input_values: values.to_vec(),
            in_ctl: (0..24).map(|i| i < fed_lanes).collect(),
            input_indices: (0..24u32).map(|i| 100 + i).collect(),
            out_ctl: vec![true; 13],
            output_indices: (0..13u32).map(|i| 200 + i).collect(),
            mmcs_bit_idx: 0,
            absorb_len: 0,
        }
    }

    /// krado patch 0019: the first padding row of a width-24 preprocessed trace marks the chain
    /// boundary in tail column 2 (`new_start`), not in the last (`capacity_fed_sponge`) column.
    #[test]
    fn w24_d1_padding_marks_new_start_not_the_flag() {
        use p3_koala_bear::KoalaBear;
        let (full, partial) = crate::KoalaBearD1Width24::round_constants();
        let zero = [KoalaBear::ZERO; 24];
        let rows = vec![w24_d1_row(zero, 24), w24_d1_row(zero, 12), w24_d1_row(zero, 24)];
        let extract = extract_preprocessed_from_operations::<24, 12, KoalaBear, KoalaBear>;
        let preprocessed = extract(&rows, 1, 1, false).expect("preprocessed layout");
        let air = crate::Poseidon1CircuitAirKoalaBearD1Width24::new_with_preprocessed(
            full, partial, preprocessed,
        );
        let m = air.preprocessed_trace().expect("preprocessed trace");
        let width = crate::Poseidon1CircuitAirKoalaBearD1Width24::preprocessed_width();
        assert_eq!(m.height(), 4);
        let pad = &m.values[3 * width..4 * width];
        let new_start = crate::columns::poseidon1_d1_compact_tail_col(1, 24, 12) + 2;
        for (i, &v) in pad.iter().enumerate() {
            let want = if i == new_start { KoalaBear::ONE } else { KoalaBear::ZERO };
            assert_eq!(v, want, "padding column {i}");
        }
    }

    fn w24_d1_check(rows: Vec<Poseidon1CircuitRow<p3_koala_bear::KoalaBear>>, ok: bool) {
        w24_d1_check_flagged(rows, &[], ok);
    }

    /// krado patch 0008: [`w24_d1_check`] with the `capacity_fed_sponge` flag column also
    /// set by hand on `flag_rows` (layouts the extraction refuses).
    fn w24_d1_check_flagged(
        rows: Vec<Poseidon1CircuitRow<p3_koala_bear::KoalaBear>>,
        flag_rows: &[usize],
        ok: bool,
    ) {
        use p3_koala_bear::KoalaBear;
        type KbEF = BinomialExtensionField<KoalaBear, 4>;
        let (full, partial) = crate::KoalaBearD1Width24::round_constants();
        let extract = extract_preprocessed_from_operations::<24, 12, KoalaBear, KoalaBear>;
        let mut preprocessed = extract(&rows, 1, 1, false).expect("preprocessed layout");
        let width = crate::Poseidon1CircuitAirKoalaBearD1Width24::preprocessed_width();
        assert_eq!(preprocessed.len(), rows.len() * width);
        // Patch 0019: the flag has its own (last) column.
        let flag_col = crate::columns::poseidon1_d1_compact_capacity_fed_col(1, 24, 12);
        assert_eq!(flag_col, width - 1);
        for &row in flag_rows {
            preprocessed[row * width + flag_col] = KoalaBear::ONE;
        }
        let air = crate::Poseidon1CircuitAirKoalaBearD1Width24::new_with_preprocessed(
            full.clone(),
            partial.clone(),
            preprocessed,
        );
        let trace = air.generate_trace_rows(&rows, &full, &partial, 0);
        if ok {
            assert_air_satisfies::<KoalaBear, KbEF, _>(&air, &trace);
        } else {
            assert_air_rejects::<KoalaBear, KbEF, _>(&air, &trace);
        }
    }

    /// krado patches 0007 / 0019: a capacity-fed sponge chain start (the `f` layout: all 24
    /// lanes from the witness bus) satisfies the AIR with arbitrary capacity values, and without
    /// the capacity flag the capacity stays zero-pinned as before.
    #[test]
    fn w24_d1_capacity_fed_sponge_start_pins_only_the_unfed_lanes() {
        use p3_koala_bear::KoalaBear;
        let mut rng = SmallRng::seed_from_u64(24);
        let f_in: [KoalaBear; 24] = core::array::from_fn(|_| rng.random());
        let zero = [KoalaBear::ZERO; 24];
        let pad = || w24_d1_row(zero, 12);
        // Honest `f` row, also at the last position (wrap-around window).
        w24_d1_check(vec![w24_d1_row(f_in, 24), pad(), pad(), pad()], true);
        w24_d1_check(vec![pad(), pad(), pad(), w24_d1_row(f_in, 24)], true);
        // The same values on a rate-only chain start: the capacity is zero-pinned.
        w24_d1_check(vec![w24_d1_row(f_in, 12), pad(), pad(), pad()], false);
        for lane in [12, 22, 23] {
            let mut one = zero;
            one[lane] = KoalaBear::ONE;
            w24_d1_check(vec![w24_d1_row(one, 12), pad(), pad(), pad()], false);
        }
        let mut one = zero;
        one[12] = KoalaBear::ONE;
        w24_d1_check(vec![w24_d1_row(one, 12), pad(), pad(), pad()], false);
        // Rate-only chain starts with zero capacity are unchanged.
        let mut rate: [KoalaBear; 24] = core::array::from_fn(|_| rng.random());
        rate[12..].fill(KoalaBear::ZERO);
        w24_d1_check(vec![w24_d1_row(rate, 12), pad(), pad(), pad()], true);
    }

    /// The permutation of the width-24 table (krado's `π`), evaluated by the AIR's own trace
    /// generation (the kd-epoch tests compare it with the native implementation).
    fn w24_perm(input: [p3_koala_bear::KoalaBear; 24]) -> [p3_koala_bear::KoalaBear; 24] {
        use p3_koala_bear::KoalaBear;
        let (full, partial) = crate::KoalaBearD1Width24::round_constants();
        let trace =
            p3_poseidon1_air::generate_trace_rows::<KoalaBear, 24, 3, 0, 4, 23>(
                vec![input],
                &full,
                &partial,
                0,
            );
        let row = trace.row_slice(0).expect("one row");
        let cols: &Poseidon1Cols<KoalaBear, 24, 3, 0, 4, 23> = (*row).borrow();
        cols.ending_full_rounds[3].post
    }

    /// A rate-only sponge chain start with random rate, its permutation output, and the output
    /// with a fresh random rate (the honest input of a continuation row).
    fn w24_d1_start_and_continuation(
        seed: u64,
    ) -> ([p3_koala_bear::KoalaBear; 24], [p3_koala_bear::KoalaBear; 24]) {
        use p3_koala_bear::KoalaBear;
        let mut rng = SmallRng::seed_from_u64(seed);
        let mut start: [KoalaBear; 24] = core::array::from_fn(|_| rng.random());
        start[12..].fill(KoalaBear::ZERO);
        let mut cont = w24_perm(start);
        for c in cont.iter_mut().take(12) {
            *c = rng.random();
        }
        (start, cont)
    }

    /// krado patch 0008 (review of patch 0007): the `capacity_fed_sponge` flag only relaxes
    /// the zero pin of a sponge chain start. The extraction refuses it on a continuation row
    /// (`w24_d1_extraction_refuses_unrepresentable_capacity_layouts`); set there by hand, it never
    /// relaxes the capacity chaining (a tampered capacity stays rejected) and over-constrains an
    /// honest continuation.
    #[test]
    fn w24_d1_capacity_flag_never_relaxes_continuations() {
        use p3_koala_bear::KoalaBear;
        let (start, cont) = w24_d1_start_and_continuation(77);
        let zero = [KoalaBear::ZERO; 24];
        let rows = |cont: [KoalaBear; 24]| {
            let mut c = w24_d1_row(cont, 12);
            c.new_start = false;
            vec![
                w24_d1_row(start, 12),
                c,
                w24_d1_row(zero, 12),
                w24_d1_row(zero, 12),
            ]
        };
        w24_d1_check(rows(cont), true);
        for lane in [12, 15, 19, 20, 23] {
            let mut bad = cont;
            bad[lane] += KoalaBear::ONE;
            w24_d1_check(rows(bad), false);
            w24_d1_check_flagged(rows(bad), &[1], false);
        }
        w24_d1_check_flagged(rows(cont), &[1], false);
    }

    /// krado patch 0008 (review of patch 0007): setting the flag column by hand on any set of
    /// rows never turns a rejected trace (a tampered capacity on a continuation) into an accepted
    /// one.
    #[test]
    fn w24_d1_hand_set_flag_column_never_accepts_tampered_continuation() {
        use p3_koala_bear::KoalaBear;
        let (start, mut cont) = w24_d1_start_and_continuation(78);
        cont[13] += KoalaBear::ONE;
        let zero = [KoalaBear::ZERO; 24];
        let mut c = w24_d1_row(cont, 12);
        c.new_start = false;
        let rows = vec![
            w24_d1_row(start, 12),
            c,
            w24_d1_row(zero, 12),
            w24_d1_row(zero, 12),
        ];
        for mask in 0u32..16 {
            let flag_rows: Vec<usize> = (0..4).filter(|r| mask >> r & 1 == 1).collect();
            w24_d1_check_flagged(rows.clone(), &flag_rows, false);
        }
    }

    /// krado patch 0008 (review of patch 0007, L3): in every build the extraction refuses
    /// the compact D=1 sponge rows whose capacity feeding the table cannot represent.
    #[test]
    fn w24_d1_extraction_refuses_unrepresentable_capacity_layouts() {
        use p3_koala_bear::KoalaBear;
        let zero = [KoalaBear::ZERO; 24];
        let extract = extract_preprocessed_from_operations::<24, 12, KoalaBear, KoalaBear>;
        extract(&[w24_d1_row(zero, 24)], 1, 1, false).expect("the f layout");
        let refused = |row: Poseidon1CircuitRow<KoalaBear>| {
            let err = extract(&[w24_d1_row(zero, 12), row], 1, 1, false).expect_err("refused");
            assert_eq!(err.row, 1, "{err}");
        };
        // Partial sets of the capacity input lanes (patch 0019: all 12 or none).
        for fed in 13..24 {
            refused(w24_d1_row(zero, fed));
        }
        for lane in 12..24 {
            let mut row = w24_d1_row(zero, 12);
            row.in_ctl[lane] = true;
            refused(row);
        }
        // Capacity inputs on a continuation row or with a length tag.
        let mut row = w24_d1_row(zero, 24);
        row.new_start = false;
        refused(row);
        let mut row = w24_d1_row(zero, 24);
        row.absorb_len = 3;
        refused(row);
        // A capacity-fed Merkle row (an injected digest) is not a sponge row.
        let mut row = w24_d1_row(zero, 0);
        row.merkle_path = true;
        for lane in 12..24 {
            row.in_ctl[lane] = true;
        }
        extract(&[row], 1, 1, false).expect("a capacity-fed Merkle row");
        // The upstream width-16 compact shape has no capacity inputs.
        for lane in 8..16 {
            let row = Poseidon1CircuitRow::<KoalaBear> {
                new_start: true,
                merkle_path: false,
                mmcs_bit: false,
                input_values: vec![KoalaBear::ZERO; 16],
                in_ctl: (0..16).map(|i| i < 8 || i == lane).collect(),
                input_indices: (0..16u32).collect(),
                out_ctl: vec![true; 8],
                output_indices: (0..8u32).collect(),
                mmcs_bit_idx: 0,
                absorb_len: 0,
            };
            let err = extract_preprocessed_from_operations::<16, 8, KoalaBear, KoalaBear>(
                &[row],
                1,
                1,
                false,
            )
            .expect_err("W16 capacity lane fed");
            assert_eq!(err.row, 0);
        }
    }
}
