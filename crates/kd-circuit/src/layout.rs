//! Trace layout of the transaction AIR (spec 04 §4.2, D390): columns, the block schedule, the
//! logical selectors and their factorisation into short periodic columns.
//!
//! # Columns (79)
//!
//! ```text
//! S    0..24    permutation state block
//! A    24..48   permutation auxiliary block
//! R    48..70   registers (input segments: R_a = R[0..13], R_b = R[13..22]; Merkle rows:
//!               FF = R[0..13] feed-forward, C2 = R[13..15] MD2 carry, R[15] position bit)
//! DM   70       dummy flag of the current input segment
//! V    71..75   value limbs of the current segment's note
//! ACC  75..79   running sum Σ v_in − Σ v_out per limb
//! ```
//!
//! # Blocks
//!
//! The trace is a sequence of 16-row **blocks**. Rows `0..15` of every block hold three
//! permutation slots (rows `5p .. 5p + 4`, `p = 0, 1, 2`), each a permutation of the protocol or
//! an *idle* permutation (free input, nothing reads it); row 15 is the **gap** row. A gap row is
//! either a *copy* row (its `S` block becomes the next row's `S`, so a permutation output can
//! feed the first permutation of the next block) or a special row: a range check, the fee check,
//! the balance. Padding blocks (after the tail) hold idle
//! permutations and free gap rows.
//!
//! ```text
//! input i  28 blocks   NK AK OK1 | OK2 OK3 PD1 | PD2 PD3 NF1 | NF2 CM1 CM2 | CM3 CM4 CM5 |
//!                      MA0 MB0 MA1 | MB1 MA2 MB2 | … (levels 0..29, 20 blocks, period 2 blocks) |
//!                      MA30 MB30 MA31 | MB31 idle idle (gap: range check) | idle idle idle
//! output j  3 blocks   RHO1 RHO2 CM1 | CM2 CM3 CM4 | CM5 idle idle (gap: range check)
//! tail      2 blocks   idle × 3 (gap: fee check) | idle × 3 (gap: balance)
//! ```
//!
//! # Selectors
//!
//! `H` has rate 11 (spec 01 §1.2, D368): a 13-element digest (`ok`, `pd`, `cm`) takes one more
//! *squeeze* permutation `SQ` (`OK3`, `PD3`, `CM5`): `R_a[0..11] = A[0..11]` at phase 4 of
//! the last absorbing permutation (which also hands its whole state to `SQ`), `R_a[11..13] =
//! SQ.A[0..2]` at `SQ.4`. A Merkle level is the MD2 node of D371 (`[RISK]`):
//! `MA = f(left ‖ right[0..11])`, `MB = f(h1 ‖ right[11..13] ‖ [DS_NODE] ‖ 0^8)`, `f(x) =
//! first13(π(x) + x)`; `right[11..13]` waits in `C2` from the node's placement to `MB.0`.
//!
//! The constraints are written against **logical selectors** (one value per row, as in v1).
//! The verifier of the epoch circuit evaluates every periodic column by a Horner scheme over its
//! period, so a period-`N` column costs about `N` operations per verified proof. The logical
//! selectors are therefore not handed to the proof system directly: every logical selector is
//! either *global* (periodic with the block period 16 over the whole trace: the permutation
//! phases) or a sum `Σ_x R_x · P_x` over **regions** `x` (disjoint sets of blocks with one
//! period-`N` indicator column `R_x`) of short **patterns** `P_x` (period 16 … 256, shared
//! between selectors). [`Factored::new`] computes this factorisation and checks that it
//! reproduces every logical selector on every row. A factored selector has degree 2 in the
//! periodic columns, so it may only gate constraint bodies of degree ≤ 2 (the permutation
//! rounds, of degree 3, use the global phase selectors).

use std::collections::HashMap;

use p3_field::PrimeCharacteristicRing;

use crate::poseidon::{F, ROWS_PER_PERM, WIDTH};

/// State block.
pub const S: usize = 0;
/// Auxiliary block.
pub const A: usize = S + WIDTH;
/// Registers.
pub const R: usize = A + WIDTH;
/// Register `R_a`.
pub const RA: usize = R;
/// Register `R_b` (9 elements).
pub const RB: usize = R + 13;
/// Merkle rows: the MD2 carry `right[11..13]` (inside `R`).
pub const C2: usize = R + 13;
/// Merkle position bit (inside `R`).
pub const BIT: usize = R + 15;
/// Dummy flag.
pub const DM: usize = R + 22;
/// Value limbs.
pub const V: usize = DM + 1;
/// Running limb sums.
pub const ACC: usize = V + 4;
/// Trace width.
pub const TRACE_WIDTH: usize = ACC + 4;
/// Bit cells of a range-check row (`S ‖ A ‖ R`).
pub const RC_CELLS: usize = 64;

const _: () = assert!(TRACE_WIDTH == 79 && R + 16 == RC_CELLS && DM == R + 22 && RB + 9 == DM);

/// Merkle tree depth.
pub const MERKLE_DEPTH: usize = 32;
/// Outputs per transaction.
pub const N_OUT: usize = 2;

/// Rows per block.
pub const BLOCK: usize = 16;
/// Permutation slots per block.
pub const SLOTS: usize = 3;
/// Row of the gap inside a block.
pub const GAP: usize = BLOCK - 1;
const _: () = assert!(SLOTS * ROWS_PER_PERM == GAP);

/// Blocks of an input segment (79 permutations, the range check, one idle block: an even
/// number of blocks keeps every input's Merkle blocks on the same period-32 phase).
pub const INPUT_BLOCKS: usize = 28;
/// Rows per input segment.
pub const ROWS_PER_INPUT: usize = INPUT_BLOCKS * BLOCK;
/// Blocks of an output segment.
pub const OUTPUT_BLOCKS: usize = 3;
/// Rows per output segment.
pub const ROWS_PER_OUTPUT: usize = OUTPUT_BLOCKS * BLOCK;
/// Blocks of the tail (fee check, balance).
pub const TAIL_BLOCKS: usize = 2;
/// Permutations per input (15 hash permutations, two per MD2 Merkle level).
pub const PERMS_PER_INPUT: usize = 15 + 2 * MERKLE_DEPTH;
/// Permutations per output.
pub const PERMS_PER_OUTPUT: usize = 7;
/// First block of the Merkle levels inside an input (`MERKLE_BLOCKS` blocks of the shared
/// period-32 Merkle region; levels 30 and 31 follow in the junction region).
pub const MERKLE_BLOCK0: usize = 5;
/// Blocks of the period-32 Merkle region per input (levels 0..30).
pub const MERKLE_BLOCKS: usize = 20;
const _: () = assert!(INPUT_BLOCKS.is_multiple_of(2) && MERKLE_BLOCK0 * SLOTS == 15);

/// Row of permutation slot `k` of a segment starting at `base` (three per block).
pub const fn perm_at(base: usize, k: usize) -> usize {
    base + BLOCK * (k / SLOTS) + ROWS_PER_PERM * (k % SLOTS)
}

/// Gap row of block `b` of a segment starting at `base`.
pub const fn gap_at(base: usize, b: usize) -> usize {
    base + BLOCK * b + GAP
}

/// First row of input segment `i`.
pub const fn input_row(i: usize) -> usize {
    i * ROWS_PER_INPUT
}

/// First row of output segment `j`.
pub const fn output_row(n_in: usize, j: usize) -> usize {
    input_row(n_in) + j * ROWS_PER_OUTPUT
}

/// First row of the tail.
pub const fn tail_row(n_in: usize) -> usize {
    output_row(n_in, N_OUT)
}

/// Rows with content for `n_in` inputs.
pub const fn used_rows(n_in: usize) -> usize {
    tail_row(n_in) + TAIL_BLOCKS * BLOCK
}

/// Input permutation indices (slot numbers within the segment).
pub mod inp {
    /// `nk`.
    pub const NK: usize = 0;
    /// `ak`.
    pub const AK: usize = 1;
    /// `ok`, chunks 1, 2 and the squeeze.
    pub const OK1: usize = 2;
    /// `ok`, chunk 2.
    pub const OK2: usize = 3;
    /// `ok`, squeeze.
    pub const OK3: usize = 4;
    /// `pd`, chunk 1.
    pub const PD1: usize = 5;
    /// `pd`, chunk 2.
    pub const PD2: usize = 6;
    /// `pd`, squeeze.
    pub const PD3: usize = 7;
    /// `nf`, chunk 1.
    pub const NF1: usize = 8;
    /// `nf`, chunk 2.
    pub const NF2: usize = 9;
    /// `cm`, chunk 1.
    pub const CM1: usize = 10;
    /// `cm`, chunk 2.
    pub const CM2: usize = 11;
    /// `cm`, chunk 3.
    pub const CM3: usize = 12;
    /// `cm`, chunk 4.
    pub const CM4: usize = 13;
    /// `cm`, squeeze.
    pub const CM5: usize = 14;
    /// Merkle level `l`, first MD2 block (`MA`).
    pub const fn ma(l: usize) -> usize {
        15 + 2 * l
    }
    /// Merkle level `l`, second MD2 block (`MB`).
    pub const fn mb(l: usize) -> usize {
        16 + 2 * l
    }
    /// Block whose gap is the range check.
    pub const RC_BLOCK: usize = 26;
    const _: () = assert!(mb(super::MERKLE_DEPTH - 1) / super::SLOTS == RC_BLOCK);
}

/// Output permutation indices.
pub mod out {
    /// `rho_out`, chunk 1.
    pub const RHO1: usize = 0;
    /// `rho_out`, chunk 2 (`[j]`).
    pub const RHO2: usize = 1;
    /// `cm`, chunk 1.
    pub const CM1: usize = 2;
    /// `cm`, chunk 2.
    pub const CM2: usize = 3;
    /// `cm`, chunk 3.
    pub const CM3: usize = 4;
    /// `cm`, chunk 4.
    pub const CM4: usize = 5;
    /// `cm`, squeeze.
    pub const CM5: usize = 6;
    /// Block whose gap is the range check.
    pub const RC_BLOCK: usize = 2;
}

/// Row of permutation `k` (phase 0) of input `i`.
pub const fn in_perm(i: usize, k: usize) -> usize {
    perm_at(input_row(i), k)
}

/// Range-check row of input `i`.
pub const fn in_rc(i: usize) -> usize {
    gap_at(input_row(i), inp::RC_BLOCK)
}

/// Row of permutation `k` (phase 0) of output `j`.
pub const fn out_perm(n_in: usize, j: usize, k: usize) -> usize {
    perm_at(output_row(n_in, j), k)
}

/// Range-check row of output `j`.
pub const fn out_rc(n_in: usize, j: usize) -> usize {
    gap_at(output_row(n_in, j), out::RC_BLOCK)
}

/// Fee range-check row.
pub const fn fee_row(n_in: usize) -> usize {
    gap_at(tail_row(n_in), 0)
}

/// Balance row.
pub const fn bal_row(n_in: usize) -> usize {
    gap_at(tail_row(n_in), 1)
}

/// Permutation kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Perm {
    /// `nk = H(DS_NK, sk)`.
    Nk,
    /// `ak = H(DS_AK, sk)`.
    Ak,
    /// `ok`, first chunk.
    Ok1,
    /// `ok`, second chunk.
    Ok2,
    /// `ok`, squeeze.
    Ok3,
    /// `pd = H(DS_PD, ok ‖ d)`, first chunk.
    Pd1,
    /// `pd`, second chunk.
    Pd2,
    /// `pd`, squeeze.
    Pd3,
    /// `nf`, first chunk.
    Nf1,
    /// `nf`, second chunk.
    Nf2,
    /// `cm`, chunk 1 (input or output).
    Cm1,
    /// `cm`, chunk 2.
    Cm2,
    /// `cm`, chunk 3.
    Cm3,
    /// `cm`, chunk 4.
    Cm4,
    /// `cm`, squeeze.
    Cm5,
    /// Merkle level `l`, first MD2 block `f(left ‖ right[0..11])`.
    MerkleA(usize),
    /// Merkle level `l`, second MD2 block `f(h1 ‖ right[11..13] ‖ [DS_NODE] ‖ 0^8)`.
    MerkleB(usize),
    /// `rho_out = H(DS_RHO, nf0 ‖ [j])`, chunk 1.
    Rho1,
    /// `rho_out`, chunk 2 (`[j]`).
    Rho2,
    /// An idle permutation (free input, read by nothing).
    Idle,
}

/// Segment a row belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seg {
    /// Input `i`.
    In(usize),
    /// Output `j`.
    Out(usize),
    /// Fee check and balance.
    Tail,
    /// Padding.
    Pad,
}

/// What a row holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Row {
    /// Phase `phase` of a permutation.
    Perm {
        /// Kind.
        perm: Perm,
        /// Phase 0..5.
        phase: usize,
    },
    /// A gap row without content of its own (a copy row inside a segment, free in padding).
    Gap,
    /// Range check of the segment's value limbs.
    RangeCheck,
    /// Range check of the fee limbs.
    FeeCheck,
    /// Balance with signed carries.
    Balance,
}

/// One row of the schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RowKind {
    /// Content.
    pub row: Row,
    /// Segment.
    pub seg: Seg,
}

impl RowKind {
    /// The permutation and phase, if this is a permutation row.
    pub fn perm(&self) -> Option<(Perm, usize)> {
        match self.row {
            Row::Perm { perm, phase } => Some((perm, phase)),
            _ => None,
        }
    }
}

/// Permutations of an input segment (79).
pub fn input_perms() -> Vec<Perm> {
    let mut v = vec![
        Perm::Nk,
        Perm::Ak,
        Perm::Ok1,
        Perm::Ok2,
        Perm::Ok3,
        Perm::Pd1,
        Perm::Pd2,
        Perm::Pd3,
        Perm::Nf1,
        Perm::Nf2,
        Perm::Cm1,
        Perm::Cm2,
        Perm::Cm3,
        Perm::Cm4,
        Perm::Cm5,
    ];
    for l in 0..MERKLE_DEPTH {
        v.push(Perm::MerkleA(l));
        v.push(Perm::MerkleB(l));
    }
    debug_assert_eq!(v.len(), PERMS_PER_INPUT);
    v
}

/// Permutations of an output segment.
pub const OUTPUT_PERMS: [Perm; PERMS_PER_OUTPUT] = [
    Perm::Rho1,
    Perm::Rho2,
    Perm::Cm1,
    Perm::Cm2,
    Perm::Cm3,
    Perm::Cm4,
    Perm::Cm5,
];

/// Row schedule for `n_in` inputs and trace height `height`.
pub fn schedule(n_in: usize, height: usize) -> Vec<RowKind> {
    assert!(height.is_power_of_two() && height >= used_rows(n_in));
    let blocks = height / BLOCK;
    // Every block: three idle permutations and a free gap, in padding.
    let mut rows: Vec<RowKind> = (0..height)
        .map(|r| RowKind {
            row: if r % BLOCK == GAP {
                Row::Gap
            } else {
                Row::Perm {
                    perm: Perm::Idle,
                    phase: (r % BLOCK) % ROWS_PER_PERM,
                }
            },
            seg: Seg::Pad,
        })
        .collect();
    debug_assert_eq!(rows.len(), blocks * BLOCK);
    let seg_blocks = |rows: &mut Vec<RowKind>, base: usize, nblocks: usize, seg: Seg| {
        for k in rows.iter_mut().skip(base).take(nblocks * BLOCK) {
            k.seg = seg;
        }
    };
    let put = |rows: &mut Vec<RowKind>, at: usize, perm: Perm| {
        for phase in 0..ROWS_PER_PERM {
            rows[at + phase].row = Row::Perm { perm, phase };
        }
    };
    // Inputs.
    for i in 0..n_in {
        let base = input_row(i);
        seg_blocks(&mut rows, base, INPUT_BLOCKS, Seg::In(i));
        for (k, p) in input_perms().into_iter().enumerate() {
            put(&mut rows, perm_at(base, k), p);
        }
        rows[in_rc(i)].row = Row::RangeCheck;
    }
    // Outputs.
    for j in 0..N_OUT {
        let base = output_row(n_in, j);
        seg_blocks(&mut rows, base, OUTPUT_BLOCKS, Seg::Out(j));
        for (k, p) in OUTPUT_PERMS.into_iter().enumerate() {
            put(&mut rows, perm_at(base, k), p);
        }
        rows[out_rc(n_in, j)].row = Row::RangeCheck;
    }
    // Tail.
    seg_blocks(&mut rows, tail_row(n_in), TAIL_BLOCKS, Seg::Tail);
    rows[fee_row(n_in)].row = Row::FeeCheck;
    rows[bal_row(n_in)].row = Row::Balance;
    rows
}

/// Logical selectors. Per-input nullifier outputs and per-output commitment outputs follow at
/// [`Sel::COUNT`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Sel {
    /// Phase-0 permutation row (every block, global).
    Ph0,
    /// Phase-1 permutation row.
    Ph1,
    /// Phase-2 permutation row.
    Ph2,
    /// Phase-3 permutation row.
    Ph3,
    /// Phase-4 permutation row.
    Ph4,
    /// Phase 0 of the first permutation of a protocol sponge (domain, length, zero capacity).
    First,
    /// Value: `len(x)` of the sponge on `First` rows.
    LenV,
    /// Value: domain separator on `First` rows.
    DsV,
    /// NK.0, AK.0: `S[2..11] = R_a[0..9]` (`sk`).
    SkIn,
    /// AK.4: `R_a[12] = ak[8]`.
    SetX,
    /// OK1.0: the owner type `S[2]` is 0 (D390).
    Ok1In,
    /// NF1.0: `S[2..11] = R_b` (`nk`).
    Nf1In,
    /// CM1.0 of an input: `S[2..11] = pd[0..9]`.
    Cm1In,
    /// RHO1.0: `S[2..11] = nf_0`.
    RhoIn,
    /// Value: `j` on RHO1.4 of output `j`.
    JV,
    /// RHO1.4: chunk 2 `[j]` of `rho_out`.
    ChainRho,
    /// AK.4: `ak[0..8]` into OK1.
    ChainAk,
    /// OK1.4: chunk 2 `[ak[8]] ‖ nk` of `ok`.
    ChainOk,
    /// Last absorbing permutation of a 13-element `H`, phase 4 (`OK2`, `PD2`, `CM4`): the whole
    /// state into the squeeze permutation, its rate `A[0..11]` into `R_a[0..11]`.
    SqChain,
    /// Squeeze phase 4: `R_a[11..13] = A[0..2]`.
    SqOut,
    /// OK3.4: `ok[0..9]` into PD1.
    ChainPd,
    /// PD1.4: chunk 2 `ok[9..13] ‖ d` of `pd`.
    ChainPd2,
    /// NF1.4: chunk 2 `rho` of `nf`.
    ChainNf2,
    /// CM1.4 of an input: `pd[9..13] ‖ v ‖ rho[0..3]` into CM2.
    ChainCm2In,
    /// CM2.4 of an input: `rho[3..9]` into CM3.
    ChainCm3In,
    /// CM3.4 of an input: chunk 4 (free `rcm[5..9]`).
    ChainCm4In,
    /// CM1.4 of an output: `v ‖ rho_out[0..3]` into CM2 (`pd[9..13]` free).
    ChainCm2Out,
    /// CM2.4 of an output: `rho_out[3..9]` into CM3.
    ChainCm3Out,
    /// CM3.4 of an output: chunk 4.
    ChainCm4Out,
    /// CM5.4 of an input: the leaf `cm` into Merkle level 0, placed by its bit.
    ChainLeaf,
    /// MA.0: `FF = S[0..13]`, the position bit is a bit.
    MaIn,
    /// MA.4: `h1 = π(x)[0..13] + FF` into MB.
    MaOut,
    /// MB.0: `FF = S[0..13]`, `S[13..15] = C2`, `S[15] = DS_NODE`, `S[16..24] = 0`.
    MbIn,
    /// MB.4 of level `l < 31`: the node into level `l + 1`, placed by its bit.
    ChainNode,
    /// MB.4 of level 31: root check.
    Root,
    /// NK.4: `R_b = nk`.
    SetNk,
    /// RHO2.4: `R_b = rho_out`.
    SetRho,
    /// Carry `R_a` (13 cells) to the next row.
    CarryA,
    /// Carry `R_b` (9 cells) to the next row.
    CarryB,
    /// Carry `FF = R[0..13]` (MD2 feed-forward) to the next row.
    CarryFf,
    /// Carry the MD2 carry `C2 = R[13..15]` to the next row.
    CarryC2,
    /// Carry the Merkle position bit `R[15]` from a gap row into the next level.
    CarryBit,
    /// Carry `V` (same segment).
    CarryV,
    /// Carry `DM` (same input segment).
    CarryDm,
    /// Copy gap row: the next row's `S` is this row's `S`.
    GapCopy,
    /// Range-check row of an input segment.
    RcIn,
    /// Range-check row of an output segment.
    RcOut,
    /// Fee range-check row.
    RcFee,
    /// Balance row.
    Bal,
}

impl Sel {
    /// Number of fixed logical selectors.
    pub const COUNT: usize = Sel::Bal as usize + 1;
}

/// Number of logical selectors for `n_in` inputs.
pub const fn num_logical(n_in: usize) -> usize {
    Sel::COUNT + n_in + N_OUT
}

/// Logical selector "nullifier `i` output" (NF2.4 of input `i`).
pub const fn sel_nf_out(i: usize) -> usize {
    Sel::COUNT + i
}

/// Logical selector "commitment `j` output" (CM5.4 of output `j`: `R_a`).
pub const fn sel_cm_out(n_in: usize, j: usize) -> usize {
    Sel::COUNT + n_in + j
}

/// Sponge length and domain separator of the first permutation of each `H` call.
pub fn header(p: Perm) -> Option<(u32, u32)> {
    use kd_crypto::poseidon::{DS_AK, DS_CM, DS_NF, DS_NK, DS_OK, DS_PD, DS_RHO};
    match p {
        Perm::Nk => Some((9, DS_NK)),
        Perm::Ak => Some((9, DS_AK)),
        Perm::Ok1 => Some((19, DS_OK)),
        Perm::Pd1 => Some((17, DS_PD)),
        Perm::Nf1 => Some((18, DS_NF)),
        Perm::Cm1 => Some((35, DS_CM)),
        Perm::Rho1 => Some((10, DS_RHO)),
        _ => None,
    }
}

/// The logical selector columns (period `N`) of a schedule: one value per row.
#[allow(clippy::too_many_lines, clippy::needless_range_loop)]
pub fn logical_columns(n_in: usize, rows: &[RowKind]) -> Vec<Vec<F>> {
    let n = rows.len();
    let mut cols = vec![vec![F::ZERO; n]; num_logical(n_in)];
    let ph4 = ROWS_PER_PERM - 1;
    let one = F::ONE;
    macro_rules! set {
        ($c:expr, $r:expr) => {
            cols[$c as usize][$r] = one
        };
        ($c:expr, $r:expr, $v:expr) => {
            cols[$c as usize][$r] = $v
        };
    }
    // Rows `from..to` (carries: the `cur` rows of a register lifetime).
    macro_rules! range {
        ($c:expr, $from:expr, $to:expr) => {
            for r in $from..$to {
                cols[$c as usize][r] = one;
            }
        };
    }

    for r in 0..n {
        // Permutation phases: every block, every slot.
        if let Some((perm, phase)) = rows[r].perm() {
            set!(Sel::Ph0 as usize + phase, r);
            // Sponge headers.
            if phase == 0
                && let Some((len, ds)) = header(perm)
            {
                set!(Sel::First, r);
                set!(Sel::LenV, r, F::from_u32(len));
                set!(Sel::DsV, r, F::from_u32(ds));
            }
        }
        // Copy gaps: every plain gap row of a segment.
        if rows[r].row == Row::Gap && rows[r].seg != Seg::Pad {
            set!(Sel::GapCopy, r);
        }
    }

    // ---------------------------------------------------------------- inputs
    for i in 0..n_in {
        let p = |k: usize| in_perm(i, k);
        let base = input_row(i);
        set!(Sel::SkIn, p(inp::NK));
        set!(Sel::SkIn, p(inp::AK));
        set!(Sel::SetX, p(inp::AK) + ph4);
        set!(Sel::Ok1In, p(inp::OK1));
        set!(Sel::Nf1In, p(inp::NF1));
        set!(Sel::Cm1In, p(inp::CM1));
        set!(Sel::ChainAk, p(inp::AK) + ph4);
        set!(Sel::ChainOk, p(inp::OK1) + ph4);
        for (last, sq) in [
            (inp::OK2, inp::OK3),
            (inp::PD2, inp::PD3),
            (inp::CM4, inp::CM5),
        ] {
            set!(Sel::SqChain, p(last) + ph4);
            set!(Sel::SqOut, p(sq) + ph4);
            range!(Sel::CarryA, p(last) + ph4, p(sq) + ph4);
        }
        set!(Sel::ChainPd, p(inp::OK3) + ph4);
        set!(Sel::ChainPd2, p(inp::PD1) + ph4);
        set!(Sel::ChainNf2, p(inp::NF1) + ph4);
        set!(Sel::ChainCm2In, p(inp::CM1) + ph4);
        set!(Sel::ChainCm3In, p(inp::CM2) + ph4);
        set!(Sel::ChainCm4In, p(inp::CM3) + ph4);
        set!(Sel::ChainLeaf, p(inp::CM5) + ph4);
        set!(Sel::SetNk, p(inp::NK) + ph4);
        set!(sel_nf_out(i), p(inp::NF2) + ph4);
        // MD2 levels. `place` is the row that places the node entering level `l` (and its
        // `right[11..13]` into `C2` of the next row).
        let mut place = p(inp::CM5) + ph4;
        for l in 0..MERKLE_DEPTH {
            let ma = p(inp::ma(l));
            let mb = p(inp::mb(l));
            set!(Sel::MaIn, ma);
            set!(Sel::MaOut, ma + ph4);
            set!(Sel::MbIn, mb);
            let out = if l + 1 < MERKLE_DEPTH {
                Sel::ChainNode
            } else {
                Sel::Root
            };
            set!(out, mb + ph4);
            range!(Sel::CarryFf, ma, ma + ph4);
            range!(Sel::CarryFf, mb, mb + ph4);
            range!(Sel::CarryC2, place + 1, mb);
            // A gap between the placement and MA.0 carries the bit.
            if place + 1 != ma {
                set!(Sel::CarryBit, place + 1);
            }
            place = mb + ph4;
        }
        set!(Sel::RcIn, in_rc(i));
        // Register lifetimes.
        range!(Sel::CarryA, p(inp::NK), p(inp::AK)); // sk
        range!(Sel::CarryA, p(inp::AK) + ph4, p(inp::OK1) + ph4); // ak[8] in R_a[12]
        range!(Sel::CarryA, p(inp::OK3) + ph4, p(inp::PD1) + ph4); // ok
        range!(Sel::CarryA, p(inp::PD3) + ph4, p(inp::CM1) + ph4); // pd
        range!(Sel::CarryB, p(inp::NK) + ph4, p(inp::NF1)); // nk
        range!(Sel::CarryB, p(inp::NF1) + 1, p(inp::CM2) + ph4); // rho
        range!(Sel::CarryV, base, base + ROWS_PER_INPUT - 1);
        range!(Sel::CarryDm, base, base + ROWS_PER_INPUT - 1);
    }

    // ---------------------------------------------------------------- outputs, tail
    for j in 0..N_OUT {
        let p = |k: usize| out_perm(n_in, j, k);
        let base = output_row(n_in, j);
        set!(Sel::RhoIn, p(out::RHO1));
        set!(Sel::ChainRho, p(out::RHO1) + ph4);
        set!(Sel::JV, p(out::RHO1) + ph4, F::from_usize(j));
        set!(Sel::SetRho, p(out::RHO2) + ph4);
        set!(Sel::ChainCm2Out, p(out::CM1) + ph4);
        set!(Sel::ChainCm3Out, p(out::CM2) + ph4);
        set!(Sel::ChainCm4Out, p(out::CM3) + ph4);
        set!(Sel::SqChain, p(out::CM4) + ph4);
        set!(Sel::SqOut, p(out::CM5) + ph4);
        range!(Sel::CarryA, p(out::CM4) + ph4, p(out::CM5) + ph4);
        set!(sel_cm_out(n_in, j), p(out::CM5) + ph4);
        set!(Sel::RcOut, out_rc(n_in, j));
        range!(Sel::CarryB, p(out::RHO2) + ph4, p(out::CM2) + ph4); // rho_out
        range!(Sel::CarryV, base, base + ROWS_PER_OUTPUT - 1);
    }
    set!(Sel::RcFee, fee_row(n_in));
    set!(Sel::Bal, bal_row(n_in));

    cols
}

// ------------------------------------------------------------------------------ factorisation

/// A region: a set of blocks with one indicator column and a pattern period.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Region {
    /// Name (diagnostics).
    pub name: String,
    /// Absolute block indices.
    pub blocks: Vec<usize>,
    /// Pattern period (a power of two, a multiple of [`BLOCK`]).
    pub period: usize,
}

/// The regions of an `n_in`-input trace (disjoint; padding is in none).
pub fn regions(n_in: usize) -> Vec<Region> {
    let reg = |name: &str, blocks: Vec<usize>, period: usize| Region {
        name: name.into(),
        blocks,
        period,
    };
    // Input 0's hash blocks are the head region; every later input's hash blocks join the end
    // of the previous input (a "junction", period 128); the Merkle levels 0..29 of every input
    // share one period-32 region (3 levels per 2 blocks); the last input's end, the outputs and
    // the tail form the final region.
    let in_b = |i: usize| input_row(i) / BLOCK;
    let mut v = vec![reg(
        "head",
        (in_b(0)..in_b(0) + MERKLE_BLOCK0).collect(),
        MERKLE_BLOCK0.next_power_of_two() * BLOCK,
    )];
    let end_blocks = INPUT_BLOCKS - MERKLE_BLOCK0 - MERKLE_BLOCKS;
    for i in 1..n_in {
        let from = in_b(i - 1) + MERKLE_BLOCK0 + MERKLE_BLOCKS;
        let to = in_b(i) + MERKLE_BLOCK0;
        v.push(reg(
            &format!("junction {i}"),
            (from..to).collect(),
            (end_blocks + MERKLE_BLOCK0).next_power_of_two() * BLOCK,
        ));
    }
    v.push(reg(
        "merkle",
        (0..n_in)
            .flat_map(|i| in_b(i) + MERKLE_BLOCK0..in_b(i) + MERKLE_BLOCK0 + MERKLE_BLOCKS)
            .collect(),
        2 * BLOCK,
    ));
    let last = in_b(n_in - 1) + MERKLE_BLOCK0 + MERKLE_BLOCKS;
    let fin = end_blocks + N_OUT * OUTPUT_BLOCKS + TAIL_BLOCKS;
    v.push(reg(
        "final",
        (last..last + fin).collect(),
        fin.next_power_of_two() * BLOCK,
    ));
    v
}

/// A factor of one term.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Factor {
    /// A periodic column.
    Col(usize),
    /// A constant.
    Const(F),
}

/// One term `region · pattern` of a factored selector (`region = None`: a global column).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Term {
    /// Periodic column of the region indicator, if any.
    pub region: Option<usize>,
    /// The pattern.
    pub pattern: Factor,
}

/// The factorised selectors of one shape.
#[derive(Clone, Debug)]
pub struct Factored {
    /// The periodic columns handed to the proof system.
    pub columns: Vec<Vec<F>>,
    /// The terms of every logical selector.
    pub terms: Vec<Vec<Term>>,
}

impl Factored {
    /// Factorises the logical selectors of `n_in` inputs at trace height `n`.
    ///
    /// # Panics
    /// If a logical selector is not reproduced exactly (a layout bug: a selector that is not
    /// periodic within a region, or non-zero in padding).
    pub fn new(n_in: usize, rows: &[RowKind]) -> Self {
        let n = rows.len();
        let logical = logical_columns(n_in, rows);
        let regions = regions(n_in);
        let mut columns: Vec<Vec<F>> = Vec::new();
        let mut index: HashMap<Vec<u32>, usize> = HashMap::new();
        let mut intern = |columns: &mut Vec<Vec<F>>, col: Vec<F>| -> usize {
            use p3_field::PrimeField32;
            let mut key: Vec<u32> = col.iter().map(PrimeField32::as_canonical_u32).collect();
            key.push(u32::try_from(col.len()).unwrap_or(u32::MAX));
            *index.entry(key).or_insert_with(|| {
                columns.push(col);
                columns.len() - 1
            })
        };
        let mut in_region = vec![None; n];
        let mut region_cols = Vec::with_capacity(regions.len());
        for (x, reg) in regions.iter().enumerate() {
            let mut ind = vec![F::ZERO; n];
            for &b in &reg.blocks {
                for r in b * BLOCK..(b + 1) * BLOCK {
                    assert!(in_region[r].is_none(), "regions overlap");
                    in_region[r] = Some(x);
                    ind[r] = F::ONE;
                }
            }
            region_cols.push(intern(&mut columns, ind));
        }
        let mut terms = Vec::with_capacity(logical.len());
        for col in &logical {
            // Global: periodic with the block period over the whole trace.
            if (0..n).all(|r| col[r] == col[r % BLOCK]) {
                let t = if col[..BLOCK].iter().all(|v| *v == F::ZERO) {
                    vec![]
                } else {
                    vec![Term {
                        region: None,
                        pattern: Factor::Col(intern(&mut columns, col[..BLOCK].to_vec())),
                    }]
                };
                terms.push(t);
                continue;
            }
            assert!(
                (0..n).all(|r| in_region[r].is_some() || col[r] == F::ZERO),
                "a factored selector is non-zero in padding"
            );
            let mut t = Vec::new();
            for (x, reg) in regions.iter().enumerate() {
                let p = reg.period;
                let mut pat: Vec<Option<F>> = vec![None; p];
                for &b in &reg.blocks {
                    for r in b * BLOCK..(b + 1) * BLOCK {
                        let slot = &mut pat[r % p];
                        match slot {
                            None => *slot = Some(col[r]),
                            Some(v) => assert!(
                                *v == col[r],
                                "selector not periodic in region {} (row {r})",
                                reg.name
                            ),
                        }
                    }
                }
                let vals: Vec<F> = pat.iter().flatten().copied().collect();
                if vals.iter().all(|v| *v == F::ZERO) {
                    continue;
                }
                let pattern = if vals.iter().all(|v| *v == vals[0]) {
                    Factor::Const(vals[0])
                } else {
                    let full: Vec<F> = pat.iter().map(|v| v.unwrap_or(F::ZERO)).collect();
                    Factor::Col(intern(&mut columns, full))
                };
                t.push(Term {
                    region: Some(region_cols[x]),
                    pattern,
                });
            }
            terms.push(t);
        }
        let f = Self { columns, terms };
        for (s, col) in logical.iter().enumerate() {
            for (r, v) in col.iter().enumerate() {
                assert!(
                    f.value(s, r) == *v,
                    "factorisation of selector {s}, row {r}"
                );
            }
        }
        f
    }

    /// Value of logical selector `s` at row `r` (from the factored columns).
    pub fn value(&self, s: usize, r: usize) -> F {
        let at = |c: usize| self.columns[c][r % self.columns[c].len()];
        self.terms[s]
            .iter()
            .map(|t| {
                let reg = t.region.map_or(F::ONE, at);
                let pat = match t.pattern {
                    Factor::Col(c) => at(c),
                    Factor::Const(v) => v,
                };
                reg * pat
            })
            .sum()
    }

    /// Recursion cost: the sum of the periods (the in-circuit verifier's Horner work).
    pub fn cost(&self) -> usize {
        self.columns.iter().map(Vec::len).sum()
    }
}

/// Public-value layout (`TxStatement::to_elements`, spec 04 §4.2).
pub mod pv {
    /// `pool_id`.
    pub const POOL_ID: usize = 0;
    /// `root` (13).
    pub const ROOT: usize = 1;
    /// First nullifier (9 each).
    pub const NF: usize = 14;
    /// `nf[i]`.
    pub const fn nf(i: usize) -> usize {
        NF + 9 * i
    }
    /// `cm_out[j]` (13 each).
    pub const fn cm_out(n_in: usize, j: usize) -> usize {
        NF + 9 * n_in + 13 * j
    }
    /// `fee` limbs (4).
    pub const fn fee(n_in: usize) -> usize {
        cm_out(n_in, 2)
    }
    /// `txid` (16).
    pub const fn txid(n_in: usize) -> usize {
        fee(n_in) + 4
    }
    /// Number of public values.
    pub const fn len(n_in: usize) -> usize {
        txid(n_in) + kd_core::statement::TXID_ELEMS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn row_counts() {
        assert_eq!(used_rows(2), 1024);
        assert_eq!(used_rows(8), 3712);
        assert_eq!(pv::len(2), 78);
        assert_eq!(pv::len(8), 132);
        for n_in in [2, 8] {
            assert_eq!(pv::len(n_in), kd_core::statement::tx_statement_len(n_in));
        }
    }

    #[test]
    fn selectors_one_per_phase() {
        for n_in in [2, 8] {
            let rows = schedule(n_in, used_rows(n_in).next_power_of_two());
            let cols = logical_columns(n_in, &rows);
            for (r, k) in rows.iter().enumerate() {
                let ones = (0..5)
                    .filter(|&p| cols[Sel::Ph0 as usize + p][r] == F::ONE)
                    .count();
                assert_eq!(ones, usize::from(k.perm().is_some()));
            }
        }
    }

    #[test]
    fn factorisation_is_cheap() {
        for (n_in, budget) in [(2, 60_000), (8, 150_000)] {
            let rows = schedule(n_in, used_rows(n_in).next_power_of_two());
            let f = Factored::new(n_in, &rows);
            eprintln!(
                "{n_in}->2: {} periodic columns, recursion cost {} (height {})",
                f.columns.len(),
                f.cost(),
                rows.len()
            );
            assert!(f.cost() < budget);
        }
    }
}
