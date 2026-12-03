//! Trace layout of the transaction AIR with the authorization signature slot (D153; spec 04
//! §4.2, `docs/design/hw-wallets-multisig.md` §11–12): columns, the block schedule, the
//! logical selectors and their factorisation into short periodic columns.
//!
//! # Columns (81)
//!
//! ```text
//! S    0..24    permutation state block
//! A    24..48   permutation auxiliary block
//! R    48..64   registers (input segments: R_a = R[0..8], R_b = R[8..16]; Merkle rows:
//!               R[0..10] left child, R[10] position bit)
//! DM   64       dummy flag of the current input segment
//! V    65..69   value limbs of the current segment's note
//! ACC  69..73   running sum Σ v_in − Σ v_out per limb
//! AR   73..81   auth root `A`, constant from the end of the signature slot through the inputs
//! ```
//!
//! Inside the slot `R ‖ V ‖ AR` are slot registers ([`slot`]).
//!
//! # Blocks
//!
//! The trace is a sequence of 16-row **blocks**. Rows `0..15` of every block hold three
//! permutation slots (rows `5p .. 5p + 4`, `p = 0, 1, 2`), each a permutation of the protocol or
//! an *idle* permutation (free input, nothing reads it); row 15 is the **gap** row. A gap row is
//! either a *copy* row (its `S` block becomes the next row's `S`, so a permutation output can
//! feed the first permutation of the next block) or a special row: the digest bits of the slot,
//! a range check, the fee check, the balance. Padding blocks (after the tail) hold idle
//! permutations and free gap rows.
//!
//! ```text
//! slot     84 blocks   HEAD [MSG, idle, idle | QB], 76 × CHAIN [STEP 2t, STEP 2t+1, ABS t | gap],
//!                      7 × PATH [levels 0..19, AUTH | gap]
//! input i  16 blocks   NK AK OK1 | OK2 PD1 PD2 | NF1 NF2 CM1 | CM2 CM3 M0 | M1 .. M30 (10 blocks) |
//!                      M31 idle idle (gap: range check) | idle idle idle
//! output j  2 blocks   RHO CM1 CM2 | CM3 idle idle (gap: range check)
//! tail      2 blocks   idle × 3 (gap: fee check) | idle × 3 (gap: balance)
//! ```
//!
//! # Selectors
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
/// Register `R_b`.
pub const RB: usize = R + 8;
/// Merkle position bit (inside `R`).
pub const BIT: usize = R + 10;
/// Dummy flag.
pub const DM: usize = R + 16;
/// Value limbs.
pub const V: usize = DM + 1;
/// Running limb sums.
pub const ACC: usize = V + 4;
/// Auth-root register.
pub const AR: usize = ACC + 4;
/// Trace width.
pub const TRACE_WIDTH: usize = AR + 8;
/// Bit cells of a range-check row (`S ‖ A ‖ R`).
pub const RC_CELLS: usize = 64;

const _: () = assert!(TRACE_WIDTH == 81 && R + 16 == RC_CELLS);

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

/// Blocks of an input segment (43 permutations, the range check, one idle block: the input
/// patterns have period 256).
pub const INPUT_BLOCKS: usize = 16;
/// Rows per input segment.
pub const ROWS_PER_INPUT: usize = INPUT_BLOCKS * BLOCK;
/// Blocks of an output segment.
pub const OUTPUT_BLOCKS: usize = 2;
/// Rows per output segment.
pub const ROWS_PER_OUTPUT: usize = OUTPUT_BLOCKS * BLOCK;
/// Blocks of the tail (fee check, balance).
pub const TAIL_BLOCKS: usize = 2;
/// Permutations per input.
pub const PERMS_PER_INPUT: usize = 11 + MERKLE_DEPTH;
/// Permutations per output.
pub const PERMS_PER_OUTPUT: usize = 4;

/// Rows of the signature slot at the start of the trace.
pub const SLOT_ROWS: usize = slot::ROWS;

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
    SLOT_ROWS + i * ROWS_PER_INPUT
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
    /// `ok`, chunk 1.
    pub const OK1: usize = 2;
    /// `ok`, chunk 2.
    pub const OK2: usize = 3;
    /// `pd`, chunk 1.
    pub const PD1: usize = 4;
    /// `pd`, chunk 2.
    pub const PD2: usize = 5;
    /// `nf`, chunk 1.
    pub const NF1: usize = 6;
    /// `nf`, chunk 2.
    pub const NF2: usize = 7;
    /// `cm`, chunk 1.
    pub const CM1: usize = 8;
    /// `cm`, chunk 2.
    pub const CM2: usize = 9;
    /// `cm`, chunk 3.
    pub const CM3: usize = 10;
    /// Merkle level `l`.
    pub const fn m(l: usize) -> usize {
        11 + l
    }
    /// Block whose gap is the range check.
    pub const RC_BLOCK: usize = 14;
}

/// Output permutation indices.
pub mod out {
    /// `rho_out`.
    pub const RHO: usize = 0;
    /// `cm`, chunk 1.
    pub const CM1: usize = 1;
    /// `cm`, chunk 2.
    pub const CM2: usize = 2;
    /// `cm`, chunk 3.
    pub const CM3: usize = 3;
    /// Block whose gap is the range check.
    pub const RC_BLOCK: usize = 1;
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

/// The signature slot (scheme in [`crate::hwsig`]).
///
/// ```text
/// HEAD   block 0          MSG: μ = π([DS_SIGMSG, q, ρ, txid, 0^7]), output μ[0..6] into MU;
///                         gap QB: S ‖ A cells 8e..8e+7 = the 7 bits of q_e = μ_e >> 24 and
///                         1/(q_e − 127); MU ← μ − 2^24·q (the remainders r_e)
/// CHAIN  blocks 1..77     block 1 + t: STEP(2t), STEP(2t+1), ABS(t)
///                         STEP(k) = F(k, x): S = [DS_WCHAIN, k, x, 0^14]; end_k = β_k ? x : out
///                         ABS(t):  acc ← π(acc ‖ end_2t ‖ end_2t+1)[0..8] + acc
/// PATH   blocks 77..84    level l = N(l, ·, ·) or pass-through (l ≥ h) at slot l; AUTH at slot 20:
///                         A = π([DS_AUTH, h, root, 0^14])[0..8] into AR
/// ```
///
/// Digest element `e` covers the chain blocks `12e .. 12e + 11` (24 bits, two per block); the
/// 8 checksum chains are the last four chain blocks. Its bits are peeled off a remainder
/// register: the first step of an element loads `REM` from the head of the `MU` shift register
/// (which then shifts), each step writes `REM = β + 2·REM'`.
///
/// Registers (the pool `R ‖ V ‖ AR` is free in slot rows): head and chains `ACCW = R[0..8]`,
/// `PEND = R[8..16]`, `MU = AR[0..6]`, `Q = AR[6]`, `REM = AR[7]`, `CSUM = V[0]`, `BETA = V[1]`
/// (on the step's phase-4 row), `KC = V[2]` (the chain index `k`); path `LEFT = R[0..8]`,
/// `NPASS = V[0]`, `BITP = V[1]`, `PASS = V[2]`, `QACC = V[3]`, `Q`.
pub mod slot {
    use super::{AR, BLOCK, GAP, R, ROWS_PER_PERM, SLOTS, V};
    pub use crate::hwsig::{
        BITS_PER_ELEM, CSUM_BITS, H_MAX, MSG_BITS, MSG_ELEMS, N_CHAINS, N_PAIRS,
    };

    /// Head blocks.
    pub const HEAD_BLOCKS: usize = 1;
    /// Chain blocks (one per chain pair).
    pub const CHAIN_BLOCKS: usize = N_PAIRS;
    /// Chain blocks of the message chains.
    pub const MSG_BLOCKS: usize = MSG_BITS / 2;
    /// Chain blocks per digest element.
    pub const ELEM_BLOCKS: usize = BITS_PER_ELEM / 2;
    /// Path blocks (`H_MAX` levels and AUTH).
    pub const PATH_BLOCKS: usize = (H_MAX + 1).div_ceil(SLOTS);
    /// Slot blocks.
    pub const BLOCKS: usize = HEAD_BLOCKS + CHAIN_BLOCKS + PATH_BLOCKS;
    /// Slot rows.
    pub const ROWS: usize = BLOCKS * BLOCK;

    /// Message permutation.
    pub const MSG_ROW: usize = 0;
    /// Bit row of the digest quotients (the head's gap).
    pub const QB_ROW: usize = GAP;
    /// First chain row.
    pub const CHAIN_ROW: usize = HEAD_BLOCKS * BLOCK;
    /// First path row.
    pub const PATH_ROW: usize = CHAIN_ROW + CHAIN_BLOCKS * BLOCK;

    /// First row of chain step `k`.
    pub const fn step_row(k: usize) -> usize {
        CHAIN_ROW + (k / 2) * BLOCK + (k % 2) * ROWS_PER_PERM
    }
    /// First row of compression `t`.
    pub const fn absorb_row(t: usize) -> usize {
        CHAIN_ROW + t * BLOCK + 2 * ROWS_PER_PERM
    }
    /// First row of path level `l` (`l = H_MAX`: AUTH).
    pub const fn path_row(l: usize) -> usize {
        PATH_ROW + (l / SLOTS) * BLOCK + (l % SLOTS) * ROWS_PER_PERM
    }
    /// AUTH permutation.
    pub const AUTH_ROW: usize = path_row(H_MAX);

    /// Leaf accumulator.
    pub const ACCW: usize = R;
    /// End of the even chain of a pair.
    pub const PEND: usize = R + 8;
    /// Node entering a path level.
    pub const LEFT: usize = R;
    /// Digest elements, later remainders `r_e` (a shift register).
    pub const MU: usize = AR;
    /// Leaf index.
    pub const Q: usize = AR + 6;
    /// Unconsumed bits of the current element.
    pub const REM: usize = AR + 7;
    /// Number of zero message bits so far.
    pub const CSUM: usize = V;
    /// Chain bit `β_k` (on the step's phase-4 row).
    pub const BETA: usize = V + 1;
    /// Chain index `k` of the next step.
    pub const KC: usize = V + 2;
    /// Pass-through levels so far.
    pub const NPASS: usize = V;
    /// Path bit.
    pub const BITP: usize = V + 1;
    /// Pass-through flag.
    pub const PASS: usize = V + 2;
    /// `Σ bit_l·2^l` so far.
    pub const QACC: usize = V + 3;

    const _: () = assert!(ROWS == 1344 && PATH_ROW == 1232 && AUTH_ROW == 1338);
    const _: () = assert!(MSG_BLOCKS.is_multiple_of(ELEM_BLOCKS) && N_CHAINS == 2 * N_PAIRS);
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
    /// `pd = H(DS_PD, ok ‖ d)`, first chunk.
    Pd1,
    /// `pd`, second chunk.
    Pd2,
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
    /// Merkle level (`H2`).
    Merkle(usize),
    /// `rho_out = H(DS_RHO, nf0 ‖ [j])`.
    Rho,
    /// Slot: message digest.
    SigMsg,
    /// Slot: Winternitz chain step `k`.
    Chain(usize),
    /// Slot: compression `t` of two chain ends.
    Absorb(usize),
    /// Slot: XMSS path level `l`.
    XNode(usize),
    /// Slot: auth root.
    Auth,
    /// An idle permutation (free input, read by nothing).
    Idle,
}

/// Segment a row belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seg {
    /// Signature slot.
    Slot,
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
    /// Slot: digest quotient bits.
    SlotBits,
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

/// Permutations of an input segment (43).
pub fn input_perms() -> Vec<Perm> {
    let mut v = vec![
        Perm::Nk,
        Perm::Ak,
        Perm::Ok1,
        Perm::Ok2,
        Perm::Pd1,
        Perm::Pd2,
        Perm::Nf1,
        Perm::Nf2,
        Perm::Cm1,
        Perm::Cm2,
        Perm::Cm3,
    ];
    v.extend((0..MERKLE_DEPTH).map(Perm::Merkle));
    v
}

/// Permutations of an output segment.
pub const OUTPUT_PERMS: [Perm; PERMS_PER_OUTPUT] = [Perm::Rho, Perm::Cm1, Perm::Cm2, Perm::Cm3];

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
    // Slot.
    seg_blocks(&mut rows, 0, slot::BLOCKS, Seg::Slot);
    put(&mut rows, slot::MSG_ROW, Perm::SigMsg);
    rows[slot::QB_ROW].row = Row::SlotBits;
    for k in 0..slot::N_CHAINS {
        put(&mut rows, slot::step_row(k), Perm::Chain(k));
    }
    for t in 0..slot::N_PAIRS {
        put(&mut rows, slot::absorb_row(t), Perm::Absorb(t));
    }
    for l in 0..slot::H_MAX {
        put(&mut rows, slot::path_row(l), Perm::XNode(l));
    }
    put(&mut rows, slot::AUTH_ROW, Perm::Auth);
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
    /// NK.0, AK.0: `S[2..10] = R_a`, `S[10..12] = 0`.
    SkIn,
    /// OK1.0.
    Ok1In,
    /// NF1.0.
    Nf1In,
    /// CM1.0 of an input.
    Cm1In,
    /// CM1.0 of an output.
    Cm1Out,
    /// RHO.0.
    RhoIn,
    /// Value: `j` on RHO.0 of output `j`.
    JV,
    /// Phase 0 of a Merkle permutation.
    MerkleIn,
    /// AK.4: `ak` (type 0) or `A` (type 1) into OK1.
    ChainAk,
    /// OK1.4: chunk 2 of `ok`.
    ChainOk,
    /// OK2.4: `ok` into PD1.
    ChainPd,
    /// PD1.4: chunk 2 of `pd`.
    ChainPd2,
    /// PD2.4: `nk` into NF1 (through the gap).
    ChainNf1,
    /// NF1.4: chunk 2 of `nf`.
    ChainNf2,
    /// CM1.4 of an input: chunk 2 of `cm`.
    ChainCm2In,
    /// CM2.4 of an input: chunk 3 of `cm`.
    ChainCm3In,
    /// CM1.4 of an output.
    ChainCm2Out,
    /// CM2.4 of an output.
    ChainCm3Out,
    /// CM3.4 of an input: leaf into Merkle level 0.
    ChainLeaf,
    /// Merkle level `l < 31`, phase 4: node into level `l + 1`.
    ChainNode,
    /// Merkle level 31, phase 4: root check.
    Root,
    /// NK.4: `R_b = nk`.
    SetNk,
    /// PD2.4: `R_a = pd`.
    SetPd,
    /// RHO.4: `R_b = rho_out`.
    SetRho,
    /// Carry `R_a` to the next row.
    CarryA,
    /// Carry `R_b` to the next row.
    CarryB,
    /// Carry `R[0..10]` (Merkle feed-forward) to the next row.
    CarryFf,
    /// Carry the Merkle position bit `R[10]` from a gap row into the next level.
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
    /// Slot value: domain separator on `MsgIn`, `StepIn`, `PathIn`, `AuthIn`.
    SDsV,
    /// Slot value: level `l` on `PathIn`.
    SLevV,
    /// Slot value: `2^l` on the phase-4 row of level `l < 19` (it multiplies the bit itself:
    /// a factored value cannot also be gated).
    Pow2V,
    /// Slot value: `2^19` on the phase-4 row of level 19.
    Pow2VRoot,
    /// MSG.0.
    MsgIn,
    /// MSG.4.
    MsgOut,
    /// Digest bit row (also initialises `ACCW`, `CSUM`, `KC`).
    QbRow,
    /// Phase 0 of a chain step.
    StepIn,
    /// Phase 4 of any chain step.
    StepOut,
    /// Phase 4 of an even chain step (`PEND`).
    Step1Out,
    /// Phase 4 of an odd chain step (end into the compression).
    Step2Out,
    /// Step-4 rows that continue the current element (`REM` is the input).
    ContRem,
    /// Step-4 rows that load the next digest element (`MU[0]`; `MU` shifts).
    LoadMu,
    /// Step-4 row that loads the checksum.
    LoadCs,
    /// Step-4 rows whose element has bits left (`REM` of the next row is the rest).
    RemNext,
    /// Step-4 rows of message chains: `CSUM += 1 − β`.
    CsUpd,
    /// Phase 0 of a compression.
    AbsIn,
    /// Phase 4 of a compression: `ACCW ← out + ACCW`.
    AbsOut,
    /// Phase 0 of a path level.
    PathIn,
    /// The last chain row (a gap): the leaf `ACCW` into path level 0, placed by its bit.
    PathLeaf,
    /// Path level 0, phase 0: `QACC = NPASS = 0`.
    PathInit,
    /// Phase 4 of path level `l < 19`.
    PathOut,
    /// Phase 4 of path level 19: root and `h` into AUTH; leaf-index check.
    PathRoot,
    /// AUTH.0.
    AuthIn,
    /// AUTH.4: `AR` of the next row.
    AuthOut,
    /// Carry `Q`.
    CarryQ,
    /// Carry `MU`.
    CarryMu,
    /// Carry `REM`.
    CarryRem,
    /// Carry `CSUM`.
    CarryCs,
    /// Carry `KC`.
    CarryKc,
    /// Carry `PEND`.
    CarryPend,
    /// Carry `ACCW`.
    CarryAccW,
    /// Carry `LEFT`, `BITP`, `PASS`, `QACC`, `NPASS` (within a level and across a gap).
    CarryPath,
    /// Carry `AR` (after the slot, through the inputs).
    CarryAr,
}

impl Sel {
    /// Number of fixed logical selectors.
    pub const COUNT: usize = Sel::CarryAr as usize + 1;
}

/// Number of logical selectors for `n_in` inputs.
pub const fn num_logical(n_in: usize) -> usize {
    Sel::COUNT + n_in + N_OUT
}

/// Logical selector "nullifier `i` output" (NF2.4 of input `i`).
pub const fn sel_nf_out(i: usize) -> usize {
    Sel::COUNT + i
}

/// Logical selector "commitment `j` output" (CM3.4 of output `j`).
pub const fn sel_cm_out(n_in: usize, j: usize) -> usize {
    Sel::COUNT + n_in + j
}

/// Sponge length and domain separator of the first permutation of each `H` call.
pub fn header(p: Perm) -> Option<(u32, u32)> {
    use kd_crypto::poseidon::{DS_AK, DS_CM, DS_NF, DS_NK, DS_OK, DS_PD, DS_RHO};
    match p {
        Perm::Nk => Some((8, DS_NK)),
        Perm::Ak => Some((8, DS_AK)),
        Perm::Ok1 => Some((17, DS_OK)),
        Perm::Pd1 => Some((12, DS_PD)),
        Perm::Nf1 => Some((16, DS_NF)),
        Perm::Cm1 => Some((28, DS_CM)),
        Perm::Rho => Some((9, DS_RHO)),
        _ => None,
    }
}

/// The logical selector columns (period `N`) of a schedule: one value per row.
#[allow(clippy::too_many_lines, clippy::needless_range_loop)]
pub fn logical_columns(n_in: usize, rows: &[RowKind]) -> Vec<Vec<F>> {
    use crate::hwsig::{DS_AUTH, DS_SIGMSG, DS_WCHAIN, DS_XNODE};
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
        set!(Sel::Ok1In, p(inp::OK1));
        set!(Sel::Nf1In, p(inp::NF1));
        set!(Sel::Cm1In, p(inp::CM1));
        set!(Sel::ChainAk, p(inp::AK) + ph4);
        set!(Sel::ChainOk, p(inp::OK1) + ph4);
        set!(Sel::ChainPd, p(inp::OK2) + ph4);
        set!(Sel::ChainPd2, p(inp::PD1) + ph4);
        set!(Sel::ChainNf1, p(inp::PD2) + ph4);
        set!(Sel::ChainNf2, p(inp::NF1) + ph4);
        set!(Sel::ChainCm2In, p(inp::CM1) + ph4);
        set!(Sel::ChainCm3In, p(inp::CM2) + ph4);
        set!(Sel::ChainLeaf, p(inp::CM3) + ph4);
        set!(Sel::SetNk, p(inp::NK) + ph4);
        set!(Sel::SetPd, p(inp::PD2) + ph4);
        set!(sel_nf_out(i), p(inp::NF2) + ph4);
        for l in 0..MERKLE_DEPTH {
            let m = p(inp::m(l));
            set!(Sel::MerkleIn, m);
            let out = if l + 1 < MERKLE_DEPTH {
                Sel::ChainNode
            } else {
                Sel::Root
            };
            set!(out, m + ph4);
            range!(Sel::CarryFf, m, m + ph4);
            // A gap between this level and the next carries the next level's bit.
            if l + 1 < MERKLE_DEPTH && m + ROWS_PER_PERM != p(inp::m(l + 1)) {
                set!(Sel::CarryBit, m + ROWS_PER_PERM);
            }
        }
        set!(Sel::RcIn, in_rc(i));
        // Register lifetimes.
        range!(Sel::CarryA, p(inp::NK), p(inp::AK)); // sk
        range!(Sel::CarryA, p(inp::PD2) + ph4, p(inp::CM1)); // pd
        range!(Sel::CarryB, p(inp::NK) + ph4, p(inp::PD2) + ph4); // nk
        range!(Sel::CarryB, p(inp::NF1), p(inp::CM1) + ph4); // rho
        range!(Sel::CarryV, base, base + ROWS_PER_INPUT - 1);
        range!(Sel::CarryDm, base, base + ROWS_PER_INPUT - 1);
        // AR (the auth root) is constant through every input.
        range!(Sel::CarryAr, base, base + ROWS_PER_INPUT);
    }

    // ---------------------------------------------------------------- outputs, tail
    for j in 0..N_OUT {
        let p = |k: usize| out_perm(n_in, j, k);
        let base = output_row(n_in, j);
        set!(Sel::RhoIn, p(out::RHO));
        set!(Sel::JV, p(out::RHO), F::from_usize(j));
        set!(Sel::SetRho, p(out::RHO) + ph4);
        set!(Sel::Cm1Out, p(out::CM1));
        set!(Sel::ChainCm2Out, p(out::CM1) + ph4);
        set!(Sel::ChainCm3Out, p(out::CM2) + ph4);
        set!(sel_cm_out(n_in, j), p(out::CM3) + ph4);
        set!(Sel::RcOut, out_rc(n_in, j));
        range!(Sel::CarryB, p(out::RHO) + ph4, p(out::CM1) + ph4); // rho_out
        range!(Sel::CarryV, base, base + ROWS_PER_OUTPUT - 1);
    }
    set!(Sel::RcFee, fee_row(n_in));
    set!(Sel::Bal, bal_row(n_in));

    // ---------------------------------------------------------------- slot
    {
        use slot::*;
        set!(Sel::MsgIn, MSG_ROW);
        set!(Sel::SDsV, MSG_ROW, F::from_u32(DS_SIGMSG));
        set!(Sel::MsgOut, MSG_ROW + ph4);
        set!(Sel::QbRow, QB_ROW);
        // MU: loaded at MSG.4 (into the next row), reduced at QB, shifted at element loads.
        range!(Sel::CarryMu, MSG_ROW + ROWS_PER_PERM, QB_ROW);
        range!(Sel::CarryQ, MSG_ROW, path_row(H_MAX - 1) + ph4);
        for k in 0..N_CHAINS {
            let r0 = step_row(k);
            let r4 = r0 + ph4;
            set!(Sel::StepIn, r0);
            set!(Sel::SDsV, r0, F::from_u32(DS_WCHAIN));
            set!(Sel::StepOut, r4);
            set!(
                if k % 2 == 0 {
                    Sel::Step1Out
                } else {
                    Sel::Step2Out
                },
                r4
            );
            let (j, last) = if k < MSG_BITS {
                (k % BITS_PER_ELEM, BITS_PER_ELEM - 1)
            } else {
                (k - MSG_BITS, CSUM_BITS - 1)
            };
            let load = match (j, k < MSG_BITS) {
                (0, true) => Sel::LoadMu,
                (0, false) => Sel::LoadCs,
                _ => Sel::ContRem,
            };
            set!(load, r4);
            if j != last {
                set!(Sel::RemNext, r4);
            }
            if k < MSG_BITS {
                set!(Sel::CsUpd, r4);
            }
        }
        for t in 0..N_PAIRS {
            set!(Sel::AbsIn, absorb_row(t));
            set!(Sel::AbsOut, absorb_row(t) + ph4);
        }
        // Chain-region carries: every chain row except where the register is written. The
        // last chain row (a gap) hands only the leaf to the path (`PathLeaf`): the path reuses
        // the register cells.
        let msg_end = CHAIN_ROW + MSG_BLOCKS * BLOCK;
        let last = PATH_ROW - 1;
        for r in CHAIN_ROW..last {
            let in_block = (r - CHAIN_ROW) % BLOCK;
            let step4 = in_block == ph4 || in_block == ROWS_PER_PERM + ph4;
            let msg = r < msg_end;
            if !step4 {
                set!(Sel::CarryRem, r);
                set!(Sel::CarryKc, r);
            }
            // CSUM: through the message chains, then until the checksum load.
            if !step4 && (msg || r < step_row(MSG_BITS) + ph4) {
                set!(Sel::CarryCs, r);
            }
            // MU: through the message chains (it shifts at element loads).
            if msg && cols[Sel::LoadMu as usize][r] == F::ZERO {
                set!(Sel::CarryMu, r);
            }
            // PEND: from the even step's output to the compression's input.
            if (ph4..2 * ROWS_PER_PERM).contains(&in_block) {
                set!(Sel::CarryPend, r);
            }
            // ACCW: from the gap (written by the previous compression) to this compression.
            if in_block != 2 * ROWS_PER_PERM + ph4 {
                set!(Sel::CarryAccW, r);
            }
        }
        set!(Sel::PathLeaf, last);
        for l in 0..H_MAX {
            let r0 = path_row(l);
            set!(Sel::PathIn, r0);
            set!(Sel::SDsV, r0, F::from_u32(DS_XNODE));
            set!(Sel::SLevV, r0, F::from_usize(l));
            let (out, pow) = if l + 1 < H_MAX {
                (Sel::PathOut, Sel::Pow2V)
            } else {
                (Sel::PathRoot, Sel::Pow2VRoot)
            };
            set!(out, r0 + ph4);
            set!(pow, r0 + ph4, F::from_u32(1 << l));
            range!(Sel::CarryPath, r0, r0 + ph4);
            if l + 1 < H_MAX && r0 + ROWS_PER_PERM != path_row(l + 1) {
                set!(Sel::CarryPath, r0 + ROWS_PER_PERM);
            }
        }
        set!(Sel::PathInit, PATH_ROW);
        set!(Sel::AuthIn, AUTH_ROW);
        set!(Sel::SDsV, AUTH_ROW, F::from_u32(DS_AUTH));
        set!(Sel::AuthOut, AUTH_ROW + ph4);
        // AR from the row after AUTH.4 (the last slot gap) into the first input.
        set!(Sel::CarryAr, AUTH_ROW + ROWS_PER_PERM);
    }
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
    use slot::*;
    let reg = |name: &str, blocks: Vec<usize>, period: usize| Region {
        name: name.into(),
        blocks,
        period,
    };
    let chain0 = HEAD_BLOCKS;
    let msg: Vec<usize> = (0..MSG_BLOCKS).collect();
    let elem = |f: &dyn Fn(usize) -> bool| -> Vec<usize> {
        msg.iter()
            .copied()
            .filter(|&b| f(b % ELEM_BLOCKS))
            .map(|b| chain0 + b)
            .collect()
    };
    let mut v = vec![
        reg("head", (0..HEAD_BLOCKS).collect(), BLOCK),
        reg("element start", elem(&|x| x == 0), BLOCK),
        reg(
            "element middle",
            elem(&|x| x != 0 && x + 1 != ELEM_BLOCKS),
            BLOCK,
        ),
        reg("element end", elem(&|x| x + 1 == ELEM_BLOCKS), BLOCK),
        reg(
            "checksum",
            (chain0 + MSG_BLOCKS..chain0 + CHAIN_BLOCKS).collect(),
            4 * BLOCK,
        ),
        reg(
            "path",
            (chain0 + CHAIN_BLOCKS..BLOCKS).collect(),
            PATH_BLOCKS.next_power_of_two() * BLOCK,
        ),
    ];
    for i in 0..n_in {
        let b0 = input_row(i) / BLOCK;
        v.push(reg(
            &format!("input {i}"),
            (b0..b0 + INPUT_BLOCKS).collect(),
            ROWS_PER_INPUT,
        ));
    }
    let o0 = output_row(n_in, 0) / BLOCK;
    v.push(reg(
        "output 0",
        (o0..o0 + OUTPUT_BLOCKS).collect(),
        OUTPUT_BLOCKS * BLOCK,
    ));
    v.push(reg(
        "output 1 and tail",
        (o0 + OUTPUT_BLOCKS..o0 + 2 * OUTPUT_BLOCKS + TAIL_BLOCKS).collect(),
        (OUTPUT_BLOCKS + TAIL_BLOCKS).next_power_of_two() * BLOCK,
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
    /// `root` (10).
    pub const ROOT: usize = 1;
    /// First nullifier (8 each).
    pub const NF: usize = 11;
    /// `nf[i]`.
    pub const fn nf(i: usize) -> usize {
        NF + 8 * i
    }
    /// `cm_out[j]` (10 each).
    pub const fn cm_out(n_in: usize, j: usize) -> usize {
        NF + 8 * n_in + 10 * j
    }
    /// `fee` limbs (4).
    pub const fn fee(n_in: usize) -> usize {
        cm_out(n_in, 2)
    }
    /// `txid` (11).
    pub const fn txid(n_in: usize) -> usize {
        fee(n_in) + 4
    }
    /// Number of public values.
    pub const fn len(n_in: usize) -> usize {
        txid(n_in) + 11
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn row_counts() {
        assert_eq!(used_rows(2), 1952);
        assert_eq!(used_rows(8), 3488);
        assert_eq!(pv::len(2), 62);
        assert_eq!(pv::len(8), 110);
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
        for (n_in, budget) in [(2, 40_000), (8, 90_000)] {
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
