//! Witness → execution trace. The generator follows the hash wiring of spec 01 §1.2 exactly;
//! test-only tamperings break one relation and keep everything downstream consistent, so a
//! tampered trace violates exactly one constraint.

use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};

use crate::layout::{A, MERKLE_DEPTH, N_OUT, S, TRACE_WIDTH};
use crate::poseidon::{F, RATE, ROWS_PER_PERM, WIDTH, perm_rows_faulty};

/// One input of the circuit witness, as field elements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputW {
    /// `sk`.
    pub sk: [F; 9],
    /// Diversifier.
    pub d: [F; 4],
    /// Value limbs (canonical limbs are `< 2^16`; tests use others).
    pub v: [F; 4],
    /// `rho`.
    pub rho: [F; 9],
    /// `rcm`.
    pub rcm: [F; 9],
    /// Siblings, leaf level first.
    pub path: [[F; 13]; MERKLE_DEPTH],
    /// Position bits, leaf level first.
    pub bits: [F; MERKLE_DEPTH],
    /// Dummy flag.
    pub dummy: F,
}

/// One output of the circuit witness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputW {
    /// Payment destination.
    pub pd: [F; 13],
    /// Value limbs.
    pub v: [F; 4],
    /// `rcm`.
    pub rcm: [F; 9],
}

/// The circuit witness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessF {
    /// Inputs (2 or 8).
    pub inputs: Vec<InputW>,
    /// Outputs.
    pub outputs: [OutputW; N_OUT],
    /// Fee limbs.
    pub fee: [F; 4],
}

/// Values computed by the trace (what the statement must contain).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Computed {
    /// Merkle root reached by each input.
    pub roots: Vec<[F; 13]>,
    /// Merkle leaf used by each input.
    pub leaves: Vec<[F; 13]>,
    /// Nullifiers.
    pub nf: Vec<[F; 9]>,
    /// Output commitments.
    pub cm_out: [[F; 13]; N_OUT],
}

/// Ways to break exactly one relation (negative tests). Each tampering keeps every value
/// derived from the broken one consistent, so the tampered trace violates one constraint (see
/// the `coverage` tests). `e_k` is the unit vector of element `k`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub enum Tamper {
    /// Honest trace.
    None,
    /// `+1` on cell `col` (`< 48`: `S ‖ A`) of the permutation row `row`; the rest of that
    /// permutation and everything derived from its output are recomputed. On a phase-0 row this
    /// changes the permutation input (sponge header, absorbed value or chaining value).
    PermCell {
        /// Trace row.
        row: usize,
        /// Column (`S` or `A`).
        col: usize,
    },
    /// The `sk` register of input `i` is `sk + e_k` on AK.0, and AK absorbs it.
    SkCarry {
        /// Input.
        i: usize,
        /// Element.
        k: usize,
    },
    /// The `nk` register of input `i` is `nk + e_k` from NK.4 (`carry = false`: not the NK
    /// output) or from AK.0 (`carry = true`: it changes after NK.4); every later use takes it.
    NkReg {
        /// Input.
        i: usize,
        /// Element.
        k: usize,
        /// Jump inside the lifetime instead of a wrong initial value.
        carry: bool,
    },
    /// The public nullifier `nf[i]` is the NF2 output `+ e_k` (for `i = 0` the outputs'
    /// `rho_out` absorb the public value).
    NfOut {
        /// Input.
        i: usize,
        /// Element.
        k: usize,
    },
    /// The `ok[10]` register cell of input `i` is `ok[10] + 1` from OK2.4 (`carry = false`) or
    /// from PD1.0 (`carry = true`); PD2 absorbs it.
    OkReg {
        /// Input.
        i: usize,
        /// Jump inside the lifetime instead of a wrong initial value.
        carry: bool,
    },
    /// The `pd` register of input `i` is `pd + e_k` from PD2.4 (`carry = false`) or from NF1.0
    /// (`carry = true`); CM1 absorbs it.
    PdReg {
        /// Input.
        i: usize,
        /// Element.
        k: usize,
        /// Jump inside the lifetime instead of a wrong initial value.
        carry: bool,
    },
    /// The `rho` register of input `i` is `rho + e_k` from NF2.0 on; the commitment absorbs it
    /// (at CM1.4 into CM2).
    RhoCarry {
        /// Input.
        i: usize,
        /// Element.
        k: usize,
    },
    /// The `rho_out` register of output `j` is `H(DS_RHO, nf0 ‖ [j]) + e_k`; the commitment
    /// absorbs it.
    RhoOut {
        /// Output.
        j: usize,
        /// Element.
        k: usize,
    },
    /// The feed-forward register `R[k]` of input `i`, Merkle level `l`, is `left[k] + 1` from
    /// phase `phase` on, and the level's output node uses it.
    FeedForward {
        /// Input.
        i: usize,
        /// Level.
        l: usize,
        /// Element (`< 13`).
        k: usize,
        /// First phase holding the wrong value.
        phase: usize,
    },
    /// The `R_a[12]` cell (`X[8]`, absorbed by OK2) of input `i` is `X[8] + 1` from AK.4
    /// (`carry = false`) or from OK1.0 (`carry = true`).
    XReg {
        /// Input.
        i: usize,
        /// Jump inside the lifetime instead of a wrong initial value.
        carry: bool,
    },
    /// The squeeze digest register of a commitment is `cm + e_k` from CM5.0 on (`out`: output
    /// `idx`, else input `idx`); the leaf placement or the public `cm_out` use it.
    CmReg {
        /// An output commitment.
        out: bool,
        /// Input or output index.
        idx: usize,
        /// Element (`< 13`).
        k: usize,
    },
    /// The MB feed-forward register of Merkle level `l` of input `i` is `h1 + e_k` from MB phase
    /// `phase` on (the node uses it).
    FeedForwardB {
        /// Input.
        i: usize,
        /// Level.
        l: usize,
        /// Element (`< 13`).
        k: usize,
        /// First phase holding the wrong value.
        phase: usize,
    },
    /// The MD2 carry `C2` of Merkle level `l` of input `i` jumps by `e_k` (`k < 2`) one row after
    /// the placement; MB absorbs the jumped value.
    C2Jump {
        /// Input.
        i: usize,
        /// Level.
        l: usize,
        /// Element (`< 2`).
        k: usize,
    },
    /// The MD2 intermediate `h1` of Merkle level `l` of input `i` is the computed one `+ e_k`
    /// (MB absorbs it and feeds it forward consistently; only `MA.4 → MB.0` breaks).
    H1 {
        /// Input.
        i: usize,
        /// Level.
        l: usize,
        /// Element (`< 13`).
        k: usize,
    },
    /// The node entering Merkle level `l` of input `i` is the computed one `+ e_k` (level 0:
    /// the leaf is not the note commitment).
    Node {
        /// Input.
        i: usize,
        /// Level.
        l: usize,
        /// Element (`< 13`).
        k: usize,
    },
    /// The `V` register of output `j` is `v + e_k` from CM2.0 on (range check and balance use
    /// it; the commitment absorbs `v` at CM1.0 and CM1.4).
    VJump {
        /// Output.
        j: usize,
        /// Limb.
        k: usize,
    },
    /// The `V` register of input `i` is `v + e_k` from segment row `from` on, `from` after
    /// CM1.4 (range check and balance use it; the commitment absorbs `v` at CM1.0 and CM1.4).
    VJumpIn {
        /// Input.
        i: usize,
        /// Limb.
        k: usize,
        /// First segment row holding the wrong value (`> 44`, `< ROWS_PER_INPUT`).
        from: usize,
    },
    /// The dummy flag of input `i` is 2.
    DummyIsTwo(usize),
    /// Position bit `(i, level)` is 2 (both children are the current node).
    BitIsTwo(usize, usize),
    /// The `ok` hash of input `i` absorbs `x` (OK1 `x[0..8]`, OK2 `x[8]`) and `nk` (OK2) instead
    /// of the `ak` and `nk` the trace derives from `sk` (the registers keep those): the trace an
    /// `ok` collision between two secret keys would give (`tests::okpd`).
    #[cfg(test)]
    OkAbsorbs {
        /// Input.
        i: usize,
        /// `ak` absorbed by the `ok` hash.
        x: [F; 9],
        /// `nk` absorbed by the `ok` hash.
        nk: [F; 9],
    },
    /// CM1 and CM2 of input `i` absorb `pd` instead of the `pd` register (which keeps the
    /// derived value): the trace a `pd` collision would give (`tests::okpd`).
    #[cfg(test)]
    CmAbsorbsPd {
        /// Input.
        i: usize,
        /// `pd` absorbed by the commitment.
        pd: [F; 13],
    },
}

fn bump<const N: usize>(x: &[F; N], k: usize) -> [F; N] {
    let mut y = *x;
    y[k] += F::ONE;
    y
}

struct Gen {
    vals: Vec<F>,
    /// `Tamper::PermCell` as `(row, col)`.
    fault: Option<(usize, usize)>,
}

impl Gen {
    fn set(&mut self, row: usize, col: usize, x: &[F]) {
        let at = row * TRACE_WIDTH + col;
        self.vals[at..at + x.len()].copy_from_slice(x);
    }

    fn get(&self, row: usize, col: usize) -> F {
        self.vals[row * TRACE_WIDTH + col]
    }

    /// Writes one permutation at `row`; returns its output.
    fn perm(&mut self, row: usize, input: &[F; WIDTH]) -> [F; WIDTH] {
        let fault = self
            .fault
            .filter(|&(r, _)| (row..row + ROWS_PER_PERM).contains(&r))
            .map(|(r, c)| (r - row, c));
        let rows = perm_rows_faulty(input, fault);
        for (p, sa) in rows.iter().enumerate() {
            self.set(row + p, S, &sa[0]);
            self.set(row + p, A, &sa[1]);
        }
        rows[ROWS_PER_PERM - 1][1]
    }

    /// Writes a register over rows `from..=to`.
    fn reg(&mut self, from: usize, to: usize, col: usize, x: &[F]) {
        for r in from..=to {
            self.set(r, col, x);
        }
    }
}

/// First chunk of `H(ds, x)`: `[ds, len, x[..9]]` in the rate, zero capacity.
fn first_chunk(len: u32, ds: u32, x: &[F]) -> [F; WIDTH] {
    let mut s = [F::ZERO; WIDTH];
    s[0] = F::from_u32(ds);
    s[1] = F::from_u32(len);
    s[2..2 + x.len()].copy_from_slice(x);
    s
}

/// A later chunk (overwrite absorption): `chunk` replaces `state[..chunk.len()]`.
fn overwrite(state: &[F; WIDTH], chunk: &[F]) -> [F; WIDTH] {
    debug_assert!(chunk.len() <= RATE);
    let mut s = *state;
    s[..chunk.len()].copy_from_slice(chunk);
    s
}

/// The squeeze permutation of a 13-element `H` output at `row` (D368): the digest is the
/// absorbed rate `state[0..11]` and the first two elements of `π(state)`.
fn squeeze(g: &mut Gen, row: usize, state: &[F; WIDTH]) -> [F; 13] {
    let out = g.perm(row, state);
    let mut d = [F::ZERO; 13];
    d[..RATE].copy_from_slice(&state[..RATE]);
    d[RATE..].copy_from_slice(&out[..2]);
    d
}

fn write_bits(g: &mut Gen, row: usize, col: usize, x: F, nbits: usize) {
    let v = x.as_canonical_u32();
    if v < (1 << nbits) {
        for k in 0..nbits {
            g.set(row, col + k, &[F::from_bool((v >> k) & 1 == 1)]);
        }
    } else {
        // Out of range (test witnesses only): the bit sum still matches, booleanity fails.
        g.set(row, col, &[x]);
    }
}

/// Signed carries in the field: `c_k = (Δ_k + c_{k−1}) / 2^16`.
pub fn field_carries(acc: &[F; 4], fee: &[F; 4]) -> [F; 3] {
    let inv = F::from_u32(1 << 16).inverse();
    let mut c = [F::ZERO; 3];
    let mut prev = F::ZERO;
    for k in 0..3 {
        c[k] = (acc[k] - fee[k] + prev) * inv;
        prev = c[k];
    }
    c
}

mod generate;
pub use generate::generate;
