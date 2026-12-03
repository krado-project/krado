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
    pub sk: [F; 8],
    /// Diversifier.
    pub d: [F; 4],
    /// Value limbs (canonical limbs are `< 2^16`; tests use others).
    pub v: [F; 4],
    /// `rho`.
    pub rho: [F; 8],
    /// `rcm`.
    pub rcm: [F; 8],
    /// Siblings, leaf level first.
    pub path: [[F; 10]; MERKLE_DEPTH],
    /// Position bits, leaf level first.
    pub bits: [F; MERKLE_DEPTH],
    /// Dummy flag.
    pub dummy: F,
    /// Owner type: 0 = key (`ok` absorbs `ak`), 1 = authorized (`ok`
    /// absorbs the slot's auth root `A`; `sk` holds `nsk`).
    pub ty: F,
}

/// The signature-slot witness (scheme in [`crate::hwsig`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotW {
    /// Leaf index.
    pub q: F,
    /// Tree height (`l ≥ h`: pass-through).
    pub h: usize,
    /// Digest randomizer.
    pub rho: [F; crate::hwsig::RHO_LEN],
    /// Chain values `σ_k`.
    pub chains: Vec<[F; 8]>,
    /// Authentication path.
    pub path: [[F; 8]; crate::hwsig::H_MAX],
}

impl SlotW {
    /// The witness of a native signature.
    pub fn from_sig(sig: &crate::hwsig::Signature) -> Self {
        let f = |x: &kd_crypto::poseidon::Fe| F::from_u32(x.value());
        Self {
            q: F::from_u32(sig.q),
            h: sig.h,
            rho: sig.rho.each_ref().map(f),
            chains: sig.chains.iter().map(|c| c.each_ref().map(f)).collect(),
            path: sig.path.each_ref().map(|c| c.each_ref().map(f)),
        }
    }
}

/// One output of the circuit witness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputW {
    /// Payment destination.
    pub pd: [F; 8],
    /// Value limbs.
    pub v: [F; 4],
    /// `rcm`.
    pub rcm: [F; 8],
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
    /// Signature slot.
    pub slot: SlotW,
    /// `txid` as the statement's 11 elements (the slot's signed message).
    pub txid: [F; crate::hwsig::TXID_ELEMS],
}

/// Values computed by the trace (what the statement must contain).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Computed {
    /// Merkle root reached by each input.
    pub roots: Vec<[F; 10]>,
    /// Merkle leaf used by each input.
    pub leaves: Vec<[F; 10]>,
    /// Nullifiers.
    pub nf: Vec<[F; 8]>,
    /// Output commitments.
    pub cm_out: [[F; 10]; N_OUT],
    /// Auth root computed by the slot.
    pub auth_root: [F; 8],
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
        /// Element (`< 10`).
        k: usize,
        /// First phase holding the wrong value.
        phase: usize,
    },
    /// The node entering Merkle level `l` of input `i` is the computed one `+ e_k` (level 0:
    /// the leaf is not the note commitment).
    Node {
        /// Input.
        i: usize,
        /// Level.
        l: usize,
        /// Element (`< 10`).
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
    /// Signature-slot register jumps `(row, col, delta)` (`delta = 0`: unused entry): the slot
    /// register cell `col` holds `+ delta` from row `row` on (a value written on that row is
    /// written with the jump). The slot generator reads every register where the AIR reads it,
    /// so every later value derived from a jumped cell (peeled bits, checksum, chain indices,
    /// absorbed values, path placement, `QACC`, `NPASS`, the root, `h`, the auth root of the
    /// inputs) is recomputed from it. A jump at the first row of the slot's `AR` in the first
    /// input reaches the inputs only.
    SlotJumps([(usize, usize, F); 4]),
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
    /// `Tamper::SlotJumps`.
    jumps: [(usize, usize, F); 4],
}

impl Gen {
    /// The jump of slot register cell `(row, col)` (`Tamper::SlotJumps`).
    fn jump(&self, row: usize, col: usize) -> F {
        self.jumps
            .iter()
            .filter(|j| j.0 == row && j.1 == col)
            .map(|j| j.2)
            .sum()
    }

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

/// First chunk of `H(ds, x)`: `[ds, len, x[..10]]` in the rate, zero capacity.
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
