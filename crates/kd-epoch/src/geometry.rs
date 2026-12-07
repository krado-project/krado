//! Circuit-side permutation geometry: the D=1 width-24 Poseidon1 table of the vendored
//! Plonky3-recursion (`Poseidon1Config::KOALA_BEAR_D1_W24`, rate 12, capacity 12, 12-element
//! digests; vendored patch 0001), which evaluates the protocol permutation `π` (the Poseidon
//! authors' reference instance for KoalaBear, D191) with its dense Cauchy matrix in the full
//! rounds and the equivalent sparse form in the partial rounds.
//!
//! A degree-16 proof is verified with a D=1 table: each circuit wire is an extension element
//! that carries one base-field value. The Q128 sponges (rate 11, 13-element digests) run on this
//! table by feeding lane 11 themselves (vendored patches 0014, 0015; `docs/design/pq128-epoch.md`
//! §2.2); the table's own Merkle mode (rate 12, 12-element digests, D45) is no longer used.

use p3_circuit::CircuitBuilder;
use p3_circuit::ops::{Poseidon1Config, generate_poseidon1_trace, generate_recompose_trace};
use p3_field::BasedVectorSpace;
use p3_symmetric::Permutation;

use crate::config::{Challenge, F, Perm, WIDTH, perm};

/// Circuit parameters of the width-24 D=1 table.
pub type CircuitParams = p3_circuit::ops::poseidon1_perm::KoalaBearD1Width24;
/// The permutation table configuration (Poseidon1, `π`).
pub const PERM_CONFIG: Poseidon1Config = Poseidon1Config::KOALA_BEAR_D1_W24;

/// Lifts a base-field permutation to degree-16 lanes (constant coefficient only), as the D=1
/// permutation table expects. The other coefficients of the inputs are ignored: the table's
/// lookups bind every lane to the base field.
#[derive(Clone, Debug)]
pub struct LiftPermToD16<P> {
    perm: P,
}

impl<P> LiftPermToD16<P> {
    /// Wraps `perm`.
    pub const fn new(perm: P) -> Self {
        Self { perm }
    }
}

impl<P: Permutation<[F; WIDTH]>> Permutation<[Challenge; WIDTH]> for LiftPermToD16<P> {
    fn permute(&self, input: [Challenge; WIDTH]) -> [Challenge; WIDTH] {
        let bases: [F; WIDTH] = input.map(|x| x.as_basis_coefficients_slice()[0]);
        self.perm.permute(bases).map(Challenge::from)
    }
}

/// Enables every non-primitive operation a node circuit uses: the width-24 Poseidon1 table and
/// extension-element recomposition.
pub fn enable_ops(cb: &mut CircuitBuilder<Challenge>) {
    cb.enable_poseidon1_perm_base_width_24::<CircuitParams, _>(
        generate_poseidon1_trace::<Challenge, CircuitParams>,
        LiftPermToD16::<Perm>::new(perm()),
    );
    cb.enable_recompose::<F>(generate_recompose_trace::<F, Challenge>);
    cb.set_recompose_coeff_ctl_for_decompose_links(true);
}
