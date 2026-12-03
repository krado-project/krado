//! Circuit-side permutation geometry: the D=1 width-24 Poseidon1 table of the vendored
//! Plonky3-recursion (`Poseidon1Config::KOALA_BEAR_D1_W24`, rate 12, capacity 12, 12-element
//! digests; vendored patch 0001), which evaluates the protocol permutation `π` (the Poseidon
//! authors' reference instance for KoalaBear, D191) with its dense Cauchy matrix in the full
//! rounds and the equivalent sparse form in the partial rounds.
//!
//! A quintic proof is verified with a D=1 table: each circuit wire is an extension
//! element that carries one base-field value. Binary Merkle compression on such a table needs
//! `rate = capacity = width / 2`, which is why proof-internal digests have 12 elements (D45).

use core::marker::PhantomData;

use p3_circuit::CircuitBuilder;
use p3_circuit::ops::{Poseidon1Config, generate_poseidon1_trace, generate_recompose_trace};
use p3_field::extension::{QuinticTrinomialExtendable, QuinticTrinomialExtensionField};
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};
use p3_symmetric::Permutation;

use crate::config::{Challenge, F, Perm, WIDTH, perm};

/// Circuit parameters of the width-24 D=1 table.
pub type CircuitParams = p3_circuit::ops::poseidon1_perm::KoalaBearD1Width24;
/// The permutation table configuration (Poseidon1, `π`).
pub const PERM_CONFIG: Poseidon1Config = Poseidon1Config::KOALA_BEAR_D1_W24;

/// Lifts a base-field permutation to quintic lanes (constant coefficient only), as the D=1
/// permutation table expects.
#[derive(Clone, Debug)]
pub struct LiftPermToQuintic<Base, P, const W: usize> {
    perm: P,
    _base: PhantomData<Base>,
}

impl<Base, P, const W: usize> LiftPermToQuintic<Base, P, W> {
    /// Wraps `perm`.
    pub const fn new(perm: P) -> Self {
        Self {
            perm,
            _base: PhantomData,
        }
    }
}

impl<Base, P, const W: usize> Permutation<[QuinticTrinomialExtensionField<Base>; W]>
    for LiftPermToQuintic<Base, P, W>
where
    Base: PrimeCharacteristicRing + QuinticTrinomialExtendable,
    P: Permutation<[Base; W]>,
{
    fn permute(
        &self,
        input: [QuinticTrinomialExtensionField<Base>; W],
    ) -> [QuinticTrinomialExtensionField<Base>; W] {
        let bases: [Base; W] = core::array::from_fn(|i| {
            <QuinticTrinomialExtensionField<Base> as BasedVectorSpace<Base>>::as_basis_coefficients_slice(&input[i])[0]
        });
        let out = self.perm.permute(bases);
        out.map(|x| {
            QuinticTrinomialExtensionField::new([x, Base::ZERO, Base::ZERO, Base::ZERO, Base::ZERO])
        })
    }
}

/// Enables every non-primitive operation a node circuit uses: the width-24 Poseidon1 table and
/// extension-element recomposition.
pub fn enable_ops(cb: &mut CircuitBuilder<Challenge>) {
    cb.enable_poseidon1_perm_base_width_24::<CircuitParams, _>(
        generate_poseidon1_trace::<Challenge, CircuitParams>,
        LiftPermToQuintic::<F, Perm, WIDTH>::new(perm()),
    );
    cb.enable_recompose::<F>(generate_recompose_trace::<F, Challenge>);
    cb.set_recompose_coeff_ctl_for_decompose_links(true);
}
