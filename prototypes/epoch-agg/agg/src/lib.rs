//! Epoch-aggregation prototype: a 2-to-1 recursion node over two transaction proofs.
//!
//! Children: hiding-FRI (ZK) uni-STARK proofs of the 2→2 transaction AIR over KoalaBear with
//! the quintic challenge field (`plonky3_tx`). Node: a Plonky3-recursion verifier circuit that
//! verifies both children in-circuit, proven as a non-ZK batch-STARK over the same quintic
//! field and the same width-24 Poseidon2 Merkle geometry.

pub mod geometry;
pub mod inner;
pub mod node;
pub mod outer;
pub mod statement;

pub use plonky3_tx::F;
pub use plonky3_tx::config::Challenge;

use core::marker::PhantomData;

use p3_field::extension::{QuinticTrinomialExtendable, QuinticTrinomialExtensionField};
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};
use p3_symmetric::Permutation;

/// Lifts a base-field permutation to quintic lanes (constant coefficient only), as the D=1
/// Poseidon2 circuit table expects: each circuit wire is an extension element that carries a
/// base-field value. Same as `p3_test_utils::LiftPermToQuintic` (not a published crate).
#[derive(Clone)]
pub struct LiftPermToQuintic<Base, P, const W: usize> {
    perm: P,
    _base: PhantomData<Base>,
}

impl<Base, P, const W: usize> LiftPermToQuintic<Base, P, W> {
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
            <QuinticTrinomialExtensionField<Base> as BasedVectorSpace<Base>>::as_basis_coefficients_slice(
                &input[i],
            )[0]
        });
        let out = self.perm.permute(bases);
        core::array::from_fn(|i| {
            QuinticTrinomialExtensionField::new([
                out[i],
                Base::ZERO,
                Base::ZERO,
                Base::ZERO,
                Base::ZERO,
            ])
        })
    }
}
