use p3_field::extension::{
    Binomial, BinomiallyExtendable, ExtensionAlgebra, HasTwoAdicBinomialExtension,
    HasTwoAdicQuinticExtension, QuinticTrinomial, QuinticTrinomialExtendable, binomial_square,
    quintic_square,
};
use p3_field::{
    PrimeCharacteristicRing, TwoAdicField, field_to_array, packed_mod_add, packed_mod_sub,
};

use crate::ext16::{ext16_add, ext16_base_mul, ext16_mul, ext16_square, ext16_sub};
use crate::utils::{add, sub};
use crate::{
    BinomialExtensionData, FieldParameters, MontyField31, TrinomialQuinticData, TwoAdicData,
    base_mul_packed, octic_mul_packed, quartic_mul_packed, quintic_mul_packed,
    quintic_mul_packed_trinomial,
};

// If a field implements BinomialExtensionData<WIDTH> then there is a natural
// field extension of degree WIDTH we can define.
// We perform no checks to make sure the data given in BinomialExtensionData<WIDTH> is valid and
// corresponds to an actual field extension. Ensuring that is left to the implementer.

impl<const WIDTH: usize, FP> ExtensionAlgebra<Self, WIDTH, Binomial<Self>> for MontyField31<FP>
where
    FP: BinomialExtensionData<WIDTH> + FieldParameters,
{
    // On NEON the vectorized `ext_base_mul` and `ext_add` beat one delayed reduction per coordinate.
    const DELAYED_MIXED_DOT_PRODUCT: bool = !cfg!(target_arch = "aarch64");

    #[inline(always)]
    fn ext_mul(a: &[Self; WIDTH], b: &[Self; WIDTH], res: &mut [Self; WIDTH]) {
        match WIDTH {
            4 => quartic_mul_packed(a, b, res),
            5 => quintic_mul_packed(a, b, res),
            8 => octic_mul_packed(a, b, res),
            16 => {
                // krado patch 0012 (degree 16, Q128 profile): packed rows, one delayed-reduction
                // dot product per coefficient (`ext16`; patch 0010 ran p3-field's schoolbook).
                res.copy_from_slice(&ext16_mul(
                    as16(a),
                    as16(b),
                    <Self as BinomiallyExtendable<WIDTH>>::W,
                ));
            }
            _ => panic!("Unsupported binomial extension degree: {}", WIDTH),
        }
    }

    #[inline(always)]
    fn ext_add(a: &[Self; WIDTH], b: &[Self; WIDTH]) -> [Self; WIDTH] {
        if WIDTH == 16 {
            // krado patch 0010: `packed_mod_add` has no 16-wide path on AVX2 / AVX-512 / NEON;
            // krado patch 0012: add on the base field's packing.
            return from16(ext16_add(as16(a), as16(b)));
        }
        let mut res = [Self::ZERO; WIDTH];
        unsafe {
            // Safe as Self is repr(transparent) and stores a single u32.
            let a: &[u32; WIDTH] = &*(a.as_ptr() as *const [u32; WIDTH]);
            let b: &[u32; WIDTH] = &*(b.as_ptr() as *const [u32; WIDTH]);
            let res: &mut [u32; WIDTH] = &mut *(res.as_mut_ptr() as *mut [u32; WIDTH]);

            packed_mod_add(a, b, res, FP::PRIME, add::<FP>);
        }
        res
    }

    #[inline(always)]
    fn ext_sub(a: &[Self; WIDTH], b: &[Self; WIDTH]) -> [Self; WIDTH] {
        if WIDTH == 16 {
            // krado patch 0010: `packed_mod_sub` has no 16-wide path on AVX2 / AVX-512 / NEON;
            // krado patch 0012: subtract on the base field's packing.
            return from16(ext16_sub(as16(a), as16(b)));
        }
        let mut res = [Self::ZERO; WIDTH];
        unsafe {
            // Safe as Self is repr(transparent) and stores a single u32.
            let a: &[u32; WIDTH] = &*(a.as_ptr() as *const [u32; WIDTH]);
            let b: &[u32; WIDTH] = &*(b.as_ptr() as *const [u32; WIDTH]);
            let res: &mut [u32; WIDTH] = &mut *(res.as_mut_ptr() as *mut [u32; WIDTH]);

            packed_mod_sub(a, b, res, FP::PRIME, sub::<FP>);
        }
        res
    }

    #[inline(always)]
    fn ext_base_mul(lhs: [Self; WIDTH], rhs: Self) -> [Self; WIDTH] {
        if WIDTH == 16 {
            // krado patch 0012: multiply on the base field's packing.
            return from16(ext16_base_mul(as16(&lhs), rhs));
        }
        let mut res = [Self::ZERO; WIDTH];
        base_mul_packed(lhs, rhs, &mut res);
        res
    }

    #[inline(always)]
    fn ext_square(a: &[Self; WIDTH], res: &mut [Self; WIDTH]) {
        if WIDTH == 16 {
            // krado patch 0012: the packed-row product of `ext16` (patch 0010 zeroed `res` for
            // `binomial_square`'s accumulating fallback).
            res.copy_from_slice(&ext16_square(
                as16(a),
                <Self as BinomiallyExtendable<WIDTH>>::W,
            ));
            return;
        }
        binomial_square::<Self, Self, WIDTH>(a, res, <Self as BinomiallyExtendable<WIDTH>>::W);
    }
}

/// krado patch 0012: views a degree-`WIDTH` coefficient array as degree 16 (`WIDTH == 16`).
#[inline(always)]
fn as16<T, const WIDTH: usize>(a: &[T; WIDTH]) -> &[T; 16] {
    a[..].try_into().unwrap()
}

/// krado patch 0012: a degree-16 coefficient array as degree `WIDTH` (`WIDTH == 16`).
#[inline(always)]
fn from16<T: Copy + Default, const WIDTH: usize>(a: [T; 16]) -> [T; WIDTH] {
    let mut res = [T::default(); WIDTH];
    res.copy_from_slice(&a);
    res
}

impl<const WIDTH: usize, FP> BinomiallyExtendable<WIDTH> for MontyField31<FP>
where
    FP: BinomialExtensionData<WIDTH> + FieldParameters,
{
    fn binomial_algebra_id() -> alloc::vec::Vec<u8> {
        use p3_field::PrimeField32;
        alloc::format!("p3-power-basis-v1:X^{WIDTH}-{}", FP::W.as_canonical_u32()).into_bytes()
    }

    const W: Self = FP::W;

    const DTH_ROOT: Self = FP::DTH_ROOT;

    const EXT_GENERATOR: [Self; WIDTH] = FP::EXT_GENERATOR;
}

impl<const WIDTH: usize, FP> HasTwoAdicBinomialExtension<WIDTH> for MontyField31<FP>
where
    FP: BinomialExtensionData<WIDTH> + TwoAdicData + FieldParameters,
{
    const EXT_TWO_ADICITY: usize = FP::EXT_TWO_ADICITY;

    fn ext_two_adic_generator(bits: usize) -> [Self; WIDTH] {
        const {
            assert!(FP::EXT_TWO_ADICITY >= FP::TWO_ADICITY);
        }
        assert!(bits <= Self::EXT_TWO_ADICITY);
        if bits <= FP::TWO_ADICITY {
            field_to_array(Self::two_adic_generator(bits))
        } else {
            FP::TWO_ADIC_EXTENSION_GENERATORS.as_ref()[bits - FP::TWO_ADICITY - 1]
        }
    }
}

impl<FP> ExtensionAlgebra<Self, 5, QuinticTrinomial> for MontyField31<FP>
where
    FP: TrinomialQuinticData + FieldParameters,
{
    // On NEON the vectorized `ext_base_mul` and `ext_add` beat one delayed reduction per coordinate.
    const DELAYED_MIXED_DOT_PRODUCT: bool = !cfg!(target_arch = "aarch64");

    #[inline(always)]
    fn ext_mul(a: &[Self; 5], b: &[Self; 5], res: &mut [Self; 5]) {
        quintic_mul_packed_trinomial(a, b, res);
    }

    #[inline(always)]
    fn ext_square(a: &[Self; 5], res: &mut [Self; 5]) {
        quintic_square(a, res);
    }

    #[inline(always)]
    fn ext_add(a: &[Self; 5], b: &[Self; 5]) -> [Self; 5] {
        let mut res = [Self::ZERO; 5];
        unsafe {
            let a: &[u32; 5] = &*(a.as_ptr() as *const [u32; 5]);
            let b: &[u32; 5] = &*(b.as_ptr() as *const [u32; 5]);
            let res: &mut [u32; 5] = &mut *(res.as_mut_ptr() as *mut [u32; 5]);
            packed_mod_add(a, b, res, FP::PRIME, add::<FP>);
        }
        res
    }

    #[inline(always)]
    fn ext_sub(a: &[Self; 5], b: &[Self; 5]) -> [Self; 5] {
        let mut res = [Self::ZERO; 5];
        unsafe {
            let a: &[u32; 5] = &*(a.as_ptr() as *const [u32; 5]);
            let b: &[u32; 5] = &*(b.as_ptr() as *const [u32; 5]);
            let res: &mut [u32; 5] = &mut *(res.as_mut_ptr() as *mut [u32; 5]);
            packed_mod_sub(a, b, res, FP::PRIME, sub::<FP>);
        }
        res
    }

    #[inline(always)]
    fn ext_base_mul(lhs: [Self; 5], rhs: Self) -> [Self; 5] {
        let mut res = [Self::ZERO; 5];
        base_mul_packed(lhs, rhs, &mut res);
        res
    }
}

impl<FP> QuinticTrinomialExtendable for MontyField31<FP>
where
    FP: TrinomialQuinticData + FieldParameters,
{
    const FROBENIUS_COEFFS: [[Self; 5]; 4] = FP::FROBENIUS_COEFFS;

    const EXT_GENERATOR: [Self; 5] = FP::EXT_GENERATOR;
}

impl<FP> HasTwoAdicQuinticExtension for MontyField31<FP>
where
    FP: TrinomialQuinticData + TwoAdicData + FieldParameters,
{
    const EXT_TWO_ADICITY: usize = FP::EXT_TWO_ADICITY;

    fn ext_two_adic_generator(bits: usize) -> [Self; 5] {
        assert!(bits <= Self::EXT_TWO_ADICITY);
        if bits <= FP::TWO_ADICITY {
            field_to_array(Self::two_adic_generator(bits))
        } else {
            FP::TWO_ADIC_EXTENSION_GENERATORS.as_ref()[bits - FP::TWO_ADICITY - 1]
        }
    }
}
