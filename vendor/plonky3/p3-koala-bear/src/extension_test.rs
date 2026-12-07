#[cfg(test)]
mod test_quartic_extension {
    use alloc::format;

    use num_bigint::BigUint;
    use p3_field::extension::BinomialExtensionField;
    use p3_field::{BasedVectorSpace, ExtensionField, PrimeCharacteristicRing};
    use p3_field_testing::{
        test_extension_field, test_field, test_frobenius, test_packed_extension_field,
        test_two_adic_extension_field,
    };

    use crate::KoalaBear;

    type F = KoalaBear;
    type EF = BinomialExtensionField<F, 4>;

    // MontyField31's have no redundant representations.
    const ZEROS: [EF; 1] = [EF::ZERO];
    const ONES: [EF; 1] = [EF::ONE];

    // Get the prime factorization of the order of the multiplicative group.
    // i.e. the prime factorization of P^4 - 1.
    fn multiplicative_group_prime_factorization() -> [(BigUint, u32); 7] {
        [
            (BigUint::from(2u8), 26),
            (BigUint::from(3u8), 1),
            (BigUint::from(5u8), 1),
            (BigUint::from(127u8), 1),
            (BigUint::from(283u16), 1),
            (BigUint::from(1254833u32), 1),
            (BigUint::from(453990990362758349u64), 1),
        ]
    }

    test_field!(
        super::EF,
        &super::ZEROS,
        &super::ONES,
        &super::multiplicative_group_prime_factorization()
    );
    test_extension_field!(super::F, super::EF);
    test_two_adic_extension_field!(super::F, super::EF);
    test_frobenius!(super::F, super::EF);

    #[test]
    fn display() {
        assert_eq!(format!("{}", EF::ZERO), "0");
        assert_eq!(format!("{}", EF::ONE), "1");
        assert_eq!(format!("{}", EF::TWO), "2");

        assert_eq!(
            format!(
                "{}",
                EF::from_basis_coefficients_slice(&[F::TWO, F::ONE, F::ZERO, F::TWO]).unwrap()
            ),
            "2 + X + 2 X^3"
        );
    }

    type Pef = <EF as ExtensionField<F>>::ExtensionPacking;
    const PACKED_ZEROS: [Pef; 1] = [Pef::ZERO];
    const PACKED_ONES: [Pef; 1] = [Pef::ONE];
    test_packed_extension_field!(
        super::F,
        super::EF,
        super::Pef,
        &super::PACKED_ZEROS,
        &super::PACKED_ONES
    );
    p3_field_testing::test_packed_binomial_extension_division!(F, 4);
}

#[cfg(test)]
mod test_octic_extension {
    use alloc::format;

    use num_bigint::BigUint;
    use p3_field::extension::BinomialExtensionField;
    use p3_field::{BasedVectorSpace, ExtensionField, PrimeCharacteristicRing};
    use p3_field_testing::{
        test_extension_field, test_field, test_frobenius, test_packed_extension_field,
        test_two_adic_extension_field,
    };

    use crate::KoalaBear;

    type F = KoalaBear;
    type EF = BinomialExtensionField<F, 8>;

    // MontyField31's have no redundant representations.
    const ZEROS: [EF; 1] = [EF::ZERO];
    const ONES: [EF; 1] = [EF::ONE];

    // Get the prime factorization of the order of the multiplicative group.
    // i.e. the prime factorization of p^8 - 1.
    fn multiplicative_group_prime_factorization() -> [(BigUint, u32); 10] {
        [
            (BigUint::from(2u8), 27),
            (BigUint::from(3u8), 1),
            (BigUint::from(5u8), 1),
            (BigUint::from(17u8), 2),
            (BigUint::from(127u8), 1),
            (BigUint::from(137u8), 1),
            (BigUint::from(283u16), 1),
            (BigUint::from(1254833u32), 1),
            (BigUint::from(453990990362758349u64), 1),
            (BigUint::from(260283155268050089696848485460377u128), 1),
        ]
    }

    test_field!(
        super::EF,
        &super::ZEROS,
        &super::ONES,
        &super::multiplicative_group_prime_factorization()
    );
    test_extension_field!(super::F, super::EF);
    test_two_adic_extension_field!(super::F, super::EF);
    test_frobenius!(super::F, super::EF);

    #[test]
    fn display() {
        assert_eq!(format!("{}", EF::ZERO), "0");
        assert_eq!(format!("{}", EF::ONE), "1");
        assert_eq!(format!("{}", EF::TWO), "2");

        assert_eq!(
            format!(
                "{}",
                EF::from_basis_coefficients_slice(&[
                    F::TWO,
                    F::ONE,
                    F::ZERO,
                    F::TWO,
                    F::ZERO,
                    F::TWO,
                    F::TWO,
                    F::ZERO
                ])
                .unwrap()
            ),
            "2 + X + 2 X^3 + 2 X^5 + 2 X^6"
        );
    }

    type Pef = <EF as ExtensionField<F>>::ExtensionPacking;
    const PACKED_ZEROS: [Pef; 1] = [Pef::ZERO];
    const PACKED_ONES: [Pef; 1] = [Pef::ONE];
    test_packed_extension_field!(
        super::F,
        super::EF,
        super::Pef,
        &super::PACKED_ZEROS,
        &super::PACKED_ONES
    );
    p3_field_testing::test_packed_binomial_extension_division!(F, 8);
}

#[cfg(test)]
mod test_sedecic_extension {
    // krado patch 0010: the degree-16 binomial extension `X^16 - 3`.
    use alloc::format;

    use num_bigint::BigUint;
    use p3_field::extension::BinomialExtensionField;
    use p3_field::{BasedVectorSpace, ExtensionField, PrimeCharacteristicRing};
    use p3_field_testing::{
        test_extension_field, test_field, test_frobenius, test_packed_extension_field,
        test_two_adic_extension_field,
    };

    use crate::KoalaBear;

    type F = KoalaBear;
    type EF = BinomialExtensionField<F, 16>;

    // MontyField31's have no redundant representations.
    const ZEROS: [EF; 1] = [EF::ZERO];
    const ONES: [EF; 1] = [EF::ONE];

    // Get the prime factorization of the order of the multiplicative group.
    // i.e. the prime factorization of p^16 - 1 (refimpl/field_ext16/check_ext16.py).
    fn multiplicative_group_prime_factorization() -> [(BigUint, u32); 15] {
        [
            (BigUint::from(2u8), 28),
            (BigUint::from(3u8), 1),
            (BigUint::from(5u8), 1),
            (BigUint::from(17u8), 2),
            (BigUint::from(127u8), 1),
            (BigUint::from(137u8), 1),
            (BigUint::from(283u16), 1),
            (BigUint::from(5281u16), 1),
            (BigUint::from(761681u32), 1),
            (BigUint::from(1254833u32), 1),
            (BigUint::from(89885885136577u64), 1),
            (BigUint::from(460186587576481u64), 1),
            (BigUint::from(453990990362758349u64), 1),
            (BigUint::from(260283155268050089696848485460377u128), 1),
            (BigUint::from(1276568709702237658813941757620152753u128), 1),
        ]
    }

    test_field!(
        super::EF,
        &super::ZEROS,
        &super::ONES,
        &super::multiplicative_group_prime_factorization()
    );
    test_extension_field!(super::F, super::EF);
    test_two_adic_extension_field!(super::F, super::EF);
    test_frobenius!(super::F, super::EF);

    #[test]
    fn display() {
        assert_eq!(format!("{}", EF::ZERO), "0");
        assert_eq!(format!("{}", EF::ONE), "1");
        assert_eq!(format!("{}", EF::TWO), "2");

        assert_eq!(
            format!(
                "{}",
                EF::from_basis_coefficients_slice(&[
                    F::TWO,
                    F::ONE,
                    F::ZERO,
                    F::TWO,
                    F::ZERO,
                    F::TWO,
                    F::TWO,
                    F::ZERO,
                    F::ZERO,
                    F::ZERO,
                    F::ONE,
                    F::ZERO,
                    F::ZERO,
                    F::ZERO,
                    F::ZERO,
                    F::TWO
                ])
                .unwrap()
            ),
            "2 + X + 2 X^3 + 2 X^5 + 2 X^6 + X^10 + 2 X^15"
        );
    }

    #[test]
    fn two_adic_generators_square_down_to_the_base_field() {
        // X^127 = 3^7 X^15 generates the 2^28-th roots of unity; its 16th power is 3^127, the
        // base field's 2^24-th root.
        let x = EF::from_basis_coefficients_fn(|i| if i == 1 { F::ONE } else { F::ZERO });
        let mut g = x.exp_u64(127);
        for bits in (24..=28).rev() {
            assert_eq!(
                g,
                <EF as p3_field::TwoAdicField>::two_adic_generator(bits),
                "bits {bits}"
            );
            g = g.square();
        }
    }

    type Pef = <EF as ExtensionField<F>>::ExtensionPacking;
    const PACKED_ZEROS: [Pef; 1] = [Pef::ZERO];
    const PACKED_ONES: [Pef; 1] = [Pef::ONE];
    test_packed_extension_field!(
        super::F,
        super::EF,
        super::Pef,
        &super::PACKED_ZEROS,
        &super::PACKED_ONES
    );
    p3_field_testing::test_packed_binomial_extension_division!(F, 16);
}

#[cfg(test)]
mod test_quintic_extension {
    use alloc::format;

    use num_bigint::BigUint;
    use p3_field::extension::QuinticTrinomialExtensionField;
    use p3_field::{BasedVectorSpace, ExtensionField, PrimeCharacteristicRing};
    use p3_field_testing::{
        test_extension_field, test_field, test_frobenius, test_packed_extension_field,
        test_two_adic_extension_field,
    };

    use crate::KoalaBear;

    type F = KoalaBear;
    type EF = QuinticTrinomialExtensionField<F>;

    const ZEROS: [EF; 1] = [EF::ZERO];
    const ONES: [EF; 1] = [EF::ONE];

    // Prime factorization of p^5 - 1 where p = 2^31 - 2^24 + 1.
    fn multiplicative_group_prime_factorization() -> [(BigUint, u32); 7] {
        [
            (BigUint::from(2u8), 24),
            (BigUint::from(11u8), 2),
            (BigUint::from(71u8), 1),
            (BigUint::from(127u8), 1),
            (BigUint::from(181u8), 1),
            (BigUint::from(344859791u32), 1),
            (BigUint::from(38435241482589294665521u128), 1),
        ]
    }

    test_field!(
        super::EF,
        &super::ZEROS,
        &super::ONES,
        &super::multiplicative_group_prime_factorization()
    );
    test_extension_field!(super::F, super::EF);
    test_two_adic_extension_field!(super::F, super::EF);
    test_frobenius!(super::F, super::EF);

    #[test]
    fn display() {
        assert_eq!(format!("{}", EF::ZERO), "0");
        assert_eq!(format!("{}", EF::ONE), "1");
        assert_eq!(format!("{}", EF::TWO), "2");

        assert_eq!(
            format!(
                "{}",
                EF::from_basis_coefficients_slice(&[F::TWO, F::ONE, F::ZERO, F::TWO, F::ONE])
                    .unwrap()
            ),
            "2 + X + 2 X^3 + X^4"
        );
    }

    type Pef = <EF as ExtensionField<F>>::ExtensionPacking;
    const PACKED_ZEROS: [Pef; 1] = [Pef::ZERO];
    const PACKED_ONES: [Pef; 1] = [Pef::ONE];
    test_packed_extension_field!(
        super::F,
        super::EF,
        super::Pef,
        &super::PACKED_ZEROS,
        &super::PACKED_ONES
    );
}

#[cfg(test)]
mod test_sedecic_fast_kernels {
    //! krado patch 0012: the packed degree-16 kernels of p3-monty-31 (`ext16`) against p3-field's
    //! generic schoolbook (`binomial_mul` at degree 16), on edge and random inputs. Every
    //! `MontyField31` value is canonical, so equal field elements are equal bits.
    use alloc::vec::Vec;

    use p3_field::extension::{BinomialExtensionField, binomial_mul};
    use p3_field::{
        BasedVectorSpace, Field, PackedFieldExtension, PackedValue, PrimeCharacteristicRing,
        PrimeField32,
    };
    use rand::{RngExt, SeedableRng};
    use rand_xoshiro::Xoroshiro128Plus;

    use crate::KoalaBear;

    type F = KoalaBear;
    type EF = BinomialExtensionField<F, 16>;
    type PF = <F as Field>::Packing;
    type PEF = <EF as p3_field::ExtensionField<F>>::ExtensionPacking;

    fn coeffs(x: &EF) -> [F; 16] {
        x.as_basis_coefficients_slice().try_into().unwrap()
    }

    fn ef(c: [F; 16]) -> EF {
        EF::from_basis_coefficients_slice(&c).unwrap()
    }

    fn reference_mul(a: &EF, b: &EF) -> EF {
        let mut r = [F::ZERO; 16];
        binomial_mul::<F, F, F, 16>(&coeffs(a), &coeffs(b), &mut r, F::from_u32(3));
        ef(r)
    }

    /// Edge elements (zero, one, `X^15`, all coefficients `P - 1`, alternating extremes) and
    /// seeded random ones, some with many zero or `P - 1` coefficients.
    fn inputs() -> Vec<EF> {
        let max = F::from_u32(F::ORDER_U32 - 1);
        let mut v = alloc::vec![
            EF::ZERO,
            EF::ONE,
            ef(core::array::from_fn(|i| if i == 15 { F::ONE } else { F::ZERO })),
            ef([max; 16]),
            ef(core::array::from_fn(|i| if i % 2 == 0 { max } else { F::ZERO })),
            ef(core::array::from_fn(|i| if i % 3 == 0 { max } else { F::ONE })),
            ef(core::array::from_fn(|i| F::from_u32(F::ORDER_U32 - 1 - i as u32))),
        ];
        let mut rng = Xoroshiro128Plus::seed_from_u64(16);
        for k in 0..400 {
            let mut c: [F; 16] = core::array::from_fn(|_| rng.random());
            if k % 4 == 1 {
                for x in c.iter_mut().filter(|_| rng.random::<bool>()) {
                    *x = max;
                }
            }
            if k % 4 == 2 {
                for x in c.iter_mut().filter(|_| rng.random::<bool>()) {
                    *x = F::ZERO;
                }
            }
            v.push(ef(c));
        }
        v
    }

    #[test]
    fn mul_square_add_sub_base_mul_match_the_schoolbook() {
        let xs = inputs();
        for (i, a) in xs.iter().enumerate() {
            assert_eq!(a.square(), reference_mul(a, a), "square {i}");
            let s = coeffs(&xs[(i * 7 + 3) % xs.len()])[i % 16];
            let scaled = ef(coeffs(a).map(|x| x * s));
            assert_eq!(*a * s, scaled, "base mul {i}");
            for (j, b) in xs.iter().enumerate().step_by(5) {
                assert_eq!(*a * *b, reference_mul(a, b), "mul {i} {j}");
                let (ca, cb) = (coeffs(a), coeffs(b));
                let sum = ef(core::array::from_fn(|k| ca[k] + cb[k]));
                let diff = ef(core::array::from_fn(|k| ca[k] - cb[k]));
                assert_eq!(*a + *b, sum, "add {i} {j}");
                assert_eq!(*a - *b, diff, "sub {i} {j}");
            }
        }
    }

    #[test]
    fn inverse_and_packed_products_agree_with_the_schoolbook() {
        let xs = inputs();
        for a in xs.iter().filter(|a| !a.is_zero()) {
            assert_eq!(reference_mul(a, &a.inverse()), EF::ONE);
        }
        // The packed extension multiplies through p3-field's own generic code (not `ext16`);
        // its lanes must equal the scalar kernels.
        let w = PF::WIDTH;
        for (ca, cb) in xs.chunks_exact(w).zip(xs.chunks_exact(w).skip(1)) {
            let pa = PEF::from_ext_fn(|l| ca[l]);
            let pb = PEF::from_ext_fn(|l| cb[l]);
            let prod: Vec<EF> = <PEF as PackedFieldExtension<F, EF>>::to_ext_iter([pa * pb]).collect();
            let sq: Vec<EF> = <PEF as PackedFieldExtension<F, EF>>::to_ext_iter([pa.square()]).collect();
            let by_scalar: Vec<EF> = <PEF as PackedFieldExtension<F, EF>>::to_ext_iter([pa * cb[0]]).collect();
            for l in 0..w {
                assert_eq!(prod[l], ca[l] * cb[l]);
                assert_eq!(sq[l], ca[l].square());
                assert_eq!(by_scalar[l], ca[l] * cb[0]);
            }
        }
    }
}
