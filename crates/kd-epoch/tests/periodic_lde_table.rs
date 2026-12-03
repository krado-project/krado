//! Independent arithmetic oracle for vendored Plonky3 patch 0004 (register C11).
//!
//! The production periodic-table builder is exercised with KoalaBear and both DFT engines.
//! Its cells are compared with a naive inverse DFT and Horner evaluation using integer
//! arithmetic modulo the specified field prime, rather than the old padding algorithm or
//! another call to Plonky3's interpolation code. No proofs or keys are generated here.

use kd_epoch::config::F;
use p3_dft::{Radix2Dit, Radix2DitParallel, TwoAdicSubgroupDft};
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_fri::TwoAdicPeriodicEvaluator;
use rayon::ThreadPoolBuilder;

// KoalaBear of spec 01 §1.1. Products of two residues fit in u64 (p < 2^31).
const MODULUS: u64 = 2_130_706_433;
const GENERATOR: u64 = 3;

fn power(mut base: u64, mut exponent: u64) -> u64 {
    let mut value = 1;
    while exponent != 0 {
        if exponent & 1 != 0 {
            value = value * base % MODULUS;
        }
        base = base * base % MODULUS;
        exponent >>= 1;
    }
    value
}

/// Coefficients of the degree-<p interpolant of values on the order-p subgroup.
fn coefficients(values: &[u64]) -> Vec<u64> {
    let p = u64::try_from(values.len()).expect("small test period");
    let omega = power(GENERATOR, (MODULUS - 1) / p);
    let inverse_omega = power(omega, MODULUS - 2);
    let inverse_p = power(p, MODULUS - 2);
    (0..p)
        .map(|k| {
            let mut sum = 0;
            for (i, &value) in values.iter().enumerate() {
                let exponent = u64::try_from(i).expect("small test index") * k;
                sum = (sum + value * power(inverse_omega, exponent) % MODULUS) % MODULUS;
            }
            sum * inverse_p % MODULUS
        })
        .collect()
}

fn evaluate(coefficients: &[u64], point: u64) -> u64 {
    coefficients.iter().rev().fold(0, |value, coefficient| {
        (value * point + coefficient) % MODULUS
    })
}

fn check_table(dft: &impl TwoAdicSubgroupDft<F>, log_trace: usize, log_blowup: usize, shift: u64) {
    let trace_height = 1usize << log_trace;
    let lde_height = trace_height << log_blowup;
    let trace = TwoAdicMultiplicativeCoset::new(F::ONE, log_trace).expect("trace domain");
    let lde = TwoAdicMultiplicativeCoset::new(F::from_u64(shift), log_trace + log_blowup)
        .expect("LDE domain");
    // Include both max_period == trace_height and genuinely smaller compact tables.
    for log_max_period in 0..=log_trace {
        let max_period = 1usize << log_max_period;
        // Interleave repeated periods: grouping must recover the original column order.
        let periods = [max_period, 1, (max_period / 2).max(1), max_period, 1];
        let values: Vec<Vec<u64>> = periods
            .iter()
            .enumerate()
            .map(|(column, &period)| {
                (0..period)
                    .map(|row| {
                        let c = u64::try_from(column).expect("small column");
                        let r = u64::try_from(row).expect("small row");
                        // Different nonsymmetric columns, including large residues.
                        (MODULUS - 1 + c * 104_729 + r * r * 17 + r * 13) % MODULUS
                    })
                    .collect()
            })
            .collect();
        let columns: Vec<Vec<F>> = values
            .iter()
            .map(|column| column.iter().copied().map(F::from_u64).collect())
            .collect();
        let table = TwoAdicPeriodicEvaluator::eval_on_lde_with_dft(dft, &columns, &trace, &lde);
        assert_eq!(table.width(), values.len());
        assert_eq!(table.height(), max_period << log_blowup);
        let omega = power(
            GENERATOR,
            (MODULUS - 1) / u64::try_from(lde_height).expect("small domain"),
        );
        for (column, data) in values.iter().enumerate() {
            let polynomial = coefficients(data);
            let projection = u64::try_from(trace_height / data.len()).expect("integer quotient");
            let mut point = shift;
            // Cross the whole LDE domain twice, including compact-table and domain wraps.
            for row in 0..2 * lde_height + 3 {
                let expected = evaluate(&polynomial, power(point, projection));
                assert_eq!(
                    u64::from(table.get(row, column).as_canonical_u32()),
                    expected,
                    "log_trace={log_trace}, log_blowup={log_blowup}, shift={shift}, \
                     max_period={max_period}, column={column}, row={row}"
                );
                point = point * omega % MODULUS;
            }
        }
    }
}

#[test]
fn production_periodic_lde_matches_integer_polynomial_oracle() {
    // Reuse the actual engines across sizes and thread counts, including their twiddle caches.
    let sequential = Radix2Dit::<F>::default();
    let parallel = Radix2DitParallel::<F>::default();
    for threads in [1, 3] {
        let pool = ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .expect("local test pool");
        pool.install(|| {
            for log_trace in 0..=6 {
                // Blowup one exercises p=1 and one-point DFTs, as well as larger domains.
                for log_blowup in 0..=3 {
                    for shift in [1, GENERATOR, 7, MODULUS - 1] {
                        check_table(&sequential, log_trace, log_blowup, shift);
                        check_table(&parallel, log_trace, log_blowup, shift);
                    }
                }
            }
        });
    }
}

#[test]
fn empty_periodic_declarations_have_no_lde_table() {
    let sequential = Radix2Dit::<F>::default();
    let parallel = Radix2DitParallel::<F>::default();
    for log_blowup in 0..=3 {
        let trace = TwoAdicMultiplicativeCoset::new(F::ONE, 4).expect("trace");
        let lde =
            TwoAdicMultiplicativeCoset::new(F::from_u64(GENERATOR), 4 + log_blowup).expect("LDE");
        for table in [
            TwoAdicPeriodicEvaluator::eval_on_lde_with_dft(&sequential, &[], &trace, &lde),
            TwoAdicPeriodicEvaluator::eval_on_lde_with_dft(&parallel, &[], &trace, &lde),
        ] {
            assert!(table.is_empty());
            assert_eq!(table.width(), 0);
            assert_eq!(table.height(), 0);
        }
    }
}
