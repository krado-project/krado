//! In-circuit verification of Q128 MMCS openings (pq128 §2.3): the rate-squeeze Merkle hasher
//! (`kd_circuit::q128::{MerkleHash, MerkleCompress}`, rate 11, 13-element digests) emulated on
//! the compact D=1 width-24 Poseidon1 table of a degree-16 circuit
//! (`p3_recursion::pcs::rate_squeeze`). Every test executes the circuit against the native
//! objects: the circuit connects its root to the native commitment, so a mismatch is a witness
//! conflict.

#![allow(clippy::unwrap_used)]

use core::marker::PhantomData;

use kd_circuit::q128::{
    Challenge, ChallengeMmcs, DIGEST, MerkleCompress, MerkleHash, Perm, SALT_ELEMS, ValMmcs,
};
use p3_circuit::CircuitBuilder;
use p3_circuit::ops::poseidon1_perm::KoalaBearD1Width24;
use p3_circuit::ops::{Poseidon1Config, generate_poseidon1_trace, generate_recompose_trace};
use p3_commit::Mmcs;
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing};
use p3_koala_bear::KoalaBear as F;
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_recursion::Target;
use p3_recursion::pcs::rate_squeeze::{
    add_rate_squeeze_compress, add_rate_squeeze_hash, verify_batch_rate_squeeze_circuit,
    verify_batch_rate_squeeze_from_extension_opened,
};
use p3_symmetric::{CryptographicHasher, Permutation, PseudoCompressionFunction};
use rand::SeedableRng;
use rand::rngs::StdRng;

const CFG: Poseidon1Config = Poseidon1Config::KOALA_BEAR_D1_W24;

/// Non-hiding MMCS with the Q128 hasher.
type PlainMmcs = MerkleTreeMmcs<
    <F as Field>::Packing,
    <F as Field>::Packing,
    MerkleHash,
    MerkleCompress,
    2,
    DIGEST,
>;

/// Lifts a base-field permutation to degree-16 lanes (constant coefficient only), as the D=1
/// table expects (the degree-16 analogue of `kd_epoch::geometry::LiftPermToQuintic`).
#[derive(Clone, Debug)]
struct LiftPermToD16<P>(P, PhantomData<F>);

impl<P: Permutation<[F; 24]>> Permutation<[Challenge; 24]> for LiftPermToD16<P> {
    fn permute(&self, input: [Challenge; 24]) -> [Challenge; 24] {
        let bases: [F; 24] = core::array::from_fn(|i| {
            <Challenge as BasedVectorSpace<F>>::as_basis_coefficients_slice(&input[i])[0]
        });
        self.0.permute(bases).map(Challenge::from)
    }
}

fn perm() -> Perm {
    kd_crypto::poseidon::new_permutation()
}

fn builder() -> CircuitBuilder<Challenge> {
    let mut cb = CircuitBuilder::<Challenge>::new();
    cb.enable_poseidon1_perm_base_width_24::<KoalaBearD1Width24, _>(
        generate_poseidon1_trace::<Challenge, KoalaBearD1Width24>,
        LiftPermToD16(perm(), PhantomData),
    );
    cb.enable_recompose::<F>(generate_recompose_trace::<F, Challenge>);
    cb
}

/// Public inputs of a circuit, in allocation order, with their values.
#[derive(Default)]
struct Publics {
    values: Vec<Challenge>,
}

impl Publics {
    fn alloc(&mut self, cb: &mut CircuitBuilder<Challenge>, vals: &[Challenge]) -> Vec<Target> {
        self.values.extend_from_slice(vals);
        cb.alloc_public_inputs(vals.len(), "q128 mmcs test")
    }
    fn alloc_base(&mut self, cb: &mut CircuitBuilder<Challenge>, vals: &[F]) -> Vec<Target> {
        let lifted: Vec<Challenge> = vals.iter().copied().map(Challenge::from).collect();
        self.alloc(cb, &lifted)
    }
}

/// Builds and executes a circuit; `tamper` edits the public values first.
fn execute(
    build: impl FnOnce(&mut CircuitBuilder<Challenge>, &mut Publics),
    tamper: impl FnOnce(&mut Vec<Challenge>),
) -> bool {
    let mut cb = builder();
    let mut publics = Publics::default();
    build(&mut cb, &mut publics);
    let circuit = cb.build().expect("circuit builds");
    let mut runner = circuit.runner();
    let mut values = publics.values;
    tamper(&mut values);
    // A value pinned by a constant (the zero rate lanes of an empty input) conflicts already here.
    runner.set_public_inputs(&values).is_ok() && runner.run().is_ok()
}

fn rand_f(rng: &mut StdRng) -> F {
    use rand::RngExt;
    F::from_u32(rng.random_range(0..0x7f00_0000))
}

fn rand_vec(rng: &mut StdRng, n: usize) -> Vec<F> {
    (0..n).map(|_| rand_f(rng)).collect()
}

/// Circuit `RateSqueezeSponge` hash equals the native `MerkleHash` for every length class
/// (empty, partial, block boundary, several blocks); a wrong digest is rejected.
#[test]
fn hash_matches_native() {
    let native = MerkleHash::new(perm());
    let mut rng = StdRng::seed_from_u64(11);
    for len in [0, 1, 5, 10, 11, 12, 21, 22, 23, 26, 33, 34, 100, 109] {
        let input = rand_vec(&mut rng, len);
        let digest: [F; DIGEST] = native.hash_iter(input.iter().copied());
        let build = |cb: &mut CircuitBuilder<Challenge>, p: &mut Publics| {
            let x = p.alloc_base(cb, &input);
            let expected = p.alloc_base(cb, &digest);
            let got = add_rate_squeeze_hash(cb, CFG, &x).unwrap();
            assert_eq!(got.len(), DIGEST);
            for (g, e) in got.into_iter().zip(expected) {
                cb.connect(g, e);
            }
        };
        assert!(execute(build, |_| {}), "len {len}");
        for k in [0, 10, 11, 12] {
            let bad = |v: &mut Vec<Challenge>| v[len + k] += Challenge::ONE;
            assert!(
                !execute(build, bad),
                "len {len}: digest element {k} not checked"
            );
        }
    }
}

/// Circuit compression equals the native `MerkleCompress`; the two children are ordered.
#[test]
fn compress_matches_native() {
    let native = MerkleCompress::new(MerkleHash::new(perm()));
    let mut rng = StdRng::seed_from_u64(12);
    let l: [F; DIGEST] = rand_vec(&mut rng, DIGEST).try_into().unwrap();
    let r: [F; DIGEST] = rand_vec(&mut rng, DIGEST).try_into().unwrap();
    let digest = native.compress([l, r]);
    assert_ne!(digest, native.compress([r, l]));
    for swap in [false, true] {
        let ok = execute(
            |cb, p| {
                let a = p.alloc_base(cb, &l);
                let b = p.alloc_base(cb, &r);
                let e = p.alloc_base(cb, &digest);
                let (a, b) = if swap { (b, a) } else { (a, b) };
                let got = add_rate_squeeze_compress(cb, CFG, &a, &b).unwrap();
                for (g, e) in got.into_iter().zip(e) {
                    cb.connect(g, e);
                }
            },
            |_| {},
        );
        assert_eq!(ok, !swap);
    }
}

/// One MMCS opening with every value the circuit takes.
struct Opening {
    dims: Vec<p3_matrix::Dimensions>,
    /// Base rows, or extension rows (`ext`).
    rows: Vec<Vec<Challenge>>,
    ext: bool,
    salts: Option<Vec<Vec<F>>>,
    siblings: Vec<[F; DIGEST]>,
    cap: Vec<[F; DIGEST]>,
    index: usize,
}

/// What a negative test corrupts.
#[derive(Clone, Copy, Debug)]
enum Tamper {
    None,
    Value,
    Salt,
    Sibling(usize),
    FlipBit(usize),
}

impl Opening {
    fn log_height(&self) -> usize {
        let max = self.dims.iter().map(|d| d.height).max().unwrap();
        max.next_power_of_two().trailing_zeros() as usize
    }

    /// Executes the circuit verifier on this opening, corrupted by `tamper`.
    fn verify(&self, tamper: Tamper) -> bool {
        let log_h = self.log_height();
        let n_rows: usize = self.rows.iter().map(Vec::len).sum();
        let n_salts: usize = self.salts.iter().flatten().map(Vec::len).sum();
        let bits_at = n_rows + n_salts;
        let sib_at = bits_at + log_h;
        let build = |cb: &mut CircuitBuilder<Challenge>, p: &mut Publics| {
            let rows: Vec<Vec<Target>> = self.rows.iter().map(|r| p.alloc(cb, r)).collect();
            let salts: Option<Vec<Vec<Target>>> = self
                .salts
                .as_ref()
                .map(|s| s.iter().map(|s| p.alloc_base(cb, s)).collect());
            let bits_vals: Vec<F> = (0..log_h)
                .map(|k| F::from_bool(self.index >> k & 1 == 1))
                .collect();
            let bits = p.alloc_base(cb, &bits_vals);
            for &b in &bits {
                cb.assert_bool(b);
            }
            let sibs: Vec<Vec<Target>> =
                self.siblings.iter().map(|s| p.alloc_base(cb, s)).collect();
            let cap: Vec<Vec<Target>> = self.cap.iter().map(|c| p.alloc_base(cb, c)).collect();
            if self.ext {
                verify_batch_rate_squeeze_from_extension_opened::<F, Challenge>(
                    cb,
                    CFG,
                    &cap,
                    &self.dims,
                    &bits,
                    &rows,
                    salts.as_deref(),
                    &sibs,
                )
            } else {
                verify_batch_rate_squeeze_circuit(
                    cb,
                    CFG,
                    &cap,
                    &self.dims,
                    &bits,
                    &rows,
                    salts.as_deref(),
                    &sibs,
                )
            }
            .unwrap();
        };
        execute(build, |v| match tamper {
            Tamper::None => {}
            Tamper::Value => v[0] += Challenge::ONE,
            Tamper::Salt => v[n_rows] += Challenge::ONE,
            Tamper::Sibling(l) => v[sib_at + l * DIGEST + 3] += Challenge::ONE,
            Tamper::FlipBit(k) => v[bits_at + k] = Challenge::ONE - v[bits_at + k],
        })
    }
}

fn lift(rows: &[Vec<F>]) -> Vec<Vec<Challenge>> {
    rows.iter()
        .map(|r| r.iter().copied().map(Challenge::from).collect())
        .collect()
}

fn base_mats(rng: &mut StdRng, shapes: &[(usize, usize)]) -> Vec<RowMajorMatrix<F>> {
    shapes
        .iter()
        .map(|&(h, w)| RowMajorMatrix::new(rand_vec(rng, h * w), w))
        .collect()
}

/// Shapes `(height, width)`: two or three heights, widths 1..100, a non-power-of-two height.
const SHAPE_SETS: &[&[(usize, usize)]] = &[
    &[(8, 1)],
    &[(16, 7), (16, 11), (4, 100), (8, 22)],
    &[(32, 3), (8, 13), (8, 1), (2, 37)],
    &[(12, 50), (12, 9), (6, 5), (3, 2)],
];

fn plain_openings(cap_height: usize, seed: u64) -> Vec<Opening> {
    let mmcs = PlainMmcs::new(
        MerkleHash::new(perm()),
        MerkleCompress::new(MerkleHash::new(perm())),
        cap_height,
    );
    let mut rng = StdRng::seed_from_u64(seed);
    let mut out = Vec::new();
    for shapes in SHAPE_SETS {
        let mats = base_mats(&mut rng, shapes);
        let dims: Vec<_> = mats.iter().map(Matrix::dimensions).collect();
        let max_h = dims.iter().map(|d| d.height).max().unwrap();
        if (max_h.next_power_of_two().trailing_zeros() as usize) < cap_height {
            continue;
        }
        let (commit, data) = mmcs.commit(mats);
        for index in [0, max_h - 1, max_h / 2 + 1, 5 % max_h] {
            let o = mmcs.open_batch(index, &data);
            mmcs.verify_batch(&commit, &dims, index, (&o).into())
                .expect("native opening");
            out.push(Opening {
                dims: dims.clone(),
                rows: lift(&o.opened_values),
                ext: false,
                salts: None,
                siblings: o.opening_proof.clone(),
                cap: commit.roots().to_vec(),
                index,
            });
        }
    }
    out
}

fn hiding_mmcs(seed: u64) -> ValMmcs {
    let hash = MerkleHash::new(perm());
    ValMmcs::new(
        hash.clone(),
        MerkleCompress::new(hash),
        0,
        StdRng::seed_from_u64(seed),
    )
}

fn hiding_openings(seed: u64) -> Vec<Opening> {
    let mmcs = hiding_mmcs(seed);
    let mut rng = StdRng::seed_from_u64(seed + 1);
    let mut out = Vec::new();
    for shapes in SHAPE_SETS {
        let mats = base_mats(&mut rng, shapes);
        let dims: Vec<_> = mats.iter().map(Matrix::dimensions).collect();
        let max_h = dims.iter().map(|d| d.height).max().unwrap();
        let (commit, data) = mmcs.commit(mats);
        for index in [0, max_h - 1, max_h / 2 + 1] {
            let o = mmcs.open_batch(index, &data);
            mmcs.verify_batch(&commit, &dims, index, (&o).into())
                .expect("native opening");
            let (salts, siblings) = o.opening_proof.clone();
            assert!(salts.iter().all(|s| s.len() == SALT_ELEMS));
            out.push(Opening {
                dims: dims.clone(),
                rows: lift(&o.opened_values),
                ext: false,
                salts: Some(salts),
                siblings,
                cap: commit.roots().to_vec(),
                index,
            });
        }
    }
    out
}

/// FRI-layer openings: `ExtensionMmcs` over the hiding MMCS, rows of degree-16 elements.
fn extension_openings(seed: u64) -> Vec<Opening> {
    let mmcs = ChallengeMmcs::new(hiding_mmcs(seed));
    let mut rng = StdRng::seed_from_u64(seed + 1);
    let mut out = Vec::new();
    for &(h, w) in &[(16usize, 2usize), (8, 8), (4, 1)] {
        let vals: Vec<Challenge> = (0..h * w)
            .map(|_| Challenge::from_basis_coefficients_fn(|_| rand_f(&mut rng)))
            .collect();
        let mat = RowMajorMatrix::new(vals, w);
        let dims = vec![mat.dimensions()];
        let (commit, data) = mmcs.commit(vec![mat]);
        for index in [0, h - 1, h / 2 + 1] {
            let o = mmcs.open_batch(index, &data);
            mmcs.verify_batch(&commit, &dims, index, (&o).into())
                .expect("native opening");
            let (salts, siblings) = o.opening_proof.clone();
            out.push(Opening {
                dims: dims.clone(),
                rows: o.opened_values.clone(),
                ext: true,
                salts: Some(salts),
                siblings,
                cap: commit.roots().to_vec(),
                index,
            });
        }
    }
    out
}

fn check_all(openings: &[Opening], negatives: bool) {
    assert!(!openings.is_empty());
    for (i, o) in openings.iter().enumerate() {
        assert!(
            o.verify(Tamper::None),
            "opening {i} (index {}) rejected",
            o.index
        );
        if !negatives {
            continue;
        }
        assert!(
            !o.verify(Tamper::Value),
            "opening {i}: wrong value accepted"
        );
        if o.salts.is_some() {
            assert!(!o.verify(Tamper::Salt), "opening {i}: wrong salt accepted");
        }
        for l in 0..o.siblings.len() {
            assert!(
                !o.verify(Tamper::Sibling(l)),
                "opening {i}: wrong sibling {l} accepted"
            );
        }
        for k in 0..o.log_height() {
            assert!(
                !o.verify(Tamper::FlipBit(k)),
                "opening {i}: flipped bit {k} accepted"
            );
        }
    }
}

#[test]
fn plain_mmcs_matches_native() {
    check_all(&plain_openings(0, 21), true);
}

#[test]
fn plain_mmcs_cap_height_two() {
    check_all(&plain_openings(2, 22), true);
}

#[test]
fn hiding_mmcs_matches_native() {
    check_all(&hiding_openings(23), true);
}

#[test]
fn extension_mmcs_matches_native() {
    check_all(&extension_openings(24), true);
}

/// Proves and verifies a plain and a hiding opening at degree 16 (batch-STARK over the Q128
/// configuration): binds the base-field lifting of every fed lane and the AIR chaining.
#[test]
fn proves_at_degree_16() {
    use p3_circuit_prover::batch_stark_prover::{
        poseidon1_air_builders_d16, recompose_air_builders,
    };
    use p3_circuit_prover::common::{NpoAirBuilder, NpoPreprocessor};
    use p3_circuit_prover::{
        BatchStarkProver, ConstraintProfile, Poseidon1Preprocessor, RecomposePreprocessor,
        TablePacking,
    };
    use p3_commit::ExtensionMmcs;
    use p3_dft::Radix2DitParallel;
    use p3_fri::{FriParameters, TwoAdicFriPcs};
    type ProveConfig = p3_uni_stark::StarkConfig<
        TwoAdicFriPcs<F, Radix2DitParallel<F>, PlainMmcs, ExtensionMmcs<F, Challenge, PlainMmcs>>,
        Challenge,
        kd_circuit::q128::Challenger,
    >;

    let mut opens = plain_openings(0, 31);
    opens.extend(hiding_openings(32).into_iter().take(3));
    for o in &opens {
        let mut cb = builder();
        let mut p = Publics::default();
        let rows: Vec<Vec<Target>> = o.rows.iter().map(|r| p.alloc(&mut cb, r)).collect();
        let salts: Option<Vec<Vec<Target>>> = o
            .salts
            .as_ref()
            .map(|s| s.iter().map(|s| p.alloc_base(&mut cb, s)).collect());
        let bits_vals: Vec<F> = (0..o.log_height())
            .map(|k| F::from_bool(o.index >> k & 1 == 1))
            .collect();
        let bits = p.alloc_base(&mut cb, &bits_vals);
        let sibs: Vec<Vec<Target>> = o
            .siblings
            .iter()
            .map(|s| p.alloc_base(&mut cb, s))
            .collect();
        let cap: Vec<Vec<Target>> = o.cap.iter().map(|c| p.alloc_base(&mut cb, c)).collect();
        verify_batch_rate_squeeze_circuit(
            &mut cb,
            CFG,
            &cap,
            &o.dims,
            &bits,
            &rows,
            salts.as_deref(),
            &sibs,
        )
        .expect("circuit");
        let circuit = cb.build().expect("circuit builds");
        let mut runner = circuit.runner();
        runner.set_public_inputs(&p.values).expect("public inputs");
        let traces = runner.run().expect("runs");

        // The Q128 node geometry at a functional size (the 285-query hiding configuration's mask
        // budget exceeds these small tables).
        let mmcs = PlainMmcs::new(
            MerkleHash::new(perm()),
            MerkleCompress::new(MerkleHash::new(perm())),
            0,
        );
        let fri = FriParameters {
            log_blowup: 2,
            log_final_poly_len: 0,
            max_log_arity: 3,
            num_queries: 2,
            batch_proof_of_work_bits: 0,
            commit_proof_of_work_bits: 0,
            query_proof_of_work_bits: 0,
            mmcs: ExtensionMmcs::new(mmcs.clone()),
        };
        let config = ProveConfig::new(
            TwoAdicFriPcs::new(Radix2DitParallel::default(), mmcs, fri),
            kd_circuit::q128::Challenger::new(perm()),
        );
        let mut prover = BatchStarkProver::new(config).with_table_packing(TablePacking::new(1, 4));
        prover.register_poseidon1_table::<16>(CFG);
        prover.register_recompose_table::<16>(true);
        let preprocessors: Vec<Box<dyn NpoPreprocessor<F>>> = vec![
            Box::new(Poseidon1Preprocessor),
            Box::new(RecomposePreprocessor::new(true)),
        ];
        let mut air_builders: Vec<Box<dyn NpoAirBuilder<ProveConfig, 16>>> =
            poseidon1_air_builders_d16();
        air_builders.extend(recompose_air_builders::<ProveConfig, 16>(1, true));
        let prepared = prover
            .prepare_circuit::<Challenge, 16>(
                &circuit,
                &preprocessors,
                &air_builders,
                ConstraintProfile::Standard,
            )
            .expect("prepare");
        let proof = prepared.prove(&traces).expect("prove");
        prepared.verifier().verify(&proof, &[]).expect("verify");
    }
}
