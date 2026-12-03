//! Export of the Poseidon1 parameters (`tests/vectors/poseidon1_koalabear_w24_constants.json`)
//! for independent implementations, and a check that the exported description reproduces the
//! permutation (spec 01 §1.2, D191).
//!
//! * `cargo test -p kd-crypto --test poseidon1_constants -- --ignored generate_constants`
//!   regenerates the file.
//! * `committed_constants_match` checks the committed file against the current code;
//!   `exported_description_reproduces_permutation` re-implements `π` from the JSON alone
//!   (plain `u64` arithmetic, the circulant matrix built from its first row, textbook partial
//!   rounds) and compares.
//! * The round constants and the Cauchy matrix are the output of the Poseidon authors' script
//!   (`refimpl/poseidon_params/`, which reproduces it byte for byte); `refimpl/kd_ref/poseidon1.py`
//!   re-generates the round constants from the Grain LFSR on every load.

#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

use kd_crypto::poseidon::{self, FULL_ROUNDS, Fe, P, PARTIAL_ROUNDS, SBOX_DEGREE, WIDTH, params};
use serde_json::{Value, json};

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/poseidon1_koalabear_w24_constants.json"
);

/// Output for `x_i = i`, from the port of the authors' script and their textbook `perm`
/// (`refimpl/poseidon_params/generate_params_poseidon.py`).
const REFERENCE_EXPECTED: [u64; 24] = [
    549724345, 334395441, 375694846, 1639492058, 1656791915, 1720101398, 141236591, 732536942,
    1222874106, 1088727600, 1526489088, 1553717507, 1032217154, 1157317612, 1339328080, 1170432498,
    1351077069, 203960991, 1492927315, 531130714, 1241672349, 1040996844, 1004538717, 1753010798,
];

/// An unstructured input (the one Plonky3 publishes for its Poseidon2 width-24 test).
const OTHER_INPUT: [u32; 24] = [
    886409618, 1327899896, 1902407911, 591953491, 648428576, 1844789031, 1198336108, 355597330,
    1799586834, 59617783, 790334801, 1968791836, 559272107, 31054313, 1042221543, 474748436,
    135686258, 263665994, 1962340735, 1741539604, 2026927696, 449439011, 1131357108, 50869465,
];

fn permute_u32(x: [u32; 24]) -> Vec<u32> {
    poseidon::permuted(x.map(|v| Fe::new(v).unwrap()))
        .iter()
        .map(|f| f.value())
        .collect()
}

fn generate() -> Value {
    let zero = [0u32; 24];
    let iota: [u32; 24] = core::array::from_fn(|i| i as u32);
    json!({
        "description": "Poseidon (Poseidon1) permutation used by krado v1 (spec 01 §1.2, D191): the Poseidon authors' reference instance for KoalaBear, t = 24, alpha = 3, 128 bits. All field elements are canonical integers in [0, p).",
        "source": {
            "script": "generate_params_poseidon.sage of the Poseidon authors' reference repository https://extgit.iaik.tugraz.at/krypto/hadeshash, commit 053a1390ebf248d40124f0084ccc8efa0c7317f5 (2023-05-02), arguments 1 0 31 24 3 128 0x7f000001",
            "reproduction": "refimpl/poseidon_params/generate_params_poseidon.py (port; output file refimpl/poseidon_params/poseidon_params_n31_t24_alpha3_M128.txt)",
            "round_numbers": "the script's rule with its margins: R_F = 6 + 2, R_P = ceil(1.075 * 21) = 23",
            "round_constants": "Grain LFSR (field_type=1, sbox=0, n=31, t=24, R_F=8, R_P=23), 24 per round in round order, rejection-sampled below p; identical to Plonky3's KOALABEAR_POSEIDON1_RC_24",
            "mds_matrix": "Cauchy matrix M[i][j] = 1/(x_i + y_j) from the next 48 Grain draws reduced mod p (x first), accepted by the script's Algorithms 1-3 at the first draw; not Plonky3's circulant, which is not MDS over KoalaBear (docs/reviews/poseidon1-mds-provenance.md)",
            "evaluation": "Plonky3 p3-poseidon1 0.9.0-rc.2 generic full- and partial-round layers"
        },
        "field": { "name": "KoalaBear", "p": P, "p_formula": "2^31 - 2^24 + 1" },
        "width": WIDTH,
        "sbox_degree": SBOX_DEGREE,
        "full_rounds": FULL_ROUNDS,
        "partial_rounds": PARTIAL_ROUNDS,
        "structure": [
            "no linear layer before the first round",
            "for r in 0..4: x[i] <- (x[i] + round_constants[r][i])^3 for all i; x <- M * x",
            "for r in 4..27: x[i] <- x[i] + round_constants[r][i] for all i; x[0] <- x[0]^3; x <- M * x",
            "for r in 27..31: x[i] <- (x[i] + round_constants[r][i])^3 for all i; x <- M * x"
        ],
        "mds_matrix": {
            "description": "M is the 24x24 Cauchy matrix M[i][j] = 1/(x_i + y_j) (inverse in GF(p)); y = M * x, i.e. y[i] = sum_j M[i][j] * x[j]. The same M is used in every round. rows repeats M row by row.",
            "x": params::CAUCHY_XS,
            "y": params::CAUCHY_YS,
            "rows": params::mds_matrix()
        },
        "round_constants": params::round_constants(),
        "test_vectors": [
            {
                "source": "x[i] = i (the reference permutation of refimpl/poseidon_params)",
                "input": iota,
                "output": permute_u32(iota)
            },
            { "source": "zero state", "input": zero, "output": permute_u32(zero) },
            {
                "source": "unstructured input (Plonky3's Poseidon2 width-24 test input)",
                "input": OTHER_INPUT,
                "output": permute_u32(OTHER_INPUT)
            }
        ]
    })
}

fn load() -> Value {
    serde_json::from_str(&std::fs::read_to_string(PATH).unwrap()).unwrap()
}

#[test]
#[ignore = "regenerates tests/vectors/poseidon1_koalabear_w24_constants.json"]
fn generate_constants() {
    let mut s = serde_json::to_string_pretty(&generate()).unwrap();
    s.push('\n');
    std::fs::write(PATH, s).unwrap();
}

#[test]
fn committed_constants_match() {
    assert_eq!(
        load(),
        generate(),
        "constants file is stale: run `cargo test -p kd-crypto --test poseidon1_constants -- --ignored generate_constants`"
    );
}

// ---- Independent re-implementation from the JSON (no kd-crypto / Plonky3 arithmetic). ----

fn u32s(v: &Value) -> Vec<u64> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_u64().unwrap())
        .collect()
}

struct Reference {
    p: u64,
    m: Vec<Vec<u64>>,
    rc: Vec<Vec<u64>>,
    half_full: usize,
    partial: usize,
}

impl Reference {
    fn from_json(v: &Value) -> Self {
        let p = v["field"]["p"].as_u64().unwrap();
        let t = v["width"].as_u64().unwrap() as usize;
        let xs = u32s(&v["mds_matrix"]["x"]);
        let ys = u32s(&v["mds_matrix"]["y"]);
        assert_eq!((xs.len(), ys.len()), (t, t));
        // M[i][j] = (x_i + y_j)^(p - 2), independently of the exported rows.
        let inv = |a: u64| -> u64 {
            let (mut r, mut b, mut e) = (1u64, a % p, p - 2);
            while e > 0 {
                if e & 1 == 1 {
                    r = r * b % p;
                }
                b = b * b % p;
                e >>= 1;
            }
            r
        };
        let m: Vec<Vec<u64>> = (0..t)
            .map(|i| (0..t).map(|j| inv((xs[i] + ys[j]) % p)).collect())
            .collect();
        let rows: Vec<Vec<u64>> = v["mds_matrix"]["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(u32s)
            .collect();
        assert_eq!(rows, m, "rows are not the Cauchy matrix of x, y");
        Self {
            p,
            m,
            rc: v["round_constants"]
                .as_array()
                .unwrap()
                .iter()
                .map(u32s)
                .collect(),
            half_full: v["full_rounds"].as_u64().unwrap() as usize / 2,
            partial: v["partial_rounds"].as_u64().unwrap() as usize,
        }
    }

    fn cube(&self, x: u64) -> u64 {
        x * x % self.p * x % self.p
    }

    fn permute(&self, input: &[u64]) -> Vec<u64> {
        let mut x = input.to_vec();
        for (r, rc) in self.rc.iter().enumerate() {
            for (xi, c) in x.iter_mut().zip(rc) {
                *xi = (*xi + c) % self.p;
            }
            if !(self.half_full..self.half_full + self.partial).contains(&r) {
                for xi in &mut x {
                    *xi = self.cube(*xi);
                }
            } else {
                x[0] = self.cube(x[0]);
            }
            x = self
                .m
                .iter()
                .map(|row| {
                    row.iter()
                        .zip(&x)
                        .fold(0, |acc, (a, b)| (acc + a * b) % self.p)
                })
                .collect();
        }
        x
    }
}

#[test]
fn exported_description_reproduces_permutation() {
    let v = load();
    let r = Reference::from_json(&v);
    assert_eq!(r.rc.len(), FULL_ROUNDS + PARTIAL_ROUNDS);
    assert!(r.rc.iter().all(|c| c.len() == WIDTH));
    assert_eq!((2 * r.half_full, r.partial), (FULL_ROUNDS, PARTIAL_ROUNDS));
    for tv in v["test_vectors"].as_array().unwrap() {
        assert_eq!(r.permute(&u32s(&tv["input"])), u32s(&tv["output"]));
    }
    // The reference output, independently of the generator.
    let iota: Vec<u64> = (0..WIDTH as u64).collect();
    assert_eq!(r.permute(&iota), REFERENCE_EXPECTED);
    for s in 1u64..6 {
        let x: Vec<u64> = (0..WIDTH as u64)
            .map(|i| (s.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (i * 0xBF58_476D)) % r.p)
            .collect();
        let fx: [Fe; WIDTH] = core::array::from_fn(|i| Fe::new(x[i] as u32).unwrap());
        let got: Vec<u64> = poseidon::permuted(fx)
            .iter()
            .map(|f| u64::from(f.value()))
            .collect();
        assert_eq!(r.permute(&x), got);
    }
}
