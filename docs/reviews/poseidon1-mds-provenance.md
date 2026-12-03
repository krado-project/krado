# Poseidon1 MDS matrix: provenance and checks (D191) — 2026-11-16

Internal technical review, not an external audit. Cited external sources retain their own attribution.

Subject: Plonky3's 24 × 24 matrix `MDSKoalaBearData::MATRIX_CIRC_MDS_24_COL` as used by
`default_koalabear_poseidon1_24` (`p3-koala-bear` 0.9.0-rc.2), which the first draft of D191 took
as krado's `π`. **Decision (owner, 2026-11-17):** krado uses the Poseidon authors' reference
instance instead, with their Grain-generated Cauchy matrix (§6). Scripts: `refimpl/mds/poseidon1_mds_check.py`
(stdlib Python, `python3 -I`), `refimpl/mds/minors.c` (exhaustive minor search, C with OpenMP).

**Result.** The matrix is the right one byte for byte, is invertible, and passes every
subspace-trail test of the Poseidon design (Algorithms 1–3 of Grassi–Rechberger–Schofnegger and the
exact observability/controllability criteria). **It is not MDS over KoalaBear.** It was designed
for **BabyBear** and copied into `p3-koala-bear` unchanged in March 2026; over KoalaBear an
exhaustive search finds 4 circulant orbits of singular 17 × 17 submatrices (96 submatrices), each
giving a vector `x` with `wt(x) = 17` and `wt(Mx) = 7`: the branch number is at most **24 = t**
instead of 25. Every submatrix of size 1–7 and 18–24 is proved non-singular. This is an
open question for the owner (`docs/state-of-project.md` O17), decided on 2026-11-17: the authors'
reference instance (§6).

## 1. The matrix

`M[i][j] = c[(j − i) mod 24]` with the first row

```
c = 0x2D0AAAAB 0x64850517 0x17F5551D 0x04ECBEB5 0x6D91A8D5 0x60703026 0x18D6F3CA 0x729601A7
    0x77CDA9E2 0x3C0F5038 0x26D52A61 0x0360405D 0x68FC71C8 0x2495A71D 0x5D57AFC2 0x1689DD98
    0x3C2C3DBE 0x0C23DC41 0x0524C7F2 0x6BE4DF69 0x0A6E572C 0x5C7790FA 0x17E118F6 0x0878A07F
```

(Plonky3 stores the first column, `first_row_to_first_col(c)`; only the row reading reproduces
Plonky3's published vector, `refimpl/M1B_AMBIGUITIES.md` item 2). `kd_crypto::poseidon::params::mds_matrix`
measures the matrix on Plonky3's own MDS permutation (`MdsMatrixKoalaBear`, the Karatsuba
convolution used in the full rounds); `mds_matrix_is_circulant_of_documented_row` checks it
against `c`, and the constants file `poseidon1_koalabear_w24_constants.json` exports `c`.

## 2. Provenance

| Date | Upstream (Plonky3) | What happened |
|---|---|---|
| 2023-08-20 | PR #61 "Circulant MDS matrices", commit `7fb73b89` (Hamish Ivey-Law), `mds/src/babybear.rs` | `MATRIX_CIRC_MDS_24_BABYBEAR` = `c`. Module comment: "Sizes 8 and 12 are from Plonky2. Other sizes are from Ulrich Haböck's database." PR text: "the bigger ones are from Ulrich's database". Field: **BabyBear**, `p = 2^31 − 2^27 + 1`. |
| 2024-03-04 | PR #248, commit `46c028d3` | moved to `baby-bear/src/mds.rs` (`MDSBabyBearData`). |
| 2024-05-23 | PR #374 (AngusG), "Refactor of MDS to support babybear/koalabear" | PR text: "MDS code is now generalised to all 31-bit monty fields. **Of course the specific MDS matrices need to be computed each time.**" |
| 2026-03-05 | PR #1397 "poseidon1: apply packing for koalabear", commit `87198eca` (Thomas Coratger) | creates `koala-bear/src/mds.rs` as a copy of the BabyBear file: all six matrices (sizes 8, 12, 16, 24, 32, 64) are byte-identical to BabyBear's. The PR text contains only benchmarks; no MDS check over KoalaBear exists in the PR or in the upstream tests (searched: `is_mds`, minors, `Haböck`). |
| 2026-07 | release 0.9.0-rc.2, commit `fe5e46d7` | `koala-bear/src/mds.rs` unchanged since `87198eca` apart from formatting/API (`30e29e03`). |
| 2026-10-26 | `main` at `0d803737` | `koala-bear/src/{mds,poseidon1}.rs`, `poseidon1/src/*`, `monty-31/src/{mds,poseidon1}.rs` byte-identical to 0.9.0-rc.2. |

Haböck's database itself is not published in the repositories we could find; its construction is
visible in the numbers: **over BabyBear**, where 24 divides `p − 1`, the eigenvalues of `M` (the
DFT of `c` over the 24th roots of unity) are exactly `2^0, 2^1, …, 2^23`, each once — a circulant
chosen for cheap FFT-based multiplication and then (presumably) checked for MDS over BabyBear.
**Over KoalaBear** `p − 1 = 2^24 · 127` has no factor 3, so the 24th roots of unity are not in
`F_p` and that structure is gone: `M` has 8 eigenvalues in `F_p` (`4096, 358999691, 806561063,
838860802, 854645530, 958120875, 1067561636, 1878861104`; `4096 = 2^12` is the integer alternating
sum of `c`, which happens to be exactly `2^12`) and 8 conjugate pairs in `F_{p^2}`. Nothing in the
construction carries the MDS property from one prime to the other.

**The Poseidon Initiative's instance is different.** Its 2026 bounties (`khovratovich/poseidon-tools`,
commit `60075da7`, `bounties/*_verifier.py`) use Poseidon1 over KoalaBear with `x^3` and **width 16**
and the **Cauchy** matrix `M[i][j] = 1/(i − 16 − j)` (provably MDS: every minor of a Cauchy matrix
is a Cauchy determinant), not Plonky3's circulant; `poseidon/mds_matrix.py` mentions the circulant
form as the one "used by Plonky3 and the leanSpec Poseidon1 reference". krado's instance shares
the field, S-box, round-number rule and round structure with the scrutinised one, but neither its
width nor its matrix. (Khovratovich's argument against round skipping, SPRING 2026 slides — no
4-round skip if the branch number exceeds `t` — needs branch number `t + 1`.) The Initiative paused
its Poseidon1 Collision Prize from 1 Aug 2026 (`poseidon-initiative.info`, no reason given), and on
13 Aug 2026 Justin Drake announced that Ethereum L1 moves from Poseidon to standard SHA/BLAKE-family
hashes for performance reasons ("hash-friendly SNARKs", `x.com/drakefjustin/status/2087905684180418733`;
no break claimed). Neither is a statement about Poseidon1's security, and neither is an
endorsement; krado's choice rests on the analysis in this report and in D191.

Round constants: re-generated independently from the Grain LFSR of the Poseidon paper
(`refimpl/kd_ref/poseidon1.py::regenerate_round_constants`; field type 1, S-box type 0, `n = 31`,
`t = 24`, `R_F = 8`, `R_P = 23`, 24 constants per round in round order, 31-bit rejection sampling)
— all 744 equal `KOALABEAR_POSEIDON1_RC_24` (and the width-16 set as a control). Upstream's own
`poseidon1/generate_constants.py` generates a Cauchy matrix from the same stream but the Rust
instance does not use it (`--skip-mds`).

## 3. Checks over KoalaBear

`python3 -I refimpl/mds/poseidon1_mds_check.py` (≈ 30 s; minors up to size 3 in Python; exit status 1
because of the MDS failure) and `refimpl/mds/minors.c` (sizes 4–7), results:

| Check | Method | Result | Status |
|---|---|---|---|
| entries, `det M` | direct | canonical; `det M = 572104195 ≠ 0`; `M^-1` circulant | proved |
| minors of size 1–3 and 21–24 | Python, every minor of `M` and `M^-1` (Jacobi: `det M^-1[J^c, I^c] = ± det M[I, J] / det M`), circulant symmetry (only row sets containing row 0) | none singular | proved |
| minors of size 4–6 and 18–20 | `minors.c`: for every row set `I ∋ 0` (circulant representatives) and every column set, depth-first Gaussian elimination of the chosen columns of `M[I, :]`; for `M` and `M^-1` | none singular (size 6: 4 529 020 804 non-singular column sets per matrix) | proved |
| minors of size 7 of `M^-1` = size 17 of `M` | `minors.c` on `M^-1` | **4 singular orbits** (28 reports = 4 orbits × 7 shifts; 34 938 160 460 non-singular): `(I, J)` = `({0,1,3,4,8,13,21}, {1,5,7,8,10,16,18})`, `({0,1,3,7,14,16,22}, {0,4,5,7,8,11,19})`, `({0,1,3,13,15,18,20}, {2,3,8,9,17,21,22})`, `({0,1,5,6,10,18,19}, {0,2,3,7,9,12,14})`; re-checked in Python with the complementary `M[J^c, I^c]` | **not MDS** (proved) |
| minors of size 7 of `M` | `minors.c` on `M` | none singular (34 938 160 488 column sets) | proved |
| minors of size 8–16 | not computed (≈ 3.1 · 10^13 submatrices) | — | open |
| same search over **BabyBear** (the field the matrix was made for): `M` sizes 4–6, `M^-1` sizes 4–7 | `minors.c -DPRIME=2013265921` | none singular (size 7 of `M^-1`: all 34 938 160 488 column sets non-singular, where KoalaBear has 4 singular orbits) | contrast |
| `charpoly(M)` | Faddeev–LeVerrier, gcd with the derivative, distinct-degree factorisation | square-free (24 distinct eigenvalues); 8 linear and 8 quadratic factors over `F_p` | proved |
| GRS21 Algorithm 1 (eigenspaces and invariance of the inactive subspaces `S_i`, `i ≤ 23`) | as the Poseidon reference script, `s = 1` | passes | proved |
| GRS21 Algorithm 2 (the `M`-orbit of `e_0` spans `F_p^24`) and Algorithm 3 (Algorithm 2 for `M^r`, `r = 2 … 96`) | as the reference script | pass | proved |
| invariant subspace trails through the partial rounds | rank of `[e_0; e_0 M^l; …; e_0 M^{23 l}]` (no non-zero `M^l`-invariant subspace inside `{x_0 = 0}`) and of `[e_0, M^l e_0, …]` (none containing `e_0`), `l = 1 … 96` | full rank 24 for every `l` | proved |
| round numbers | the Poseidon round-number inequalities (statistical, interpolation, three Gröbner bounds, the 2023/537 term) at 128 bits | `(R_F, R_P) = (8, 23)` (minimal: `R_F = 6`, `R_P = 21`, plus the margins `+2`, `×1.075`) | recomputed |

For one S-box per partial round (`s = 1`), the rank conditions are the exact criteria for
infinitely long invariant subspace trails: a trail with the S-box inactive needs a non-zero
subspace inside `{x_0 = 0}` mapped into itself (observability), a trail through the S-box needs a
proper invariant subspace containing `e_0` (controllability, which is what Algorithm 2 tests for
`s = 1`). Both hold for every period up to `4t`.

**Branch number.** A singular `k × k` minor `M[I, J]` is the same as a non-zero `x` supported on
`J` with `(Mx)_I = 0`, i.e. `wt(x) + wt(Mx) ≤ 24`. The four singular 17 × 17 minors give such
vectors with `wt(x) = 17`, `wt(Mx) = 7` (printed by the script): the **differential branch number
is ≤ 24 = t**. `M^T` is circulant and its minors are those of `M` transposed, so the linear branch
number is ≤ 24 as well. Lower bound from the sizes proved non-singular: `wt(x) ≤ 7` or
`wt(Mx) ≤ 6` gives `wt(x) + wt(Mx) ≥ 25`, otherwise both weights are at least 8 and 7, so the
branch number is between 15 and 24; its exact value needs the sizes 8–16.

**Expected under a random model.** If the minors of an unstructured matrix were uniform field
elements, each of the `C(24,k)^2 / 24` circulant orbits of `k × k` minors would vanish with
probability `1/p`: about 631 singular orbits in total (2.3 at size 7 and at size 17, 143 at size
12). The 4 orbits found at size 17 are what that model predicts; over KoalaBear the matrix behaves
like an unstructured one, and the sizes 8–16 very likely hold several hundred more singular
orbits.

## 4. Consequences and options (owner question O17)

The Poseidon design assumes an MDS matrix: the statistical bound behind `R_F = 6 (+2)` uses the
wide-trail argument with branch number `t + 1`, and the argument that "an MDS matrix rules out a
4-round skip" (the reason to prefer MDS layers after ePrint 2026/306) needs it: Khovratovich's
bound for an `m = 4` round skip is `b ≤ 4t/m = t = 24`, which this matrix meets. So that argument
does not cover the Plonky3 KoalaBear width-24 instance; whether a 4-round skip actually exists for
it is open. The algebraic bounds (interpolation, Gröbner) that set `R_P` do not depend on MDS, the
subspace-trail tests pass, and no attack is known. Options:

1. **Keep the Plonky3 instance** (current implementation, as decided by the owner): accept a
   branch number ≤ 24 and rely on the remaining margin; report the finding upstream (Plonky3; the
   matrix is also in their KoalaBear Poseidon1 width 24 and possibly other sizes — the 8, 12, 16,
   32 and 64 matrices were copied the same way and are unchecked over KoalaBear).
2. **A provably MDS matrix**, e.g. the Poseidon paper's own construction (a Cauchy matrix from the
   Grain LFSR after the round constants, as `poseidon1/generate_constants.py` produces and checks
   with Algorithms 1–3), or the Initiative's `1/(i − t − j)`. Plonky3's `Poseidon1` takes only a
   circulant (`Poseidon1Constants::mds_circ_col`); a Cauchy matrix is never circulant (that would
   need `x_{i+1} − x_i` constant around a cycle of length 24), and circulants that are a diagonal
   times a Cauchy matrix need 24th roots of unity, which KoalaBear lacks. So this means an own
   Poseidon1 instance (own permutation code or an upstream extension) — a change of instance that
   conflicts with "unmodified Plonky3 instance" and needs the owner's decision. Cost: the
   transaction AIR is dense already (no change in shape); the native permutation loses the
   convolution speed-up of the circulant.
3. **A circulant designed for KoalaBear** (e.g. with prescribed eigenvalues, as Haböck's matrices
   are for BabyBear) and fully proved MDS: also an own instance, and a full proof over all
   ≈ 3.2 · 10^13 minors needs a construction argument, not search.
4. **The Initiative's width** (16) with its Cauchy matrix would change the sponge geometry
   (rate/capacity, digest sizes, D45, D64) — a much larger change.

## 5. Reproduction

```
python3 -I refimpl/mds/poseidon1_mds_check.py              # all checks, minors up to size 3
python3 -I refimpl/mds/poseidon1_mds_check.py --minors 4   # + size 4 / 20 (≈ 15 min)
gcc -O3 -march=native -fopenmp -o minors refimpl/mds/minors.c
OMP_NUM_THREADS=6 ./minors 7 <c>                           # size 7 of M  (≈ 25 min, 6 threads)
OMP_NUM_THREADS=6 ./minors 7 <first row of M^-1>           # size 7 of M^-1 = size 17 of M
```

Run times on the build server (6 threads, shared, `nice 19`): sizes 4 / 5 / 6 / 7 took < 1 s / 8 s /
≈ 2 min / ≈ 25 min per matrix.

## 6. Decision and the matrix krado uses (2026-11-17)

The owner chose option 2 in its most conservative form: the Poseidon authors' **reference
instance**, i.e. exactly what their script `generate_params_poseidon.sage`
(`extgit.iaik.tugraz.at/krypto/hadeshash`, commit `053a1390`) produces for
`1 0 31 24 3 128 0x7f000001`: `R_F = 8`, `R_P = 23`, the same 744 Grain round constants as
Plonky3, and the Cauchy matrix `M[i][j] = 1/(x_i + y_j)` from the next 48 Grain draws (reduced
mod `p`), which the script's Algorithms 1–3 accept at the first draw. The matrix is MDS by
construction (48 distinct points, no `x_i + y_j = 0`: every square submatrix is a non-singular
Cauchy matrix); `poseidon1_mds_check.py` re-checks the construction, Algorithms 1 and 2 and the
observability/controllability ranks for it (section `cauchy`). The script itself is ported
statement by statement in `refimpl/poseidon_params/generate_params_poseidon.py`; the port
reproduces two parameter sets the authors published in the same repository (BN254 `t = 3`,
`x^5`, and `p = 2^64 − 2^8 − 1`, `t = 24`, `x^3`) and their BN254 test vector, and for krado's
instance its parameter file `poseidon_params_n31_t24_alpha3_M128.txt` is committed and checked
byte for byte (`check_poseidon_params.py`, run by `scripts/check.sh`). Plonky3's own Python port of
the generator (`poseidon1/generate_constants.py`, without `--skip-mds`) yields the same matrix.
Plonky3 is to be informed of this report after krado's publication.
