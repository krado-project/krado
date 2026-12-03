# Audit p1: Poseidon1 permutation, recursion table port, D192, D193

Internal technical review, not an external audit. Cited external sources retain their own attribution.

Independent AI audit of the D191 step 2 / D192 / D193 branch, run before its merge into main (historical-commit-054). Recorded verbatim below, except that local paths and tool notes were removed.

## Disposition

| Finding | Severity | Disposition |
|---|---|---|
| L1 | low | fixed in historical-commit-054 |
| L2 | low | fixed in historical-commit-054 |
| I1 | info | fixed in historical-commit-054 |
| I2 | info | fixed in historical-commit-054 |
| I3 | info | accepted: the table-AIR/π equality is covered by `p0001_w24_table_constants_are_those_of_pi` and the proving tests, as the finding states |
| I4 | info | fixed in historical-commit-066 (branch `cleanup5`, open-items C19): the comments are in `crates/kd-epoch/tests/patches.rs`, not in the vendored patch; they now say that `in_ctl`/`new_start` are not committed but that the prover re-derives the row layout from them, refuses what it cannot represent and proves against the committed preprocessing |
| I5 | info | fixed in historical-commit-054 |
| I6 | info | fixed in historical-commit-054 |

**Audited head:** `historical-commit-010` (`build/p2-recursion`). It is `historical-commit-049` plus one clippy-only test edit in `crates/kd-epoch/tests/patches.rs`, which moved while I was working. Diff base: `build/main` = merge-base `historical-commit-024`.


## Findings by severity

**Critical / high / medium: none.** No soundness, constraint or consensus defect found.

### Low

**L1. The new p0007 "bypass" case only passes in release builds.**
- Where: `crates/kd-epoch/tests/patches.rs:1017-1023`, `catch_unwind(...).expect("no panic").expect("the prover proves …")`.
- Failure scenario: in a debug build, `p3-batch-stark`'s `check_constraints` and `p3-lookup`'s `check_lookups` run inside the prover (they only exist under `debug_assertions`). On this deliberately invalid trace they panic: failed constraints #57–60 (the zero pin of lanes 20..24) and a `WitnessChecks` multiplicity mismatch. The test then fails at line 1022.
- So `cargo test -p kd-epoch --test patches`, or `scripts/check.sh` without `--release` (as `docs/testing.md:3` documents it), fails. The branch gate passes only because `gate.sh` runs `check.sh --release`.
- No soundness impact. The release-mode check that the verifier rejects is a valid negative test. Fix: accept a prover panic under `cfg!(debug_assertions)`, or gate that block to release.
- Verified: on the build server, a debug run of this test → FAILED at patches.rs:1022 "no panic", with the panics listed above.

**L2. Most upstream test shards were not re-run after this rewrite.**
- Where: `vendor/README.md` names the upstream shards as the test procedure. The last recorded run (`docs/benchmarks/epoch-aggregation.md` §10) covered patches 0001–0004 only.
- This change set rewrites 0001/0007/0008 and adds 0010. Patch 0010 adds one public value to every batch proof with lookups, and makes `get_perm_challenges` fail when the witness is missing.
- I ran `p3-recursion --features parallel --lib`: 497 passed, 3 ignored, the same as M8. I also ran `p3-poseidon1-air` (8/8, including `dense_non_circulant_matrix_matches_textbook_permutation`), `p3-poseidon1-circuit-air` (21/21, including all `w24_d1_*`) and the `p3-circuit` w24 tests (8/8). `check.sh` builds none of these.
- Not run by anyone, as far as the docs show: `fri_recursion`, `prepared_recursion`, `protocol_contracts`, `p3-circuit-prover --lib`.
- Unverified risk: `recursion/src/prepared/input.rs:257` ignores `lookup_pow_witness` when computing shapes, so the upstream prepared batch path with lookups may now fail closed. krado does not use that path.

### Info
- **I1.** The headers in `docs/benchmarks/epoch-aggregation-raw/d192-soundness.log` (lines 1, 99, 197, 297) still say `h = 9 143 340`; the script now prints 9 146 924. Every number is identical (M = 35). I re-ran `soundness.sh` and only the headers differ.
- **I2.** `p0001_w24_table_shape` prints the 2 379 distinct constraint constants but does not assert the count. The D193 test asserts CONST rows in (512, 4096]; measured use is 2 544–2 583.
- **I3.** `p0001_w24_table_matches_native_sponge` only runs the circuit executor, which computes with `kd_crypto`'s π. It cannot detect a table-AIR/π mismatch. That equality rests on `p0001_w24_table_constants_are_those_of_pi`, the proving tests and code identity (all three checked below).
- **I4.** The p0007 comments claim the trace's `in_ctl`/`new_start` are not part of the proof. In fact the Poseidon1 prover re-derives the row layout from the trace and refuses or debug-panics. This does not matter for the verifier, whose layout comes from the pinned preprocessing.
- **I5.** `poseidon.rs` (`CAUCHY_XS`) and `public_types.rs` say the matrix points are "Grain draws 745–768 / 769–792". Rejection sampling during the round constants consumes extra draws (≈0.8 % per draw), so the points are really "the next 48 draws after the 744 accepted constants". Wording only.
- **I6.** The keygen log and `epoch-tool` output still label permutation rows "p2". Cosmetic.

## Checked and found correct

**The parameter generator port**
- I fetched the authors' `generate_params_poseidon.sage` at commit 053a1390; its SHA-256 `a451c8b8…` matches the port's header. I compared it statement by statement with `refimpl/poseidon_params/generate_params_poseidon.py`. All of these match:
  - Grain seed bits: 2/4/12/12/10/10 bits, then 30 ones.
  - Taps 62/51/38/23/13/0, 160 warm-up clocks, self-shrinking pairs.
  - n-bit draws with rejection sampling for the constants.
  - Matrix points `F(draw)` = mod p, 2t points (x first, then y), list redrawn on duplicates or any `x+y=0`.
  - Algorithms 1–3, including the original's `if eigenspace[0] not in F: continue`.
  - Round-number search, including the in-loop margin quirk.
- I fetched the authors' published `poseidonperm_x5_254_3.sage`, `poseidonperm_x3_64_24_optimized.sage` and `test_vectors.txt` (commit 208b5a16). The port reproduces their round constants and matrices exactly (direct comparison, not via hashes), accepts both at the first draw, and reproduces the BN254 test vector.
- (8, 23) recomputed by hand from the script's inequalities: minimum R_F = 6, R_P = 21, then +2 and ⌈1.075·21⌉ = 23, giving 215 S-boxes.

**The constants, three ways**
- My own from-scratch Grain → 744 round constants → Cauchy matrix generator matches the JSON exactly: round constants, x, y, matrix rows, all 3 JSON test vectors, and the Rust zero-state vector.
- The round constants equal Plonky3's `KOALABEAR_POSEIDON1_RC_24` (registry 0.9.0-rc.2).
- Plonky3's own `generate_constants.py` (shipped in the crate) gives the same round constants and the same matrix, with the same orientation.
- The x/y arrays are identical in `kd-crypto`, `public_types.rs` and the JSON.

**The matrix**
- 48 distinct points, x∩y = ∅, no `x_i + y_j = 0`, so it is MDS by construction.
- My own check: no M^i (i ≤ 23) is scalar; observability rank is 24 for l = 1..24 and controllability rank is 24 for l = 1..96. Together these are sufficient for GRS Algorithms 1–3 to accept.

**The native permutation (`kd_crypto::poseidon`)**
- Round order ARK → S-box → M, with no initial linear layer. The partial-round S-box is on x₀. M·x is row-major, the same orientation as the authors' `MDS_matrix_field * vector`.
- The three sparse partial-round implementations do the same steps: Plonky3's `partial_permute_state`, the `p3-poseidon1-air` eval and the replica inside the test (first-round constants, m_i, S-box, scalar constant except in the last round, `cheap_matmul`).
- `refimpl/kd_ref/poseidon1{,_fast}.py` equals my independent implementation on 40 random inputs; `Sponge12`, `H` and `H2` also agree.

**Transaction AIR (`kd-circuit/src/poseidon.rs`, `air.rs`)**
- Constant/phase mapping: C[0..3] in phases 0–1, C[4..26] in the phase-2 forms with all 24 constants per round, C[27] on the phase-2→3 transition, C[28..30] in phases 3–4.
- The affine forms are correct and the degree stays 3 (4 when gated by the phase selector).

**Recursion table**
- The compact-D1 `eval` and `eval_interactions` of the new `poseidon1-circuit-air` are semantically identical (names normalised) to main's audited Poseidon2 table, including patches 0007/0008. That covers the capacity zero-pin gate, the 8 capacity sends, chain-start and length tag, Merkle and direction bit, and preprocessed extraction.
- The non-identical parts are only Poseidon2's arity-4 and shared-challenger paths, which are unused here.
- `mds_dispatch` now always multiplies by the dense matrix; `circ_col` is unused. No other circulant or M4/diagonal path remains in krado's code paths.
- All 240 main columns are constrained. The table constants are built like `layer_constants`.
- The parts of patch 0001 that are not table-specific (salt claiming, periodic columns, batch PoW, preprocessed commitment) are byte-identical to the old patch.
- I ran `vendor/verify.sh` locally: both vendored trees equal upstream plus the patches.

**D192 (LogUp proof of work)**
- Native order: domain-separator seed (which includes `lookup_pow_bits`), heights, main commitment, public values, preprocessed commitment, then PoW, then α/β. The in-circuit verifier uses the same order and the same seed.
- In-circuit `check_pow_witness` matches native `check_witness`: it observes the witness, samples one element and checks its low bits; `decompose_to_bits` enforces a canonical decomposition.
- The bus-5 zero padding forces the witness into the base field.
- With 0 bits, `w·w = 0` in the quintic field implies w = 0. Only the TEST parameters use this path; V1 uses 4 bits.
- A missing witness fails closed at circuit build time.
- `lookup_pow_bits` is part of the key descriptor (`system.rs`) and of the transcript seed, and each in-circuit verifier hard-codes its bit count, so a prover cannot pick a lower difficulty.
- The public-input order in `get_values` matches allocation; resource accounting was updated.

**D193 (inner CONST table at 2^12)**
- Fractions recomputed from per-table tuples × heights: 9 146 924 inner and 3 586 092 leaves (44-element statement; +12 for D65 relations). The calculator uses 35·2^18 + 1, which is larger, so it is conservative.
- LogUp term: 128.81 bits under Plonky3's count (S = 8), 132.81 with 4 bits of grinding. Proven soundness is 129.30 / 130.30 bits, with FRI batching as the bottleneck.
- The PUBLIC table uses 410–426 of 512 rows; Poseidon rows are ≤ 102 668 of 131 072.
- The strict-profile test does use `ParamSet::V1` (strict) inner profiles: it asserts heights [12, 9, 18, 17, 14] for I02, B and C.

**Keys and VK_C**
- All 29 key files hash to `keys_v1.rs` (SHA3-256 with the `krado/v1/vkey` prefix) and match `d191-keygen.log`.
- VK_C is equal in `kd-consensus`, `keys_v1` and `refimpl/kd_ref/epoch.py`.

**Python checks and the branch gate**
- Every refimpl checker in `check.sh` passes locally (m1b, d65, m9, p2pool, authsig, `sponge12_check`, `check_poseidon_params`, `run_all` 97/97).
- The branch's own gate on the server ran `check.sh --release` on `historical-commit-010` from a fresh clone: exit 0. That run includes kd-epoch keys (4 passed, including the D193 test and `v1_leaf_and_level_two_keys_regenerate_to_their_pins`) and patches (14 passed). `verify.sh` was identical there too.

**Test diffs**
- The only `#[ignore]` added is the vector-regeneration one.
- The removed asserts were Poseidon2-specific and have Poseidon1 equivalents.
- The two vendored test edits restore upstream text.
- The kd-circuit coverage change only searches for a base transaction whose signature checksum is below 64, for the selectors test.
- p0007's last case changed: the prover now refuses, and the added case proves and is then rejected by the real verifier. It does exercise the verifier, in release (see L1).

## Not checked
- I could not run Sage itself; equivalence rests on porting from the original plus reproducing the authors' published outputs and a third generator.
- Cryptanalytic claims (ePrint 2026/306 figures, the round-skip argument) and the performance numbers.
- The upstream shards `fri_recursion`, `prepared_recursion`, `protocol_contracts` and `p3-circuit-prover --lib`.
- The ignored heavy tests (full regeneration of all 29 V1 keys, `prover_epoch`).

My server targets in `private benchmark working directory (path omitted)` are deleted; only logs and scripts remain. Nothing was committed or pushed.
