# Plonky3 0.8.0: 2→2 transaction circuit benchmark (M2)

> **M3 update:** the production circuit (`crates/kd-circuit`) replaces this prototype; with a
> 5-row Poseidon2 layout, one FRI folding round and a compact encoding, on Plonky3 0.9.0-rc.2 with
> 12-element proof digests (D45, D47), its proven-parameter
> proofs are 257 KB (2→2) and 316 KB (8→2). See [`circuit.md`](circuit.md).

The prototype is in `prototypes/plonky3-tx/`, a standalone Cargo project that is not part of the
workspace. It implements the statement of the historical prototype statement: constraints 1–11 of spec 04 §4.2
for shape 2→2, the brief's exact Poseidon2 sponge, `H2` and depth-32 Merkle tree, the full
public statement absorbed by Fiat–Shamir, and zero knowledge on. It has a negative test for
every constraint and one for tampered public inputs.

Raw logs are in `docs/benchmarks/plonky3-raw/`:

| file | content |
|---|---|
| `server-bench-2.log` | **primary** build-server run, server otherwise idle: build, tests, soundness reports, all benchmarks |
| `server-bench-1.log` | first server run; it overlapped with the Stwo agent's benchmarks, numbers within ~10 % of run 2 |
| `project-soundness-calculator.log` | output of `refimpl/soundness/fri_soundness.py` for every set |
| `recursion-probe.log` | upstream Plonky3-recursion examples, for the recursion estimate |
| `local-bench.log` | local run on a 16-core desktop that other jobs were also using |

## 1. Results

Build server (run 2, 02:41–02:55 UTC, no other job writing logs): Intel Xeon E5-2695 v4 @
2.10 GHz, 36 vCPU, Debian 13, rustc 1.99.1 stable, `RUSTFLAGS="-C target-cpu=native"` (AVX2),
release build. Each prove time is the median of 20 runs and covers trace generation plus proving.
Verify time is the median of 100 runs on one core. Peak RSS is "Maximum resident set size" from
`/usr/bin/time -v` for the single-threaded benchmark process, which also verifies.

| set | log_blowup | queries | grinding (query/batch/fold/OOD) | trace rows N | proven bits (project calc / p3-security) | proof size | prove, 36 threads | prove, 1 thread | prove, 1 thread, no grinding | peak RSS (1 thread) | verify, 1 core |
|---|---|---|---|---|---|---|---|---|---|---|---|
| **U2** | 2 | 162 | 20/0/0/0 | 512 | 128.76 UDR / 128 UDR | **488–492 KiB** | 159 ms | 542 ms | 245 ms | 13.7 MB | 60 ms (20 ms*) |
| **U3** | 3 | 132 | 20/0/0/0 | 512 | 128.53 UDR / 128 UDR | **430 KiB** | 174 ms | 621 ms | 348 ms | 22.2 MB | 58 ms (20 ms*) |
| **U4** | 4 | 120 | 20/0/0/0 | 512 | 128.48 UDR / 128 UDR | **411–414 KiB** | 180 ms | 965 ms | 559 ms | 38.1 MB | 57 ms (19 ms*) |
| J4 | 4 | 60 | 20/16/4/4 | 256 | 128.80 Johnson, BCHKS25 only / 128 Johnson | 209–210 KiB | 164 ms | 644 ms | 310 ms | 21.2 MB | 48 ms (11 ms*) |
| J5 | 5 | 48 | 20/16/4/4 | 128 | 128.33 Johnson, BCHKS25 only / 128 Johnson | 171 KiB | 158 ms | 732 ms | 299 ms | 21.0 MB | 47 ms (9 ms*) |

\* Verify time after subtracting the symbolic AIR analysis, see §6.4. The 0.8.0 verifier repeats
that analysis on every call: 35–40 ms of it on this server and about 15 ms on the desktop.
It depends only on the AIR, so a node could cache it, but the public API cannot.

* **U sets** are the parameter sets recommended by `refimpl/soundness/fri_soundness.py`, the
  project calculator. They use unique decoding with its default BCIKS20 bounds and only query
  grinding. They reach 128 proven bits under both calculators and are the normative candidates.
  Set A of the calculator (log_blowup 1, 266 queries) **cannot be built**, see §4.
* **J sets** use the Johnson regime. They reach 128 bits only with the optional BCHKS25 bound of
  the project calculator, or with Plonky3's own `p3-security` calculator (DKT26 Johnson-regime
  MCA). Under the calculator's default BCIKS20 bound they reach 117 / 115 bits. They are listed
  to show what the Johnson regime would buy; they are not normative under D6.

Without `-C target-cpu=native` the multithreaded times rise by about 30–45 % (212–263 ms). The
single-threaded times rise to 2.9–5.7 s. Almost all of that increase is the 20-bit grinding,
which falls back to scalar Poseidon2, so a phone needs a SIMD (NEON) build. Generic-build verify
is 51–74 ms. Single-threaded proving without grinding is 0.24–0.56 s, and the 2^20 query
grinding adds about 0.3–0.4 s on average (it is a geometric random variable, so individual runs
vary a lot). See §6 for the full tables.

The local desktop, with other jobs running, gave similar or faster single-core verify times
(28 ms total, about 12 ms without the symbolic analysis) and comparable prove times
(`local-bench.log`).

**Goals of spec 04 §4.1**

*The goals as of M2 (D19). Since D198 (2026-11-20) the size goal is ≤ 320 KB and the
verification goal < 60 ms on one core.*

* **Proof size:** goal ≤ 120 KB, acceptable ≤ 250 KB. The U sets (413–489 KiB) are **not
  acceptable**. The J sets (169–209 KiB) are acceptable, but not proven-normative.
* **Proving:** goal < 2 s and < 1 GB on a phone. Server single-core time is 0.54–0.97 s and peak
  RSS is ≤ 43 MB, so this is plausible with a NEON build.
* **Verification:** goal < 15 ms on one desktop core. Only with the per-call symbolic analysis
  cached; otherwise it is 20–28 ms on the desktop and 45–67 ms on the server.

## 2. Versions and toolchain

* Plonky3 **0.8.0** from crates.io (released 2026-09-23), the latest stable release; 0.9.0-rc.2
  is out. Every `p3-*` dependency is pinned with `=0.8.0`: air, challenger, commit, dft, field,
  fri, koala-bear, matrix, maybe-rayon (feature `parallel`), merkle-tree, poseidon2,
  poseidon2-air, security, symmetric, uni-stark, util. Nothing comes from 0.9.0-rc or git.
* Other dependencies: rand =0.10.3, bincode =1.3.3 (proof serialization), rayon 1,
  serde 1, tracing-subscriber 0.3 (optional span profiling, `P3_TRACE=1`).
* About 89 crates in the normal dependency tree. License: MIT OR Apache-2.0.
* **Stable Rust.** It builds with rustc 1.96.1 (local) and 1.99.1 (server). The p3 crates use
  edition 2024 and declare no `rust-version`.
* Clean release build of the prototype: 30 s generic, 35 s native on the server.
* Plonky3 was audited by Least Authority in 2024 (report July 2024, updated November 2024). The
  0.8.0 release itself is not audited. CVE-2026-46654, a Fiat–Shamir binding flaw fixed in
  0.4.3 / 0.5.3, is an example of the kind of issue found later. Plonky3-recursion is
  explicitly unaudited.

## 3. What was implemented

### 3.1 Hashes (`src/hash.rs`)

* `π` is `default_koalabear_poseidon2_24()`: KoalaBear, width 24, x³ S-box, Plonky3's reference
  constants.
* `Hs(ds, x)`: rate 14, capacity 10, `state[14] = ds`, absorb `[len(x)] ‖ x` by addition in
  zero-padded chunks of 14, permute after every chunk, output `state[0..8]` or `state[0..10]`.
* `H2(a, b) = first10(π(a‖b‖0⁴) + (a‖b‖0⁴))`.
* Merkle tree: depth 32, bit k = 0 means the current node is the left child.
* Unit tests cover the Plonky3 width-24 test vector, chunking and a hand-rolled sponge.

**Poseidon2 round numbers.** Plonky3 0.8.0 uses R_F = 8 (4 + 4) and R_P = 23 for width 24
(20 for width 16, 31 for width 32). The constants come from a Grain LFSR with
`field_type=1, alpha=3, n=31, t=24, R_F=8, R_P=23`. I re-derived the round numbers with the
inequalities of the Poseidon2 authors' round-number script:

* statistical, interpolation and three Gröbner bounds, plus the 2023/537 binomial bound;
* M = 128, then the reference security margin of +2 R_F and ×1.075 R_P.

`prototypes/plonky3-tx/scripts/poseidon2_rounds.py` (run with `python3 -I`) gives

```
KoalaBear t=16 alpha=3 M=128: bound-satisfying minimum (R_F, R_P)=(6,18); with reference margin: R_F=8, R_P=20
KoalaBear t=24 alpha=3 M=128: bound-satisfying minimum (R_F, R_P)=(6,21); with reference margin: R_F=8, R_P=23
KoalaBear t=32 alpha=3 M=128: bound-satisfying minimum (R_F, R_P)=(6,28); with reference margin: R_F=8, R_P=31
```

These match Plonky3 exactly, so the rounds are not reduced. Note that the in-source comment in
p3-koala-bear about an interpolation bound of 79 is misleading, but the shipped numbers are
right. The spec's provisional extra margin (+2 R_F, +10 % R_P, 01 §1.2) is **not** applied,
because it needs non-standard constants. If D19 keeps that margin, it would be R_F = 10,
R_P = 26 with newly generated constants. The test vector checked here is Plonky3's own, so
this is a self-consistency check only. An independent check against a reference implementation
belongs to M1b.

### 3.2 AIR (`src/layout.rs`, `src/air.rs`)

**One Poseidon2 permutation per row.** The permutation columns are those of
`p3-poseidon2-air` (`Poseidon2Air`, S-box degree 3, no extra registers). It is embedded through
`SubAirBuilder` and takes 239 columns per row. Next to them sit 35 register columns:

| register | width | holds |
|---|---|---|
| `NK` | 8 | `nk`, constant within an input |
| `RHO` | 8 | input `rho` or `rho_out_j`, constant within a segment |
| `VALS` | 16 | value limbs of in0, in1, out0, out1, global |
| `D` | 2 | dummy flags, global |
| `BIT` | 1 | Merkle position bit |

In total: **274 main columns, 113 used rows** (92 permutations, 20 range-check rows, 1 balance
row), padded to N = 128/256/512.

| rows | content |
|---|---|
| per input (42) | NK, AK, OK1, OK2, PD, CM1, CM2, CM3, MERKLE×32, NF1, NF2 |
| per output (4) | RHO, OCM1, OCM2, OCM3 |
| RC×20 | 16-bit decomposition of each value / fee limb in the permutation-input cells |
| BAL | carry bits (c_k + 16 in 5 bits) and the four limb equations |

* Row selectors are **periodic columns** (51 of them, period N). They are never committed,
  which keeps the selectors out of the proof.
* Rows are linked by `next.in = f(local.out, registers)` under the selector of the next row's
  type. Free witness values (sk, d, rcm, pd_j and the Merkle siblings) live directly in
  permutation-input cells.
* Merkle rows enforce `(1−b)(left−cur) = 0` and `b(right−cur) = 0`, where `cur` is the previous
  `H2` output (with feed-forward). The other half of the input is the sibling.
* Range checks (constraint 10) use **binary decomposition, not a lookup**. With 20 limbs a
  LogUp table of 2^16 rows (or 2^8 with two lookups per limb) would be far larger than the
  128–512-row trace.
* The balance (constraint 11) uses signed carries `c_k ∈ [−16, 16)`, enforced through 5 bits
  of `c_k + 16`, exactly as in spec 04 §4.2.
* `txid` and `pool_id` are bound only through Fiat–Shamir. uni-stark observes every public
  value before the first challenge (`StarkProverTranscript::constraint_phase`). The other
  public values are also tied to the trace by constraints.

Shape: **771 constraints, max degree 3**. Under ZK the prover sizes the quotient for degree
3 + 1, which gives **8 quotient chunks**. One FRI instance batches
**648 polynomials**: 2·(274 + 5 random) trace openings at ζ and ζg, plus 8·(5 + 5) quotient,
plus 5 + 5 randomizer.

### 3.3 Proof-system configuration (`src/config.rs`)

* `StarkConfig<HidingFriPcs<KoalaBear, Radix2DitParallel, ValMmcs, ExtensionMmcs, StdRng>,
  QuinticTrinomialExtensionField<KoalaBear>, DuplexChallenger<KoalaBear, Poseidon2<24>, 24, 14>>`.
* `ValMmcs = MerkleTreeHidingMmcs<…, PaddingFreeSponge<π, 24, 14, 10>,
  TruncatedPermutation<π, 2, 10, 24>, StdRng, 2, 10, 5>`. Merkle digests have **10 elements**,
  the tree is binary, and each leaf is salted with 5 elements (155 bits). Multi-openings use
  Plonky3's pruned Merkle paths.
* `num_random_codewords = 5`, the minimum (the extension degree).
* Hiding randomness is seeded from the OS (`rand::make_rng::<StdRng>()`). Tests use fixed
  seeds.
* Proofs are serialized with bincode 1 (fixed-width; 4 bytes per base element, 8-byte vector
  length prefixes), deserialized, and the deserialized proof is the one verified.

CLI (`cargo run --release -- <info|bench|sweep> …`):

| group | options |
|---|---|
| FRI | `--log-blowup`, `--queries`, `--arity` (log2), `--final-poly` (log2), `--cap` |
| grinding | `--query-pow`, `--batch-pow`, `--commit-pow` (per fold), `--ood-pow` |
| ZK, trace | `--random-codewords`, `--height` |
| runs | `--threads`, `--prove-iters`, `--verify-iters`, `--dummy` (1 real + 1 dummy input), `--seed`, `--zero-pow` (timing only) |
| sweep | `--target` |

`info` prints every soundness parameter and the full p3-security report.
`scripts/sets.sh` defines the named sets. `scripts/bench_all.sh`, `scripts/server_run.sh`,
`scripts/info_all.sh` and `scripts/project_soundness.sh` reproduce everything in this document.

### 3.4 Witness generation and tests

`TxWitness::random` produces an honest random transaction:

* two real inputs in one depth-32 tree with random siblings (the two paths share every node
  above their split level);
* or, with `--dummy`, one real input and one dummy input.

Values are random u64 with exact balance.

`tests/circuit.rs` contains 22 tests. They pass in debug, where the prover also runs the
constraint checker, and in release, where it does not, so the verifier alone must reject. They
pass both locally and on the server.

* **Honest:** two real inputs; real + dummy; borrow-heavy limbs with u64::MAX values; the
  generator balances.
* **Negative.** Each test builds a trace that keeps every relation honest except one. It then
  asserts three things:
  1. the full AIR reports failures;
  2. the AIR with **only that constraint group removed** accepts the trace (it even proves and
     verifies), so no other constraint is violated;
  3. proving with the full AIR fails, or the proof is rejected.

| # | test(s) | violation |
|---|---|---|
| 1 | `c1_wrong_nk`, `c1_ak_from_other_sk` | nk register ≠ Hs(DS_NK, sk); ak from a different sk |
| 2 | `c2_wrong_ok` | pd absorbs ok ≠ Hs(DS_OK, …) |
| 3 | `c3_wrong_pd` | cm absorbs pd ≠ Hs(DS_PD, …) |
| 4 | `c4_wrong_input_commitment` | Merkle leaf ≠ Hs(DS_CM, …) |
| 5 | `c5_nf_with_another_key` | nf from a key ≠ nk |
| 6 | `c6_path_to_different_root`, `c6_dummy_with_nonzero_value` | wrong root; dummy with v ≠ 0 |
| 7 | `c7_dummy_not_boolean`, `c7_position_bit_not_boolean` | dummy = 2; a position bit = 2 |
| 8 | `c8_rho_not_derived_from_nf0` | rho_out ≠ Hs(DS_RHO, nf0‖j), both outputs |
| 9 | `c9_wrong_output_commitment` | wrong cm_out |
| 10 | `c10_value_overflow_mod_p` | out0 limb = p − 1, i.e. inflation balanced mod p |
| 10 | `c10_limb_not_canonical`, `c10_fee_limb_out_of_range` | limb or fee limb = 2^16 |
| 11 | `c11_balance_off_by_one` | balance off by one |
| 11 | `c11_carry_out_of_range` | all limbs < 2^16 and balanced mod p, but only with huge carries |
| — | `tampered_public_inputs_rejected` | one element changed after proving, for each of pool_id, root, nf0, nf1, cm_out0, cm_out1, fee, txid (first and last) |

## 4. Framework capabilities against the brief / spec 04 §4.1

| requirement | Plonky3 0.8.0 |
|---|---|
| Quintic challenge field | **Yes.** `QuinticTrinomialExtensionField<KoalaBear>` (X⁵ + X² − 1), \|K\| = p⁵ ≈ 2^154.9, two-adic, works with uni-stark, FRI and hiding FRI. Degree 4 (≈ 2^124) and 8 (≈ 2^248) also exist. |
| 10-element Merkle digests | **Yes.** `MerkleTreeMmcs` / `MerkleTreeHidingMmcs` take any digest length. Width-24 Poseidon2 sponge (rate 14), `TruncatedPermutation<π, 2, 10, 24>` compression. Paths are pruned across queries. |
| ZK | **Yes.** `HidingFriPcs` (randomised trace of height 2N, ≥ D random codewords, randomising polynomial) with `MerkleTreeHidingMmcs` (salted leaves). Plonky3 enforces a **masking budget N ≥ 2·(queries + 5·2)**. With 120–162 queries this forces N = 512 although 113 rows are used, which makes proving about 4× more expensive. |
| ZK + low blowup | With ZK the quotient degree is constraint degree + 1. The Poseidon2 x³ S-box gives degree 3 (`Poseidon2Air` has no degree-2 variant for x³), so log_blowup ≥ 2. **Set A (log_blowup 1, 266 queries) is impossible** with this AIR. |
| Proven soundness | `p3-security` (new in 0.7/0.8): proven UDR and Johnson-regime reports (2024/1553 + DKT26 MCA + BCHKS25), conjectured and legacy reports. **Grinding sites exist before the batching challenge, every FRI fold, the OOD point and queries**, so the README of the project calculator is outdated on this point: Plonky3 *does* grind before the DEEP and batching challenges. ALI (constraint-combination) grinding is not available. |
| Fiat–Shamir over all public inputs | Yes. The transcript absorbs the AIR shape, commitments and every public value before α. |
| Lookups | `p3-lookup` / `p3-batch-stark` (LogUp). Not used, see §3.2. |
| WHIR | `p3-whir` 0.8.0 has `WhirProver` and `HidingWhirPcs`, but only as **multilinear** PCSs. The only STARK that consumes them, `p3-multi-stark` 0.8.0 (SuperSpartan-style), has **no zero-knowledge** and does not use the hiding PCS. A WHIR configuration would therefore violate the ZK requirement and would be a different prover, not the same AIR. **Not benchmarked.** STIR (`p3-stir`) is likewise non-hiding. |

## 5. Soundness parameters

Everything needed for an independent calculation, printed by `plonky3-tx info …`:

| parameter | value |
|---|---|
| field | KoalaBear p = 2^31 − 2^24 + 1, extension degree 5, \|K\| ≈ 2^154.9 |
| trace | 113 used rows, padded to N = 512 (U sets), 256 (J4), 128 (J5); committed height 2N with ZK |
| columns | 274 main + 5 random (ZK) per matrix; 51 periodic (not committed); 0 preprocessed |
| constraints | 771, max degree 3 (+1 for ZK), 8 quotient chunks, 2 opening points (ζ, ζg) |
| batched polynomials | N_b = 648 |
| FRI | arity 8 (max_log_arity 3, last round arity 2), final polynomial degree 0, rate 2^−log_blowup |
| hash | 10-element Poseidon2 digests (κ ≈ 310 bits); p3-security is credited only 128-bit collision resistance, so its reports cap at 128 |

### 5.1 Project calculator

`refimpl/soundness/fri_soundness.py`, taken from main at historical-commit-031, was run with this exact shape:

```
python3 -I fri_soundness.py --p koalabear --ext-degree 5 --columns 279 --constraints 771 \
  --constraint-degree 4 --quotient-chunks 8 --batched-polys 648 --fold-arity 8 --final-degree 0 \
  --trace-log <log2(2N)> --log-blowup <lb> --queries <q> --grinding 20 [J: --grind-batch 16 \
  --grind-commit 4 --grind-deep 4 --gap-bound bchks25]
```

The full output is in `project-soundness-calculator.log`; `scripts/project_soundness.sh` runs it.

| set | regime | bottleneck | λ (bits) | QROM (work-normalised) |
|---|---|---|---|---|
| U2 | UDR | query phase | **128.76** | 64.9 |
| U3 | UDR | query phase | **128.53** | 64.8 |
| U4 | UDR | query phase | **128.48** | 64.7 |
| J4 (BCHKS25) | Johnson, m = 4 | — | 128.80 | 64.9 |
| J5 (BCHKS25) | Johnson, m = 3 | — | 128.33 | 64.7 |
| J4 / J5 (BCIKS20, default) | Johnson | FRI batching | 116.95 / 115.45 | 59.0 / 58.2 |

In the U sets the batching term (N_b − 1)·n/q gives 133.6 / 132.6 / 131.6 bits. That leaves a
3–5 bit margin before any batching grinding is needed. The arity-8 folds are 131.6–134.6 bits.

### 5.2 Plonky3 `p3-security` (proven report, from `info`)

UDR terms for the U sets:

| set | ALI | DEEP | LDT | batching | → |
|---|---|---|---|---|---|
| U2 | 144.4 | 140.8 | 129.8 | 132.7 | 128 (hash cap) |
| U3 | 144.4 | 140.8 | 129.5 | 131.7 | 128 (hash cap) |
| U4 | 144.4 | 140.8 | 129.5 | 130.7 | 128 (hash cap) |

For the J sets the Johnson (LDR) terms are LDT 128.05 / 128.39 and batching 133.5 / 133.9.
Their UDR value is only 74 / 65. The two calculators agree for the U sets to 0.1 bit.

### 5.3 Rule of thumb vs proven

The Johnson-regime rule of thumb, log_blowup/2 bits per query plus grinding, would suggest

| log_blowup | queries |
|---|---|
| 2 | 108 |
| 3 | 72 |
| 4 | 54 |
| 5 | 43 |

The J sets come close to this (60 and 48 queries). They rely on Johnson-regime proximity-gap
theorems from 2025–2026 (BCHKS25, DKT26), and need grinding before the batching (16 bits), fold
(4 bits each) and OOD (4 bits) challenges. Under the project calculator's default (BCIKS20) only
unique decoding reaches 128 bits with a quintic field, which requires 120–162 queries. That is
why the normative U-set proofs are 2–2.5× larger.

## 6. Benchmark details

### 6.1 Commands

```
# server, inside private benchmark working directory (path omitted)
nohup scripts/server_run.sh > private benchmark working directory (path omitted) 2>&1 &
# which runs, per set S in {U2,U3,U4,J4,J5} and per binary (native, generic):
target-*/release/plonky3-tx bench $(scripts/sets.sh S) --prove-iters 20 --verify-iters 100
RAYON_NUM_THREADS=1 target-*/release/plonky3-tx bench $(scripts/sets.sh S) --threads 1 --prove-iters 20 --verify-iters 100
target-native/release/plonky3-tx bench $(scripts/sets.sh S) --zero-pow ...   # compute-only timing
```

At first GNU `time` was not installed on the server, and I did not install packages outside the
work directory. The binary therefore also prints `VmHWM` from `/proc/self/status`. Another agent
installed `time` during run 1, so run 2 has both. For single-threaded runs they agree within
1 MB. For multithreaded runs VmHWM is a few MB higher.

### 6.2 Server, native (`-C target-cpu=native`), run 2

| set | prove, 36 threads | prove, 1 thread | verify, 36-thr / 1-thr process | proof bytes (36 / 1 thr run) | max RSS from `time -v` (36 / 1 thr) |
|---|---|---|---|---|---|
| U2 | 158.6 ms | 542.3 ms | 67.1 / 60.4 ms | 503 621 / 499 701 | 12.3 / 13.7 MB |
| U3 | 174.4 ms | 620.6 ms | 62.7 / 58.5 ms | 440 901 / 440 301 | 20.8 / 22.2 MB |
| U4 | 179.7 ms | 965.3 ms | 65.1 / 57.5 ms | 423 821 / 420 381 | 37.0 / 38.1 MB |
| J4 | 164.1 ms | 644.4 ms | 53.1 / 47.5 ms | 213 985 / 215 145 | 20.0 / 21.2 MB |
| J5 | 157.7 ms | 732.3 ms | 52.1 / 47.1 ms | 174 713 / 175 633 | 20.7 / 21.0 MB |

Grinding disabled (`--zero-pow`), compute only:

| set | 36 threads | 1 thread |
|---|---|---|
| U2 | 152.9 ms | 244.8 ms |
| U3 | 159.7 ms | 348.0 ms |
| U4 | 177.3 ms | 559.2 ms |
| J4 | 149.5 ms | 309.6 ms |
| J5 | 146.2 ms | 298.5 ms |

Multithreading barely helps: the trace is tiny (128–512 rows), so fixed costs and the serial
transcript dominate. Run 1, which overlapped with the Stwo benchmarks, gave single-thread times of
661 / 648 / 844 / 697 / 584 ms.

### 6.3 Server, generic (no target-cpu), run 2

| set | prove, 36 threads | prove, 1 thread | verify (1 thr) | proof bytes |
|---|---|---|---|---|
| U2 | 211.8 ms | 4 322.5 ms | 73.3 ms | 505 621 |
| U3 | 228.1 ms | 2 920.6 ms | 69.6 ms | 438 541 |
| U4 | 263.0 ms | 5 715.7 ms | 68.7 ms | 420 621 |
| J4 | 233.3 ms | 3 472.5 ms | 54.1 ms | 214 785 |
| J5 | 234.7 ms | 3 253.9 ms | 51.2 ms | 171 993 |

### 6.4 Where the bytes and the milliseconds go

Proof-size breakdown in bytes (bincode, run 1 with `--zero-pow`; run 2 matches to within 1 %):

| set | committed-row openings | Merkle paths + salts | FRI fold values | FRI Merkle | OOD values | other |
|---|---|---|---|---|---|---|
| U2 | 255 984 | 123 456 | 76 496 | 31 152 | 11 960 | ~1.5 k |
| U3 | 208 584 | 122 256 | 62 336 | 32 672 | 11 960 | ~1.5 k |
| U4 | 189 624 | 129 648 | 56 672 | 38 104 | 11 960 | ~1.5 k |
| J4 | 94 824 | 63 528 | 26 664 | 16 488 | 11 960 | ~1.5 k |
| J5 | 75 864 | 52 800 | 17 496 | 14 392 | 11 960 | ~1.5 k |

* The opened rows, about 1.58 KB per query (279 trace + 80 quotient + 10 randomizer elements),
  are almost half of every proof. This is a consequence of the one-permutation-per-row layout.
* Spreading each permutation over 4 rows (the U sets need N = 512 rows for the hiding budget
  anyway) would cut the width to about 120. My estimate is about 0.6 KB less per query:
  U3 ≈ 355 KB, J5 ≈ 140 KB. That is an AIR design choice independent of the framework.
* FRI arity, final-polynomial length and Merkle caps change the size by at most about 10 %. A
  sweep for U3 (`scripts/size_sweep.sh`) ranged from 396 KB (arity 2^3 or 2^4, final poly 2^6)
  to 495 KB (binary folding).

Verify: about 35–40 ms (server) or 15 ms (desktop) per call goes to
`get_log_num_quotient_chunks`. That function evaluates every constraint symbolically to infer the
degree, and the Poseidon2 partial-round expressions are large DAGs. The rest — Merkle hashing
of the opened rows, FRI checks and the OOD constraint evaluation — takes 8–26 ms on the server
and 5–13 ms on the desktop.

## 7. Recursion (epoch circuit)

How a proof of this circuit would be verified inside another proof:

* **Crates.** The upstream recursion work is the separate repository
  `github.com/Plonky3/Plonky3-recursion`, crates `p3-circuit`, `p3-circuit-prover` and
  `p3-recursion`. The crates.io releases are 0.1.0 from 2025. `main` was at commit `3a69ba6`
  (2026-10-17) and is tracked against **p3 0.9.0-rc.2**, not 0.8.0.
* **Approach.** A circuit builder (add/mul/connect plus a Poseidon2 permutation table) expresses
  the uni-stark / batch-stark verifier, including in-circuit FRI. That circuit is proven with a
  batch-STARK. The repository supports multi-layer recursion and 2-to-1 aggregation, which is
  exactly the binary tree of 04 §4.5, with mixed child kinds.
* **Maturity.** "Under active development and hasn't been audited yet … not for production."
  Field extensions are "not fully parametrizable".
* **Gaps for this project.**
  * Quintic recursion exists, but **"quintic ZK is not yet wired up"**: the quintic path
    rejects HidingFriPcs proofs.
  * ZK recursion works only for batch-STARK base proofs over the quartic extension.
  * The keccak example states that uni-stark base proofs have no ZK path.

  Verifying our ZK, quintic, uni-stark transaction proofs inside the epoch circuit is therefore
  **not supported today**. We would need the transaction AIR as a single-table batch-STARK (an
  easy port) and the quintic-ZK verifier gadget, which is missing upstream. The epoch proof
  itself needs no ZK.
* **Estimated cost.** The in-circuit work per child proof is about one Poseidon2 row per hash:
  * leaf hashing: ⌈369/14⌉ ≈ 27 permutations per query for the three opened rows;
  * Merkle paths: ~3 trees × ~6–7 unpruned levels;
  * FRI: ~4 rounds × (leaf + path).

  That is roughly 70–90 permutations per query, so 9–14 k Poseidon2 rows for the U sets
  (120–162 queries) and 4–5 k for the J sets. On top come ~10^4–10^5 extension-field ALU
  operations: the 771-constraint OOD evaluation, FRI folding and the 51 periodic-column
  evaluations. A 2-to-1 node then verifies two such proofs, so its traces are around 2^15–2^17
  rows.
* **Measurement.** The upstream examples were run on the build server; the measured layer cost
  is in `recursion-probe.log` and summarised below.

Probe setup: Plonky3-recursion `3a69ba6`, `--profile optimized`, `-C target-cpu=native`, on the
build server. The upstream defaults differ from ours:

* conjectured 124-bit security, `log_blowup` 2, query PoW 15;
* width-16 Poseidon2 with 8-element digests.

They are therefore a lower bound for our proven, 10-element-digest parameters. The log only
kept the last layer of each multi-layer run.

| run | layer | recursion circuit (ALU rows / Poseidon2 rows) | prove layer | layer proof | verify |
|---|---|---|---|---|---|
| Keccak uni-STARK base, quintic, non-ZK | 1st (verifies the base proof) | 72 414 / 23 656 | **8.45 s** | 305 KB | 22 ms |
| Fibonacci batch-STARK base, quintic, non-ZK | 1st | 6 823 / 5 568 | 1.12 s | 264 KB | 16 ms |
| quintic, non-ZK | 3rd (verifies a recursion proof) | 14 514 / 13 843 | 2.3 s | 287 KB | 17–18 ms |
| Fibonacci, **ZK**, quartic | 1st / 3rd | 7 432 / 8 192, then 13 727 / 16 384 | ≈ 2.6 s / ≈ 5 s (from span percentages) | 319 / 339 KB | 18 ms |

**Assessment.** Our transaction proof has 120–162 queries over 279 + 80-element rows. Its
first recursion layer should look like the Keccak case: several seconds on 36 vCPU, a 2^16–2^17
row ALU table and a 2^14–2^15 row Poseidon2 table. With J-set parameters it would be roughly
2.5× cheaper.

A 2-to-1 aggregation node verifies two layer proofs. That costs on the order of 5 s, and the
depth of the tree is log2(m). For an epoch of m transactions this comes to about m·(5–10)
CPU-seconds on this server class, parallelisable across machines as 04 §4.5 intends.

The recursion path is credible in design, has 2-to-1 aggregation and is actively developed. It
is not production-ready for this project for three reasons:

* it is not audited;
* it targets 0.9.0-rc, not 0.8.0;
* the specific combination we need, quintic + ZK uni-STARK child proofs, is not wired up.

## 8. Deviations from the brief

1. **Set A (log_blowup 1 / 266 queries) cannot be built.** ZK needs quotient degree
   ≤ blowup, and Plonky3's Poseidon2 AIR has degree 3 for the x³ S-box. Instead I benchmarked
   U2–U4 plus two Johnson sets.
2. **Trace height 512 for the U sets**, not the 128 the circuit needs. This is Plonky3's
   hiding-FRI masking budget N ≥ 2·(q + 10).
3. **Range checks** use binary decomposition in otherwise unused permutation-input cells of 20
   dedicated rows, not a lookup argument. The carry check uses 5-bit decompositions of
   c_k + 16, which is equivalent to the spec's `[0, 2C)` check.
4. **Poseidon2 safety margin** (+2 R_F / +10 % R_P, provisional in 01 §1.2) is not applied;
   standard R_F = 8, R_P = 23 are used.
5. **The Merkle hash inside the proof** is Plonky3's `PaddingFreeSponge` (overwrite-mode,
   rate 14) for leaves and `TruncatedPermutation` (no feed-forward) for nodes. Both use the same
   π and 10-element digests, but they are not the brief's `Hs`/`H2`, which only bind the
   statement hashes. `p3-security` is credited only 128 bits of collision resistance.
6. **WHIR** is not benchmarked (no ZK STARK over WHIR in 0.8.0).
7. **Peak RSS** in run 1 comes from VmHWM, because GNU time was absent on the server at first.
   Run 2 has both VmHWM and `/usr/bin/time -v`.
8. **The local machine was shared** with other jobs, so local numbers are indicative only.
   Server run 1 overlapped with the Stwo agent's benchmarks. Run 2 was repeated when the server
   was idle and is the one quoted.
