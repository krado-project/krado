# M2 benchmark — Stwo (Circle STARK over M31)

Prototype: [`prototypes/stwo-tx/`](../../prototypes/stwo-tx/) (standalone Cargo project, excluded
from the workspace). Statement: the 2→2 transaction circuit of spec 04 §4.2 exactly as in
the historical prototype statement described below. Brief requirements that Stwo 2.3.0 cannot meet are listed
in §2. The deviations from the brief are listed in §9.

## 1. Summary

| | Result |
|---|---|
| Framework | `stwo` / `stwo-constraint-framework` **=2.3.0** (crates.io; git `3e233e8f`, 2026-06-25), Apache-2.0 |
| Toolchain | **nightly** `nightly-2026-01-15` (rustc 1.94.0-nightly 86a49fd71). This is the toolchain pinned by Stwo's own `rust-toolchain.toml`. Stable Rust cannot build the prover, because `stwo/prover` uses `portable_simd`, `iter_array_chunks` and `slice_ptr_get`. |
| Field / hash | M31, Poseidon2 width 24 (R_F = 8, R_P = 22, constants of Plonky3 `p3-mersenne-31` 0.8.0). Native hashing and the in-circuit permutation agree on the reference vector and on 200 random inputs. |
| Trace | one component, 2^8 rows × 264 main + 23 preprocessed + 8 interaction columns. 615 constraints, max degree 3. 92 Poseidon2 permutations at 2 rows each. |
| Proof size | **199–232 KB** (bincode) for parameter sets that reach the proven ceiling |
| Prove, 36 threads | **39–55 ms** without PoW. **~0.2 s** with 24-bit PoW. 81 ms with 16-bit PoW (set D). |
| Prove, 1 thread | **36–82 ms** without PoW (Blake2s Merkle). 24-bit PoW adds **~1.3 s** on average. Set D (16-bit PoW) proves in **73 ms**. See §5. |
| Peak RSS | **7.5–28 MB** |
| Verify, 1 core | **4.3–5.4 ms** with Blake2s Merkle. **18.6–24.8 ms** with the Poseidon2 wide-digest Merkle (scalar Poseidon2). |
| Proven soundness | **≤ 104 bits**. ≥ 128 is **not reachable** with QM31. Limiting term: FRI batching with powers (N_b·\|D\|/\|K\|, unique decoding). DEEP/ALI/LogUp terms are ≈ 114 bits. See §3. |
| 10-element Merkle digests | **yes**. Implemented as a custom `MerkleChannel`: Poseidon2-W24 leaves/nodes with 310-bit digests. Stwo's built-in options are Blake2s-256 and Poseidon252. |
| Zero knowledge | **not available** in Stwo 2.3.0 (no trace masking, no salted leaves) |
| Recursion | possible through StarkWare's `stwo-circuits` stack (v1.0.0) or through stwo-cairo. No dedicated-AIR verifier exists. See §7. |

## 2. Requirements of spec 04 §4.1 — status

*The 04 §4.1 goals as of M2 (D19). Since D198 (2026-11-20) the size goal is ≤ 320 KB and the
verification goal < 60 ms on one core.*

| Requirement | Status |
|---|---|
| Proven soundness ≥ 128 bits incl. grinding | **Not met (≤ 104 bits).** The challenge field is fixed: `pub type SecureField = QM31`, \|K\| = (2^31−1)^4 ≈ 2^124, used throughout `stwo::core`. There is no larger extension and no repetition of pre-query rounds. Grinding exists only as one PoW before the FRI queries (`PcsConfig::pow_bits`, `CommitmentSchemeProver::prove_values`). The DEEP point, the FRI batching coefficient and the FRI folding challenges are drawn inside `stwo::prover::prove` / `CommitmentSchemeVerifier::verify_values` / `FriVerifier::commit`, and there is no hook for per-challenge grinding there. Only the LogUp challenge and the ALI coefficient (the first draw of `prove`) can be ground at application level, because the application controls the channel at those points. These are not the bottleneck (≈ 114 bits each). Reaching 128 would need a fork of Stwo: either a degree-≥5 extension or per-round grinding of ≈ 14–24 bits on every pre-query challenge (calculator output in §3). |
| Merkle commitments over 10-element digests | **Met with custom code.** `src/wide.rs` implements `MerkleHasherLifted` + `MerkleOpsLifted<…> for SimdBackend` + `MerkleChannel`: sponge leaves with DS 32 and `H2` nodes, 310-bit digests. Stwo itself was not changed. The built-in Blake2s-256 (κ = 256) caps λ_hash at (256−3)/2 = 126.5 bits, which is below 128 by itself. |
| Zero-knowledge mode | **Not available.** Stwo 2.3.0 has no trace randomisation, no masking of the composition polynomial and no salted leaves (`grep -ri "zero.knowledge\|blinding\|salt"` finds nothing). Queried trace values are revealed in the clear. Adding ZK needs a fork: random masking rows or columns that the AIR does not constrain, a randomised composition/quotient, and a salt per Merkle leaf in the decommitment format. |
| Fiat–Shamir absorbs all public inputs before the first challenge | **Met.** `init_channel` mixes a domain tag, the AIR shape, `PcsConfig` and all 62 statement elements. Only then are the preprocessed and main roots mixed in. `tampered_public_inputs` changes txid, pool_id, fee, root and the nf order, and every change is rejected. |
| Hash inside the proof system = Poseidon2 (01 §1.2) | Met for Merkle trees with `--hash p2wide`. The FS channel stays Stwo's Blake2s channel in both variants. |
| Proof size ≤ 120 KB goal / ≤ 250 KB acceptable | 199–232 KB: inside the acceptable range, above the goal |
| Proving < 2 s, < 1 GB on a phone | Plausible. Single core: 36–82 ms without PoW and 7.5–17 MB RSS. PoW is the dominant cost: 24 bits ≈ 1.3 s on one Xeon core on average, so a phone should use ~16 bits (set D: 73 ms, +10 queries, +19 KB). |
| Verification < 15 ms on one core | Met with Blake2s Merkle (4.3–5.4 ms). **Not met** with the wide-digest Merkle: 18.6–24.8 ms with scalar Poseidon2, before any SIMD optimisation. |

## 3. Proven soundness

Calculator: `refimpl/soundness/fri_soundness.py` from main (merge historical-commit-031), run with `python3 -I`.
The inputs describe the exact trace shape:

```
--p m31 --ext-degree 4 --trace-log 8 --columns 295 --constraints 615 --constraint-degree 3
--quotient-chunks 2 --ood-points 7 --batched-polys 493 --lookups 3 --lookup-table-rows 256
--fold-arity 2 --final-degree 0 --grinding <pow> --hash-bits 256 (Blake2s) | --digest-elems 10 (p2wide)
```

What the inputs mean:

- columns = 264 main + 23 preprocessed + 8 interaction.
- 615 constraints, counted by `Component::n_constraints`, including 2 LogUp constraints.
- `quotient-chunks 2`: Stwo splits the composition polynomial in two halves.
- `ood-points 7`: the maximum number of mask points per column (conservative ρ⁺).
- `batched-polys 493`: the number of sampled (column, point) pairs, counted from the proof.
- FRI folds by 2 down to a constant (`log_last_layer_degree_bound = 0`).

Pre-query ceiling, independent of the number of queries: 105.06 / 104.06 / 103.06 / 102.06
bits for log_blowup 1/2/3/4. The best regime is unique decoding: for a 2^8-row trace it beats
the Johnson regime. The bottleneck is **FRI batching with powers**,
log2((N_b−1)·\|D\|/\|K\|). The terms are:

| Term (log_blowup 2) | bits |
|---|---|
| ALI (615 constraints, powers) | 114.74 |
| DEEP | 114.41 |
| LogUp (3 lookups, 256-row table) | 114.00 |
| FRI batching (N_b = 493, powers) | **105.06** |
| FRI fold rounds (each) | 108.46 |
| FRI query phase (121 queries + 24-bit PoW) | 105.09 |
| Merkle/hash (Blake2s, κ = 256) | 126.50 |
| Merkle/hash (Poseidon2 wide, κ = 310) | 153.50 |
| **Total (ethSTARK Cor. 3)** | **104.06** |

Parameter sets benchmarked. Each one is tuned so that the query phase reaches the pre-query
ceiling:

| Set | log_blowup | queries | PoW | proven bits | QROM (work-normalised, CMS19) |
|---|---|---|---|---|---|
| A | 2 | 121 | 24 | 104.06 | 52.5 |
| B | 3 | 97 | 24 | 103.06 | 52.0 |
| C | 4 | 87 | 24 | 102.06 | 51.5 |
| D (phone) | 3 | 107 | 16 | 103.06 | 52.0 |

Hypothetical larger challenge fields: Stwo does not offer them. Same shape, 24-bit PoW, 10-element
digests:

| Extension | Queries for ≥ 128 bits |
|---|---|
| degree 5 | 157 (R=2) / 128 (R=3) |
| degree 6 | 112 (R=2) / 75 (R=3) |

If Stwo allowed per-challenge grinding, every pre-query round would still need 14–24 bits
(the calculator's "total grinding each would need": ALI 14.3, DEEP 14.6, LogUp 15.0,
batching 23.9, each of the 8 folds 20.5). That adds up to roughly 12 PoW instances of
2^14–2^24 hashes each.

## 4. AIR design

- **Two rows per permutation** (`src/p2.rs::perm_rows`, `src/air.rs`). Stwo 2.3.0's lifted
  protocol only supports constraint degree ≤ 3. Its own Poseidon example, which uses degree 5,
  is `#[ignore]`d with "AIRs with constraint degree >= 2 are not supported yet in the lifted
  protocol". The S-box x^5 is therefore `q = t²`, `s = q²·t`: two committed columns per S-box.
  - Row A (even): input `st`, `M_E`, 4 initial full rounds, 22 partial rounds.
  - Row B (odd): `st_B = M_E^{-1}(state_A)` (one degree-2 link constraint), then 4 terminal
    full rounds. The round constants are selected by the preprocessed parity column `h`.
  - Row B's partial-round columns hold an honest continuation, so no round constraint is gated.
  - The result is 264 instead of 452 committed columns per row (−42 % query openings).
- **Wiring** between hash invocations uses masks at fixed row offsets. The constraints are
  gated by 21 one-hot preprocessed role selectors (AK, NK, OK1/2, NF1/2, PD, CM1–3, Merkle
  first/next/last, RHO, OCM1–3, BAL).
- Public values (root, nf, cm_out, fee) are constants inside the constraints. All statement
  elements, including txid and pool_id, are absorbed by Fiat–Shamir.
- Mask offsets are derived automatically. The constraint code is written once, generically over
  a `Cx` trait, and used by three things: the Stwo evaluator, a native per-row checker (used by
  the tests), and an offset recorder.
- **Range checks (10):** LogUp against a 256-entry byte table (preprocessed column + multiplicity
  column inside the same component). Each limb has `limb = r0 + 256·r1` with r0, r1 bytes.
  The limb decompositions sit in the rows CM1.A+k / OCM1.A+k. The public fee limbs are checked
  natively by the verifier.
- **Balance (11):** the 4 limb equations with signed carries. Each carry is stored as
  `u = c + 16` with `u` and `8u` both bytes, so `u ∈ [0, 32)`.
- **Merkle (6, 7):** `(1−b)(left−cur) + b(right−cur) = 0`, `b(1−b) = 0`, and root check
  `(1−dummy)(node−root) = 0`. The dummy rule is `dummy·v = 0`.
- **The verifier checks the preprocessed root** against a verifying key (`setup`), because Stwo's
  `verify` takes `commitments[0]` from the proof unchecked. It also checks
  `proof.config == vk.config` and fixes the LogUp claimed sum to 0.

## 5. Results

Host: build server, Intel Xeon E5-2695 v4 (Broadwell, AVX2, no AVX-512), 36 threads, 125 GB.
Release profile: `codegen-units = 1`, `lto = "thin"`.

- Prove time includes trace generation; witness generation is separate (≈ 0.5 ms).
- Verify time is the median of 100 runs, with deserialization excluded. Verification is
  single-threaded in practice: it is identical with 1 or 36 threads.
- Proof size is the `bincode` 1.3 serialisation of `StarkProof`.
- PoW grinding is geometric. A median over 5 reps is therefore noisy for single-threaded runs,
  so deterministic costs are given separately with `--pow 0`, and the mean grinding cost over
  30 reps is listed below the tables.

**target-cpu=native**

| Set | Merkle | proof bytes | prove 36 thr (median / min) | prove 1 thr (median / min) | RSS 36 / 1 thr | verify 1 thr |
|---|---|---|---|---|---|---|
| A (R=2, q=121, pow=24) | blake2s | 206865 | 200.9 / 187.5 ms | 1178.0 / 645.2 ms | 14328 / 7744 KB | 4.31 ms |
| A (R=2, q=121, pow=24) | p2wide | 208493 | 200.8 / 184.5 ms | 1062.7 / 953.4 ms | 16344 / 7720 KB | 18.60 ms |
| B (R=3, q=97, pow=24) | blake2s | 199425 | 196.9 / 192.3 ms | 279.6 / 117.1 ms | 19496 / 11356 KB | 4.33 ms |
| B (R=3, q=97, pow=24) | p2wide | 213377 | 200.5 / 194.0 ms | 865.6 / 333.6 ms | 19756 / 10524 KB | 18.63 ms |
| C (R=4, q=87, pow=24) | blake2s | 200233 | 222.1 / 183.9 ms | 1024.7 / 285.6 ms | 23568 / 16708 KB | 4.33 ms |
| C (R=4, q=87, pow=24) | p2wide | 223505 | 221.1 / 214.7 ms | 1541.9 / 1153.8 ms | 26364 / 16736 KB | 20.28 ms |
| D (R=3, q=107, pow=16) | blake2s | 218545 | 81.3 / 69.4 ms | 72.6 / 62.0 ms | 18700 / 11464 KB | 5.43 ms |
| D (R=3, q=107, pow=16) | p2wide | 231889 | 95.8 / 83.7 ms | 236.6 / 220.4 ms | 19060 / 10640 KB | 20.88 ms |

**generic x86-64 (no target-cpu)**

| Set | Merkle | proof bytes | prove 36 thr (median / min) | prove 1 thr (median / min) | RSS 36 / 1 thr | verify 1 thr |
|---|---|---|---|---|---|---|
| A (R=2, q=121, pow=24) | blake2s | 206865 | 351.3 / 340.0 ms | 1718.0 / 889.6 ms | 14624 / 8028 KB | 4.71 ms |
| A (R=2, q=121, pow=24) | p2wide | 208493 | 368.9 / 343.3 ms | 2161.8 / 1897.2 ms | 15796 / 7548 KB | 19.37 ms |
| B (R=3, q=97, pow=24) | blake2s | 199425 | 360.6 / 347.2 ms | 495.2 / 188.0 ms | 20476 / 11436 KB | 4.71 ms |
| B (R=3, q=97, pow=24) | p2wide | 213377 | 373.9 / 352.1 ms | 1577.0 / 387.4 ms | 18216 / 10964 KB | 20.11 ms |
| C (R=4, q=87, pow=24) | blake2s | 200233 | 375.1 / 334.1 ms | 1484.5 / 423.5 ms | 26396 / 17188 KB | 4.84 ms |
| C (R=4, q=87, pow=24) | p2wide | 223505 | 375.9 / 348.4 ms | 2627.0 / 1941.0 ms | 25796 / 17020 KB | 21.45 ms |
| D (R=3, q=107, pow=16) | blake2s | 218545 | 115.7 / 106.4 ms | 112.7 / 77.5 ms | 19896 / 11744 KB | 5.72 ms |
| D (R=3, q=107, pow=16) | p2wide | 231889 | 135.6 / 113.2 ms | 257.3 / 241.7 ms | 18296 / 11368 KB | 22.40 ms |

**Deterministic proving cost (`--pow 0`, target-cpu=native, median of 10)**

| Set (R, q) | Merkle | prove 36 thr | prove 1 thr | RSS 36 / 1 thr | verify |
|---|---|---|---|---|---|
| R=2, q=121 | blake2s | 39.3 ms | 36.1 ms | 15520 / 8024 KB | 5.12 ms |
| R=2, q=121 | p2wide | 44.7 ms | 115.5 ms | 16424 / 7760 KB | 22.14 ms |
| R=3, q=97 | blake2s | 42.5 ms | 55.3 ms | 20688 / 11136 KB | 5.17 ms |
| R=3, q=97 | p2wide | 49.1 ms | 221.1 ms | 20100 / 10940 KB | 21.98 ms |
| R=4, q=87 | blake2s | 50.5 ms | 82.2 ms | 26008 / 16776 KB | 5.30 ms |
| R=4, q=87 | p2wide | 54.8 ms | 422.8 ms | 27592 / 16508 KB | 23.48 ms |
| R=3, q=107 | blake2s | 42.3 ms | 51.8 ms | 19840 / 11060 KB | 5.22 ms |
| R=3, q=107 | p2wide | 46.9 ms | 216.0 ms | 17968 / 10980 KB | 24.76 ms |

Grinding, set B, blake2s, threads=all: mean prove incl. 24-bit PoW = 218.1 ms over 30 reps.

Grinding, set B, blake2s, threads=1: mean prove incl. 24-bit PoW = 1363.9 ms over 30 reps.

Reading the numbers:

- **Proof size.** ≈ 61 % of the proof is the opened column values at the queries
  (`queries_values` ≈ 118 KB in set B: 97 queries × 303 values × 4 B). The rest is:
  - trace-tree authentication paths, ≈ 44 KB;
  - FRI, ≈ 25 KB;
  - OODS samples, 7.9 KB.

  A narrower layout (4 rows per permutation, ≈ 164 columns) would cut `queries_values` by ≈ 35 %
  at the cost of 1–2 more Merkle levels. This was not done.
- **The proof size is almost flat across blowups.** Fewer queries are offset by deeper trees.
  The wide-digest Merkle adds 8 B per node: +1.6 KB to +23 KB.
- **Deterministic proving is ≈ 36–82 ms on one core.** The 24-bit PoW adds on average ≈ 1.3 s
  on one core (mean of 30 reps: 1364 ms vs 55 ms without PoW) and ≈ 0.18 s on 36 threads.
  Single-threaded medians over 5 reps are dominated by the geometric grinding time. A phone
  should therefore use ≈ 16 PoW bits (set D: same 103.06 bits, +10 queries, +19 KB). Set D
  measures 73 ms single-threaded on this Xeon.
- **The Poseidon2 wide-digest Merkle costs 2–5× more single-threaded proving time and ≈ 4× more
  verification time** (18.6–24.8 ms, above the 15 ms goal). Native Poseidon2 here is Plonky3's
  scalar permutation (≈ 3 µs per permutation on this CPU), with ≈ 5–6k permutations per
  verification. A packed AVX2 implementation (p3 `PackedMersenne31AVX2`) is the obvious
  optimisation. It is not done here.
- **target-cpu=native** helps the multi-threaded prover (≈ 200 ms vs 350 ms with PoW, mostly
  in the SIMD Blake2s grinding) and changes verification only marginally.
- **The dummy-input variant** (one real input, set B, 1 thread) produced a 198 409 B proof and
  verifies in a median of 4.27 ms.

## 6. Tests

`cargo test --release` (18 integration tests + 4 unit tests, all pass):

- `honest_two_real_inputs` (3 seeds): two real inputs in one depth-32 tree with random siblings.
- `honest_one_real_one_dummy`.
- `honest_wide_digest_merkle`.
- `proof_roundtrip_serialization`.
- Unit tests: `p2::{reference_vector, matches_plonky3, me_inverse}`, `wide::leaves_match_cpu`.

Each negative test checks two things:

- the native checker reports exactly the targeted constraint label (and nothing else);
- the proof is rejected.

For polynomial constraints, Stwo's prover itself refuses with `ConstraintsNotSatisfied`. That
error comes from the same OODS comparison the verifier performs. For lookup violations the
prover produces a proof and the verifier rejects it.

| Test | Violation | Constraint |
|---|---|---|
| `c1_wrong_nk` | nk ≠ Hs(DS_NK, sk) (both inputs) | 1 |
| `c2_wrong_ok` | ok ≠ Hs(DS_OK, 0‖ak‖nk) | 2 |
| `c3_foreign_pd` | pd ≠ Hs(DS_PD, ok‖d) | 3 |
| `c4_wrong_cm` | tree leaf ≠ Hs(DS_CM, note) | 4 |
| `c5_nf_other_key` | public nf from another key (both inputs) | 5 |
| `c6_path_to_other_root` | sibling changed after the root was fixed | 6 |
| `c6_dummy_with_value` | dummy = 1 with v ≠ 0 (balanced) | 6 |
| `c7_non_boolean_position_bit` | bit = 2 with children (cur+2δ, cur+δ) | 7 |
| `c8_rho_not_from_nf0` | rho_out random | 8 |
| `c9_wrong_cm_out` | public cm_out ≠ Hs(DS_CM, output) | 9 |
| `c10_limb_overflow_mod_p` | out0.limb0 = p−1, compensated by out1 (inflation mod p) | 10 (verifier rejects) |
| `c11_balance_off_by_one` | outputs + 1 | 11 |
| `c11_carry_out_of_range` | outputs exceed inputs by p; carries huge | 11 (verifier rejects) |
| `tampered_public_inputs` | txid, pool_id, fee, root, nf order changed after proving | FS / statement |

## 7. Recursion (epoch circuit)

Not implemented. Assessment:

- **StarkWare's path (`stwo-circuits`, crates.io v1.0.0, Apache-2.0).** The repository was
  created in 2025-10 and development moved to `starkware-libs/proving` in 2026-07. It contains:
  - `stwo-circuits-core`: an arithmetic-circuit DSL over M31;
  - `stwo-circuits-stark-verifier`: a Circle STARK verifier as a circuit, covering FRI, OODS
    and Blake2s Merkle;
  - `stwo-circuit-prover`: proves such circuits with Stwo;
  - `stwo-circuit-multiverifier`: aggregated verification of several circuit STARK proofs;
  - `stwo-circuit-cairo-verifier`.

  This is the maintained recursion route. It is a generic arithmetic-circuit AIR, not the
  dedicated AIR that spec 04 asks for.

  To verify *our* proofs we would have to do three things:
  1. Express the 615 transaction-AIR constraints in the circuit DSL, for evaluation at the OODS
     point.
  2. Either keep Blake2s Merkle (κ = 256 → λ_hash 126.5) or add a Poseidon2-W24 gadget for the
     wide-digest variant.
  3. Accept that the recursive proof is again limited to ≈ 100–105 proven bits by QM31.

- **stwo-cairo.** A Cairo verifier proven with `stwo-cairo-prover`. This is a zkVM route, which
  the spec's "dedicated AIRs" excludes.
- **Dedicated verifier AIR.** Does not exist; it would have to be written. Cost estimate per
  verified transaction proof, set B with the wide-digest Merkle:
  - per query: ≈ 23 Poseidon2 permutations for the leaves (303 opened values), ≈ 20 for the
    trace authentication paths, ≈ 30 for the FRI layers;
  - total: ≈ 75 × 97 ≈ 7.3k permutations, plus QM31 arithmetic for the DEEP quotients and folds,
    plus one evaluation of the 615 constraints at the OODS point;
  - in this prototype's layout (2 rows per permutation) that is ≈ 2^14 rows per verified proof,
    and ≈ 2^15 rows × ~300 columns for a binary aggregation node.

  This is feasible but a sizeable new component, and its soundness is bounded by QM31 as well.

## 8. Toolchain, build, dependencies, maturity

- Nightly only (`nightly-2026-01-15` via `rust-toolchain.toml`, installed with rustup on the
  build server).
- Clean release build: ≈ 85 s on 36 threads, for both the generic and the target-cpu=native
  build. There are 103 unique normal dependencies (`cargo tree -e normal`).
- Licence: Apache-2.0 for Stwo, MIT/Apache-2.0 for Plonky3.
- Audit status: no audit report is referenced in the published crates or the repository
  metadata that we looked at. This was not verified further.
- **Maturity issue found: an intermittent deadlock in the multi-threaded prover.**
  - Where: `CommitmentSchemeProver::build_weights_hash_map` holds a `DashMap` entry lock
    (`entry().or_insert_with`) while it computes barycentric weights. That computation is
    itself rayon-parallel, so a worker that steals another task blocks on the same shard.
  - Observed: once in ≈ 100 multi-threaded proofs. Every thread was in `futex_wait`; a gdb
    backtrace showed `dashmap::lock::RawRwLock::lock_exclusive_slow` and
    `prove_values → build_weights_hash_map`.
  - Mitigation in the benchmark script: a timeout per run. The fix belongs in Stwo: compute the
    weights outside the lock.
- API: `FrameworkEval` / `EvalAtRow` with a static number of mask offsets per call. The lifted
  protocol and its degree limit are recent changes (degree > 3 is unsupported in 2.3.0).

## 9. Deviations from the brief

1. **Soundness < 128 bits** (§3). This cannot be fixed inside Stwo 2.3.0.
2. **No ZK** (§2). Stwo has no ZK mode.
3. **Constraint degree 3**, forced by Stwo. x^5 uses two columns per S-box, and the
   permutation is split over two rows.
4. **The public `fee` range check is native** in the verifier, not a lookup. This is equivalent,
   because `fee` is public.
5. **Byte-table lookups** (256 entries) instead of a 2^16 table. A 2^16 table would make the
   component 2^16 rows instead of 2^8. Each 16-bit limb is decomposed into two bytes.
6. **Domain separator 32** (reserved range) for STARK Merkle leaves in the wide-digest channel.
   The leaf padding is 10*.
7. **The Fiat–Shamir channel is Blake2s** in both variants. Only the Merkle hash is
   Poseidon2-wide.
8. **The prover refuses unsatisfiable witnesses.** For polynomial-constraint negative tests the
   "rejection" is Stwo's prover returning `ConstraintsNotSatisfied`. That check is the same
   OODS equation as in the verifier, so a cheating prover that skipped it would be rejected by
   `verify` at the same equation.
9. **The verifier is not hardened** against malformed proofs. Stwo's verifier may panic on
   structurally invalid proofs (e.g. `unwrap` on sampled-value shapes). Only the commitment
   count, the config and the preprocessed root are checked up front.

## 10. Commands and raw output

On the build server, in `private benchmark working directory (path omitted)` with
`CARGO_TARGET_DIR=private benchmark working directory (path omitted)`:

```
cargo test --release
sh bench.sh          # builds generic + target-cpu=native, runs all sets, /usr/bin/time -v
./target-native/release/stwo-tx --log-blowup 3 --queries 97 --pow 24 --threads 1 --hash blake2s \
    --reps 5 --verify-reps 100
```

CLI options: `--log-blowup --queries --pow --last-layer --fold-step --threads (0 = all)
--hash blake2s|p2wide --real-inputs 1|2 --reps --verify-reps --seed`.

The full raw output of the final run (tests, builds, all sets and both builds, /usr/bin/time -v)
is in [`stwo-raw.log`](stwo-raw.log). The calculator reports for sets A–D are in
[`stwo-soundness.txt`](stwo-soundness.txt). One block as an example:

```
=================== build=native hash=blake2s log_blowup=3 queries=97 pow=24 threads=1
AIR: 615 constraints (incl. 2 LogUp), max constraint degree 3, mask points: 450 (main), max per column 7
stwo-tx: 2->2 tx AIR, 2^8 rows, 264 main + 23 preprocessed + 8 interaction columns
config: log_blowup 3 queries 97 pow_bits 24 log_last_layer 0 fold_step 1 hash blake2s threads 1 real_inputs 2
setup (preprocessed commitment): 2.19 ms
rep 0: witness 0.41 ms, trace 1.08 ms, prove (incl. trace) 652.32 ms
rep 1: witness 0.33 ms, trace 0.73 ms, prove (incl. trace) 142.46 ms
rep 2: witness 0.36 ms, trace 0.76 ms, prove (incl. trace) 117.10 ms
rep 3: witness 0.36 ms, trace 0.69 ms, prove (incl. trace) 279.65 ms
rep 4: witness 0.33 ms, trace 0.72 ms, prove (incl. trace) 435.37 ms
proof size (bincode): 199425 bytes
proof size (stwo size_estimate): 194316 bytes
  breakdown: oods_samples 7888 | queries_values 117564 | fri_samples 5520 | fri_decommitments 19136 | trace_decommitments 44160
sampled (column, point) pairs: 493
verify: median 4.331 ms, min 4.061 ms, max 5.604 ms over 100 runs (deserialization excluded)
prove: median 279.65 ms, min 117.10 ms over 5 reps (trace gen median 0.73 ms)
	User time (seconds): 2.07
	System time (seconds): 0.04
	Elapsed (wall clock) time (h:mm:ss or m:ss): 0:02.11
```

