# Transaction circuit (M3): results

> *Record.* This file predates D390, which removed owner type 1 and the transaction signature slot before publication; the current transaction-proof shape is in spec 04 §4.1 and D391.

Production circuit `crates/kd-circuit` on Plonky3 **0.9.0-rc.2** (D47), with the
recursion-compatible proof geometry of D45 (12-element Merkle digests, rate-12 leaf sponge and
challenger, 5-element salts). Consensus parameters `ProofParams::V1` (D49): rate 1/8, 132
queries, 20-bit query grinding, one FRI folding round, final polynomial 2^8 (2→2) / 2^9 (8→2),
hiding FRI, quintic extension, 128.53 / 128.56 proven bits (128.56 for both shapes since
D153); the zero-knowledge randomizer is
committed in the quotient tree (two commitments per proof, D44 amendment, vendored Plonky3
patch, [`single-commitment.md`](single-commitment.md)). Layout and soundness:
[`circuit-params.md`](circuit-params.md). Prototype baseline: [`plonky3.md`](plonky3.md);
recursion: [`epoch-aggregation.md`](epoch-aggregation.md).

**Superseded measurements.** §1–§3 and §5 measure the M3 circuit before the signature slot
(D153) and before Poseidon1 (D191): 73 columns, heights 512 / 2 048, Poseidon2, final
polynomial 2^8 / 2^9. They are kept as the record of that circuit and of the size reductions.
The current circuit (81 columns, heights 2 048 / 4 096, final polynomial 2^9 / 2^10, Poseidon1)
is measured in [`circuit-params.md`](circuit-params.md) §4 (2026-11-17): proof size mean / max
over 1 000 proofs 275 437 / 281 111 bytes (2→2) and 304 513 / 310 071 bytes (8→2); prove
1 835 / 3 649 ms single-threaded without grinding, 516 / 823 ms on 8 threads; verify 46–47 /
52 ms; `WITNESS_MAX` 315 392 / 342 426 bytes (D154, kept by D191). It meets the 04 §4.1 goals
of D198 (≤ 320 KB, verification < 60 ms on one core). The slot circuit with Poseidon2:
`docs/design/hw-wallets-multisig.md` §12.5.

Raw logs in `docs/benchmarks/circuit-raw/`:

| file | content |
|---|---|
| `server-bench-5.log` | **primary** run of the v1 proof format (randomizer in the quotient commitment, after D64): 40 proofs per timing, 200 verifications, 1 000-proof size distribution per shape; the server was shared with other jobs (load 34–59), so its timings are upper bounds |
| `server-bench-5-separate.log` | the same build with the upstream layout (`--merged 0`, separate randomizer commitment): 1 000-proof size distribution per shape, for the comparison in §1 |
| `server-bench-4.log` | run after D64 (protocol sponge `H`, 476 / 1 772 used rows, same heights): 20 proofs per timing, 100 verifications, 400-proof size distribution per shape; the server was shared with other jobs (load 7–43), so its timings are upper bounds |
| `server-bench-3.log` | build-server run before D64 and before the single commitment (idle server), final stack (0.9.0-rc.2, 12-element digests): 40 proofs per timing, 200 verifications, 1 000-proof size distribution per shape |
| `server-bench-1.log`, `server-bench-2.log` | earlier runs on Plonky3 0.8.0 with 10-element digests (same AIR and FRI parameters) |
| `soundness-calculator.log` | project calculator output for both final shapes |
| `local-size-sweep-1.txt`, `local-size-sweep-2.txt`, `local-candidates-12.txt` | parameter sweep (desktop, §3); the first two with 10-element digests |

Reproduce: `crates/kd-circuit/scripts/server_bench.sh` (server), `crates/kd-circuit/scripts/size_sweep.py`
(sweep), `crates/kd-circuit/scripts/soundness.sh` (calculator),
`cargo run --release -p kd-circuit --example circuit -- info|bench|phases [--n-in 8] [--merged 0|1]`.

## 1. Results

Build server: Intel Xeon E5-2695 v4 @ 2.10 GHz, 36 vCPU, Debian 13, rustc 1.96.1 stable,
release, `-C target-cpu=native` (AVX2) unless marked generic. The v1 run (`server-bench-5.log`,
2026-10-21) shared the server with other jobs (load 34–59), so its timings are upper bounds;
the idle-server run of the previous format (`server-bench-3.log`) is in the last column of each
shape for comparison (sizes there are the separate-randomizer layout). Prove time = witness
conversion, trace generation, constraint pre-check and proving, median. Verify = decoding plus
verification, median, in the single-threaded process. Peak RSS = `/usr/bin/time -v` "Maximum
resident set size".

| | **2→2** (v1) | 2→2, before (idle) | **8→2** (v1) | 8→2, before (idle) |
|---|---|---|---|---|
| trace | 512 × 73 (476 rows used), committed 1 024 | | 2 048 × 73 (1 772 used), committed 4 096 | |
| commitments | 2 (trace; quotient + randomizer) | 3 | 2 | 3 |
| proof size, mean / max of 1 000 | **224 104** / 229 111 bytes (218.9 / 223.7 KiB) | 256 774 / 264 710 | **270 996** / 276 423 bytes (264.6 / 269.9 KiB) | 316 034 / 323 062 |
| prove, 36 threads | 120 ms | 104 ms | 318 ms | 222 ms |
| prove, 1 thread | **541 ms** | 591 ms | **1 243 ms** | 1 081 ms |
| prove, 1 thread, no grinding (compute only) | 205 ms | 217 ms | 815 ms | 822 ms |
| prove, 36 threads, no grinding | 87 ms | 87 ms | 268 ms | 213 ms |
| peak RSS, 1 thread / 36 threads | 16.1 / 16.1 MB | 16.9 / 13.6 MB | 43.5 / 46.4 MB | 47.8 / 47.1 MB |
| verify, 1 core | **15.3 ms** | 15.9 ms | **19.1 ms** | 20.6 ms |
| generic build (no `target-cpu`): prove 36 thr / 1 thr, verify | 207 ms / 3.32 s / 23.0 ms | 196 ms / 2.73 s / 24.6 ms | 925 ms / 5.28 s / 26.5 ms | 380 ms / 3.71 s / 31.1 ms |
| desktop (16 cores, shared), verify | — | 6.4 ms | — | 8.1 ms |

**Single commitment (D44 amendment).** Same build, same run, 1 000 proofs per shape and layout
(`server-bench-5-separate.log`): with a separate randomizer commitment the proofs are
256 823 / 263 558 bytes (2→2, mean / max) and 316 157 / 325 606 bytes (8→2); with the randomizer
in the quotient tree 224 104 / 229 111 and 270 996 / 276 423 bytes: **−12.7 %** (−32.7 KB) and
**−14.3 %** (−45.2 KB) on the mean, as predicted by the toy-AIR measurement of
`single-commitment.md` §7 (−13.4 / −14.1 %). Every query opens one Merkle path fewer; the
opened values, the FRI part and the soundness are unchanged (`circuit-params.md` §3). The
compute-only proving time is unchanged within noise (one `commit_ldes` of 9 matrices instead
of two commitments); the differences in the other timing rows come from the server load
(the grinding is a geometric random variable, and the 36-thread rows compete with the other
jobs).

**After D64** (protocol sponge `H` = rate-12 `Sponge12` with a `[ds, len]` prefix; `pd` takes
two permutations: +10 / +40 used rows, trace heights unchanged; `server-bench-4.log`): proof size
mean / max over 400 proofs 256 764 / 264 182 bytes (2→2) and 316 134 / 322 054 bytes (8→2), i.e.
unchanged within the ±3 % query-position noise (the proof size depends only on the trace height,
the columns and the FRI parameters); `WITNESS_MAX` (D48) was unaffected. Timings on the shared
server (load 7–43): prove 1 thread 678 / 1 109 ms, 36 threads 114 / 296 ms, compute only
(no grinding) 211 / 837 ms, verify 17.6 / 22.1 ms; the +2 % rows are below the noise of that run.

The single-threaded time includes the 2^20 query grinding, a geometric random variable
(0.25–0.7 s on average here; the medians of the four 1-thread runs of 2→2 on both stacks range
over 445–597 ms). Without `target-cpu=native` the grinding falls back to scalar Poseidon2
(2.7 / 3.7 s), so a phone needs a NEON build, as in M2.

Phases outside Plonky3 (desktop, 1 thread): trace generation 0.3 / 1.6 ms, constraint pre-check
(`check_all_constraints`; turns an unsatisfied witness into a typed error instead of an invalid
proof) 2.7 / 15 ms.

**Against the original spec 04 §4.1 goals (pre-slot circuit; superseded for size and
verification by D198, ≤ 320 KB and < 60 ms on one core, which the current circuit of the note at
the top meets; it misses the original acceptable size of 250 KB and the 15 ms verification
goal):** proof size goal ≤ 120 KB / acceptable ≤ 250 KB: 2→2 is 224 KB (within
the acceptable size), 8→2 271 KB, with proven parameters only (D44) and the 12-element digests
the epoch recursion needs (D45; +8 % against 10-element digests). Proving goal < 2 s and < 1 GB on a phone: 0.6–1.1 s
single-threaded on this server and ≤ 48 MB. Verification goal < 15 ms on one desktop core:
6–8 ms on the desktop, 16–21 ms on the 2.1 GHz server.

### Proof bytes (2→2, one proof)

| part | v1 (2 commitments) | before (3 commitments) |
|---|---|---|
| opened rows of the committed matrices (132 × (78 + 90) elements: trace; 8 chunks + randomizer) | 90 290 | 90 423 |
| their Merkle paths (pruned, 12-element digests) and salts | 93 464 | 124 032 |
| FRI layer values / Merkle paths (1 round) | 8 053 / 23 164 | 8 053 / 22 636 |
| final polynomial (256 coefficients) | 5 123 | 5 123 |
| out-of-domain values, randomizer openings, commitments | 5 059 | 5 109 |

(single proofs; the Merkle and FRI parts vary by ±3 % with the query positions.)

## 2. What reduced the size

2→2, bytes, all in the final geometry (12-element digests; single proofs or small means, sizes
vary by ±3 % with the query positions):

| step | size | change |
|---|---|---|
| M2 prototype U3 ported to 0.9.0-rc.2 (one permutation per row, 274 columns, 4 FRI rounds, bincode fixed-width), measured in `epoch-aggregation.md` | ~458 000 | — |
| **5 rows per permutation, 73 columns** (same FRI parameters and encoding) | 345 237 | −25 % |
| **one FRI folding round, final polynomial 2^8** | ~284 600 | −18 % |
| **variable-length integer encoding** (fixed-width bincode spends 8 bytes per vector length) | 256 774 | −10 % |
| **randomizer in the quotient commitment** (vendored Plonky3 patch, D44 amendment) | 224 104 | −13 % |
| total | | **−51 %** |

For 8→2: 420 597 (fixed-width, 4 FRI rounds) → ~343 600 (fixed-width, one round) → 316 034
(varint) → 270 996 (single commitment). With the M2 10-element geometry on 0.8.0 the same circuit gave 237 236 / 289 369 bytes
(`server-bench-2.log`); the 12-element digests cost +8 % / +9 %.

Why the layout helps: each FRI query opens one full row of every committed matrix. The
prototype's rows had 279 trace cells; ours 78. The permutation needs as many cells as before
(239 per permutation), but the 2→2 trace had to be 512 rows tall anyway for the hiding-FRI
masking budget `N ≥ 2·(q + 10)` while only 113 rows were used; spreading each permutation over
5 rows fills that height (466 rows, 476 after D64) at no cost in trace size. 8→2 moves from 512 to 2 048 rows,
which costs two extra Merkle levels per tree and still saves 200 trace cells per query.

Gating the Poseidon2 rounds by phase selectors raises the constraint degree from 3 to 4, which
under zero knowledge needs the same 8 quotient chunks (`circuit-params.md` §1.1), so the quotient
openings (80 elements per query) are unchanged.

## 3. Parameter comparison

Every configuration reaches ≥ 128 proven bits with the project calculator (unique decoding,
BCIKS20, minimal query count for the shape).

Final geometry (12-element digests), desktop, mean of 8 proofs, bytes
(`local-candidates-12.txt`):

| shape | log_blowup / queries | final poly (FRI rounds) | mean size |
|---|---|---|---|
| 2→2 | 3 / 132 | 2^0 (4 rounds) | 307 890 |
| 2→2 | 3 / 132 | 2^7 (1, arity 8) | 257 918 |
| 2→2 | **3 / 132** | **2^8 (1, arity 4)** | **256 766** |
| 2→2 | 3 / 132 | 2^9 (1, arity 2) | 263 218 |
| 2→2 | 4 / 120 | 2^8 | 260 342 |
| 2→2 | 2 / 161 | 2^8 | 273 491 |
| 8→2 | 3 / 132 | 2^0 (4 rounds) | 381 024 |
| 8→2 | 3 / 132 | 2^8 (2 rounds) | 335 544 |
| 8→2 | **3 / 132** | **2^9 (1, arity 8)** | **316 000** |
| 8→2 | 3 / 132 | 2^10 (1, arity 4) | 323 222 |
| 8→2 | 4 / 120 | 2^9 | 314 812 |
| 8→2 | 2 / 161 | 2^9 | 343 001 |

The full sweep over log_blowup 2–4, max arity 2–16 and final polynomial 2^0–2^11
(`local-size-sweep-*.txt`, 10-element digests) has the same ordering. Rate 1/16 is at most
0.4 % smaller (8→2) and doubles the LDE and proving work — not taken; rate 1/4 needs 161 queries
and is 6–8 % larger. Binary folding is 8–10 % larger than arity 4–8. Plonky3 requires at least
one folding round (a final polynomial of the full degree is rejected).

Other options evaluated:

* **Merkle caps** do not help: with 132 queries in 2^13–2^15 leaves the upper levels of the pruned
  multi-openings are already shared, so a cap only adds digests (also the M2 finding).
* **Hiding-FRI minimum height** `N ≥ 2·(q + 10)`: fixes N = 512 for 2→2 regardless of the layout;
  the layout now uses that height (above). It does not bind for 8→2.
* **More query grinding:** each extra bit saves ~1.2 queries (~2.3 KB, ~1 %) and doubles the
  expected grinding work (2^20 Poseidon2 calls take 0.25–0.7 s single-threaded here, so 21 bits
  add that again). With 8→2 at ~1.1–1.5 s single-threaded across runs, 20 bits are kept.
* **Grinding on the batching / fold / OOD challenges** buys nothing under unique decoding: those
  terms have ≥ 2.5 bits of slack; the query phase binds. OOD grinding must stay 0 for the
  recursive verifier anyway.
* **Fewer trace columns:** the remaining 73 columns are 24 + 24 permutation cells, 16 registers and
  9 value/balance cells; merging the value registers into spare cells saves ≤ 5 columns (~1 %).
* **Merging the randomizer and quotient commitments** into one Merkle tree saves one pruned
  path per query (−13 / −14 %); it needs a patched Plonky3 prover, verifier and hiding PCS and
  recursion support (`vendor/`, `single-commitment.md`). Adopted after the independent review
  (`docs/reviews/plonky3-single-commitment.md`; D44 amendment) and measured in §1.

## 4. Verification time: cached symbolic analysis

Plonky3's `verify` (and `prove`) evaluate the AIR symbolically on every call to size the
quotient (and, in the prover, to lay out the constraints); 0.9.0-rc.2 does the same as 0.8.0.
`kd_circuit::CachedAir` wraps the AIR: its symbolic evaluation emits the cached number of trivial
constraints and its `max_constraint_degree` reports the cached degree; every real builder
evaluates the actual AIR. This uses only the public API — no vendored patch. A test checks that
the cached degree, quotient chunk count and constraint layout equal Plonky3's own analysis for
both shapes.

Desktop, 2→2 / 8→2: `p3_uni_stark::verify` on the plain AIR 17.2 / 18.5 ms, of which the
symbolic analysis is 12.7 / 12.8 ms; with `CachedAir` 6.4 / 8.1 ms.

## 5. Notes and deviations

* The permutation AIR is our own 5-row decomposition, not `p3-poseidon2-air` (which needs one
  permutation per row). It was measured here with Plonky3's Poseidon2 constants and linear
  layers; since D191 it computes the Poseidon1 reference instance (`circuit-params.md` §1.1).
  It is tested against the native permutation.
* The proof-system configuration is the one of `prototypes/epoch-agg/tx/src/config.rs` (default
  feature): same MMCS, sponge, compression, salt, challenger, PCS and DFT types and constructors.
* Proofs are decoded canonically (re-encoding must reproduce the bytes); `degree_bits` is pinned
  to the shape; verification runs under `catch_unwind` in addition to shape checks, and a
  fuzz-style test (truncated, extended, random and 300 mutated proofs) finds no panic.
* WITNESS_MAX (D48; superseded by D154: 315 392 / 342 426 bytes for the slot circuit) uses the measured maxima of 1 000 v1 proofs per shape (`server-bench-5.log`)
  plus 5 bytes of witness framing (proof count, system id, 3-byte length), rounded up to 4 KiB,
  plus 10 % (rounded up): 229 116 → 229 376 → **252 314** bytes (2→2), 276 428 → 278 528 →
  **306 381** bytes (8→2). Before the single commitment: 264 715 → 292 864 and 323 067 →
  355 943 bytes.
