# Benchmarks (v1 measurement summary)

Summary of the measurements; details, methods and raw logs are in `docs/benchmarks/`. Machine
unless stated otherwise: build server, an x86-64 box at 2.1 GHz, 36 vCPU (54 for the runs
of 2026-10-21/22, 36 again by 2026-11-20), release build with `-C target-cpu=native`. "Desktop" is a 16-core local machine
(shared, loaded). Each section names the commit or date of its measurements: the transaction
proofs (§1) and the epoch node proofs (§2) were re-measured on 2026-11-17 for D191 (Poseidon1),
D192 and D193; the devnet bandwidth (§3) and the v1 end-to-end run (§5) on 2026-11-20 on `main`
`historical-commit-019` (the build server is now a 36-vCPU VM with 23 GB RAM; the 2026-10-22 runs had a
54-core, 189 GB host).

## 1. Transaction proofs (`benchmarks/circuit.md`, `circuit-params.md`, `q128.md`)

**Since D350 the consensus proof system is Q128** (`benchmarks/q128.md`): challenge field of
degree 16, 13-element Merkle digests; since D384 rate 1/16 with 133 queries in the Johnson
regime. The current D48 sample, proof sizes and `WITNESS_MAX` 540 672 / 653 312 B (D392, without the
signature slot; D385 with it: 657 818 / 720 896) are in `benchmarks/q128.md` §9; epoch node proofs (rate 1/8, 162 queries, D386; relations,
keys and costs after D390: D393–D396) in `benchmarks/epoch-q128.md` §7. Everything below in this section is V1, the benchmark baseline.

V1 (`kd_circuit::v1`), Plonky3 0.9.0-rc.2, `ProofParams::V1` (D49): rate 1/8, 132
queries, 20-bit grinding, hiding FRI, quintic extension, the zero-knowledge randomizer in the
quotient commitment (one commitment for both, D44 amendment); since D153 the signature slot (removed by D390; these measurements are a record)
(81 columns, heights 2 048 / 4 096, final polynomial 2^9 / 2^10), since D191 the Poseidon1
permutation; **128.56 proven bits** for both shapes (unique decoding, D44; 128.53 / 128.56
before D153).

**V1 with the signature slot** (record: the slot was removed by D390; D191 measurement, 2026-11-17, `circuit-params.md` §4; build server, shared,
`-C target-cpu=native`):

| | 2→2 | 8→2 |
|---|---|---|
| proof size over 1 000 proofs, min / mean / max | 267 575 / **275 437** / 281 111 B | 297 351 / **304 513** / 310 071 B |
| `WITNESS_MAX` (D154, kept by D191) | 315 392 B | 342 426 B |
| prove, 1 thread, no grinding (median of 20) | 1 835 ms | 3 649 ms |
| prove, 8 threads, consensus parameters (median of 1 000) | 516 ms | 823 ms |
| verify, 1 core (median of 50) | **46–47 ms** | **52 ms** |
| peak RSS | 56 MB | 107 MB |

Proving and verification are about 2.5× slower than with Poseidon2 (dense 24 × 24 matrix in
every round). Not measured for that circuit: single-threaded proving with grinding,
36 threads, the generic (no SIMD) build and desktop verification.

Spec 04 §4.1 goals against **Q128** (sizes: D392 sample, `benchmarks/q128.md` §9; times: the
quiet-box run of §10, 2026-12-07, a 32-vCPU x86-64 box with AVX-512, 256 GB, shared, load average
7–10, default target, one run each): proof size ≤ 320 KB — **not met** (mean 482 037 / 583 258 B,
maximum 487 730 / 590 530 B); verification < 60 ms on one core — met on that box (one thread:
39 / 49 ms; 71 / 88 ms on the loaded box of §9), not measured on other hardware; proving < 2 s
and < 1 GB on a phone — no phone or ARM measurement (one thread on that box: 5.7 / 16.1 s, peak
RSS 86 / 334 MB).

The same goals against V1 (record): proving — the server alone needed 1.84 s / 3.65 s
single-threaded without grinding (`docs/state-of-project.md` C3), and a phone build needs NEON
for the permutation; verification < 60 ms on one core — **met** (46–47 / 52 ms on one server
core; no desktop measurement with the slot); proof size ≤ 320 KB
— **met** (mean ≈ 275 / 305 KB, maximum 281 111 / 310 071 B), with proven parameters only and
recursion-compatible 12-element digests (D44, D45). The size and verification goals are those
of D198 (owner decision 2026-11-20 on O21): they replaced the original goals of ≤ 120 KB
(acceptable ≤ 250 KB) and < 15 ms on one desktop core, which V1 missed because of the signature
slot (D153, removed by D390) and Poseidon1 (D191). They are goals, not consensus limits
(`WITNESS_MAX` is unchanged).

**Historical: the pre-slot circuit with Poseidon2** (`main` `historical-commit-014`, 73 columns, heights
512 / 2 048; `benchmarks/circuit.md` §1):

| | 2→2 | 8→2 |
|---|---|---|
| proof size, mean / max of 1 000 | **224.1 / 229.1 KB** (separate randomizer commitment: 256.8 / 263.6) | **271.0 / 276.4 KB** (316.2 / 325.6) |
| `WITNESS_MAX` then (D48: max rounded up to 4 KiB, + 10 %; superseded by D154) | 252 314 B | 306 381 B |
| prove, 36 threads | 120 ms | 318 ms |
| prove, 1 thread (phone proxy) | **541 ms** | **1 243 ms** |
| prove, 1 thread, compute only (no grinding) | 205 ms | 815 ms |
| prove, 1 thread, generic build (no SIMD) | 3.32 s | 5.28 s |
| peak RSS, 1 / 36 threads | 16.1 / 16.1 MB | 43.5 / 46.4 MB |
| verify, 1 core (server / desktop) | **15.3 / 6.4 ms** | **19.1 / 8.1 ms** |

Timings from a run on the shared server (load 34–59, `circuit-raw/server-bench-5.log`), so
upper bounds; on the idle server the previous format measured 591 / 1 081 ms single-threaded
and 104 / 222 ms on 36 threads, with unchanged compute-only time. The desktop verification
times are those of the previous format.

The single-threaded time of that circuit was dominated by the 2^20 query grinding (a geometric
random variable). Against the original 04 §4.1 goals (superseded by D198 for size and
verification) it met the phone proxy and the 15 ms verification goal, and the acceptable proof
size of 250 KB for 2→2 only (224 KB; 8→2 271 KB).

**Block capacity** at the full reward zone `Z` = 4 000 000 weight units (spec 05 §5.8:
`nominal_weight = PERM_MULT · |Tx| + ⌈WITNESS_MAX / WITNESS_DISCOUNT⌉`, so the witness weight
dominates; nominal weights of 03 §3.5 (D392) and D154):

| transaction | permanent bytes | nominal weight Q128 (V1) | per block at `Z` Q128 (V1) | per day (720 blocks) Q128 (V1) |
|---|---|---|---|---|
| 2→2, established channel | 211 | 138 544 (82 224) | 28 (48) | ≈ 20 200 (≈ 34 600) |
| 2→2 with a first-contact output | 1 331 | 156 464 (100 144) | 25 (39) | ≈ 18 000 (≈ 28 100) |
| 8→2 | 427 | 170 160 (92 439) | 23 (43) | ≈ 16 600 (≈ 31 000) |

(Q128: D392, `benchmarks/q128.md` §9, `WITNESS_MAX` 540 672 / 653 312; with the signature slot, D385: 167 831 / 185 751 / 187 056, 23 / 21 / 21 per `Z`; D351 at 285 queries: 297 111 / 315 031 / 330 980, 13 / 12 / 12 per `Z`. Per day = per block × 720, rounded. V1 columns: the same transactions with V1 proofs; `Z`, `WITNESS_DISCOUNT` and the fee factors unchanged, the
largest block still fits one frame, `docs/design/pq128-consensus.md`.)

(Before the slot, D153/D154: 65 943 / 83 863 / 82 532 weight units, 60 / 47 / 48 per block. The
registry records of D104 were removed with the registry by D132.)

The block weight limit grows above `Z` with the long-term median (Monero-style penalty), so
`Z` is the launch capacity, not a cap.

## 2. Epoch aggregation (`benchmarks/epoch-aggregation.md` §10, `epoch-params.md`)

**Historical:** measured on the **M8 epoch circuit** (D57, D58), replaced on `main` by the D65 relations (below): vendored,
patched Plonky3-recursion (D47), rate 1/4, 161 queries, grinding 20 / 8 / 4 bits, arity-8
folding, 27 pinned relations (`L22 … L88`, `I02 … I24`); **128.17 proven bits** (query phase is
the bottleneck). Since vendored patch 0007 (`H2` capacity inputs, D100) the LogUp term is 129.23
(inner) / 130.55 (leaf) bits.

| | leaf node (2 tx proofs) | inner node (2 node proofs) |
|---|---|---|
| witness generation (1 thread) | 0.3 s | 1.0 s |
| prove, 36 / 8 / 1 threads | 1.1–1.2 s / 2.3 s / 14.5 s | 2.2–3.4 s / 5.3 s / 34 s |
| proof size | 1.37 MB | 1.45 MB |
| peak RSS (process) | 1.35 GB | 3.5–4.3 GB |

| transactions per epoch `m` | 2 | 4 | 8 | 16 | 32 | 64 |
|---|---|---|---|---|---|---|
| epoch proof time (36 threads, 1 job) | 3.1 s | 19.8 s | 36 s | 60 s | 105 s | 189.5 s (129 s with 4 jobs, 12 GB) |

M8 epoch proof: ~1.38 MB (depth 1) / ~1.46 MB (depth ≥ 2), verification ~0.1 s. Cost ≈ 2.4 s per
transaction on one 36-thread job (≈ 1.6 s with 4 jobs, ≈ 25 core-seconds): one such server
aggregates ≈ 50 000 – 80 000 transactions per day (extrapolated).

**D65 epoch proofs, V1 relations (record; Q128 relations: `benchmarks/epoch-q128.md` §7; `epoch-params.md`, `epoch-aggregation.md` §11–12,
`v1-e2e.md` §4).** The consensus relations: transition tree `T_E` with leaves `L2`, `L8`, `BL`,
`CL`, inner `I_2 … I_24` and the cyclic chain proof `C_E` (29 pinned V1 relations, `VK_C`).
Since D191 step 2, D192 and D193 (2026-11-17) the node proofs use the Poseidon1 `π` and grind
4 bits before the LogUp challenges: **129.30 proven bits (inner relations) / 130.30 (leaves)**
at 165 queries (128.23 / 129.55 before D192).

Poseidon1 node proofs, `epoch-tool bench --set v1 --levels 2 --reps 3`, 16 threads pinned,
build server (`epoch-params.md` §"Poseidon1 node proofs"; ratio against Poseidon2 on the same
day in brackets): leaf (stand-in, leaf profile) 7.44 s (×1.50), `I02` 18.50 s (×1.54), `B`
18.42 s (×1.61), `C` 18.79 s (×1.55); node-proof verification 211–226 ms, chain verification
296–310 ms; peak RSS ≈ 6.0 GB; `I02` proofs 1 558 336 – 1 570 096 B, `B` / `C` proofs
1 565 008 – 1 581 472 B (≥ 20.9 % below the V1 bound `MAX_EPOCH_PROOF_BYTES` = 2 000 000 of D126; Q128: 3 955 917, D395); key
generation of the 29 relations 835 s on 16 threads.

*Measured with Poseidon2 node proofs (S4/S5, before D191 step 2), not repeated since:* per node
at 32 threads, `-C target-cpu=native`, low load: leaf ≈ 1.2–1.6 s, inner ≈ 3.4–4.4 s, chain
step ≈ 3.6 s (generic x86-64 build ≈ 2× slower), i.e. ≈ 2.5 s per 2→2 and ≈ 5 s per 8→2
transaction; chain proofs then 1.55–1.57 MB. Through the aggregator on the **shared, loaded**
server (load 23–80, generic build): ≈ 4–6 s per transaction on 32 threads, ≈ 11 h for an epoch
of 10 000 transactions with four 8-thread jobs, peak RSS 12–22 GB; key generation of the 29
relations 524 s once (key cache: 2 s). With the Poseidon1 factors above these per-transaction
and per-epoch costs are about 1.5–1.6× higher; no per-epoch or desktop measurement exists yet
(`docs/state-of-project.md` A9).

## 3. Node bandwidth on the devnet (`benchmarks/bandwidth.md`)

Three `kradod` processes over PQ TLS 1.3 (`X25519MLKEM768`), real STARK verifier, real
RandomX, two peers per node; 4 transactions (3×2→2, 1×8→2) per run, 3 runs on `main` `historical-commit-019`
(2026-11-20; build server, now a 36-vCPU VM with 23 GB RAM). Previous measurements: `historical-commit-014`
(3 + 3 runs, 2026-10-22, with the registry and the pre-slot proofs) and `historical-commit-065` (before the
single commitment).

| | `historical-commit-065` | `historical-commit-014` | **`historical-commit-019` (latest run)** |
|---|---|---|---|
| transaction relay per node | ≈ 272–274 KB in + 272–274 KB out per transaction | ≈ 235.6–236.8 KB in + the same out (−13.6 %) | **≈ 283.0–284.7 KB in + the same out** (+20 %: signature slot, since removed by D390, and Poseidon1) |
| transaction on the wire | 2→2 ≈ 258–260 KB, 8→2 ≈ 316–318 KB | 2→2 ≈ 225–227 KB, 8→2 ≈ 265–270 KB | **2→2 ≈ 274–281 KB, 8→2 ≈ 302.5 KB** (the proof is ≥ 99 %) |
| block relay per block per node (in + out) | ≈ 810 – 1 055 B | ≈ 930 – 1 066 B | **≈ 677 – 827 B** (fewer competing branches at the D118 devnet difficulty) |
| compact block of an empty block | 249 B | ≈ 270 B (D65 header fields) | **≈ 270 B** |
| redundant witness downloads | 0 in 3 runs | 1 `BlockTxs` (≈ 225 KB) in 2 of 6 runs (fixed the same day, D56 amended) | **0 in 3 runs** |
| TLS + TCP payload overhead | +0.9 – 1.0 % | +0.9 – 1.06 % (≈ 30–34 KB for 3 connections) | **+0.85 – 0.90 %** (≈ 29–31 KB for 3 connections) |
| idle chain (120 s blocks, no transactions) | ≈ 30 KB/h per node | ≈ 30–35 KB/h per node | **≈ 26–30 KB/h per node** |

**Extrapolation (computed, not measured):** at 25 000 transactions per day (85 % 2→2, 15 % 8→2;
each node downloading and uploading every transaction once, TLS overhead not included). Q128
(D392, mean proofs 482 037 / 583 258 B, `benchmarks/q128.md` §9): 0.85 · 482 037 + 0.15 · 583 258
≈ 497 220 B of proof + 5 B of witness framing + ≈ 434 B of transaction ≈ 497.7 KB per transaction,
so an average node moves 25 000 · 497.7 KB · 2 ≈ **24.9 GB/day** (≈ 2.3 Mbit/s sustained, in + out;
download only ≈ 1.15 Mbit/s); all 2→2 (482 253 B) ≈ 24.1 GB/day. V1 (record, redone 2026-11-20
with the sizes measured on the wire above, ≈ 281 KB per transaction): ≈ 14.1 GB/day (≈ 1.3 Mbit/s),
all 2→2 ≈ 13.9 GB/day; with the `historical-commit-014` proofs ≈ 11.3 GB/day (all 2→2), before the
single commitment ≈ 13 GB/day.
That is still roughly two orders of magnitude more than a Monero node at the same load — a
direct consequence of the proof size (§1).

## 4. Permanent chain growth and state (spec 05 §5.3, §5.8, §5.9, 06 §6.5, §6.9)

Witnesses are pruned once an epoch proof is buried (D59), so the
long-term data are:

| item | bytes | kept by |
|---|---|---|
| 2→2 on an established channel | 211 B per transaction | `HISTORY` nodes (default) |
| 2→2 with a first-contact output (ML-KEM ciphertext) | 1 331 B | `HISTORY` |
| 8→2 | 427 B | `HISTORY` |
| header | ≈ 281 B typical, 259–331 B per block (D372; ≈ 74 MB per year) | every node |
| state vector `σ_h` | 188 B per block (47 elements, spec 05 §5.3, D372; ≈ 49 MB per year; V1: 160 B, 216 B with the registry tree of D105, removed by D132) | `HISTORY` nodes keep and serve every block's `σ_h` |
| epoch proof | ≤ 3 955 917 B per epoch of 720 blocks ≈ 1 day (`MAX_EPOCH_PROOF_BYTES`, D395; measured node proofs 3.45–3.59 MB, `benchmarks/epoch-q128.md` §7.4; ≈ 1.3 GB per year at ≈ 3.6 MB, ≤ 1.44 GB; V1: ≤ 1 581 472 B, ≈ 0.58 GB per year) | `ARCHIVE`; others the latest ones within the undo horizon |

**Estimate at 25 000 transactions per day** (85 % 2→2 with 20 % first contacts, 15 % 8→2,
0.85 · (0.8 · 211 + 0.2 · 1 331) + 0.15 · 427 ≈ 434 B per transaction): permanent history
≈ 10.8 MB/day, i.e. **≈ 4.0 GB per year** for a default (`HISTORY`) node, plus ≈ 0.1 GB per year
of headers and `σ_h`; an archival node also keeps the witnesses (computed: ≈ 12.4 GB/day at that
load, mean proof 0.85 · 482 037 + 0.15 · 583 258 ≈ 497 220 B with the Q128 proofs of
`benchmarks/q128.md` §9 (D392) plus 5 B of framing per witness; V1, record: ≈ 7.0 GB/day,
5.8 GB/day before the slot) and the epoch proofs.

**Snapshot** (what a new node downloads instead of the history, 06 §6.9): ≈ 64 B per nullifier
ever inserted (≈ 2.9 nullifiers per transaction at this mix) — **≈ 1.7 GB per year of history,
≈ 8.5 GB after 5 years** — plus a manifest of < 1 MB per year (frontier, maturity queue, chunk
roots), one chain proof (≈ 3.6 MB, ≤ 3 955 917 B), the headers and the tail after the last claimed boundary
with witnesses (≈ one epoch, ≈ 12.4 GB at that load).
A `--state-only` node stores about the same: the snapshot state, the headers and the bodies
above its base.

## 5. v1 end to end with real proofs (`benchmarks/v1-e2e.md`)

*Run of 2026-11-20 on `main` `historical-commit-019` (test fixes historical-commit-060 and historical-commit-033; 36-vCPU VM,
`-C target-cpu=native`, 32 prover threads, `krado-aggregator` with two jobs):* seven daemons,
real transaction and epoch proofs, **all eight phases pass in 63 min** — payments of every
kind, 37 epoch proofs with exact payee outputs, pruning, snapshot sync in 7–10 s with the
`HISTORY` replay in 11 s, light-wallet restore, a stall of 135 blocks with a fresh node synced
from an old boundary, a reorganisation across a boundary and below a fresh node's snapshot base
(re-sync from an older boundary in 155 s). Per node proof (two jobs sharing 32 threads, loaded
server): leaf median 3.8 s, inner 12.6 s, chain step 12.2 s; one job of 32 threads on the same
day: leaf 2.8 s, inner 8.7–9.7 s (`epoch-params.md`). Chain proofs 1 552 672 – 1 585 072 B.
Two earlier runs that day failed on stale test assumptions (the aggregator no longer keeps up
with fast devnet miners) and exposed two node findings (`docs/state-of-project.md` N14: epoch proofs
returned to the pool by a reorganisation are not announced; N15).

*Historical (2026-10-22, before D132, D153 and D191; Poseidon2 proofs, 54-core host):* ≈ 35 min
per run, all steps pass; per-epoch proving at low load, 32 threads: leaf ≈ 1.2–1.6 s, inner node
≈ 3.5–4.4 s, chain step ≈ 3.6 s with `-C target-cpu=native`; ≈ 2× that with the generic x86-64
target (the default build).

## 6. Other

- RandomX (project configuration, D39): upstream test vectors pass; light-mode verification
  ≈ 256 MiB per node; JIT self-test `kradod --rx-selftest` (`crates/kd-pow`).
- RandomX v2 with the krado salt (D133; `benchmarks/mining.md`, 2026-10-23, build server, 8
  threads pinned, no huge pages/MSR): built-in miner (`kd-pow`, fast mode) 2 217 H/s, light-mode
  header verification 38.2 H/s on one thread (26.2 ms per header); with the static musl +
  mimalloc release build 3 394 H/s on 16 threads and 43.5 H/s light (`benchmarks/musl.md`).
- Mining with stock xmrig v6.26.0 + the v2 `contrib/xmrig/0001-rx-xkd.patch` (and
  `0002-no-donate.patch`) through `kd-stratum` (`benchmarks/mining.md`): `xmrig --bench=1M`
  `rx/xkd` fast mode 2 402.2 H/s on 8 threads; end to end on a devnet for 1 000 s: self-test
  passes, 4 632 shares accepted, 0 `Bad hash`, 0 `Low difficulty share`, heights 0 → 2 802,
  the RandomX key change at height 2 113 handled. xmrig's light mode does not implement
  RandomX v2 correctly, so `rx/xkd` is fast-mode only. (RandomX v1 results before D133: fast
  1 447 H/s, light 266 H/s, `mining.md` "Earlier results".)
- Conformance: all Rust vector files are checked by independent Python references in
  `scripts/check.sh` (`docs/testing.md`).
- Wallet scanning (`benchmarks/wallet-scan.md`): first contact costs `S` X-Wing decapsulations
  per output (S ≥ 50 watched subaddresses); `--scan-threads` runs them in parallel with an
  identical result. Loaded build box, S = 50: 194 outputs/s on 1 thread, ~600 on 8–16; S = 1 000:
  6 → 78 outputs/s at 16 threads.
