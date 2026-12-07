# Epoch proofs at Q128: measured costs

Epoch step D360–D363, node geometry of D361 (degree-16 challenges, 13-element
rate-squeeze Merkle digests, rate-11 challenger, rate 1/8, 285 queries). Build box: 32 vCPU, 256 GB,
rustc 1.94, release profile, `--threads 24`. **M** = measured, **C** = computed from measurements.

## 1. Key generation (M)

`epoch-tool keygen --set v1`: 29 relations, 2 h 38 min, peak RSS 93.5 GB. Each inner level
`I_k`: build ≈ 53 s, sample proof ≈ 400 s. Natural heights of every `I_k`: `[12, 9, 21, 20, 14]`
(ALU 7.52 M ops, permutation 739 k rows, recompose 10.8 k). Verifier key 522 B.

## 2. Proofs (M; `epoch-tool bench --set v1 --levels 2 --reps 1`, 3 epochs)

| relation | prove | verify | proof bytes | peak RSS (in-process) |
|---|---|---|---|---|
| leaf `L2` (2 tx proofs) | 87 – 100 s | — | not reported by the tool | 55.6 – 56.5 GB |
| inner `I_2` | 339 – 352 s | 0.48 s | 5 992 284 – 6 014 384 | 110.0 – 110.6 GB |
| boundary `B` | 333 s | 0.49 s | 6 000 344 | 108.6 GB |
| chain `C` | 336 – 373 s | 0.48 s | 5 991 868 – 5 998 420 | 110.6 – 110.7 GB |

The bench process keeps the four provers loaded (≈ 40 GB resident before a proof). Standalone
`I_2` proving (32 threads): 411 s, VmHWM 83.4 GB. V1 node proofs for comparison:
1.56 – 1.58 MB (`docs/benchmarks/epoch-params.md`).

Plonky3 patch 0012 (fast degree-16 kernels, same bytes; `docs/benchmarks/q128.md` §7), same command, build box shared with other jobs (load 20–65), M: tree without patch 0012 → patched, leaf `L2` 108.1 / 91.0 s → 86.4 / 85.7 s, `I_2` sample proof 480 s → 415 s, `I_2` E0 proof 340 s → 454 s; the swings come from the load, not the patch, so a gain on the epoch provers is not shown. Key hashes and `VK_C` (`f90ad267…`) are unchanged.

Proof size: 6 measured node proofs, largest 6 014 384 B → `MAX_EPOCH_PROOF_BYTES` =
⌈6 014 384 / 4 096⌉ · 4 096 · 1.1 = 6 618 727 (D363, D48 procedure; re-derive on any change of
the node geometry or of a node relation).

## 3. RAM per role (C from §2 unless marked M)

| role | work | RAM |
|---|---|---|
| aggregator, leaf prover | one `L2` / `L8` / `BL` / `CL` proof | ≈ 17 GB above the loaded prover (C: 55.6 − 38.7 GB); ≈ 22 GB standalone |
| aggregator, inner / chain prover | one `I_k`, `B` or `C` proof | 83.4 GB standalone (M, `I_2`); 67 GB above the loaded prover (C) |
| key generation | all 29 relations | 93.5 GB (M) |
| full node | verify one claim | < 1 s (M); RSS of a verify-only process not measured (the verifier holds keys of 522 B and one 6 MB proof) |
| wallet | verify a chain proof at sync | as full node |

An inner/chain prover needs a 128 GB box; a 256 GB box runs at most 2 inner proofs at once,
but the proof already uses all cores, so concurrency does not raise throughput.

## 4. One full epoch on one 32-vCPU box (C)

Today's capacity: 720 blocks × 13 plain 2→2 transactions = 9 360 transactions. `L2` carries two
2→2 transactions and its boundary slots carry the block boundaries and inline coinbase outputs,
so `n(E)` ≈ 4 680 leaves, ≈ 4 679 inner nodes (binary tree) and one `C`.

- leaves: 4 680 × 90 s ≈ 117 h
- inner nodes: 4 679 × 345 s ≈ 448 h
- chain step: ≈ 0.1 h

Total ≈ **565 h of one box per 24 h epoch: one box cannot keep up; ≈ 24 boxes** (32 vCPU,
≥ 128 GB) are needed to prove epochs as fast as they arrive, before any size or speed work.
Proving is parallel across leaves and across subtrees (04 §4.5), so the boxes need not share
memory; the critical path of one epoch is ⌈log2 4 680⌉ = 13 inner levels ≈ 1.3 h after the last
leaf.

## 5. Size knobs

These were not measured. The owner decided that the epoch-proof size does not matter, since there is
one claim per epoch. Merkle cap height and final-polynomial length stay as in D361.

## 6. BHT rekey (D376–D379)

The epoch relations compute the BHT protocol hashes in-circuit (rate-11 `H` with 13-element
outputs, MD2 `node`, one-call nullifier leaf; patches 0019/0020) and carry 13-element digests
and 58-element statements (D376, D377). Same build box, same node geometry (D361).

### 6.1 Key generation (M)

`/usr/bin/time -v epoch-tool keygen --set v1 --threads 24` (2026-12-05, build box
shared with one other job): 29 relations, wall **2 h 42 min 40 s**, max RSS **94.1 GB**
(94 131 024 kB; the tool's VmHWM 91 924 MB). Verifier key 524 B (was 522 B). `VK_C` =
`c9dd2f7c…571f` (52 B, D377).

| relation | natural heights | ALU ops | perm rows | build | sample proof |
|---|---|---|---|---|---|
| `L2` | `[17, 12, 19, 18, 12]` | 2 442 149 | 145 549 | 14.3 s | 90.2 s |
| `L8` | same | 1 781 877 | 80 487 | 11.9 s | — |
| `BL` / `CL` | same | 500 937 / 407 095 | 13 509 / 9 366 | 10.0 / 9.9 s | — |
| `I_2` | `[12, 9, 21, 20, 14]` | 7 173 558 | 700 762 | 51.5 s | 321.9 s |
| `I_3 … I_24` | same | 7 555 787 – 7 555 937 | 741 799 – 741 802 | 52 – 59 s | 306 – 349 s |
| `B` / `C` | same | 3 778 297 / 7 556 868 | 370 932 / 741 879 | 43.0 / 53.8 s | — |

The inner relations keep their table heights: the new hashes cost ≈ 0.4 % more ALU operations
and ≈ 0.4 % more permutation rows than the previous keygen (7.52 M / 739 k; C).

### 6.2 Proofs on the D378 keys (M; D379 — superseded within hours by D384–D389)

`epoch-tool bench --set v1 --levels 2 --reps 1`, 3 epochs, 2026-12-05, wall 1 h 11 min 42 s, exit 0.
Build box loaded throughout (load average 38–53, a 105 GB test beside it): epochs 1–2 are inflated by
the load, E0 is the cleanest. Bench keygen (test levels) 740 s, VmHWM 85.0 GB.

| relation | prove (E0 / E1 / E2) | verify | proof bytes | peak RSS (in-process) |
|---|---|---|---|---|
| leaf `L2` | 92.6–93.9 / 113.8–115.4 / 118.2–131.8 s | — | — | 56–57 GB |
| inner `I_2` | 362.3 / 462.8 / 497.4 s | 398–643 ms | 6 059 176 / 6 076 284 / 6 071 760 | 110.8–111.5 GB |
| boundary `B` | 382.2 s | 447 ms | 6 089 960 | 109.4 GB |
| chain `C_1` / `C_2` | 471.8 / 500.8 s | 399 / 829 ms | 6 060 476 / 6 089 648 | — |

Chain verify 474 ms (`B_0`), 408 / 1 259 ms (`C_1`, `C_2`). The largest node proof is 6 089 960 B
(`B_0`, +1.3 % against D363's 6 014 384), still inside `MAX_EPOCH_PROOF_BYTES` = 6 618 727. The D363
rule on it would give ⌈6 089 960 / 4 096⌉ · 4 096 · 1.1 = 6 699 828 (C), so the margin is now 8.7 %
rather than 10 %. I did not change the constant: the node parameters change again with D384–D389,
and the constant is re-derived then.

### 6.3 Node parameters for the Johnson regime (M; D386)

Transaction proofs at D384 (rate 1/16, 133 queries). Two node candidates, both `m = 3` and
128.2 quantum bits on every node shape 2^17–2^22 (C: `fri_soundness.py --regime johnson
--objective quantum`; one query fewer: 127.5 / 127.3). Same process as the baseline:
`/usr/bin/time -v epoch-tool keygen --levels 2 --threads 24` (leaves, one `L2` sample, `I_2` with one
real sample proof), build box 2026-12-05, loaded (a `check.sh` `keys` test beside it,
container 23–71 GiB before the runs, load average 30–50).

| | D378 baseline (lb3 / 285) | **lb3 / 185** | lb4 / 133 |
|---|---|---|---|
| leaf heights (all four, fixed) | `[17, 12, 19, 18, 12]` | `[17, 12, 19, 17, 12]` | same |
| `L2` ALU / perm (natural) | 2 442 149 / 145 549 | 1 335 513 / 75 451 | same |
| `L2` sample prove | 90.2 s | 92.3 s | 149.8 s |
| `L2` proof | — | 3 846 892 B | 2 957 276 B |
| `I_2` heights | `[12, 9, 21, 20, 14]` | `[12, 9, 20, 19, 14]` | `[12, 9, 20, 19, 14]` |
| `I_2` ALU / perm | 7 173 558 / 700 762 | 4 389 520 / 421 686 | 3 293 884 / 319 398 |
| `I_2` build | 51.5 s | 33.7 s | 55.5 s |
| `I_2` prove | 362 s (bench E0) | **237.1 s** | 363.9 s |
| `I_2` proof | 6 059 176 B | **4 017 048 B** | 3 089 472 B |
| process peak (max RSS) | 85.0 GB (bench keygen, test levels); 111 GB prove | **44.6 GB** | 81.2 GB |
| `B` heights / ALU | `[12, 8, 20, 19, 13]` / 3.78 M | `[12, 8, 20, 18, 13]` / 2.39 M | `[12, 8, 19, 18, 13]` / 1.79 M |

Outcome: **log_blowup 3.** This comparison settled the rate; the query count then went from 185 to
162 at multiplicity m = 20 (D386, §6.4), because at 185 queries the inner relations with
inner-profile children (`I_3` …, `C`) need a 2^21 ALU table and at 162 they fit 2^20. The aggregator cost is peak RAM first, then time:
rate 1/16 halves the queries but doubles every LDE, so lb4 needs 1.8× the memory and 1.5× the prove
time of lb3 for 23 % smaller proofs. Against the D378 parameters, lb3 / 185 keeps the leaf at
2^17 rows, drops the inner ALU and permutation tables one height each (2^20 / 2^19) and cuts
the `I_2` prove time by about a third and peak RAM by more than half (loaded build box both times).
Leaf heights are measured under D384: the in-circuit verifier of a 133-query transaction proof is
about half the size of the 285-query one.

### 6.4 Keys and proofs at lb3 / 162 queries (M; D387–D389)

**Keygen** (`/usr/bin/time -v epoch-tool keygen --set v1 --threads 24`, 2026-12-05,
container 81 GiB in use by other jobs at the start): 29 relations, wall **1 h 16 min 18 s**, max RSS
**47.9 GB** (D378: 2 h 42 min, 94.1 GB). Keys 524 B. `I_k` sample proofs 161–163 s, 3.58–3.59 MB.
Largest relations (`I_3 … I_24`, `C`): 933 512 of 1 048 576 ALU rows (11.0 % headroom),
418 979 of 524 288 permutation rows (20.1 %).

**Bench** (`/usr/bin/time -v epoch-tool bench --set v1 --levels 2 --reps 1 --threads 24`,
2026-12-05, wall 29 min 55 s, exit 0; box otherwise quiet). Peak RSS is the
process's at the end of each step with all relation provers loaded — the aggregator's prover:

| step | prove | verify | proof bytes | process peak RSS |
|---|---|---|---|---|
| leaf (L2, 6 proofs) | 62.7–66.2 s | — | 3.43 MB (sample) | 35.4–35.9 GB |
| `I_2` (3 epochs) | 162.1 / 162.4 / 162.3 s | 236–238 ms | 3 583 656 / 3 582 824 / 3 587 504 | 57.3–57.6 GB |
| `B_0` | 164.1 s | 238 ms | 3 581 368 | 56.6 GB |
| `C_1` / `C_2` | 156.4 / 159.2 s | 235 / 236 ms | 3 585 840 / 3 580 536 | 57.7 / 57.8 GB |

Chain verify 242–246 ms. Provers rebuilt in the bench before proving: L2 3.2 GB, +`I_2`
10.1 GB, +`B` 14.7 GB, +`C` 22.6 GB resident (M).

**RAM per role** (C from the bench lines unless marked M). The bench resets the RSS high-water
mark at every step (`peak RSS` per line), so `/usr/bin/time -v` of the whole bench (max RSS
22.1 GB) shows only the last step (`C_2 chain verify`), not the peak.

| role | process with all provers loaded (bench) | single-relation process |
|---|---|---|
| aggregator, leaf prover (`L2`) | 35.4–35.9 GB (M); ≈ 13 GB above the 22.6 GB resident provers | 17.6 GB (M: keygen process at the `L2` sample, leaf provers only) |
| aggregator, inner / chain prover (`I_k`, `B`, `C`) | 56.6–57.8 GB (M); ≈ 35 GB above the resident provers | 43–48 GB (M: keygen process at the `I_k` samples, leaves + one inner prover held) |
| key generation, all 29 relations | — | 47.9 GB (M) |
| full node, verify one claim | 21.4–23.6 GB at the verify steps (M), i.e. < 1 GB above the resident provers | not measured; holds a 524 B key and a 3.6 MB proof, 235–246 ms (M) |
| wallet, verify a chain proof at sync | as full node | as full node |

Inference (C, untested): one inner / chain prover at a time should fit a 64 GB box — the measured
fact is a process peak of 56.6–57.8 GB on the 256 GB build box; nothing was run on a 64 GB machine. The
proof uses 22 of 32 vCPUs on average (M: `Percent of CPU` 2 184 %).

### 6.5 One full epoch on one 32-vCPU box (C from §6.4)

720 blocks per epoch; `L2` carries two 2→2 transactions (its boundary slots carry block
boundaries and coinbase outputs), so leaves ≈ transactions / 2, inner nodes = leaves − 1 (binary
tree), one chain step. Times (M, quiet box): leaf 65 s, inner 162 s, chain 158 s; one proof at a time.

| load | transactions / epoch | leaves | inner nodes | leaf time | inner time | total | boxes for 24 h |
|---|---|---|---|---|---|---|---|
| full blocks, today's capacity (23 tx per `Z`) | 720 × 23 = 16 560 | 8 280 | 8 279 | 149.5 h | 372.6 h | **522 h** | **22** |
| Monero-like (~41 tx per block) | 720 × 41 = 29 520 | 14 760 | 14 759 | 266.5 h | 664.2 h | **931 h** | **39** |

Boxes = ⌈total / 24 h⌉ (32 vCPU; RAM ≥ 64 GB is the untested inference of §6.4, C). Proving is parallel across leaves and subtrees,
so the boxes need not share memory; the critical path of one epoch after its last leaf is
⌈log2 leaves⌉ = 14 inner levels × 162 s ≈ 0.63 h at both loads. (D378 geometry, 285 queries:
≈ 2.2× the inner time per node.)

`MAX_EPOCH_PROOF_BYTES` by the D363 rule from the largest measured node proof (3 591 196 B, `I_3`
keygen sample): **3 951 412** (C); `EPOCH_PROOF_WEIGHT` **1 200 000** (C; D388).

### 6.6 Default target against `-C target-cpu=native` (M, shared box; 2026-12-06)

`epoch-tool bench --set v1 --levels 2 --reps 1 --threads 16` at the parameters of D389, built
twice (default x86-64 target; `RUSTFLAGS='-C target-cpu=native'`, AVX-512 F/DQ/IFMA present, own
target dirs), run one after the other in the order default → native → default under
`nice -n 10` and `/usr/bin/time -v` on a 32-vCPU x86-64 box with 256 GB, **shared**: another
job's prover process used ≈ 11 cores before the first run and ≈ 6.5 cores before the second
and third (1-min load average before each run: 15.8 / 43.6 / 45.5); the end-to-end aggregator
was no longer running. Times are the mean (min–max) over the bench's proofs of each kind: six
stand-in `L2` leaves, three `I_2`, three chain steps (`B_0`, `C_1`, `C_2`).

| relation | default (1st) | **native** | default (2nd) | default / native |
|---|---|---|---|---|
| leaf `L2` prove | 106.3 s (81.8–113.9) | **19.4 s** (18.6–20.0) | 118.5 s (100.7–137.4) | ×5.5 / ×6.1 |
| `I_2` prove | 262.4 s (195.5–302.8) | **42.8 s** (41.5–44.6) | 310.1 s (288.8–324.2) | ×6.1 / ×7.2 |
| chain step prove | 282.2 s (258.7–301.6) | **43.5 s** (41.2–45.5) | 306.5 s (299.2–312.1) | ×6.5 / ×7.0 |
| keygen (all 7 relations) | 470 s | 125 s | 639 s | ×3.8 / ×5.1 |
| peak RSS (prove steps) | 57.6 GB | 57.7 GB | 57.7 GB | same |
| wall clock / CPU | 47:55, 1 436 % | 9:31, 1 009 % | 55:57, 1 377 % | ×5.0 / ×5.9 |

Every proof verified in all three runs (exit 0, every `verify` and `chain verify` step passed);
`VK_C` and every key hash are identical across the builds. Proof sizes differ by run, not by
build (3.56–3.59 MB in both; the prover is randomised, so equal bytes are not expected).

Reading (C): the native build proves 5.5–7.2× faster than the default build under the same
(shared) conditions; the noise of the default runs (first and second differ by up to 18 %) is
smaller than the gap. Against the quiet 24-thread default numbers of §6.4 (65 / 162 / 158 s) the
shared 16-thread native ones are ×3.4 (leaf), ×3.8 (inner), ×3.6 (chain): with them §6.5 becomes
**143 box-hours / 6 boxes** at 23 tx per block and **255 box-hours / 11 boxes** at 41 (C, ×3.65).
A quiet native run at 24 threads is measured in §7.8 at the parameters of D396.

## 7. After D390: leaves without the signature slot

D390 removes the signature slot from the transaction AIR. The leaves `L2` and `L8` verify the
new transaction proofs in-circuit, so the leaf profile, the relation keys, `VK_C` and the measured
epoch costs follow (D393–D396). The node parameters of D386 stay (rate 1/8, 162 queries,
Johnson regime `m = 20`, 20-bit query grinding). `not measured` marks a number no run produced.

Transaction proofs the leaves verify (D390, D391; parameters of D384 unchanged):

| | 2→2 | 8→2 |
|---|---|---|
| trace height | 2^10 | 2^12 |
| committed columns | 79 + 16 | 79 + 16 |
| constraints | 885 | 939 |
| periodic columns | 99 | 114 |
| batched polynomials | 478 | 478 |
| final polynomial | 2^9 | 2^10 |
| statement (elements) | 78 | 132 |
| FRI | rate 1/16, 133 queries, `m = 3`, 20-bit query grinding | same |

Under D386 the leaves verified the transaction AIR with the signature slot (88 + 16 columns,
heights 2^12 / 2^13).

### 7.1 Leaf relations (M; D393)

| relation | natural heights | ALU ops | perm rows | build | sample proof |
|---|---|---|---|---|---|
| `L2` | `[14, 11, 18, 17, 11]` | 1 022 437 (226 084 rows) | 66 727 | not measured | 3 462 396 / 3 447 680 B (the two keygen leaf samples, D394) |
| `L8` | `[16, 11, 18, 16, 11]` | 181 404 rows | 40 370 | not measured | — |
| `BL` / `CL` | `[6, 5, 17, 14, 0]` | 125 235 / 101 774 rows | 13 509 / 9 366 | not measured | — |

Natural heights from `epoch-tool shapes` at the D390 / D391 transaction shapes, as
`[CONST, PUBLIC, ALU, perm, recompose]`. Other natural counts: `L2` CONST 12 112, PUBLIC 1 282,
recompose 1 989; `L8` 47 572, 1 216, 1 507.

Leaf profile (fixed, all four): `[16, 11, 18, 17, 12]` (D386: `[17, 12, 19, 17, 12]`). Headroom of
the largest natural count: CONST 27.4 %, PUBLIC 37.4 %, ALU 13.8 %, perm 49.1 %, recompose 51.4 %;
2^11 recompose rows would leave 2.9 %, under the 3 % rule of D386, so recompose stays 2^12.

### 7.2 Inner and chain relations (M; D393)

| relation | natural heights | ALU ops | perm rows | build | sample proof |
|---|---|---|---|---|---|
| `I_2` | `[12, 9, 20, 19, 14]` | 4 104 978 (910 253 rows) | 416 316 | not measured | in the `I_k` range below |
| `I_3 … I_24` (`I_3`) | `[12, 9, 20, 19, 14]` | 4 198 015 (933 512 rows) | 418 902 | not measured | 155–215 s, 3 559 632 – 3 594 316 B (all `I_k` keygen samples; largest `I_17`) |
| `B` / `C` | `[12, 8, 19, 18, 13]` / not measured | 2 098 979 / 4 198 589 | 209 457 / 418 954 | not measured | — |

Inner profile: `[12, 9, 20, 19, 14]`, unchanged (D386). Only `I_2` changes, as it verifies
leaf-profile children: 13.2 % ALU and 20.6 % permutation headroom. Largest relations: 933 512 of
1 048 576 ALU rows (`I_3`, 11.0 %), 418 954 of 524 288 permutation rows (`C`, 20.1 %) (D386:
933 512 / 418 979). The strict-profile test (`I_2`, `I_3`, `B`, `C`) passes; the in-circuit check
of the 20-bit query grinding of the transaction proofs stays (a test fails without it).

### 7.3 Key generation (M; D394)

`/usr/bin/time -v epoch-tool keygen --set v1 --threads 24` on a 32-vCPU x86-64 box with AVX-512
(256 GB, shared), clean build: 29 relations, wall **1 h 19 min 47 s**, max RSS **47.9 GB**
(D387: 1 h 16 min 18 s, 47.9 GB). Keys 524 B. Leaf ALU operations: `L2` 1 022 437, `L8` 818 714,
`BL` 500 937, `CL` 407 095; `I_2` 4 104 978. `I_k` sample proofs 158–163 s, 3 571 748 – 3 586 412 B.
`VK_C` = `daa80e3d0854556c37f4de4fe573f909a72dd24c5fe517503396de2ec83a000a`
`543fc912fc7b603ed602317ebfd5fd11ab5d2f71` (52 B), pinned in kd-consensus and
`refimpl/kd_ref/epoch.py`. The d65 / m9 vectors (with the `running_state` ρ section) are regenerated
and the Python checkers agree; the keys regenerate to their pins in a fresh build.

### 7.4 Proofs (M; D396)

`/usr/bin/time -v epoch-tool bench --set v1 --levels 2 --reps 1 --threads 24`, 3 epochs, fresh build,
on a 32-vCPU x86-64 box with AVX-512 (256 GB, shared). Load 7.7 at the start and 22–25 at the end,
so the later `I_2` and `C` proofs are probably slowed. Peak RSS as in §6.4 (process with all
relation provers loaded):

| step | prove | verify | proof bytes | process peak RSS |
|---|---|---|---|---|
| leaf (`L2`, 6 proofs) | 40.96–42.93 s (mean 42.0) | — | 3 462 396 / 3 447 680 (keygen samples) | 29.2–29.7 GB |
| `I_2` (3 epochs) | 159.3 / 178.9 / 171.9 s | 234–238 ms | 3 571 852 / 3 568 108 / 3 574 296 | 56.8 / 57.0 / 57.2 GB |
| `B_0` | 161.7 s | 234–238 ms | 3 583 916 | 56.0 GB |
| `C_1` / `C_2` | 166.2 / 172.4 s | 234–238 ms | 3 568 472 / 3 578 196 | 57.1 / 57.2 GB |

Verify 234–238 ms per node proof, chain verify 241–242 ms. Provers rebuilt in the bench before
proving: `L2` 3.1 GB, +`I_2` 10.0 GB, +`B` 14.1 GB, +`C` 21.9 GB resident (D389: 3.2 / 10.1 /
14.7 / 22.6 GB). Keygen `I_k` sample proofs (D394 run): 155–215 s, 3 559 632 – 3 594 316 B.

Against §6.4 (D389): leaves ≈ 35 % faster (42.0 s against 62.7–66.2 s) and ≈ 6 GB lower process
peak (29.2–29.7 against 35.4–35.9 GB); node proof times are within the load noise; node proof
sizes are unchanged.

### 7.5 RAM per role (M / C from §7.4; D396)

| role | process with all provers loaded (bench) | single-relation process |
|---|---|---|
| aggregator, leaf prover (`L2`) | 29.2–29.7 GB (M); ≈ 7.5 GB above the 21.9 GB resident provers (C) | not measured |
| aggregator, inner / chain prover (`I_k`, `B`, `C`) | 56.0–57.2 GB (M); ≈ 35 GB above the resident provers (C) | not measured |
| key generation, all 29 relations | — | 47.9 GB (M, §7.3) |
| full node, verify one claim | not measured | not measured; holds a 524 B key and a 3.6 MB proof, 234–242 ms (M) |
| wallet, verify a chain proof at sync | as full node | as full node |

### 7.6 Constants (C; D363 rule, D395)

Largest measured node proof: 3 594 316 B (`I_17` keygen sample). `MAX_EPOCH_PROOF_BYTES` =
⌈3 594 316 / 4 096⌉ · 4 096 · 1.1 = 878 · 4 096 · 1.1 = **3 955 917** (3 951 412 under D388,
+4 505). `EPOCH_PROOF_WEIGHT` = ⌈3 955 917 / 4⌉ + 16 · (1 + 7 878) = 1 115 044 → **1 200 000**
(1 200 000 under D388, unchanged). Derived bounds: `EpochProof` object 3 962 540 B, `EpochProof` /
`ChainProof` messages 3 962 541 / 3 962 552 B, overlay node frame 3 962 596 B, compact block of a
valid block 21 914 086 B of body, structural compact block 69 464 566 B of body.

### 7.7 One full epoch on one 32-vCPU box (C from §7.4; D396)

A 32-vCPU x86-64 box with AVX-512; one proof at a time. Leaves ≈ transactions / 2, inner
nodes = leaves − 1, one chain step, 720 blocks per epoch. Times (M, §7.4): leaf 42.0 s, inner
170.0 s (mean of `I_2`), chain 169.3 s (mean of `C`). Full blocks are counted as in §6.5, at the
plain-2→2 count per `Z` (the cheapest shape, the most transactions): 28 of D392 (25 / 23 for the
first-contact 2→2 / 8→2), as §6.5 used 23 of D385.

| load | transactions / epoch | leaves | inner nodes | leaf time | inner time | total | boxes for 24 h |
|---|---|---|---|---|---|---|---|
| full blocks, today's capacity (28 tx per `Z`) | 720 × 28 = 20 160 | 10 080 | 10 079 | 117.6 h | 475.9 h | **593.6 h** | **25** |
| Monero-like (~41 tx per block) | 720 × 41 = 29 520 | 14 760 | 14 759 | 172.2 h | 696.9 h | **869.2 h** | **37** |

Boxes = ⌈total / 24 h⌉. The critical path after the last leaf is ⌈log2 leaves⌉ = 14 inner levels
× 170 s ≈ 0.66 h at both loads. With the quiet-box inner time of 162 s (§6.5) the full-block case
is ≈ 571 h (24 boxes): the inner time of §7.4 carries the load. §6.5 had 522 h / 22 boxes at
23 tx per `Z`; the 5 more transactions per `Z` outweigh the faster leaves.

### 7.8 Quiet box, default target against `-C target-cpu=native` (M; 2026-12-07)

`/usr/bin/time -v epoch-tool bench --set v1 --levels 2 --reps 1 --threads 24` at the parameters
of D396, release builds from one tree: **default** x86-64 target and `-C target-cpu=native` (what
an operator builds on their own machine; the published builds are the default-target and
x86-64-v3 flavours, not measured here). Run in the order default (A1) → native (B) → default
(A2) on a 32-vCPU x86-64 box with AVX-512 (256 GB, shared) while nothing else of this project
ran: 1-min load average 7.4 before A1; 21–29 during and between the runs, which is the bench
itself at 24 threads. Prove times: mean (min–max) over six stand-in `L2` leaves, three `I_2`,
three chain steps (`B_0`, `C_1`, `C_2`).

| step | default (A1) | **native** (B) | default (A2) | default / native |
|---|---|---|---|---|
| leaf `L2` prove | 42.18 s (41.51–42.94) | **7.66 s** (7.49–7.79) | 42.62 s (41.87–43.84) | ×5.51 / ×5.57 |
| `I_2` prove | 168.18 s (157.67–181.23) | **27.28 s** (25.93–29.33) | 163.94 s (158.75–166.72) | ×6.17 / ×6.01 |
| chain step prove | 163.78 s (159.58–167.35) | **27.20 s** (26.90–27.50) | 165.29 s (163.13–166.90) | ×6.02 / ×6.08 |
| node verify | 235–241 ms | 190–192 ms | 236–239 ms | ×1.24 |
| chain verify | 243–245 ms | 196–197 ms | 240–244 ms | ×1.24 |
| node proof bytes | 3 567 640 – 3 595 668 | 3 566 756 – 3 588 232 | 3 571 800 – 3 592 132 | — |
| keygen in the bench (7 relations) | 317 s | 83 s | 323 s | ×3.8 / ×3.9 |
| peak RSS, leaf / node prove steps | 29.2–29.6 / 56.0–57.2 GB | 29.0–29.5 / 55.9–57.1 GB | 29.1–29.7 / 56.0–57.2 GB | same |
| wall clock / CPU | 27:50, 2 154 % | 5:46, 1 654 % | 27:52, 2 178 % | ×4.8 / ×4.8 |

Every proof verified in all three runs (exit 0, every `verify` and `chain verify` step passed).
`VK_C` and the key hash of every relation the bench builds (`L2`, `L8`, `BL`, `CL`, `I_2`, `B`,
`C`) are identical across the three runs and both builds. Proof sizes differ by run, not by
build (the prover is randomised). Peak RSS is the per-step value the bench prints; the
`/usr/bin/time` maximum (21.5–21.8 GB) covers only the stretch after the bench's last reset of
the high-water mark and is not the process peak. The largest node proof here, 3 595 668 B
(A1 `I_2`), is 1 352 B above the largest of §7.6 and still within 878 · 4 096 B, so
`MAX_EPOCH_PROOF_BYTES` is unchanged.

**One full epoch (C from this section, arithmetic of §7.7).** Leaves = transactions / 2, inner
nodes = leaves − 1, one chain step, 720 blocks; 28 transactions per `Z` (full blocks) and 41 per
block (Monero-like). Quiet default = mean of A1 and A2: leaf 42.4 s, inner 166.1 s (`I_2`),
chain 164.2 s (`C`). Native: leaf 7.7 s, inner 27.3 s, chain 27.2 s.

| build | load | leaves | inner nodes | leaf time | inner time | total | boxes for 24 h |
|---|---|---|---|---|---|---|---|
| default, quiet | 28 tx per `Z` (20 160 tx) | 10 080 | 10 079 | 118.7 h | 465.0 h | **583.8 h** | **25** |
| default, quiet | 41 tx per block (29 520 tx) | 14 760 | 14 759 | 173.8 h | 681.0 h | **854.8 h** | **36** |
| native | 28 tx per `Z` (20 160 tx) | 10 080 | 10 079 | 21.6 h | 76.4 h | **98.0 h** | **5** |
| native | 41 tx per block (29 520 tx) | 14 760 | 14 759 | 31.6 h | 111.9 h | **143.5 h** | **6** |

Critical path after the last leaf: 14 inner levels × 166 s ≈ 0.65 h (default), × 27.3 s ≈ 0.11 h
(native). The quiet default total is 1.7 % below §7.7 (593.6 h / 25 boxes, 869.2 h / 37 boxes),
whose inner time carried the load; the native build needs about a sixth of the box-hours. These
are one run per build on one machine; another CPU, the x86-64-v3 build and the load of a live
aggregator are not measured.
