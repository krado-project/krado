# Transaction proving with many threads after the signature slot

Question (2026-11-14): after the hardware-wallet signature slot (M2, D151–D157) the transaction
prover got 13–15 % slower on one thread but ~30 % slower on 16 threads (`hw-slot-raw/`,
`circuit-m2` against the prototype `circuit-proto`). Why, and is there a cheap fix that leaves
the proof, the verifier key and the constraints unchanged?

Build server (Xeon E5-2695 v4 VM, 36 online vCPUs, 23 GB RAM; `hw-slot-raw/sweep.log`), `-C target-cpu=native`, `--pow 0` (compute only, no
grinding) unless marked, medians; every timing under the shared `heavy.lock`.

## 1. Where the time goes

Phase times from Plonky3's tracing spans plus temporary spans around the trace generation, the
constraint pre-check and the parts of `quotient_values` (temporary instrumentation, not
committed), ms per proof:

| phase | proto 2→2 1 thr | **m2 2→2 1 thr** | proto 2→2 16 thr | **m2 2→2 16 thr** | proto 8→2 16 thr | **m2 8→2 16 thr** |
|---|---|---|---|---|---|---|
| trace generation | 4.7 | 5.0 | 3.8 | 4.8 | 7.2 | 7.6 |
| constraint pre-check (serial) | 39 | 43 | 29 | 34 | 59 | 67 |
| commit to trace (LDE + Merkle) | 182 | 194 | 26 | 31 | 54 | 59 |
| periodic LDE table + packing | 176 | **280** | 71 | **132** | 115 | **195** |
| quotient (constraint evaluation) | 78 | 92 | 6.4 | 7.2 | 13 | 14 |
| commit to quotient chunks | 322 | 350 | 61 | 64 | 118 | 161 |
| open (FRI) | 109 | 115 | 21 | 24 | 34 | 43 |
| **prove total** | 903 | 1077 | 219 | 313 | 398 | 577 |

The constraint evaluation itself is small and scales well. The largest single phase of the
m2 prover is the **periodic LDE table**: the AIR's periodic selector columns evaluated over the
quotient domain. Upstream Plonky3 0.9.0-rc.2 (`TwoAdicPeriodicEvaluator::eval_on_lde_with_dft`)
pads every periodic column to the longest period, which for the transaction circuit's regional
selectors is the trace height (2 048 / 4 096), and runs a separate single-column coset LDE of
`height × 8` points per column, one column after another; the gather into packed row groups
after it is serial too. Its cost is proportional to the number of periodic columns, and it
uses at most the parallelism inside one small DFT (2.1× on 16 threads).

## 2. Cause

The slot raised the periodic columns from 83 (prototype) to 115 (2→2) / 121 (8→2): +39 % of
the table cost, while the trace (2 048 / 4 096 × 81) did not cross a size boundary and the
trace generation is a few ms. On 16 threads the table plus the serial constraint pre-check
were ~53 % of the 2→2 proving time (166 of 313 ms), so their growth dominates there: of the
+94 ms between proto and m2 on 2→2, 61 ms are the periodic table, 5 ms the pre-check. Neither
the trace width nor the trace generation (`slot_trace` is serial, but takes < 5 ms) matters.

## 3. Fix (no change to the proof, the VK or any constraint)

1. **Periodic table per period** (`vendor/patches/plonky3/0004-periodic-lde-table-by-period.patch`):
   columns are extended in one DFT batch per distinct period at that period's own size (a
   period-`p` column is `g(x^(n/p))`, so its LDE repeats with period `p × blowup` and the
   shift `lde_shift^(lde_len/(p × blowup))` gives the same field elements as padding to the
   longest period); the row-major table is filled by modular indexing in parallel, and the
   gather into packed row groups runs in parallel. Total DFT size drops from
   115 × 16 384 to Σ periods × 8 = 32 096 × 8 points (2→2).
2. **Parallel constraint pre-check** (`kd-circuit`, `trace_satisfies`): the row loop of
   `p3_air::check_all_constraints` with the same debug builder and selectors, rows in
   parallel; only a trace it rejects goes through `check_all_constraints` for the error report.

Proof identity: `dumpproof` (temporary example command: `insecure_seeded` prover, both shapes,
seeds 1–3) wrote byte-identical proofs before and after the fix: on 1 thread with the V1
parameters, on 1 and 16 threads with `--pow 0` (all four sets equal), and a V1 16-thread proof
(2→2, seed 1). With grinding, 16-thread proofs differ from 1-thread ones already on main: the
parallel proof-of-work search finds a different valid witness for a different thread count;
for a given thread count it is deterministic.

## 4. Before / after

Phase times after the fix (same instrumentation), ms per proof:

| phase | 2→2 1 thr | 2→2 16 thr | 8→2 1 thr | 8→2 16 thr |
|---|---|---|---|---|
| constraint pre-check | 41 → 29 | 30 → 3.2 | 80 → 64 | 67 → 5.6 |
| periodic LDE table + packing | 264 → 26 | 113 → 15 | 463 → 53 | 196 → 21 |
| prove total | 1 017 → 764 | 271 → 158 | 1 891 → 1 536 | 557 → 241 |

Plain timings without instrumentation, three rounds each (`prove median`, ms; median of the
three rounds; load average 3–6):

| | 2→2 1 thr | 2→2 16 thr | 2→2 16 thr, V1 with grinding | 8→2 1 thr | 8→2 16 thr | 8→2 16 thr, V1 with grinding |
|---|---|---|---|---|---|---|
| prototype (`hw-slot-raw/`, earlier run) | ~885 | ~215 | — | ~1 755 | ~390 | — |
| main (m2) | 1 013 | 268 | 291 | 2 031 | 462 | 533 |
| **with the fix** | **776** (−23 %) | **191** (−29 %) | **211** (−27 %) | **1 514** (−25 %) | **273** (−41 %) | **321** (−40 %) |

The fixed m2 prover is faster than the prototype was before the slot's M2 additions. What
remains on 16 threads is mostly the two commitments (LDE + Merkle hashing of the trace and the
quotient chunks) and FRI; the periodic table is now proportional to the sum of the periods
(32 096 / 77 152) rather than to columns × height.

Not done (larger changes): caching the periodic table across proofs (it depends only on the
shape), and fusing the pre-check into the prover's own constraint evaluation.

Reproduce: temporary instrumentation and harness on branch `prove-profile-wip` (spans,
`KD_PROFILE` subscriber, `dumpproof`); scripts in `private benchmark working directory (path omitted)` on the
build server (`prof.sh`, `agg.py`, `ident2.sh`, `cmp2.sh`; logs `prof1.log`, `run4.log`,
`cmp2.log`, copied to `prove-threads-raw/`; `prof1.log`: `proto` = prototype, `m2` = main; in the later logs `base` = main and `m2` = main with the fix).
