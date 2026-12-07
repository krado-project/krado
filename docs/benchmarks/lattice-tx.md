# Lattice transaction proofs (LaBRADOR via LaZer) against Q128: the deciding experiment

> Record: lattice transaction proofs were not adopted (`docs/state-of-project.md`); the Q128 figures compared here predate D384–D396; current values: `spec/README.md` (D337–D396), `docs/benchmarks/q128.md` §9, `docs/benchmarks/epoch-q128.md` §7.

Status: **experiment result for an owner decision**, 2026-12-04. Outside consensus:
nothing in `crates/` or `spec/` changes. Plan and decision rule (fixed before the experiment):
`docs/design/lattice-zk.md` §12. Scripts, patches and raw logs: `experiments/lattice-tx/`.

Number labels: **[O]** measured here, on the build box; **[E]** extrapolated or estimated here
(the fit or derivation is given next to it); **[A]** claimed by the authors of a paper or repository.

## Summary and verdict

**Fail.** The 8→2 relation was proven and verified in LaBRADOR with zero knowledge at ≥ 128-bit
quantum Core-SVP, and the proof is small, but verification and proving are two orders and one
order of magnitude over the thresholds fixed in `docs/design/lattice-zk.md` §12.

| criterion (fixed before the experiment) | threshold | result | |
|---|---|---|---|
| ZK proof size | ≤ 150 KB | 134.47 KB (LaZer's size estimate, §9) **[O]** | pass |
| verify, 1 thread | ≤ 300 ms | 30.4 / 31.1 / 31.7 s (min / mean / max of 4) **[O]** | **fail, ×104** |
| prove, 8 threads | ≤ 10 s | 85.2 / 88.6 / 93.5 s; LaZer is single-threaded **[O]** | **fail, ×8.9** |
| quantum Core-SVP of every lattice instance | ≥ 128 bits | 132.0 bits (patched parameters, §3) **[E]** | pass |

Against the Q128 STARK on the same box and the same relation (§7): the proof is 7.8× smaller
(134 KB against 1.05 MB), verification 238× slower (31.1 s against 131 ms), proving 226× slower
(88.6 s against 0.39 s), peak memory 88–95 GB against 0.18 GB. Two further findings weigh
against adoption whatever the timings (§3): the Fiat–Shamir transform of LaZer has about 119 bits
of soundness from its challenge set and a 128-bit hash state, with no ROM or QROM theorem; and
the zero-knowledge composition it uses is not proven in the literature.

The relation measured is the transaction circuit **before** the pq128 width change (602
permutations; the pq128 circuit has more, §9), for both systems.

## 1. Setup

- **Box.** A 32-vCPU x86-64 box with AVX-512, shared with three other jobs,
  256 GB RAM. Load average is recorded next to every timing; it was high (22–34)
  for most of the experiment, so times are upper bounds for a quiet box of this type.
- **Library.** LaZer `b958e247` with its LaBRADOR submodule (`src/labrados`, `c1ae0e61`), MIT;
  built in a micromamba environment (gcc 13.4, python 3.11, SageMath 10.7) because the box's
  gcc 9.4 is below LaZer's minimum (13.2). Two build-system fixes, no source change
  (`experiments/lattice-tx/README.md`). LaZer's own demos pass: `python/demo` accepts, and
  `python/agg_sig` (1 024 Falcon signatures) gives 110.22 KB (LaZer's estimate), prove 3.70 s,
  verify 1.41 s **[O]** (paper: 73.5 KB, 0.6 s **[A]**, other machine and an older parameter set).
- **What LaZer proves.** Dot-product ("quadratic") constraints over `R_q = Z_q[X]/(X^256 + 1)`,
  linear `R_q` constraints, linear `Z_q` ("integer") constraints and ℓ2 norm bounds on the witness
  vectors, then the LaBRADOR recursion (`dachshund` front end + `labrador` core + tail), with
  an optional LNP22 zero-knowledge round (`zk = 1`). `q = 2^38 − 107` (the largest modulus LaZer
  offers; it gives the most headroom for emulating 31-bit arithmetic). LaZer is single-threaded:
  there are no 8-thread numbers to take; "prove at 8 threads" is the 1-thread time **[O]**.
- **Security parameters.** LaZer's default (`LOGDELTA`, `sis_secure` in `proofsystem.c`) and a
  patched build `lazer-q128` that raises every Module-SIS/LWE instance to ≥ 128-bit quantum
  Core-SVP (§3). The decisive measurements use `lazer-q128`.

## 2. The relation and its encoding

Ground truth: the transaction AIR (`crates/kd-circuit/src/air.rs`, `layout.rs`) of D337–D349
and Poseidon1 (`crates/kd-crypto`, spec 01 §1.2). `experiments/lattice-tx/census.py` parses the
Rust sources and counts, for 8→2: **602 permutations** (88 input hashes, 256 Merkle `H2`, 8
output hashes, 250 for the signature slot), 129 430 S-boxes, and the glue (4 160 selections,
3 168 additions mod p, 905 range-checked bits, 464 booleans, 112 + 39 products). 2→2: 344.

Encoding (`relation/p2f.py`, argument in `relation/README.md`): a KoalaBear value is a binary
polynomial `B` of degree ≤ 30 in `R_q` with `B(2) = v`; `f(X) = X^31 − X^24 + 1` has `f(2) = p`.
A reduction mod p is one linear `R_q` constraint with a binary quotient and a carry polynomial
divisible by `X − 2`; an S-box is two dot-product constraints (`W = B·B`, `Z = W·B`); the linear
layer of a partial round stays symbolic. Soundness of the emulation is asserted by the encoder
from proven norm bounds, not from honest values: every identity holds over `Z[X]/(X^256 + 1)`
(worst coefficient bound 2^35.7 < q/2 = 2^37), then evaluation at `X = 2` gives the relation
mod p. The Python reference permutation matches the three vectors of
`poseidon1_koalabear_w24_constants.json`.

Exact size **[O]** (encoder output, also what LaZer was given):

| | per permutation | 8→2 |
|---|---|---|
| witness polynomials (256 coefficients each) | 1 290 | 790 808 (202.4 M coefficients) |
| linear `R_q` constraints | 215 | 132 598 |
| dot-product `R_q` constraints | 430 | 263 171 |
| integer constraints (all degree bounds) | — | 1 |

The 8→2 statement that was proven has the exact shape of the relation (602 chained permutations
and every glue gadget of the census) on **dummy values**, not a real transaction witness, and
its encoder self-check was skipped (`--nocheck`: the check takes minutes at this size; it ran
for every k ≤ 256). LaZer's own `smpl_verify` and `pack_verify` accepted every proof.

## 3. Security level

Details, tables and commands: `experiments/lattice-tx/security/README.md`. All **[E]**
(lattice-estimator `67e4e7d` on the instances LaZer chose, dumped by an instrumented build).

- **LaZer's own parameters are below its paper.** `sis_secure` uses a root-Hermite bound that
  corresponds to BKZ block size 342. On the real instances: **92.2 bits quantum / 101.6
  classical** Core-SVP (ADPS16) for Module-SIS, 105.5 / 115.6 for the LWE hiding of the
  zero-knowledge layer. The paper claims 128-bit classical **[A]**.
- **Patch `lazer-q128`** (2 lines: `LOGDELTA` to `log2(1.00345)`, `LNP_MLWE_DIM` 7 → 9). On the
  8→2 statement: weakest of 186 Module-SIS instances **132.0 quantum / 145.4 classical**, LWE
  hiding 146.5 / 160.6, binary outer commitments ≥ 316.7 quantum (a bound of ours; the
  estimator fails on those shapes). Cost on LaZer's signature-aggregation demo: +5.5 % size,
  +23 % prove, +36 % verify. All measurements below use this build.
- **Fiat–Shamir is weaker than the lattices, and not fixed here.** Each recursion level draws
  its amortisation challenge from a set of size 2^123.6 (22 coefficients ±1 with an operator-norm
  cut): about 2^−122.6 per level, about **2^−119** over the ~12 levels. The transcript hash keeps
  a **16-byte state**: collisions cost 2^64 classically. The papers prove the interactive
  protocol only; there is no ROM theorem for this multi-round transform and no QROM statement.
  In the metric this project uses for its STARKs (`min(−log2 ε_rbr / 2, κ/3)`) that is
  min(61.3, 42.7) = **42.7 bits**, against 128.28 for Q128. Reaching 128 would need a wider hash
  state and a larger challenge set, i.e. changes inside LaBRADOR with their own size cost.

## 4. Zero knowledge

Measured with `zk = 1`: every message before the LNP22 round is an LWE-hiding commitment,
the LNP round uses rejection sampling, and the later non-hiding rounds prove only LNP's
verification relation. That makes the proof zero-knowledge by construction, computationally at
146.5 bits quantum with the patch **[E]**. The composition is sketched in the LaBRADOR paper
and has no published proof; the statistical part of the rejection sampling was not re-checked.
Overhead of `zk = 1` over `zk = 0` **[O]**: +12 to +16 KB; +3 to +15 % proving time at k ≥ 32.

## 5. Measurements: LaZer proofs of k chained permutations

`relation/lazer_prove.py`, build `lazer-q128`, one process at a time, one thread; proof size is
LaZer's "Estimated proof size" (§9). Mean of the runs; load average 8–20 unless noted. **[O]**

| statement | zk | runs | proof KB | prove s | verify s | peak RSS GB |
|---|---|---|---|---|---|---|
| 1 permutation | 1 | 10 | 126.16 | 1.02 | 0.39 | 0.42 |
| 8 | 1 | 10 | 128.24 | 1.78 | 0.79 | 1.36 |
| 64 | 1 | 20 | 130.32 | 8.22 | 3.78 | 9.63 |
| 128 | 1 | 10 | 130.32 | 16.70 | 7.27 | 19.11 (load 60) |
| 256 | 1 | 10 | 132.40 | 33.39 | 13.45 | 38.03 |
| 602 | 1 | 1 | 132.40 | 87.11 | 30.98 | 86.72 |
| **8→2 shape** (602 + glue) | 1 | 4 | **134.47** | **88.61** (85.24–93.48) | **31.12** (30.36–31.71) | 88.1–95.1 |
| 64 | 0 | 10 | 116.80 | 7.97 | 3.66 | 9.64 |
| 256 | 0 | 10 | 118.87 | 31.69 | 12.69 | 38.04 |

Not in the timings: building the statement in Python, 226 s to encode and 144 s to hand it to
LaZer for 8→2 (21 GB before proving starts). `OMP_NUM_THREADS=8` on 8 cores changes nothing
(k = 64: 8.30 s against 8.22 s): the library has no parallel code. LaZer's default parameters
(92-bit quantum) give 122.3 KB for one permutation and the same times within noise.

## 6. Extrapolation to the 8→2 relation

No extrapolation was needed for the verdict: the full shape was proven. The fit over k ≥ 8
(`fit.py`) is what the measurements say about any other size **[E]**: prove ≈ 0.144 s, verify
≈ 0.051 s and ≈ 0.148 GB of memory per permutation, linear with R² > 0.998; the proof size grows
by 6 KB from 1 to 602 permutations (8 KB to the full shape). The verifier is linear in the statement because it
recomputes the aggregated constraint from the full description; a single permutation already
takes 0.39 s to verify, above the 300 ms threshold.

## 7. Q128 STARK on the same build box

`experiments/lattice-tx/stark_baseline.sh`: the commands of `docs/benchmarks/q128.md` §3
(`bench --profile q128 --seed 1`, own target directories), one process per row; 21 proofs and 50
verifications at 8 threads, 10 / 30 at 1 thread. **AVX-512** = `-C target-cpu=native`, **scalar** =
default x86-64 target. Load average during the runs **22–34 on 32 vCPU** (other jobs): the
box was saturated, so these times are up to ≈ 1.3–1.6× the quieter q128.md §3 numbers. The numbers
come from the run of `stark_baseline.sh` of 2026-12-04 (raw output not kept). All **[O]**.

| build | shape | threads | prove ms min / mean / median / max | verify ms, median | proof bytes min / mean / max | peak RSS kB |
|---|---|---|---|---|---|---|
| AVX-512 | 8→2 | 8 | 299.3 / 398.0 / 391.8 / 541.2 | 106.96 | 1 042 886 / 1 050 332 / 1 057 810 | 182 140 |
| AVX-512 | 8→2 | 1 | 1 750.9 / 2 673.7 / 2 606.6 / 4 360.3 | **130.82** | 1 045 174 / 1 049 506 / 1 053 182 | 182 236 |
| AVX-512 | 2→2 | 8 | 326.0 / 430.6 / 415.8 / 560.2 | 72.22 | 963 474 / 972 747 / 979 022 | 99 644 |
| AVX-512 | 2→2 | 1 | 838.1 / 1 121.8 / 1 057.4 / 1 756.7 | 71.25 | 967 582 / 972 574 / 977 358 | 95 996 |
| scalar | 8→2 | 8 | 1 595.8 / 2 000.6 / 1 975.0 / 2 399.7 | 173.64 | 1 043 042 / 1 048 920 / 1 053 650 | 192 388 |
| scalar | 8→2 | 1 | 8 351.4 / 12 657.3 / 13 429.4 / 15 771.0 | **198.01** | 1 042 002 / 1 048 980 / 1 054 274 | 180 900 |
| scalar | 2→2 | 8 | 730.6 / 1 127.5 / 1 002.0 / 3 306.7 | 96.35 | 969 402 / 973 535 / 978 138 | 92 624 |
| scalar | 2→2 | 1 | 4 296.2 / 5 677.0 / 5 369.9 / 7 686.9 | 98.78 | 972 158 / 975 101 / 979 126 | 93 012 |

The bench prints only the median of the verifications. Peak RSS is the bench's `VmHWM`.
Soundness of this profile: 128.28 bits QROM (8→2, `refimpl/soundness/fri_soundness.py`, q128.md §2),
zero knowledge by the hiding FRI PCS. The Q128 reference used in §8: **8→2, AVX-512: proof
1 050 332 bytes (1.00 MiB) mean, prove 0.39 s median at 8 threads, verify 130.8 ms at 1 thread.**

## 8. Verdict against the §12 rule

Per criterion, with the thresholds as written in `docs/design/lattice-zk.md` §12:

1. **Proof ≤ 150 KB: pass.** 134.47 KB with zero knowledge at the patched parameters.
2. **Verify ≤ 300 ms on one thread: fail.** 31.1 s, a factor 104. Not a tuning matter: LaZer's
   verifier is linear in the statement, and the statement is 396 000 constraints over 202 M
   coefficients because 31-bit field arithmetic is emulated bit by bit.
3. **Prove ≤ 10 s on 8 threads: fail.** 88.6 s on one thread; the library does not use more.
   A parallel prover could plausibly pass this one; it does not exist.
4. **≥ 128-bit quantum Core-SVP: pass** for the lattice instances (132.0), with the patch. The
   proof system as a whole does not reach 128 bits: Fiat–Shamir (§3).

Rule of §12: continue only if all four hold. Two fail, so the result is **do not pursue
LaBRADOR / LaZer for transaction proofs**. What would change the answer is a different kind of
system, not parameters: a lattice scheme with a succinct verifier (a polynomial-commitment
based SNARK, Greyhound-style) over a relation that is native to its ring, i.e. a hash other than
Poseidon1 over KoalaBear inside the transaction. That is a protocol redesign, outside this
experiment.

## 9. Limits of these numbers

- **Proof size is LaZer's estimate**, printed at parameter generation; the Python API exposes no
  serialiser, so no proof bytes were counted.
- **The 8→2 statement is the shape on dummy values**, without the encoder's self-check (§2).
  The k-permutation statements up to 256 are real chained permutations with the check.
- **Old relation.** 602 permutations are the circuit before D337–D349. The pq128 circuit has
  11-element digests and a 273-chain signature (slot 250 → 568 permutations), so its relation is
  larger; not counted here. Both systems in the comparison used the old relation.
- **Shared box.** Load average 8–20 during the LaZer runs (60 for one row) and 22–34 for the
  STARK baseline; the STARK times are upper bounds, which only narrows the ratios slightly.
- **Security numbers are estimates** from lattice-estimator's Core-SVP models, on the instances
  one parameter generation chose; the Fiat–Shamir figures are our reading of the code.
- **One library, one encoding.** A hand-written prover for this relation, or another encoding
  of field arithmetic, was not tried; the verifier's linear cost is structural.

## 10. Reproduce

On a fresh x86-64 box with AVX-512 (≥ 128 GB RAM for the full shape):

```
sh experiments/lattice-tx/deps.sh      # micromamba env, LaZer b958e247 (+ lazer-q128), lattice-estimator
sh experiments/lattice-tx/run.sh all   # census, estimates, LaZer series, full shape, STARK baseline
python3 -I experiments/lattice-tx/fit.py <results.jsonl>
```

`deps.sh` was rebuilt once from scratch on the build box. `run.sh` wraps the steps but was **not**
run end to end; the numbers above come from the same driver through `relation/run_final.sh`,
`run_queue.sh`, `run_after.sh` and `run_omp8.sh`, `security/run_estimates.sh` and
`stark_baseline.sh` (runs of 2026-12-04 and 2026-12-05; their raw outputs are not kept in the
repository: each script writes them into its output directory).
