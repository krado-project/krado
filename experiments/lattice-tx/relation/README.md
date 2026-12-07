# P2F relation encoder: Poseidon1/KoalaBear in LaZer/LaBRADOR

Experiment of docs/design/lattice-zk.md §12. Outside consensus (nothing in crates/ or spec/ changes).

Files
- `poseidon_ref.py`: pure-Python Poseidon1 (w24, x^3, R_F 8, R_P 23) from
  `crates/kd-crypto/tests/vectors/poseidon1_koalabear_w24_constants.json`; matches all 3 JSON test vectors
  (`python3 -I poseidon_ref.py`).
- `p2f.py`: the encoder (pure Python, no LaZer). Builds the witness and constraints for k chained permutations,
  checks every constraint over Z[X]/(X^256+1) and mod q, asserts the soundness bounds, prints exact counts.
  `--tx` prints the exact 8->2 totals (602 permutations + census glue).
- `lazer_prove.py`: feeds the encoding to `labrados.proof_statement` (primesize "38"), runs smpl_verify,
  pack_prove, pack_verify; one `RESULT {json}` line per rep (honours `LAZER_DIR` and prints it).
  `--params-only` runs only LaZer parameter generation (its "Estimated proof size").
- `run_series.sh`: series wrapper for the build box (zk 0 and 1 per k, GNU `time -v` peak RSS).
- `summarize.py <dir>`: table of a series directory written by `run_final.sh`, `run_queue.sh`,
  `run_after.sh`, `run_omp8.sh` or `run_series.sh` (its `results.jsonl` and `rss.txt`). Raw outputs are
  not kept in the repository: the numbers below come from the runs of these scripts (2026-12-04/05).

## Encoding (design "P2F", as implemented)
Ring R_q = Z_q[X]/(X^256+1), q = 2^38-107 (primesize "38"), f(X) = X^31 - X^24 + 1, f(2) = p = 2^31-2^24+1.
A field value v is a short poly V with V(2) = v (mod p). One LaZer witness vector = one poly (256 coeffs).
- B: binary, degree bound 30 (bits of a canonical value; the honest prover always reduces into [0,p)).
- Q: binary, degree bound d_Q (bits of the quotient k; d_Q from the PUBLIC worst case of the reduced form).
- W = B*B (exact l2 norm, declared nsq = ||(1+..+X^30)^2||^2 = 20,336 ... fixed public worst case).
- Z = W*B (lazy mode only, approx l2). D: carry poly (approx l2), split into two limbs D0 + 2^11 D1
  when its public worst-case |coef| >= 2^13 (LaZer witness coefficients are int16; declared l2^2 <= DCH_MAXNORMSQ).
- Reduction y = sum_t a_t v_t + c mod p: one linear R_q constraint
  sum A_t V_t + C - B_y - f Q - (X-2) D = 0 (A_t, C = bits of the public constants); D = numerator/(X-2) exactly.
- S-box: W - <B,B> = 0 (quad). Mode `reduce`: <W,B> - B_z - fQ - (X-2)D = 0 (quad, cube materialised).
  Mode `lazy`: Z - <W,B> = 0 (quad), Z used unreduced by the next linear layer.
- Lazy linear layer: only S-box inputs (24 per full round, 1 per partial round) and the 24 outputs are
  materialised; partial-round non-S-box words stay symbolic forms (coefficients mod p) over atoms.
  Round constants are folded into the public C of the reduction (no separate atom).
  Round 0 of the first permutation: its 24 inputs x+rc are fresh B atoms (the secret x is implicit, x = B - rc).
- Outputs: the last reduction of each output word uses the public canonical bits of y in the rhs (no B_y atom).
- Degree bounds: ONE integer (Z_q-linear) constraint: sum of all coefficients above each binary poly's
  degree bound = 0 (binary => each is 0/1; the count, < 1.3e8 at 8->2 size, is < q, so all are 0).
- Glue gadgets (`p2f.gadget_costs`, census.py units): sel out = a + b(c-a) is one quad constraint
  a - out + <b,c> - <b,a> = 0 (exact poly identity, no reduction); zprod (1-b)(x-y) = 0 one quad, no atom;
  bprod one bit atom + one quad; bool one degree-0 binary atom; addp one reduction (B,Q,D + 1 linear);
  rbits: one binary poly per limb with degree bound = limb width - 1 (16-bit limbs, 5-bit carries, 7+24-bit mu).
- Deviations from the brief: no shared-D windows X^(85s) (not needed: sizes are flat in k); approx-norm
  requests are per group of <= 4096 consecutive approx vectors (see soundness (1)); no binary Merkle step.

## Soundness argument (asserted in `p2f.check` from PROVEN bounds, not honest values)
LaZer proves: binary vectors are binary; exact-norm vectors satisfy ||v||^2 <= declared nsq; approx vectors
only ||v||^2 <= req, where LaZer accepts the statement only if req >= sum over the merged group of
nsq*JL_INF_SLACK^2 (slack 9.75/0.49 ~ 19.9, `dachshund.c` approx merge loop). `check()` bounds every
coefficient of every constraint over Z[X]/(X^256+1) by sum_i l1(public_i)*linf_bound(atom_i)
(+ 31*linf(W) per <W,B> term, B binary with proven degree <= 30), using sqrt(req) for approx/exact atoms.
(1) Worst bound: reduce mode 2^24.7, lazy mode 2^35.7 (k=32; groups of <= 4096 keep it k-independent);
    q/2 = 2^37. Hence each R_q identity holds over Z[X]/(X^256+1). (A single global req grows ~k and
    breaks this in lazy mode at k >= 64 -- that was a bug in the first lazy series, fixed before s3.)
(2) Since W = B*B with deg B <= 30, the product has degree <= 60 < 256: W = B^2 in Z[X], same for Z = W*B
    (deg <= 90). Apply X -> 2 into Z/(2^256+1) (a ring morphism: 2^256 = -1): (X-2)D -> 0 for ANY D;
    binary polys with proven degree bound d evaluate to [0, 2^(d+1)); so |LHS(2)| < 2^255 (asserted per
    constraint from the public worst case, max ~2^100) forces LHS(2) = 0 over Z.
(3) f(2) = p, so each identity gives the intended relation mod p; outputs are bound to the public bits of y.
Completeness of zprod/sel needs canonical representations, which the honest prover always uses.

## Exact counts (`python3 -I p2f.py`, `--tx`)
Per permutation (exactly linear in k; 1 integer constraint in total; first perm has 24 fresh input atoms
instead of round-0 reductions, same counts):

| mode | witness polys | B | Q | W | Z | D | R_q lin | R_q quad | quad terms | desc. nonzeros | honest witness bits |
|---|---|---|---|---|---|---|---|---|---|---|---|
| reduce | 1505 | 430 | 430 | 215 | 0 | 430 | 215 | 430 | 430 | 284,470 | 1,440,000 |
| lazy   | 1290 | 215 | 215 | 215 | 215 | 430 (215 split in 2 limbs) | 215 | 430 | 430 | 180,625 | 1,746,176 |

By norm type per perm: reduce bin 860 / exact 215 / approx 430; lazy bin 430 / exact 215 / approx 645.
Coefficients = 256 x polys (385,280 reduce, 330,240 lazy per perm).

Glue gadgets (exact marginal cost per unit, built and checked in `gadget_costs`):

| gadget | polys | R_q lin | R_q quad | quad terms |
|---|---|---|---|---|
| sel | 1 B | 0 | 1 | 2 |
| addp | 3 (B,Q,D) | 1 | 0 | 0 |
| zprod | 0 | 0 | 1 | 2 |
| bool | 1 B (deg 0) | 0 | 0 | 0 |
| bprod | 1 B (deg 0) | 0 | 1 | 1 |
| rbits | 1 B per limb (59 polys for 905 bits) | 0 | 0 | 0 |

8->2 totals (602 perms + glue sel 4160, addp 3168, zprod 112, bool 464, rbits 905, bprod 39):
reduce 920,236 witness polys (235.6 M coeffs), 132,598 lin + 263,171 quad R_q, 267,443 quad terms,
1 integer constraint, 173.9 M description nonzeros; lazy 790,806 polys (202.4 M coeffs), same constraint counts,
111.4 M nonzeros.

## Measured [O] (build box, 32 vCPU shared, OMP_NUM_THREADS=1, LaZer single-threaded, lazy mode)
Final build: LAZER_DIR=$DEPS/lazer-q128 (LOGDELTA 1.00345, LNP_MLWE_DIM 9; security/README.md).
Proof size = LaZer's "Estimated proof size" printed at parameter generation (KB; no exact serialiser is
exposed by the python API -- `pack_prove` returns cffi structs). Runs strictly sequential, load1 recorded per rep.
Series: `final` (run_final.sh) and `queue` (run_queue.sh, >= 10 reps reruns, 8-thread,
tx prove), each into its own output directory. Table: `python3 summarize.py <dir>`. Statement build = Python -> LaZer statement (cffi), encode = p2f.build.

| shape | zk | reps | ok | proof KB (LaZer est.) | prove s min/mean/max | verify s min/mean/max | stmt build s | encode s | peak RSS GB | load1 |
|---|---|---|---|---|---|---|---|---|---|---|
| k=1 | 0 | 10 | True | 114.15 | 0.25/0.25/0.28 | 0.16/0.16/0.16 | 0.12 | 0.36 | 0.27 | 12.8-12.8 |
| k=1 | 1 | 10 | True (final dir) | 126.16 | 0.77/1.02/2.09 | 0.38/0.39/0.41 | 0.12 | 0.36 | 0.42 | 17.17-18.02 |
| k=2 | 0 | 10 | True | 116.24 | 0.35/0.38/0.40 | 0.21/0.23/0.24 | 0.24 | 0.72 | 0.41 | 13.29-13.75 |
| k=2 | 1 | 10 | True (final dir) | 128.24 | 0.81/0.97/1.11 | 0.43/0.45/0.48 | 0.24 | 0.72 | 0.50 | 16.28-16.52 |
| k=4 | 0 | 10 | True | 116.22 | 0.59/0.63/0.70 | 0.32/0.34/0.35 | 0.50 | 1.48 | 0.72 | 13.85-14.5 |
| k=4 | 1 | 10 | True (final dir) | 128.24 | 0.99/1.11/1.44 | 0.52/0.55/0.57 | 0.49 | 1.45 | 0.73 | 16.18-17.59 |
| k=8 | 0 | 10 | True | 114.69 | 1.00/1.03/1.10 | 0.53/0.55/0.59 | 0.97 | 2.85 | 1.27 | 11.87-13.63 |
| k=8 | 1 | 10 | True (final dir) | 128.24 | 1.55/1.78/2.14 | 0.76/0.79/0.84 | 0.99 | 2.87 | 1.36 | 15.47-16.94 |
| k=16 | 0 | 10 | True | 118.31 | 1.97/2.05/2.22 | 1.04/1.08/1.13 | 2.02 | 5.77 | 2.48 | 9.52-10.43 |
| k=16 | 1 | 10 | True (final dir) | 130.32 | 2.37/2.57/2.79 | 1.22/1.27/1.34 | 1.97 | 5.79 | 2.53 | 13.46-14.09 |
| k=32 | 0 | 10 | True | 114.18 | 3.96/4.04/4.22 | 1.90/1.96/2.03 | 4.04 | 11.76 | 4.82 | 10.12-11.37 |
| k=32 | 1 | 10 | True (final dir) | 130.32 | 4.39/4.64/4.97 | 2.12/2.21/2.30 | 4.07 | 11.99 | 4.90 | 15.34-17.71 |
| k=64 | 0 | 10 | True | 116.8 | 7.46/7.97/8.68 | 3.50/3.66/3.93 | 8.67 | 23.86 | 9.64 | 9.64-13.72 |
| k=64 | 1 | 10 | True (final dir) | 130.32 | 8.05/8.64/9.61 | 3.68/3.85/4.10 | 8.59 | 23.84 | 9.63 | 11.12-17.42 |
| k=64 omp8/3cpu | 1 | 10 | True | 130.32 | 7.83/8.14/8.67 | 3.71/3.77/3.95 | 8.50 | 23.85 | - | 7.04-11.26 |
| k=64 omp8/8cpu | 1 | 10 | True | 130.32 | 8.02/8.30/9.12 | 3.70/3.79/3.90 | 8.43 | 23.57 | - | 10.92-18.28 |
| k=128 | 0 | 10 | True | 116.8 | 15.31/15.87/16.72 | 6.87/7.08/7.46 | 18.67 | 47.49 | 19.11 | 33.51-84.93 |
| k=128 | 1 | 10 | True | 130.32 | 15.58/16.70/21.20 | 6.85/7.27/8.57 | 19.44 | 47.95 | 19.11 | 27.73-82.1 |
| k=256 | 0 | 10 | True | 118.87 | 30.98/31.69/33.67 | 12.40/12.69/13.41 | 43.28 | 95.49 | 38.04 | 5.09-8.28 |
| k=256 | 1 | 10 | True | 132.4 | 32.23/33.39/35.30 | 13.08/13.45/13.79 | 44.45 | 95.96 | 38.03 | 9.74-19.34 |
| k=602 | 1 | 1 | True (final dir) | 132.4 | 87.11/87.11/87.11 | 30.98/30.98/30.98 | 142.04 | 227.68 | 86.72 | 10.41-10.41 |
| k=602 params-only | 1 | 1 | True (final dir) | 132.4 | - | - | 159.33 | 233.75 | 20.88 | 16.85-16.85 |
| 8->2 tx | 1 | 4 | True | 134.47 | 85.24/88.61/93.48 | 30.36/31.12/31.71 | 144.26 | 225.91 | 88.12 | 8.4-11.28 |

Notes: "ok" = smpl_verify and pack_verify true for every rep. k=1..64 zk=1 (1 thread) and k=602 rows come from
`final/` (run_final.sh), all others from `queue/`. omp8 rows: OMP_NUM_THREADS=8; "3cpu" was `taskset -c 0-7` on the
non-contiguous container cpuset (only 3 ids matched), "8cpu" pins the first 8 cpuset ids -- time -v shows 99% CPU
both times: LaZer is single-threaded, 8 threads do not help. k=128 reps ran under load1 up to ~85 (other jobs).
Front-end vs LaZer memory (8->2 tx, zk=1): RSS 21.1 GB before the first pack_prove (encoder + cffi statement),
88.1-90.7 GB after verify; time -v peak 95.1 GB (3-rep process). k=602 chain: 90.9 GB peak.
The 17.6 MB "Maximum resident set size" of tx_zk{1,0}_params in the `rss.txt` of the final series belongs to the FIRST attempt, which
died at import (census.py needs the repo; fixed by census_8to2.json); the rerun (outside run_final.sh) wrote
tx_zk*_params.err with 22.1 GB peak and 6.5 min wall (encode+check-free statement build, params 2.2 s).
8->2 tx shape poly count: LaZer run 790,808 vs `p2f --tx` 790,806: build_tx materialises two dummy field operands
(u, v: 2 binary polys) that the glue gadgets act on; tx_totals counts gadgets only marginally (their operands are
assumed to be existing atoms). The real tx wiring is not encoded (shape only; dummy values).

Mode choice: at k=8 zk=1 (q128) lazy and reduce give the same size (128.24 KB) and prove time (1.78 vs 1.71 s);
lazy has 14% fewer witness polys (1290 vs 1505 per perm) and 36% fewer description nonzeros, so lazy was
used for the final series (`lazer_prove.py --k 8 --zk 1 --mode {lazy,reduce} --params-only`, which also prints the
LaZer parameter dumps).

Secondary (default LaZer build, LOGDELTA 1.00444, ~91-bit quantum, 3 reps, before the grouped-req fix in lazy mode
for k >= 64): k=1 zk0/zk1 106.8 / 122.3 KB, k=8 prove 1.2 / 1.8 s; k=32 lazy zk0 109.1 KB prove 4.0-5.0 s,
RSS 5.1 GB. Build-box dirs $WORK/lattice-runs/enc/s1, s2l, s2r, s3l.

## Commands
    python3 -I poseidon_ref.py                     # 3/3 JSON vectors
    python3 -I p2f.py --k 1 2 4 8                  # encode + check + exact counts (both modes)
    python3 -I p2f.py --tx                         # exact 8->2 totals (imports ../census.py)
 box: stage *.py, *.sh, the constants JSON and census_8to2.json (p2f's fallback when census.py's repo is
    # absent) into $WORK/lattice-enc, then
    LAZER_DIR=$DEPS/lazer-q128 . $DEPS/env.sh
    python3 lazer_prove.py --k 8 --zk 1 --mode lazy --reps 10 [--debug] [--params-only] [--tx] [--nocheck]
    bash run_final.sh <outdir> lazy ; bash run_queue.sh <outdir> ; python3 summarize.py <outdir>
