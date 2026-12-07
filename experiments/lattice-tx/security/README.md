# LaZer / LaBRADOR security analysis + quantum-128 patch

Scope: docs/design/lattice-zk.md §12. LaZer @ b958e247, labrados @ c1ae0e61, lattice-estimator @ 67e4e7d7.
Nothing outside this directory changes. All numbers below come from the runs of `run_estimates.sh` and
`poseidon_sislog.sh` (2026-12-04/05); their raw outputs are not kept in the repository: each script writes
them into its `$OUT` directory, and `summarize.py` reads an estimator log from there.

## Files
- `sislog.patch` — instrumentation only (diff -ruN, `patch -p1` at the lazer root): with env `LAB_SISLOG=1`
  every `sis_secure()` call (MSIS check), the parameters of every binary outer commitment and the LNP
  parameter set are printed to stderr. The proof itself is unchanged (agg_sig size identical: 110.22 KB).
- `lazer-q128.patch` — the parameter patch (`git apply` at the lazer root; deps.sh step 4).
- `estimate.sage` — lattice-estimator on the instances in SISLOG logs (`--lwe`, `--linf`, `--scan=`, `--delta`, `--hermite=`).
- `run_estimates.sh [OUT]` — builds `$OUT/lazer-sislog` and `$OUT/lazer-q128-sislog` (copies of `$DEPS/lazer`,
  `$DEPS/lazer-q128` + sislog.patch), runs agg_sig (zk=True) with LAB_SISLOG=1, runs every estimator job cited here.
  `EXTRA_LOGS=...` adds other SISLOG logs (q128 settings).
- `poseidon_sislog.sh ENC_DIR [OUT]` — SISLOG dumps of the P2F Poseidon statement (relation/lazer_prove.py,
  `--params-only --debug`) on the instrumented q128 build; then `sage estimate.sage --lwe --linf --hermite=1.00345 <log>`.
- `summarize.py` — min per model / per instance class from estimate logs.

## 1. The model in the code
- `proofsystem.c sis_secure(rank, norm)`: secure iff `log2(norm) < min(LOGQ, 2*sqrt(LOGQ*N*rank*log2(delta)))`,
  `LOGDELTA = log2(1.00444)` (data.h:10). This is the classical Micciancio–Regev bound: the shortest vector BKZ with
  root Hermite factor delta finds in the best sub-lattice of an MSIS instance with n = N*rank rows has length
  `2^(2 sqrt(n log q log delta))`. So delta *is* the security parameter; norm = the l2 bound of the extracted SIS
  solution (all slack factors already folded in by the callers).
- delta = 1.00444 <=> BKZ block size beta = 342 (estimator `beta(1.00444)`, `run_estimates.sh`), i.e.
  Core-SVP 0.292*342 = 99.9 bits classical, 0.265*342 = 90.6 bits quantum.
- Paper claims: LaBRADOR (ePrint 2022/1341 §6, l.1714-1721) "Module-SIS meets our desired security level of
  128 bits ... Core-SVP methodology [ADPS16] with the BDGL sieve" — i.e. 0.292*beta >= 128 -> beta >= 439,
  delta <= 1.00398. LaZer's 1.00444 is below that classical claim (and far below 128-bit quantum).
  lnp.h comment: LNP_MLWE_DIM 7 "needs BKZ block size ~394 ... i.e. root Hermite factor < 1.00444" (same target).
- Ring: N = 256, q = 2^LOGQ - {99,243,107}; all three q are 5 mod 8, so X^256+1 splits into 2 ideals of degree 128.
- Every recursion level re-chooses commitment ranks (kappa inner/middle/outer) with `sis_secure`; the binary
  outer commitments of labradoodle (U1, Up, Ub, U2; 64 resp. 256 revealed Z_q rows, kappa[2]=1) and dachshund
  (kappa_outer=1) are not checked by `sis_secure` (binding only needs a {-1,0,1} collision).

## 2. Estimator on the actual instances (agg_sig.py, 1024 Falcon sigs, zk=True, LOGQ 38)
Command: `run_estimates.sh` (it writes `$OUT/est-default.log`, `$OUT/est-q128.log` from its own `$OUT/aggsig-zk-*.log`).
- l2-MSIS: every `sis_secure` call that returned 1 for the chosen parameters (candidate search muted):
  `SIS.Parameters(n=N*rank, q, length_bound=norm, m=64*n, norm=2)`, `SIS.lattice` (estimator picks the sub-dimension).
- binary outer commitments (64 or 256 revealed Z_q rows, m up to 680704): the estimator's linf path fails on these
  shapes (KeyError 'beta' / overflow), so `--linf` uses an attacker-favourable bound (l2 <= sqrt(d) in the best
  d-dim sub-lattice, BKZ-beta GSA). Hiding: knapsack MLWE with binary secret/error, `LWE.estimate`
  (usvp/bdd/dual/dual_hybrid; arora-gb, bkw, dual_mitm_hybrid denied).
- Env workaround: sage's symbolic erf -> mpmath -> gmpy2 fails in this env; estimate.sage patches
  `estimator.prob.gaussian_cdf` with an MPFR erf (same values).

| build | class (count) | weakest instance | ADPS16 classical | ADPS16 quantum | MATZOV |
|---|---|---|---|---|---|
| default | l2-MSIS (75) | dachshund.c:413, n=256, log2 B=15.67, beta 348 | **101.6** | **92.2** | 128.3 |
| default | MLWE LNP rs/rv (dim 7 = 1792) | dual_hybrid, beta 398 | 115.6 | 105.5 | 142.6 |
| default | MLWE outer-commit rand (8 polys, 256 rows) | usvp beta 896 | 261.6 | 237.4 | 276.6 |
| default | binary outer commitments (5) | ldd_U1/U2/Ub (64 rows), bound | >=348.9 | >=316.7 | – |
| q128 | l2-MSIS (76) | labrador_core.c:261, n=768, log2 B=23.94, beta 499 | **145.7** | **132.2** | 171.3 |
| q128 | MLWE LNP rs/rv (dim 9 = 2304) | dual_hybrid, beta 552 | 160.6 | 146.5 | 186.1 |
| q128 | outer-commit rand / binary outer | as default | 261.6 / >=348.9 | 237.4 / >=316.7 | 276.6 |
| q128 | **Poseidon k=8, zk=1, lazy** (136 l2) | labrador_core.c:261, n=768, beta 500 | **146.0** | **132.5** | 171.6 |

MLWE dimension scan (LNP_MLWE_DIM, q=2^38-107, m=n): 7 -> 105.5 q, 8 -> 125.6 q (beta 474, < 128), 9 -> 146.5 q.
Delta table (estimator): 1.00444 <-> beta 342; beta 483 -> 128.0 q; 1.00345 -> beta ~490 (closed form);
estimator on the actual q128 instances gives beta >= 499 (the closed form is conservative).
Default min: **101.6 classical / 92.2 quantum** (ADPS16). q128 min: **145.7 classical / 132.2 quantum**.

## 3. The q128 patch (`lazer-q128.patch`, 2 lines in the labrados submodule, diff at the lazer root)
- data.h: `LOGDELTA log2(1.00444)` -> `log2(1.00345)` (every kappa chosen by sis_secure for beta >= ~490).
- lnp.h: `LNP_MLWE_DIM 7` -> `9` (8 gives only 125.6 quantum).
- Build: `$DEPS/lazer-q128` = `cp -a lazer` + `git apply` + `make -j 12 all` + `python make`
  (= deps.sh step 4; tested). Default tree untouched.
- Cost (agg_sig.py, 1024 Falcon sigs, non-ZK): default 110.22 KB / prove 3.57 s / verify 1.35 s (one run; a second run:
  3.70/1.41) -> q128 **116.26 KB / 4.39 s / 1.84 s** (+5.5 % size). With zk=True (sislog builds): 126.47 KB ->
  132.40 KB. python/demo: accept on both (LaZer's `python/demo/demo.py` on each build).

## 4. Fiat–Shamir / knowledge soundness (dch_pack proof, agg_sig zk=1: 1 dachshund + 1 hiding labradoodle
## round + LNP + ~6 compressed + ~4 plain labrador rounds + tail; `SISLOG labround` lines in the `aggsig-zk-*.log` of `run_estimates.sh`)
| round type | challenge | set / size | soundness error per use |
|---|---|---|---|
| every labrador/labradoodle level | amortization polys c_i (`polyvec_challenge`, poly.c:376) | 22 coeffs ±1, rest 0, opnorm <= 9.5: log2 C(256,22)+22 = 126.73, acceptance 0.112 (sampled, 2e4) -> **log2 abs C = 123.6** | ~2/abs C = 2^-122.6 (diffs invertible: X^256+1 splits in 2 ideals of degree 128, q = 5 mod 8) |
| every level | JL projection (256 x n, {0,±1}) | 128-bit seed | 2^-128 (LaBRADOR Lemma 2.2 bound; JL_L2_MULT check) |
| every level | Z_q aggregation, LIFTS = ceil(128/38) = 4 | q^4 = 2^152 | 2^-152 |
| every level | uniform R_q aggregation polys | R_q, 2 ideals deg 128 | <= 2*q^-128 (negligible) |
| LNP (zkround) | ternary/ chalz + one poly challenge | as above | ~2^-122.6 |
| dachshund | Z_q / R_q aggregation, lifts | as above | 2^-152 |
Union bound over ~12 levels ~ 12 * 2^-122.6 ~ **2^-119** (round-by-round ~2^-122.6). The challenge set,
not lattice hardness, is the binding cap: < 128 bits even before FS.
- FS hash: shake128 with a **16-byte (128-bit) running state** `h[16]` (proofsystem.c:114-165, labrador.c:295);
  every challenge is expanded from it. Generic collision on the state: 2^64 classical, ~2^42.7 quantum (BHT); a
  state collision lets a prover reuse challenges across transcripts. Grinding: a Q-query adversary gains Q * 2^-122.6.
- Papers: LaBRADOR proves knowledge soundness of the interactive protocol only (FS mentioned as "challenges can be
  expanded from short 128-bit seeds", l.1317); no ROM theorem for the multi-round FS, no QROM statement. Greyhound
  notes FS for such multi-round arguments has super-polynomial loss in the ROM [AFK22]. LaZer: no FS analysis.
- Our STARK metric (refimpl/soundness/fri_soundness.py, QROM work-normalised): min(-log2 eps_rbr / 2, kappa/3)
  = min(122.6/2, 128/3) = min(61.3, **42.7**) = **42.7 bits** (kappa = 128-bit FS state). Fix would need a
  256-bit+ state/seed and a larger challenge set (TAU1 or T up) — not done (caveat only).

## 5. Zero knowledge with zk=1 (pack.c:136-160, 347-372; labrador_core.c:435 randlen = 2048/N = 8)
- Rounds < zkround (dachshund + the first labradoodle round): prover messages are only the outer commitments
  (dachshund `com`; labradoodle U1, Up, Ub, U2). Each has 8 binary randomness polys (labradoodle.c:616-625);
  U1/Ub/U2 reveal 64 coefficients (`outcom_clear`), Up 256. The JL projection p and the garbage polys are inside
  Up / U2, i.e. committed, not sent; the clear projection `pi->p` exists only in non-compressed labrador.c rounds,
  which occur after zkround. Hiding: knapsack MLWE n=1792, binary: 261.6 c / 237.4 q (both builds).
- zkround: `lnp_prove` (LNP22-style, rejection sampling lnp.c:437/592, masked responses, MLWE-hiding ts/tv with
  rs/rv): hiding **115.6 c / 105.5 q default**, **160.6 c / 146.5 q q128** (estimator, dual_hybrid).
- Rounds > zkround (non-ZK labrador + tail, last witness in clear) prove the LNP verification relation; their
  witness is LNP's masked responses and public-in-LNP terms (xbin: tshat, tvhat, v0hat, hhat, ...), which the
  LNP simulator produces. This is the composition the LaBRADOR paper sketches (l.130-137: ZK proof first, then the
  non-ZK succinct system on its verification). The LaZer paper (l.324) predates it ("not yet zero-knowledge").
- Gaps: no published proof of this composed protocol (HVZK of LNP + FS + leakage of later rounds is argued, not
  proven); statistical part of LNP rejection sampling not re-checked here; default MLWE hiding is 105.5 q.
- Conclusion: **zk=1 is a full ZK proof by construction (every message before LNP is an MLWE-hiding commitment,
  later rounds only touch LNP's simulatable transcript), computationally ZK at 146.5 q bits with q128
  (105.5 q default), but the composition is unproven in the literature.**

## 6. The real statement (the P2F Poseidon relation, lazer-q128, zk=1, lazy)
Dumps: `poseidon_sislog.sh $WORK/lattice/experiments/lattice-tx/relation` (needs census.py from the repo copy).
| statement | proof est. | l2-MSIS instances | min ADPS16 c / q | MATZOV | LNP MLWE c / q |
|---|---|---|---|---|---|
| k=8 perms (`$OUT/poseidon/k8_zk1_lazy.log`) | 128.24 KB | 136 | 146.0 / **132.5** (labrador_core.c:261, beta 500) | 171.6 | 160.6 / 146.5 |
| full 8->2 tx shape (`$OUT/poseidon/tx_zk1_lazy.log`) | 134.47 KB | 186 | 145.4 / **132.0** (dachshund.c:487, n=768, beta 498) | 171.1 | 160.6 / 146.5 |
Binary outer commitments: >= 348.9 c / 316.7 q (bound). **Verdict input: 8->2 statement min = 132.0 quantum /
145.4 classical (ADPS16 Core-SVP) >= 128.** The k=602 dump (`K602=1`, `$OUT/poseidon/k602_zk1_lazy.log`) is not evaluated here.
Note: estimator logs written before the MIN-line fix have no `MIN` lines; use `python3 summarize.py <est log>`.
