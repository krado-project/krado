# pq128-jbr: FRI in the Johnson (list-decoding) regime for the Q128 proofs

Status: **adopted for transaction proofs (D384, D385)**: the owner chose the alternative of §8,
rate 1/16 with 133 queries at m = 3 (2026-12-05); the node proofs follow separately
(D386–D389). §1–§7 are the step-1 analysis as written, on the parameters of D368–D383.
Owner request 2026-12-05: "try to make the proofs smaller". Labels: **C** computed (calculator or by hand),
**M** measured on the build box, **S** stated in a cited source (theorem quoted from the full text).

> The measurements below are on the AIR with the signature slot (a record); D390–D392 removed the slot, and the adopted set R 4, 133 J m 3 now gives 128.21 (127.32) bits with proofs ≤ 487 730 / 590 530 bytes and `WITNESS_MAX` 540 672 / 653 312 (`docs/benchmarks/q128.md` §9).

Sources: BCIKS20 = Ben-Sasson, Carmon, Ishai, Kopparty, Saraf, "Proximity Gaps for Reed–Solomon
Codes", ePrint 2020/654 = ECCC TR20-083 rev. 3 (read in full text for this note: Thm 5.1, 7.2,
Lemma 8.2, Thm 8.3, App. C); ethSTARK = ePrint 2021/582 v1.2 (Thm 1, 5, 6, 8, Cor. 3); Hab22 =
ePrint 2022/1216; CMS19 = ePrint 2019/834; BGKTTZ23 = ePrint 2023/1071 (as summarised in
`docs/design/q3-simulation-extractability.md` §4.1).

## 1. Verdict

**Holds, with the published bound.** With `|K| ≈ 2^496` every pre-query term of the Johnson-regime
analysis — ALI, DEEP, batching by powers (BCIKS20 Thm 7.2, curve of degree 495) and the arity-8
fold (Lemma 8.2) with the BCIKS20 `(m+½)^7 n²` term — is ≥ 378 bits for every m ≤ 1000 (C), so
the query term `α_J^s·2^-20` alone sets the quantum figure; BCHKS25 is not needed. Every
hypothesis of BCIKS20 Thm 5.1 / 7.2 / Lemma 8.2 / Thm 8.3 is met (§2). No new assumption beyond
what Q128 already assumes in the unique regime (§3); the extraction side is BGKTTZ23 Thm 6, which
covers the Johnson regime, and A-Q3 must name the regime. D44's objection was specific to the
quintic field. Recommended: **rate 1/8, 185 queries (m = 3)** for transactions and nodes
(−30 % bytes, prover unchanged); owner's alternative **rate 1/16, 133 queries** (−44 %, ~1.7×
prover memory). The minimal sets 158 / 119 hold only at m = 114 / 43 with ≈ 0 margin.

## 2. The statement relied on, term by term (a)

Protocol as Plonky3 implements it (`vendor/plonky3`, `HidingFriPcs` + `p3-uni-stark`, `q128::config`):
committed trace of height `N` = 2^13 / 2^14 (hiding doubles the 4 096 / 8 192 rows), 8 quotient
chunks with the ZK randomizer in the same commitment, 16 random codewords, opening at `z` and
`z·g`; the PCS reduces every opened column of every matrix with **one** challenge `α`:
`Σ_i α^i (f_i(X) − f_i(z_j))/(X − z_j)`, the offset `α^{num_reduced}` continuing across matrices
and points (`p3-fri/src/two_adic_pcs.rs` `open_inputs`, the `rescale = α^{point·width}` step), and
all reduced openings sit at one LDE height (no roll-in); `N_b` = 496 such functions (pinned by
`q128::tests::proof_verifies_and_has_the_calculator_shape`). One fold of arity 8 to a final
polynomial of 2^10 / 2^11 coefficients sent in clear, `s` queries after 20 bits of grinding.
Rate `ρ = 2^-R` of `V = RS[K, D, N]`, `|D| = n = N·2^R`, `|K| = p^16 ≈ 2^495.8`; Johnson multiplicity
`m ≥ 3`, agreement `α_J = √ρ(1 + 1/2m)`; list size `ℓ = 1/(2η√ρ+)`, `η = α_J − √ρ+`, `ρ+ = (N+2)/n`.

| round | bound (log2 of the error is in §5) | source | hypotheses | met? |
|---|---|---|---|---|
| ALI (powers of one challenge, `C` constraints) | `ℓ(C−1)/|K|` | ethSTARK Thm 5 item 1 + Remark 6 | `ℓ` = Johnson list size of `RS[ρ+]` at `α_J` (ethSTARK Thm 1, needs `η > 0`) | yes: `η > 0` for every `m ≤ 1000` at these `N` (C) |
| DEEP (OOD point) | `ℓ²(d_max + N + a)/(|K| − a·n − N)` | ethSTARK Thm 5 item 2 | as ALI; `d_max = a·N` | yes |
| batching (`N_b` functions, powers of `α`) | `(N_b−1)·max((m+½)^7 n²/(2ρ^{3/2}), (2m+1)(n+1)/√ρ)/|K|` | BCIKS20 Thm 7.2 (curve of degree `l = N_b − 1`, weighted, eq. 7.1) with the Lemma 8.2 constant `2ρ^{3/2}` (Thm 7.2 itself has `3ρ^{3/2}`) | `m ≥ 3`; `α ≥ √ρ(1+1/2m)`; `D ⊂ F_p ⊂ K`; App. C removes the separability assumption of §5, so no characteristic condition; `|K| > |S|` (S) | yes |
| fold (arity 8, `D → D'`, `|D'| = n/8`) | `7·[(m+½)^7 |D'|²/(2ρ^{3/2}) + (2m+1)(n+1)/√ρ]/|K|` | BCIKS20 Lemma 8.2 (arity `l^{(i)}` general; eq. 8.5) as itemised in ethSTARK Thm 5 item 4 | `k+1` a power of 2 (here `N`), `D` a coset of a 2-smooth group, weights of denominator `|D(0)|/|D(i)|` | yes |
| final polynomial in clear | none (the verifier reads the last oracle completely) | BCIKS20 §8.2 (the verifier checks `f^{(r)} ∈ V^{(r)}` by reading it; Claim 8.5 assumes it) | degree bound `2^10 − 1` / `2^11 − 1` checked by length | yes |
| query phase, 20-bit grinding | `α_J^s · 2^-20` | BCIKS20 Thm 8.3 (`ε_FRI = ε_C + α_J^s`), ethSTARK Thm 5 item 5, Thm 6 (grinding) | `ρ = 2^-R` with `R` a positive integer; `m` integer `≥ 3` | yes |

Batching by powers is covered: Thm 7.2 is stated for `u_0 + z u_1 + … + z^l u_l` (a curve), which is
exactly `Σ α^i f_i` with `l = N_b − 1`; the factor `l` multiplies both terms of eq. 7.1, and the
calculator applies it to the max (equal). Lemma 8.2 itself is stated for the affine space eq. 8.3
(independent `x_i`); the substitution of Thm 7.2 for Thm 7.4 there is the same one the shipped
unique-regime analysis already makes (BCIKS20 Thm 6.1 curves, factor `l`). The DEEP quotients
`(f(X) − f(z))/(X − z)` have degree `< N − 1`, the random codewords degree
`< N`: one code `V` for all `N_b` functions, as Lemma 8.2 requires.

Nothing in the list-decoding analysis is new compared with the unique one except the three
quantities `ℓ`, `α_J`, and the `(m+½)^7 n²` gap term; with `|K| ≈ 2^496` every pre-query term
stays above 378 bits for every `m ≤ 1000` (C; 401–434 bits at the `m` used, §4), so the query phase alone sets the figure.

## 3. What is proven, what is assumed (a)

**Proven** (classical, IOP level): with the sources of §2 the round-by-round soundness error of
the IOP is the vector of §2, for every integer `m ≥ 3` independently of the others (BCIKS20
Thm 8.3 holds for each `m`; choosing the best `m` after the fact is a union of valid bounds, not a
search over the protocol). ethSTARK Thm 8 / Cor. 3 compile it to the BCS argument in the ROM;
the CMS19 line `O(t²·ε_rbr + t³/2^κ)` gives the QROM figure `min(−log2 ε_rbr/2, κ/3)`
(`quantum_bits`). This chain is identical in the unique and in the list-decoding regime: CMS19
and ethSTARK Thm 8 need only a round-by-round soundness error, whatever regime produced it.

**Already assumed for Q128 in the unique regime** (unchanged): (i) that the ethSTARK/BCIKS20
composition models Plonky3's protocol exactly (batching by powers through Thm 6.1/7.2, hiding PCS
with random codewords, DEEP at `z` and `z·g`, grinding as ethSTARK Thm 6) — no published theorem
states RbR (knowledge) soundness of exactly this protocol (q3 note §4.1, part of A-Q3, spec 08
§8.2/§8.5); (ii) the CMS19 constant taken as 1 and the work-normalised reading of it
(`refimpl/soundness/README.md`, spec 04 §4.1); (iii) Poseidon1 duplex/sponge as a (Q)RO
(`docs/benchmarks/circuit-params.md` §3); (iv) adaptive QROM knowledge soundness (A-Q3, D141).

**New with the list-decoding regime — none as an assumption, two facts to state:**
1. *Knowledge soundness with list size ℓ > 1.* BGKTTZ23 Thm 6 proves RbR **knowledge** soundness
   of FRI in the Johnson regime with the same `(m+½)^7|L_0|²/(3ρ^{3/2}|F|)` and `(1−δ)^s` terms
   (q3 note §4.1), so A-Q3's KS half is not widened in kind. The extractor list-decodes
   (Guruswami–Sudan with multiplicity `m`), polynomial in `n` and `m`; at the minimal-query sets
   `m` = 114 / 43 and `ℓ` = 938 / 695 (C) — still polynomial, but a far larger list than at the
   textbook `m = 3` (`ℓ` = 24 at rate 1/8, 48 at 1/16; C, `ℓ ≈ m/ρ`, ethSTARK Thm 5 proof). A-Q3's text says "as configured"; the spec must
   name the regime so the assumption is about the protocol actually shipped.
2. *Distance to the Johnson radius.* At `m = 114` the proximity parameter `1 − α_J` is 0.44 % of
   `√ρ` inside the Johnson radius `1 − √ρ`; at `m = 3`, 16.7 %. Both are "strictly inside" as
   Thm 5.1/7.2 require; none of the up-to-capacity conjectures (BCIKS20 Conj. 8.4, disproved
   variants of 2025) is touched. The preprint BCHKS25 is **not** used (`--gap-bound bciks20`).

D44's reason does not apply at degree 16: with the quintic field the BCIKS20 `n²` term was
`≈ 2^-74 … 2^-93` (`refimpl/soundness/README.md`, degree-5 section); with `|K| ≈ 2^496` the same
term is `≤ 2^-378` for every `m ≤ 1000` (C), so BCIKS20 suffices without BCHKS25. D44 was a decision about the
quintic proof system; amending it is the owner's call (§8).

## 4. Cross-checks (b)

**Hand computation of the query term** (C; `−log2 α_J = R/2 − log2(1 + 1/2m)`, plus 20 bits of grinding;
quantum = half of it since every other term is > 378 bits and `κ/3` = 134.28):

| set | m | `−log2 α_J` | `s·(−log2 α_J) + 20` | quantum bits | `s − 1` |
|---|---|---|---|---|---|
| R 3, s 158 | 114 | 1.5 − 0.006315 = 1.493685 | 256.002 | 128.001 | 127.69 (best m ≤ 1000) |
| R 3, s 185 | 3 | 1.5 − 0.222392 = 1.277608 | 256.357 | 128.18 | 127.54 at m = 3; 134.28 at m = 5 |
| R 4, s 119 | 43 | 2 − 0.016681 = 1.983319 | 256.015 | 128.008 | 127.96 (best m ≤ 1000) |
| R 4, s 133 | 3 | 2 − 0.222392 = 1.777608 | 256.420 | 128.21 | 127.32 at m = 3; 134.28 at m = 6 |
| R 3, s 285 (shipped, UDR) | — | `−log2((1+ρ+)/2)` = 0.83004 | 256.56 | 128.28 | 127.87 |

The minimal counts sit at the Johnson limit `m → ∞`, `s ≥ (256 − 20)/(R/2)`: 157.3 → 158 (R 3),
118 → 119 (R 4); no admissible `m` beats them. 185 / 133 are the minima **at `m = 3`**, the
multiplicity of ethSTARK's own parameter sets (ethSTARK §7.1.1); at the best `m` they reach the
hash cap `κ/3` = 134.28, so their "one query fewer" is still 134.28 there.

**Plonky3 `p3-security` 0.9.0-rc.2** (`circuit info --profile q128 --log-blowup R --queries s`, M on
the build box; the report is classical bits): UDR 201 / 173 / 151 / 141 / 128 and "Johnson" 201 for
285 / 185 / 158 (R 3) and 133 / 119 (R 4) — 201 is its commitment-collision cap
`⌊13·log2 p/2⌋`, so the Johnson line only says every LDR term is ≥ 201 classical bits, not the
≥ 256 the quantum target needs. Its Johnson report is **not** BCIKS20: round-by-round skeleton of ePrint 2024/1553 Thms 2 & 3,
list size from BCHKS25 (ePrint 2025/2055) Thm 4.2 and the commit term from DKT26 ("Reed–Solomon Codes Beyond Johnson",
ePrint 2026/2056, Thm 5.12, linear in `n`), `m` searched in `[3, min(compute_upper_m, 1000)]`
by the LDT error alone (`p3-security/src/proximity.rs`, `fri.rs` `best_ldr_m`). Its query term is
the same `α_J^s` with `α_J = √ρ(1+1/2m)` (`fri.rs` `query_phase_error`), so it agrees with the
table above for the binding term (at its `m` = 1000: 20 + 158·1.49928 = 256.89 bits at R 3 /
s 158). It is an independent check of the query term and of the absence of any binding
pre-query term, not of the BCIKS20 gap constant (which at ≥ 378 bits does not bind anyway).

## 5. Calculator (c)

`refimpl/soundness/fri_soundness.py` had two gaps for this question: with `m` free it keeps the `m`
with the best **classical** total, which the hash term caps at 199.93 for every `m` from 5 up, so
the `m` it reports is arbitrary for the quantum figure; and `--min-queries` targets the classical
total. New option `--objective quantum` (default `classical`, so every existing number is
unchanged): the `m` search and `--min-queries` then rank by `quantum_bits`, and the query
target becomes `2·target` bits of `−log2 ε_rbr` with the pre-query ceiling `min(pre/2, κ/3)`.
Reproduce (C):

```
python3 -I refimpl/soundness/fri_soundness.py --ext-degree 16 --columns 104 --constraints 1247 \
  --constraint-degree 5 --quotient-chunks 8 --batched-polys 496 --fold-arity 8 --final-degree 1023 \
  --trace-log 13 --grinding 20 --digest-elems 13 --log-blowup 3 \
  --regime johnson --objective quantum --min-queries          # -> minimal queries: 158, m = 114
```

(8→2: `--constraints 1301 --final-degree 2047 --trace-log 14`, same 158 / 119.) New tests in
`refimpl/soundness/test_fri_soundness.py` `Q128Profile`: `test_johnson_minimal_queries_for_the_
quantum_target` (158 m 114 / 119 m 43, `s − 1` = 127.69 / 127.96 at the best `m`, every other
term > 356 bits), `test_johnson_m3_sets` (185 → 128.18, 184 → 127.54; 133 → 128.21,
132 → 127.32), `test_classical_objective_is_the_default`, CLI `test_quantum_min_queries`; the
unique-regime pins (285 / 284, 259 / 258, V1 64.78 / 64.56) are untouched and pass: 30 tests OK.

## 6. Candidates measured (d)

Build box, 32 vCPU, shared: an epoch gate run and a benchmark ran throughout, **load average 29–66 for
every row (all timings LOADED**, sizes unaffected). `circuit bench --profile q128 --n-in 2|8
--log-blowup R --queries s`: 20 proofs at 12 threads (`--prove-iters 20 --verify-iters 20`), 3 at
1 thread (time and RSS only); raw output not kept (M). Default PoW target.
Quantum bits and `s − 1` from §4 (C). WITNESS_MAX projected (C) by the D48 formula on the 20-proof
maximum scaled by the ratio 1 000-sample / 20-sample maximum of the shipped set
(1 069 598 / 1 065 854, 1 176 006 / 1 175 174); nominal weights by 05 §5.8 `16·tx_bytes +
⌈WITNESS_MAX/4⌉` for the 211 / 1 331-byte 2→2 and 427-byte 8→2 transactions of
`weight.rs` `nominal_weights_of_the_spec`, tx per `Z` = 4 000 000 (D352).

| set (2→2 / 8→2) | q bits (`s−1`) | proof B min / mean / max | prove ms 12 thr / 1 thr | verify ms | peak RSS MB 12 / 1 | WITNESS_MAX | weight (tx per Z) 211 / 1331 / 427 B |
|---|---|---|---|---|---|---|---|
| R 3, 285 UDR (shipped) | 128.28 (127.87) | 1 056 078 / 1 059 892 / 1 065 854 · 1 162 590 / 1 168 042 / 1 175 174 | 4 548 / 22 741 · 7 620 / 33 652 | 233 · 325 | 229 / 185 · 407 / 335 | 1 180 468 · 1 297 613 | 298 493 (13) / 316 413 (12) / 331 236 (12) |
| R 3, 185 J m 3 | 128.18 (127.54) | 735 778 / 739 932 / 743 578 · 828 146 / 833 174 / 835 478 | 5 962 / 22 717 · 7 460 / 29 337 | 164 · 160 | 238 / 191 · 405 / 335 | 824 525 · 923 648 | 209 508 (19) / 227 428 (17) / 237 744 (16) |
| R 3, 158 J m 114 | 128.001 (127.69) | 644 393 / 650 627 / 656 873 · 735 409 / 740 869 / 745 705 | 5 028 / 21 867 · 6 709 / 40 228 | 129 · 273 | 229 / 183 · 409 / 335 | 729 908 · 824 525 | 185 853 (21) / 203 773 (19) / 212 964 (18) |
| R 4, 133 J m 3 | 128.21 (127.32) | 587 370 / 589 697 / 591 582 · 671 158 / 675 845 / 678 542 | 4 917 / 27 284 · 7 618 / 52 584 | 104 · 135 | 373 / 339 · 720 / 650 | 657 818 · 747 930 | 167 831 (23) / 185 751 (21) / 193 815 (20) |
| R 4, 119 J m 43 | 128.008 (127.96) | 535 700 / 539 592 / 544 072 · 622 088 / 625 262 / 630 044 | 3 926 / 26 849 · 8 337 / 46 804 | 88 · 54 | 360 / 344 · 717 / 653 | 603 751 · 693 863 | 154 314 (25) / 172 234 (23) / 180 298 (22) |

Reading (M, loaded): bytes fall 30 % (185), 38 % (158), 44 % (133), 49 % (119) against 285; the
1-thread prover is unchanged at rate 1/8 (FRI queries are a small part of proving; the 8→2 158 run
at 40 s sits in a load peak of 52–66) and **+20 % (2→2) to +56–79 % (8→2) at rate 1/16**, peak RSS
**1.6–1.8×** at rate 1/16 (8→2: 650 MB at 1 thread against 335). Verification follows the query
count, but the medians are too noisy under this load to rank closer than ±40 %.

Re-checks (C): the masking budget `2·(s + 16·2)` falls from 634 to 434 / 380 / 330 / 302 rows, all
far below the rows the randomizer covers, so the hiding argument of `q128.rs` is unaffected. Final
polynomials stay 2^10 / 2^11: at 285 queries the second fold to 2^9 / 2^10 cost +3.9 % / +2.3 %
(`docs/benchmarks/q128.md` §6), i.e. ≈ 256 B per query against 32 / 64 KiB saved in the final
polynomial; at 158–185 queries that is still +0.5–1 % bytes (C, by scaling — not re-measured), so
the optimum does not move; step 2 re-measures it at the chosen `s`. Each proof's 16 random
codewords and 9-element salts are independent of `s`.

## 7. Epoch nodes and leaves (e)

**Node proofs** (C; calculator with the D361 inputs of `docs/design/pq128-epoch.md` §1: degree-16
field, 13-element digests, constraint degree 3, arity 8, constant final polynomial, grinding 20 /
8 / 4 / 4, shapes `N` = 2^17 (2 859 columns, 5 758 batched) and 2^22 (6 000 / 12 000), LogUp
terms included with `M` = columns, `T = N`): the result does not depend on the shape, as in D361.

| rate | UDR (shipped) | JBR, best `m` | JBR, `m = 3` | every pre-query term |
|---|---|---|---|---|
| 1/8 | 285 (128.29; 284: 127.87) | **158** (m 114, 128.001; 157: 127.69) | **185** (128.18; 184: 127.54) | ≥ 388.9 bits at m 114 (≥ 367 for any m ≤ 1000) |
| 1/16 | 259 (128.17; 258: 127.72) | 119 (m 43, 128.008; 118: 127.96) | 133 (128.21; 132: 127.32) | ≥ 395.2 at m 43 (≥ 363.5) |

Nodes stay at rate 1/8: at 1/16 the `I_k` LDE would double the 83 GB peak (`docs/benchmarks/
epoch-q128.md` §2–3), beyond a 128 GB box. The node analysis has the same hypotheses as §2 plus
the LogUp term (Hab22b, × ℓ: ≥ 455 bits) and multi-table batch-STARK heights (largest
height used for `N`, all tables in `N_b`, as D361 did).

**Leaves** (estimate from `docs/design/pq128-epoch.md` §3, not built): one in-circuit Q128 tx
verification spends ≈ 215 Poseidon rows and ≈ 3 406 ALU ops per FRI query (285 × 215 = 61 k rows,
285 × 3 406 = 0.97 M ops, M). At rate 1/16 every Merkle path of the tx proof is one level
longer; assumed +7 % per query (3 paths of ≈ 15 levels each gain one level; C, rough).

| tx set | rows / ops saved per tx | `L2` (2 tx): Poseidon 143 926 → | `L8` (1 tx): 78 367 → | `L2` ALU ops 2 392 703 → |
|---|---|---|---|---|
| R 3, 185 | 21.5 k / 0.34 M | 100.9 k (2^18 → **2^17**) | 56.9 k (2^17 → **2^16**) | 1.71 M (−29 %) |
| R 3, 158 | 27.3 k / 0.43 M | 89.3 k (2^17) | 51.1 k (2^16) | 1.53 M (−36 %) |
| R 4, 133 | ≈ 30.7 k / 0.49 M | ≈ 82.5 k (2^17) | ≈ 47.7 k (2^16) | ≈ 1.42 M (−41 %) |
| R 4, 119 | ≈ 33.9 k / 0.54 M | ≈ 76.1 k (2^17) | ≈ 44.5 k (2^16) | ≈ 1.32 M (−45 %) |

So every candidate halves the leaf permutation table (fixed leaf height 2^18 → 2^17); whether the
ALU table (2^19) also halves depends on its packing and is not estimated. Inner nodes verify two
node proofs: with 185 / 158 node queries their query part shrinks by 35 % / 45 % (C, linear in
`s`); the per-query cost of a node proof is not in the docs, so the effect on `I_k` heights
(`[12, 9, 21, 20, 14]`) is not estimated. Any change re-fixes the profile heights and regenerates
all 29 keys and `VK_C` (04 §4.5.5).

## 8. Recommendation and what changes (f)

**Adopted (D384):** the owner chose rate 1/16, 133 queries, m = 3, 20-bit query grinding for
transaction proofs — the hard constraint was the 128-bit quantum figure (128.21, 132: 127.32).
Re-measured at that rate, the size-optimal final polynomials are 2^10 (2→2) / 2^9 (8→2)
(`docs/benchmarks/q128.md` §8); the D48 sample and the lower decoding bound
`MAX_PROOF_BYTES` = 1 MiB are D385. The step-1 recommendation (rate 1/8, 185) follows as written.

**Minimal query count per multiplicity** (C, quantum ≥ 128, both shapes identical; `ℓ` in brackets):
rate 1/8: m 3 → 185 (24), 4 → 178, 5 → 174, 6 → 171, 8 → 168, 10 → 166, 20 → 162 (160), 114 → 158 (938);
rate 1/16: m 3 → 133 (48), 4 → 129, 5 → 127, 6 → 126, 8 → 124, 10 → 123, 20 → 121, 43 → 119 (695).
The last 15–27 queries buy a list 40× longer and a proximity parameter pressed against the
Johnson radius, for 6–11 % of the bytes.

**Recommendation — transactions: rate 1/8, 185 queries, 20-bit query grinding, analysed at
m = 3.** 128.18 quantum bits at the textbook multiplicity (ethSTARK §7.1.1 uses m = 3 too) and
134.28 — the hash cap `κ/3` — at m = 5, so the margin is in the analysis, not in a large m:
"one query fewer" still gives 134.28 at m = 5. Proofs −30 % (739 932 B mean 2→2), weight
298 493 → 209 508 (13 → 19 tx per Z for a 2→2), prover time and memory unchanged (M, loaded).
**Alternative for the owner: rate 1/16, 133 queries (m = 3; 128.21, 134.28 at m = 6)** — a
further −20 % bytes (589 697 B, 23 tx per Z) bought with 1.6–1.8× prover RSS (8→2 720 MB at 12
threads) and +20 % / +79 % single-thread proving (2→2 / 8→2, loaded). Not recommended as the
default while the phone prover is a requirement; it is a clean drop-in if bytes win. The minimal
sets (158 / 119) are proven too but carry 0.001 / 0.008 bits of margin at m = 114 / 43: not
recommended.

**Nodes: rate 1/8, 185 queries, same grinding as D361, m = 3** (C: 128.18 for 2^17 … 2^22, every
other term ≥ 388 bits at m 3–114). Same reasoning; it also shrinks the node proofs the inner nodes
verify by 35 % of their query part. Rate 1/16 is excluded by memory (§7).

**What changes in step 2** (none of it before the decision): `q128::PARAMS.num_queries` 285 →
185 and its pin test `q128::tests::parameters_are_the_documented_set`, the `PARAMS` doc comment and the module header (masking budget), `docs/benchmarks/q128.md`; the
`test_285_queries_are_the_minimum` pin keeps the UDR fact and a Johnson pin becomes normative;
kd-epoch node params (285 → 185, `config.rs`, D361 table); a new D48 sample (1 000 proofs per
shape, `scripts/witness_max.sh`) → `LARGEST_SAMPLED_PROOF`, `WITNESS_MAX`, the nominal-weight test
and 03 §3.5 / 05 §5.8 numbers; fixed leaf/node heights, all 29 relation keys, `VK_C`, vectors;
spec 04 §4.1 (regime, `m`, list size, BCIKS20 Thm 5.1/7.2/8.3 as the cited bounds), 05, 08 §8.2 /
§8.5 (A-Q3 names the Johnson regime and BGKTTZ23 Thm 6); `refimpl/soundness/README.md` degree-16
section; a decision-log entry that **amends D44** (D44's reason was the quintic field; the
BCIKS20 bound now suffices; BCHKS25 still unused). **Unchanged:** proof and witness formats,
system id, addresses, digests, the field, hash, salts, random codewords, arity, final
polynomials (re-measured), the AIR.
