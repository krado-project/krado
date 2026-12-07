# Proven soundness calculator for the FRI-based STARK

`fri_soundness.py` computes the **proven** soundness of a STARK built as
univariate AIR → DEEP-ALI → batched FRI, compiled non-interactively with the
BCS transformation (Fiat–Shamir plus Merkle commitments) in the random oracle
model. It covers spec 04 §4.1: proven bounds only, at least 128 bits
classical with grinding included, and a QROM bound per Chiesa–Manohar–Spooner.

No up-to-capacity conjecture is used. Every proximity parameter stays inside
the Johnson bound (list-decoding regime, JBR) or inside the unique-decoding
radius (UDR). Crites–Stewart (ePrint 2025/2046) and BCHKS25 (ECCC TR25-169, §5)
disproved or limited the conjectures used for "conjectured security" settings,
such as ethSTARK Conjecture 1 / Eq. (19), BCIKS20 Conj. 1.5 and WHIR Conj. 4.12.
Those results do not touch the theorems used here.

Python 3 standard library only:

```
python3 -I refimpl/soundness/fri_soundness.py --p 2130706433 --ext-degree 5 --trace-log 10 \
        --columns 300 --constraints 300 --constraint-degree 3 --log-blowup 3 --queries 132 --grinding 20
python3 -I refimpl/soundness/fri_soundness.py --p koalabear --ext-degree 5 --trace-log 10 --columns 300 --sweep
python3 -I refimpl/soundness/fri_soundness.py --p 2**31-1 --ext-degree 4 --min-queries
python3 -I refimpl/soundness/fri_soundness.py ... --json          # machine-readable
python3 -I refimpl/soundness/test_fri_soundness.py                 # self-tests
```

`--p` accepts an integer, a `+ - * ** ()` expression, or one of `koalabear`,
`babybear`, `m31`, `goldilocks`. Run `--help` for every option. The output
lists the error for each round, before and after grinding, cites the source
of each formula, and gives the total. If a pre-query round is too weak, the
output also says how much grinding that round would need.

## Protocol model and notation

| symbol | meaning | CLI |
|---|---|---|
| `p`, `e`, `q = |K| = p^e` | base field, extension degree, challenge field | `--p`, `--ext-degree` |
| `N = 2^h` | trace rows (`|H0|` in ethSTARK) | `--trace-log` |
| `w`, `C`, `d` | trace columns, constraints, max constraint degree | `--columns`, `--constraints`, `--constraint-degree` |
| `a`, `d_max = a·N` | composition-polynomial chunks; default `next_pow2(d−1)` (Plonky3) | `--quotient-chunks` |
| `ρ = 2^-R`, `n = |D| = N/ρ` | FRI rate and LDE size | `--log-blowup` |
| `ρ+ = (N + #ood)/n` | rate of the code holding the extracted trace (DEEP quotients add degree) | `--ood-points` (default 2: `z`, `z·g`) |
| `N_b` | functions batched into FRI; default `w·#ood + a·e` | `--batched-polys` |
| `t_i`, final degree | FRI folding arities; FRI stops at degree ≤ final degree | `--fold-arity`, `--final-degree` |
| `s` | FRI queries | `--queries` |
| `z_*` | grinding bits for each round (ALI, DEEP, batching, every fold, query, lookup) | `--grind-*`, `--grinding` |
| `m ≥ 3` | Johnson multiplicity; optimised automatically unless given | `--m` |
| `κ` | Merkle/Fiat–Shamir hash output; default `10·log2 p` (wide digest, spec 01 §1.1) | `--digest-elems`, `--hash-bits` |
| `T`, `t` | classical / quantum attacker query budget (default `2^60`) | `--budget-log`, `--quantum-budget-log` |

## Formulas

The skeleton is the vector round-by-round (RbR) soundness of the DEEP-ALI + FRI
IOP, **ethSTARK Theorem 5** (ePrint 2021/582 v1.2, §6.2). Grinding enters
through **ethSTARK Theorem 6** (`ε_i → ε_i·2^-z_i`). The compiled argument is
then bounded by **ethSTARK Theorem 8** (Claim 1 + BCS16 Thm 7.1):

```
ε(T) ≤ T · max_i ε_i·2^-z_i + 3(T²+1)/2^κ                         (ethSTARK Thm 8)
λ = min( −log2 max_i ε_i·2^-z_i − 1 ,  (κ − 3)/2 )                (ethSTARK Cor. 3)
```

`λ` uses the "bits of security" of ethSTARK Def. 9: `T/ε(T) ≥ 2^λ` for all
`T`. The "−1" and the `(κ−3)/2` cap come from Corollary 3. The output reports
the RbR term (`λ_rbr`), the hash term (`λ_hash`) and their minimum. It also
reports `ε(T)` itself at the configured budget `T`.

### Johnson regime (JBR), for a given m

* Agreement `α = √ρ(1+1/2m)`, i.e. proximity `γ = 1 − α` (BCIKS20 Thm 5.1, Eq. 5.1, and Thm 8.3).
* List size: the Johnson bound (ethSTARK Thm 1) applied to `RS[ρ+]` with
  `η = α − √ρ+`, giving `ℓ = 1/(2η√ρ+)`. This is the expression in the proof of
  ethSTARK Thm 5 before it is simplified to `m/(ρ − 2m/|D|)`.
* **ALI**, ethSTARK Thm 5 item 1: `ε = ℓ/|K|` for independent coefficients. With
  powers of one challenge, as in Plonky3 and Stwo, it is `ℓ(C−1)/|K|`
  (Remark 6: a nonzero polynomial of degree `C−1`).
* **DEEP**, ethSTARK Thm 5 item 2: `ε = ℓ²(d_max + N + a)/(|K| − (a·n + N))`.
  The option `--deep-bound habock` instead uses `ℓ(d(N+m_c−1)+N−1)/(|K|−N−n)`
  from Haböck 2022/1216 Thm 8. See *Provenance* below.
* **FRI batching** (ethSTARK Thm 5 item 3):
  * BCIKS20 (default): `max((m+½)^7 n² / (c ρ^{3/2}), (2m+1)(n+1)/√ρ) / q`
    times `(N_b−1)` for powers. The bases are BCIKS20 Thm 7.4 (affine,
    independent coefficients) and Thm 7.2 (curves, factor `l`), with first
    term from Thm 5.1, Eq. 5.3. `c = 2` by default: that is BCIKS20 Lemma 8.2 /
    Thm 8.3 and ethSTARK Eq. (10). Theorem 7.4 and ethSTARK Thm 5 state
    `c = 3`, which is 0.58 bits better (`--bciks-denominator 3`).
  * BCHKS25 (`--gap-bound bchks25`), Thm 1.5 Eq. (1) and Thm 4.2:
    `[(2(m+½)^5 + 3(m+½)γρ)/(3ρ^{3/2}) · n + (m+½)/√ρ] / q`, times `(N_b−1)`
    for powers (the curve degree `M`). This is linear in `n` instead of
    quadratic. It is evaluated with the slightly smaller rate `ρ = (N−1)/n`
    used in that paper, which can only increase the error.
* **FRI fold round j** (arity `t_j`, folded domain `n_{j+1}`):
  * BCIKS20: `(t_j−1)·[(m+½)^7 n_{j+1}² /(c ρ^{3/2} q) + (2m+1)(n+1)/(√ρ q)]`.
    This is the intermediate bound in the proof of ethSTARK Thm 5 item 4,
    from BCIKS20 Lemma 8.2. It is slightly tighter than the final displayed
    form, which has `t_j` in place of `t_j − 1`.
  * BCHKS25: `(t_j−1)·ε_B(n_{j+1})`. Weighted correlated agreement holds with
    the same bound by Cor. 4.4.
* **Query phase**, ethSTARK Thm 5 item 5 / BCIKS20 Thm 8.3: `ε = α^s`.
* With `m` not given, every admissible `m ≥ 3` (those with `η > 0`, capped at
  1000) is evaluated, and the best one is kept: best classical total by default,
  best `quantum_bits` with `--objective quantum` (which also makes `--min-queries`
  target the quantum figure; `docs/design/pq128-jbr.md` §5).

### Unique-decoding regime (UDR)

The same RbR skeleton with list size `ℓ = 1`. The agreement threshold is
`α = (1+ρ+)/2`, so every word has at most one codeword of `RS[ρ+]` (and of
`RS[ρ]`) at that agreement.

* ALI `(C−1)/|K|`; DEEP `(d_max+N+a)/(|K|−(a n+N))`. These are ethSTARK Thm 5
  items 1–2 with `ℓ = 1`.
* Batching: `(N_b−1)·n/q`, from BCIKS20 Thm 1.2 Eq. (1.1) (`ε_U = n/q`) and
  Thm 6.1 (curves need `|S| > l·n`).
* Fold round: `(t_j−1)·[n_{j+1}/q + (n+1)(1/η + 3/√ρ)/q]` with
  `η = min(α−√ρ, √ρ/20)`. This is BCIKS20 Thm 7.1, weighted, version I, valid
  for any `α ∈ (√ρ,1)`, used in the structure of Lemma 8.2. The weighted term
  dominates. It is conservative compared with the simpler `(t−1)(n+1)/q` used
  by some implementations.
* Query phase: `((1+ρ+)/2)^s`.
* BCHKS25 is applied only in the JBR. Its UDR improvement (Cor. 1.4,
  `γn+1` instead of `n`) is worth about 1 bit and needs extra range
  conditions, so it is not used.

In `--regime auto` both analyses are computed and the larger λ is reported.
Both are valid upper bounds for the same protocol.

### Optional lookup term

`--lookups M --lookup-table-rows T --lookup-tuple-width S` adds a LogUp
challenge round with `ε = ℓ·M(N+T)·S/|K|`. This is Schwartz–Zippel on the
cleared-denominator LogUp identity (Haböck 2022/1530), with the conservative
column-aggregation factor `S` as in the EF *soundcalc* tool, times the list
size `ℓ` of trace candidates (as for ALI).

### Merkle commitments and Fiat–Shamir budget

`3(T²+1)/2^κ` (BCS16 Thm 7.1, ethSTARK Thm 7) covers collisions and inversions
of the hash used both for Merkle trees and for the transcript. In the
"work-normalised" sense it requires `κ ≥ 2λ+3`.

* 10-element KoalaBear/M31 digests (`κ ≈ 309.9` bits) give `λ_hash ≈ 153`.
* 8-element digests (`κ ≈ 248`) give `λ_hash ≈ 122.4 < 128`. So the
  commitments inside the proof **must** use the wide digest, as spec 01 §1.1
  already requires.

At budget `T = 2^60` the tool prints `ε(T)`. For example, for 128.5 proven
bits the success probability is `≤ 2^-69.5`.

### Quantum (QROM)

Chiesa–Manohar–Spooner (TCC 2019, ePrint 2019/834) show that BCS applied to an
IOP with round-by-round soundness error `ε_rbr` is sound in the QROM. Against
`t`-query quantum attackers the error is

```
ε_q(t) = O( t² · ε_rbr  +  t³ / 2^κ ),
```

and this is tight up to small factors. The classical `T·ε` becomes `t²·ε`: a
quadratic, Grover-type degradation, which is exactly what a Grover search over
grinding nonces and query seeds achieves. The tool prints:

* the work-normalised level `min(−log2 ε_rbr / 2, κ/3)`, about 64 bits for a
  128-bit classical parameter set with `κ ≈ 310`; the hash term alone gives
  `κ/3 ≈ 103`, matching the BHT row of spec 01 §1.1;
* `ε_q(t)` at `t = 2^60`, with the unspecified O(1) constant set to 1.

The constant and any dependence on the number of rounds are not specified
in the statement quoted here. Treat the quantum figure as a qualitative
"≈ half the classical RbR bits" figure, not a proven concrete number.
Reaching 128 bits against quantum attackers would need `ε_rbr ≲ 2^-256`.

## Validation (see `test_fri_soundness.py`)

* **ethSTARK §7.1.1** (`p = 2^61+20·2^32+1`, `e = 3`, `ρ = 1/4`, `m = 3`,
  `|H0| = 2^20`, `d_max = 2^22`, `a = 4`). Reproduced:
  * `ε1 ≤ 2^-179`, `ε2 ≤ 2^-151`, `ε3 ≈ 2^-125` (exactly `2^-124.93`; the
    paper rounds);
  * **s = 79** for 80 bits and **s = 105** for 100 bits, both with `ζ = 20`.
    These are the minimal values, as in the paper;
  * **s = 141** with `ζ = 20` and 4 bits of grinding on the commit rounds:
    127.93 bits, against the paper's 128 (the gap is its rounding of `ε3`).
* **ethSTARK §5.10.2**: pre-query error `≤ 2^-122` (Eq. 21). With a degree-4
  extension of the 61-bit field, `s = 140` gives an error `< 2^-128`.
* **BCIKS20 Thm 8.3 numerical example** (`q = 2^256`, `n = 2^20`, `ρ = 1/16`,
  `m = 2^11−1`, `s = 65`): `ε_C < 2^-133` and `α^s ≈ 2^-129.97`.
* Property tests:
  * grinding is additive;
  * the result is monotone in `s`;
  * BCHKS25 is never worse than BCIKS20;
  * `ℓ` stays below the ethSTARK simplification;
  * FRI round schedule;
  * hash cap;
  * the CLI runs under `-I`.

## Answers for this project (31-bit field, traces of 2^8–2^12 rows)

Reference AIR: 300 or 1000 columns, as many constraints, degree 3, two
opening points, powers batching (the Plonky3/Stwo style), arity-2 FRI,
`κ = 310`. The results barely depend on columns, constraints or degree,
except through `log2(N_b)` in the batching term.

### Degree 4 (|K| ≈ 2^124: Stwo QM31, KoalaBear quartic): **no**

128 proven bits cannot be reached by any number of queries, for any rate,
in either regime, with either BCIKS20 or BCHKS25. The pre-query ceiling is
about 96–105 bits. The hard floors are:

* ALI: `≥ 1/|K|`, so at most 123 bits after the "−1" of Cor. 3, even with
  `C = 2` and `ℓ = 1`;
* DEEP: `≥ 2N/|K|`, i.e. 114–110 bits for `N = 2^8 … 2^12`;
* UDR batching: `(N_b−1)·n/q`, i.e. about 98–105 bits for about 600 batched
  functions.

In the JBR the BCIKS20 commit term `(m+½)^7 n²/(2ρ^{3/2}q)` alone limits
security to about 74–93 bits, even with `m = 3` and independent
coefficients.

It is "achievable" only formally, with proof-of-work on *every* pre-query
challenge (ethSTARK Thm 6). For `N = 2^8 … 2^12`, `ρ = 1/4`, UDR, arity 4,
the grinding needed is about:

| challenge | grinding |
|---|---|
| ALI | 13 bits |
| DEEP | 15–19 bits |
| batching | 24–28 bits |
| each folding round | 22–26 bits |

The tool prints this list. To my knowledge, neither Plonky3 nor Stwo exposes
proof-of-work before the constraint-combination and OOD challenges. The
honest prover would also pay `≥ 2^28` extra hashes, which does not fit the
phone budget. **Do not use a degree-4 extension.**

### Degree 5 (|K| ≈ 2^155): **yes**, through the unique-decoding analysis

The Johnson regime does not help at these sizes with BCIKS20, the default:
its `n²` commit term caps it below 128 bits. The UDR pre-query ceiling,
dominated by the batching term `(N_b−1)·n/q`, is about 127–136 bits (lowest
for large `n·N_b`). The default
(proven, BCIKS20-only) minimal queries are:

| log_blowup | grind 0 | grind 16 | grind 20 | grind 24 |
|---|---|---|---|---|
| 1 (ρ = 1/2)  | 311–314 | 273–275 | 263–266 | 254–256 |
| 2 (ρ = 1/4)  | 191 | 167–168 | 161–162 | 155–156 |
| 3 (ρ = 1/8)  | 156 | 137 | 132 | 127 |
| 4 (ρ = 1/16) | 142 | 124 | 120 | 116 |

The table holds identically for KoalaBear and M31, and for `N = 2^8, 2^10,
2^12` (ranges cover the small differences). One exception concerns a large
AIR: at `N = 2^12` with about 1000 columns (`N_b ≈ 2000`) and
`log_blowup ≥ 3`, the powers-batching term `(N_b−1)n/q` falls just below
`2^-129`. Either of these fixes it:

* add 2 bits of grinding on the batching challenge (`--grind-batch 2`);
* sample independent batching coefficients (`--fri-batching independent`).

Optional, using the 2025 BCHKS25 bound (`--gap-bound bchks25`) plus
independent FRI batching coefficients (`--fri-batching independent`), with
20 bits of query grinding. The JBR becomes useful for small traces:

| trace | ρ = 1/4 | ρ = 1/8 |
|---|---|---|
| `N = 2^8` | 124 queries (m = 6) | 82 queries (m = 4) |
| `N = 2^10` | 132 queries (m = 4) | 132 (UDR) |
| `N = 2^12` | 141 queries (m = 3) | 132 (UDR) |

### Recommended parameter sets (degree-5 extension, UDR analysis, about 128.5 proven bits)

| set | log_blowup | queries | query grinding | notes |
|---|---|---|---|---|
| A | 1 | 266 | 20 | cheapest LDE, largest proof |
| B | 2 | 162 | 20 | balanced |
| C | 3 | 132 | 20 | add `--grind-batch 2` if `N_b ≳ 1500` at `N = 2^12` |
| D | 4 | 120 | 20 | smallest proof, 16× LDE; same batching note as C |

All sets need 10-element Merkle digests. The quantum (CMS19) level of every
set is about 64 bits. Re-run the tool with the real AIR shape (columns,
constraints, degree, batched functions, lookups, and the trace height
including ZK padding) before you freeze parameters.

## Limitations

* **Model.** The tool models a single univariate AIR with one trace commitment,
  one composition polynomial, DEEP quotients and batched FRI on a
  multiplicative coset.
  * Multi-table AIRs (Plonky3 batch-STARK, Stwo components), interaction
    phases and preprocessed columns: use the largest trace height for `N`, add
    lookups via `--lookups`, and count every batched function in
    `--batched-polys`.
  * Zero knowledge: ZK randomisation (extra rows, masking polynomials)
    should be reflected in `N` and `N_b`.
* **Circle STARKs (Stwo/M31).** The bounds are those of univariate RS codes.
  Circle FRI (Haböck–Levit–Papini, ePrint 2024/278) proves analogous bounds for
  circle codes, but the constants were not checked against that paper.
* **Conservative choices.** Each of these can only overstate the error:
  * `c = 2` in the BCIKS20 commit term;
  * `ρ+ = (N+#ood)/n`;
  * the `(2m+1)(n+1)/√ρ` weighted term in every fold round;
  * the BCIKS20 Thm 7.1 weighted term in the UDR folds;
  * no credit for the final-polynomial check.
* **Fiat–Shamir.** The tool assumes that the transcript absorbs all public
  inputs and commitments, and that challenges are sampled uniformly from `K`
  (spec 04 §4.1). Grinding is assumed to be implemented as in ethSTARK
  Thm 6, with a fresh nonce per round.
* **Quantum.** The QROM bound is asymptotic (O-notation); see above.
* **Not covered.** Implementation bugs, weak Fiat–Shamir transcripts and
  non-uniform challenge sampling are outside the model, as is the analysis of
  the permutation (Poseidon1 since D191) as a random oracle.

## Provenance of the formulas

These sources were read in full text while writing the tool:

* ethSTARK documentation v1.2 (the copy in `starkware-libs/ethSTARK`);
* BCIKS20 (ECCC TR20-083, revision 3, July 2021);
* BCHKS25 (ECCC TR25-169, Nov 2025). Its Theorem 4.2 prints
  `m = ⌈√ρ/(1−√ρ−γ)⌉`; Theorem 1.5 has the factor 2. The tool uses the
  `√ρ/(2m)` relation, consistent with Thm 1.5 and BCIKS20. The EF soundcalc
  tool documents this as a typo confirmed by the authors.

These could not be downloaded in this environment (ePrint is behind a
challenge page):

* Haböck 2022/1216. Its Theorem 8 DEEP-ALI bound, used only by
  `--deep-bound habock`, is taken from the EF soundcalc transcription.
* Chiesa–Manohar–Spooner 2019. The `O(t²ε + t³/2^κ)` statement is the
  paper's main theorem as summarised in its abstract and secondary sources.

The default path uses only the fully read sources. Before any of the optional
paths become normative, check them against the papers.

BCHKS25 is a 2025 preprint by the BCIKS20 authors (plus Haböck). It is
already the default in the Ethereum Foundation's soundcalc, but it is offered
here only as an option, and BCIKS20 remains the default. In this project's
regime (UDR for degree 5) it changes nothing.
