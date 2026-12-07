# Transaction circuit: layout and proof parameters (M3)

> *Record.* This file predates D390, which removed owner type 1 and the transaction signature slot before publication; the current transaction-proof shape is in spec 04 §4.1 and D391.

The production transaction circuit lives in `crates/kd-circuit`. This file records its trace
layout and the proof parameters `ProofParams::V1`, with the output of the project
soundness calculator (`refimpl/soundness/fri_soundness.py`) for the exact final shapes.

**Since D350 the consensus proof system is Q128** (same AIR and layout, §1; challenge field of
degree 16, 13-element Merkle digests, 285 queries): parameters, soundness and measurements in
[`q128.md`](q128.md), its `WITNESS_MAX` sample (D351) in `q128.md` §6, weights and limits in
`docs/design/pq128-consensus.md`. §2–§4 below describe V1, kept as the benchmark baseline
(`kd_circuit::v1`, `examples/circuit.rs --profile v1`, `scripts/soundness.sh v1`).
Measurements and the parameter comparison: [`circuit.md`](circuit.md). Decisions: D44 (proven
unique-decoding sets), D45 (proof-internal geometry), D47 (Plonky3 0.9.0-rc.2), D49 (this layout
and parameter set), D153 (the signature slot: 81 columns, the block layout, heights 2 048 /
4 096), D154 (`WITNESS_MAX`), D191 (Poseidon1) in `spec/README.md`.

## 1. AIR

One AIR (`kd_circuit::air::TxAir`) parameterised by `n_in ∈ {2, 8}` implements constraints 1–11
of spec 04 §4.2 with the hash wiring of spec 01 §1.2: every hash except the Merkle levels is the
protocol sponge `H(ds, x) = Sponge12([ds, len] ‖ x)` (D64; rate 12, overwrite absorption: the
first chunk is `[ds, len, x[0..10] | 0^12]`, a later chunk of `r` elements replaces `S[0..r]` and
keeps `S[r..24]` of the previous output). The permutation is `π` of `kd_crypto::poseidon`:
since D191 (revised) the Poseidon authors' reference instance for KoalaBear (their script's
Grain round constants and Grain-generated Cauchy MDS matrix, `R_F = 8`, `R_P = 23`);
`poseidon::tests` checks the in-circuit decomposition against `kd_crypto::poseidon::permute` and
the reference instance's vector (`rows_reproduce_reference_vector`). *Before D191:* the
`p3-koala-bear` Poseidon2 instance, checked against Plonky3's published vector.

### 1.1 The permutation over five rows (Poseidon1 since D191)

Each row holds a state block `S` (24 cells) and an auxiliary block `A` (24 cells). With
`FR(x, c) = M · (x + c)³` (`M` the dense Cauchy MDS matrix of the Poseidon authors' reference
instance, `C[r]` the 24 round constants of round `r`):

| phase | `S` | `A` |
|---|---|---|
| 0 | permutation input | `FR(S, C[0])` |
| 1 | `FR(A₀, C[1])` | `FR(S, C[2])` |
| 2 | `FR(A₁, C[3])` | the 23 partial-round S-box outputs (`A[23]` unused) |
| 3 | `FR(L(S₂, A₂), C[27])` | `FR(S, C[28])` |
| 4 | `FR(A₃, C[29])` | `FR(S, C[30])` = output |

`L` (the state after the partial rounds) and the S-box inputs of the partial rounds are affine
forms over the phase-2 row, precomputed from the round constants (24 per partial round) and `M`.
Every round constraint has degree 3; gated by a phase selector it has degree 4. Under zero
knowledge Plonky3 sizes the quotient for degree + 1, and `⌈log2(4 + 1 − 1)⌉ = ⌈log2(3 + 1 − 1)⌉
= 2`, so the gating costs no quotient chunks: 8 chunks, as with an ungated degree-3 AIR.

*Before D191 (Poseidon2):* the same table with `M_E` (external) in the full rounds, an initial
`M_E` in phase 0 (`A = FR(M_E·S, CE_init[0])`) and linear forms from the internal layer `M_I`
(one constant per partial round). One permutation used 239 of 240 cells, the cell count of
`p3-poseidon2-air`.

### 1.2 Columns (81 since D153; 73 before)

| columns | name | content |
|---|---|---|
| 0–23 | `S` | permutation state |
| 24–47 | `A` | permutation auxiliary cells |
| 48–63 | `R` | registers: `R_a = R[0..8]`, `R_b = R[8..16]`; in Merkle rows `R[0..10]` = left child (H2 feed-forward), `R[10]` = position bit |
| 64 | `DM` | dummy flag of the current input |
| 65–68 | `V` | value limbs of the current note |
| 69–72 | `ACC` | running `Σ v_in − Σ v_out` per limb |
| 73–80 | `AR` | auth root `A` (D153), constant from the end of the signature slot through the inputs |

Inside the signature slot `R ‖ V ‖ AR` are slot registers (`crates/kd-circuit/src/layout.rs`).

On range-check rows the 64 cells `S ‖ A ‖ R` are the bits of four 16-bit limbs.

### 1.3 Rows

**Current layout (D153, block layout; `crates/kd-circuit/src/layout.rs`,
`docs/design/hw-wallets-multisig.md` §12.2).** The trace is a sequence of 16-row blocks: three
5-row permutation slots and one gap row (a copy row, or the slot's digest bits, a range check,
the fee check, the balance). Segments: signature slot 84 blocks, input `i` 16 blocks (the
permutations listed below and the range check of `v_i` in a gap row), output `j` 2 blocks, tail
2 blocks (fee check, balance). **Used rows 1 952 (2→2) and 3 488 (8→2), N = 2 048 (2→2) and
4 096 (8→2)**, committed height `2N`; 115 / 121 periodic columns, every selector a global
period-16 phase column or a sum of region × short-pattern products
(`docs/benchmarks/hw-slot-raw/m2-bench.log`).

*Before D153 (pre-slot layout, kept for reference; the rest of §1.3 describes it):*

| segment | rows | content |
|---|---|---|
| input `i` | 216 | permutations `NK, AK, OK1, OK2, PD1, PD2, NF1, NF2, CM1, CM2, CM3, M0 … M31` (5 rows each), range check of `v_i` |
| output `j` | 21 | `RHO, CM1, CM2, CM3`, range check of `v_j` |
| — | 2 | range check of `fee`, balance with signed carries |

Used rows: 476 (2→2) and 1 772 (8→2) (466 / 1 732 before D64: `pd = H(DS_PD, ok ‖ d)` takes two
permutations with the two-element prefix). Trace height `N` = next power of two of
`max(used rows, 2·(queries + 5·2))` (the hiding-FRI masking budget, 04 §4.1): **N = 512 (2→2)
and N = 2 048 (8→2)**; the committed (zero-knowledge) height is `2N`.

Register lifetimes (carry constraints keep a register constant over its rows): input segment
`R_a = sk` (NK.0 … AK.0), `R_b = nk` (NK.4 … PD2.4), `R_a = pd` (PD2.4 … CM1.0),
`R_b = rho` (NF1.0 … CM1.4); output segment `R_b = rho_out` (RHO.4 … CM1.4). `V` is constant
per segment, `DM` per input segment. Selectors (45 for 2→2, 51 for 8→2) are periodic columns of
period `N`: part of the AIR, never committed.

Free cells (intentionally unconstrained, read by no constraint): `A[23]` of every phase-2 row,
the registers `R` outside the lifetimes above (in Merkle rows `R[11..16]`, and `R[10]` after
phase 0), `V` on the fee and balance rows, `S[15..24] ‖ A ‖ R` of the balance row, and every
cell of a padding row except `ACC` (its transition constraint holds on every row) and `DM`
(boolean on every row). A value no constraint reads cannot influence any constrained relation,
so they are harmless; the trace generator leaves them zero. `single_cell_census` (below)
checks that exactly these cells are free.

### 1.4 Constraints

| group | spec | content |
|---|---|---|
| `Perm` | 01 §1.2 | 215 round constraints, each gated by its phase selector |
| `Sponge` | 01 §1.2 | domain separator `S[0]`, `len(x)` `S[1]` and zero capacity `S[12..24]` of the first chunk of every `H` |
| `Regs` | — | register carries |
| `C1` | 1 | NK/AK inputs carry the same `sk`, zero rate padding; `R_b` = NK output (`nk`) |
| `C2` | 2 | `ak` into OK1, `[0]` owner type, `nk` into OK1/OK2, `ok` into PD |
| `C3` | 3 | PD2 chaining, `R_a` = PD2 output (`pd`), `pd` into CM1 |
| `C4` | 4 | `v`, `rho` into CM1/CM2, CM chaining, leaf placed by the level-0 bit |
| `C5` | 5 | `nk`, `rho` into NF1/NF2, NF2 output = public `nf[i]` |
| `C6` | 6 | H2 padding and feed-forward, node placement, `(1 − dummy)·(node − root) = 0`, `dummy · v = 0` |
| `C7` | 7 | `dummy` and every position bit boolean |
| `C8` | 8 | RHO input `nf[0] ‖ [j]`, `R_b` = RHO output, `rho_out` into the output commitment |
| `C9` | 9 | `v_j` into CM1, CM chaining, CM3 output = public `cm_out[j]` |
| `C10` | 10 | 64 boolean cells per range-check row, limbs of every `v_i`, `v_j` and `fee` = 16-bit sums |
| `C11` | 11 | `ACC` starts at 0 and accumulates ±`V`; at the balance row `ACC[k] − fee[k] + c[k−1] = 2^16·c[k]`, `c[−1] = c[3] = 0`, `c[t] + 16` as 5 bits |
| slot (D153) | 12–15 | the authorization signature on `txid` and the per-input type flag (`docs/design/hw-wallets-multisig.md` §11–12); the copy-gap constraints of the block layout |

**1 022 constraints (2→2) / 1 070 (8→2)** since D153 (constraints 12–15 of the signature slot
added; `hw-slot-raw/m2-bench.log`); before D153 699 / 747 (693 / 741 before D64); maximal degree 4. `pool_id` and `txid` are in no
constraint; uni-stark observes every public value before the first challenge, so the whole
statement `TxStatement::to_elements()` (62 / 110 elements) is bound by Fiat–Shamir.

**Coverage.** (Counts of the pre-slot circuit; the D153 port of the coverage tests is described
at the end of this paragraph and in `docs/design/hw-wallets-multisig.md` §12.4.) For each of the 699 / 747 constraints (by evaluation index) the tests contain a
tampered trace that violates that constraint and no other one (`tests::coverage`): no
constraint is redundant, and weakening any single one lets a forged trace through. A
single-cell census confirms that the only unconstrained cells are the free cells of §1.3. A
lifetime-suffix census shifts every register from every row of its lifetime to the end of it
and requires the carry of that very transition to fail (5 830 / 22 600 jumps), and a
segment-uniformity check requires every input segment (every output segment) to be
constrained exactly like the others, so the tampers of the dummy input and output 1 hold for
all segments. Mutation analysis: one constraint line or register carry disabled at a time
(`mutate.py`) kills 60 of 60 (after D64: `circuit-raw/d64-mutate.log`; after audit 2:
`circuit-raw/audit2-mutate.log`; the audit-1 run of the old suite killed 18 of 58); one
selector entry removed or added at a time (`layout_mutate.py`, audit 2: every nonzero entry of
every selector in one segment and in all segments of its kind, carry-run extensions, the
audit's ten carry gaps) kills 3 944 of 3 944 (`circuit-raw/audit2-layout-mutate.log`; the old
suite killed 2 of the audit's 10). On the block layout of D153 the in-suite sweep
`tests::selectors::selector_mutation_sweep` clears every selector pattern entry of the slot
regions, the inputs, the outputs and the tail and requires a test to fail: of 2 119 (2→2) /
2 125 (8→2) mutants only the 21 documented equivalent ones survive (dead `REM` / `KC` carries);
before the selector-row tests of review Q18 (finding 1) 1 080 / 1 081 survived. Details: [`docs/testing.md`](../testing.md),
[`circuit-audit-2.md`](../reviews/circuit-audit-2.md).

## 2. Proof system (`ProofParams::V1`)

| parameter | value |
|---|---|
| framework | Plonky3 **0.9.0-rc.2** (D47; every `p3-*` crate pinned `=0.9.0-rc.2`, also in `kd-crypto`) `p3-uni-stark`, `HidingFriPcs` (zero knowledge on) |
| field / challenge field | KoalaBear, `QuinticTrinomialExtensionField` (`X⁵ + X² − 1`, `|K| ≈ 2^154.9`) |
| Merkle commitments (D45) | `MerkleTreeHidingMmcs`: leaves `PaddingFreeSponge<π, 24, 12, 12>` (rate 12), nodes `TruncatedPermutation<π, 2, 12, 24>`, **12-element digests**, binary, salt 5 elements (155 bits) per leaf, single root; FRI layers use the same salted MMCS |
| Fiat–Shamir (D45) | `DuplexChallenger<π, 24, 12>` (rate 12) |
| recursion compatibility | exactly the geometry of `prototypes/epoch-agg/tx/src/config.rs` (default feature), which the patched Plonky3-recursion of the epoch circuit verifies; π is the protocol's width-24 permutation everywhere (Poseidon1 since D191, Poseidon2 before). The statement hashes of the AIR (`H`, D64: the same rate-12 sponge with a domain/length prefix; `H2`) are separate |
| random codewords | 5 (= extension degree) |
| quotient chunks | 8 |
| **log_blowup** | **3** (rate 1/8) |
| **queries** | **132** |
| grinding | 20 bits before the query phase; none elsewhere |
| FRI folding | max arity 8; **one folding round**: 2→2 folds 2^15 → 2^12, 8→2 folds 2^16 → 2^13 (arity 8 both; before D153: 2^13 → 2^11 at arity 4 and 2^15 → 2^12) |
| **final polynomial** | **2^9 coefficients (2→2), 2^10 (8→2)** since D153 (2^8 / 2^9 before), sent in clear |
| trace height `N` / committed `2N` | 2 048 / 4 096 (2→2); 4 096 / 8 192 (8→2) since D153 (512 / 1 024 and 2 048 / 4 096 before) |
| commitments (D44, D49) | **two** salted Merkle trees: the trace (81 + 5 columns; 73 + 5 before D153) and the quotient tree, whose leaves hold the 8 quotient chunks (5 + 5 columns each) followed by the zero-knowledge randomization polynomial `R` (5 + 5 columns), all of committed height `2N·8` (`ProofParams::randomizer_in_quotient`, vendored Plonky3 patch, `single-commitment.md`); a proof with a separate randomization commitment is rejected |
| batched polynomials | 262 = 2·(81 + 5) trace at `ζ`, `ζg` + 8·(5 + 5) quotient + 2·5 randomizer (the same in either commitment layout; 246 before D153) |
| proof encoding | `kd_circuit::codec` (spec 04 §4.1 **Proof encoding (transaction)**): the bytes bincode 1 wrote (little-endian, bincode varint lengths, no trailing bytes), written and read since D199 by the project's own `codec::wire`; canonical only (shortest varints, re-encoding reproduces the bytes) |

The recursive FRI verifier of the pinned Plonky3-recursion takes `max_log_arity` and
`log_final_poly_len` as parameters and evaluates the final polynomial per query
(`recursion/src/pcs/fri/verifier.rs`), so this FRI shape is recursion-compatible. For the epoch
circuit it trades three FRI rounds of in-circuit Merkle hashing per query for a Horner
evaluation of 512 / 1 024 extension coefficients per query (256 / 512 before D153; the cost
in the epoch leaves is measured in `docs/design/hw-wallets-multisig.md` §12.1).

The verifier checks `degree_bits` against the shape (`log2(2N)` = 12 or 13 since D153, 10 or 12
before) before verifying;
Plonky3 only bounds it.

## 3. Soundness (proven, unique decoding)

Project calculator, exact shapes of the slot circuit (D153; unchanged by D191, §4):

```
2->2: python3 -I refimpl/soundness/fri_soundness.py --p koalabear --ext-degree 5 --columns 86 \
  --constraints 1022 --constraint-degree 5 --quotient-chunks 8 --batched-polys 262 --fold-arity 8 \
  --final-degree 511 --trace-log 12 --log-blowup 3 --queries 132 --grinding 20 --regime unique \
  --digest-elems 12
8->2: ... --constraints 1070 ... --final-degree 1023 --trace-log 13 ...
```

(The commands are those of `hw-slot-raw/m2-bench.log` and §4; `crates/kd-circuit/scripts/soundness.sh`
runs them, output in `circuit-raw/soundness-calculator.log`, regenerated 2026-11-19. Before, the
script and the log held the pre-slot shapes: 78 columns, 699 / 747 constraints, 246 batched
polynomials, arity 4 / 8, final degree 255 / 511, trace-log 10 / 12, 128.53 / 128.56 bits.)

`--columns` counts the 5 hiding columns, `--constraint-degree 5` is the AIR degree 4 plus the
zero-knowledge +1 (conservative: Plonky3 bounds the quotient by degree 4 + 1 − 1),
`--trace-log` is the committed height `2N`.

| round (bits after grinding) | 2→2 | 8→2 | source |
|---|---|---|---|
| ALI | 144.95 | 144.88 | ethSTARK Thm 5 item 1 (powers) |
| DEEP | 139.77 | 138.77 | ethSTARK Thm 5 item 2 |
| FRI batching (`N_b = 262`) | 131.92 | 130.92 | BCIKS20 Thm 1.2 / 6.1 (UDR) |
| FRI fold round | 131.11 (arity 8) | 130.11 (arity 8) | BCIKS20 Thm 7.1, Lemma 8.2 |
| FRI query phase (`s = 132`, 20 bits) | 129.56 | 129.56 | `((1 + ρ+)/2)^s` |
| **proven λ** (ethSTARK Cor. 3) | **128.56** | **128.56** | bottleneck: query phase |
| hash term `(κ − 3)/2` | 184.43 | 184.43 | commitment binding in the ideal-permutation model (below), κ = 12·log2 p = 371.9 |
| QROM, work-normalised (CMS19) | 64.8 | 64.8 | `min(−log2 ε_rbr / 2, κ/3)` |
| Fiat–Shamir, `T = 2^60` queries | `≤ 2^−69.56` | `≤ 2^−69.56` | ethSTARK Thm 8 |

(Before D153, pre-slot shapes: ALI 145.50 / 145.40, DEEP 141.77 / 139.77, batching (`N_b = 246`)
134.01 / 132.01, fold 134.33 (arity 4) / 131.11, query phase 129.53 / 129.56, proven
**128.53** / 128.56, Fiat–Shamir `≤ 2^−69.53` / `≤ 2^−69.56`.)

No Johnson-regime or BCHKS25 bound is used (D44). The switch from 10- to 12-element proof digests
(D45) only raises the hash term; every round term is unchanged.

**Hash term.** The calculator's term is ethSTARK's condition `κ ≥ 2λ + 3` (Cor. 3; BCS16
Thm 7.1, Fiat–Shamir term `3(T² + 1)/2^κ` of ethSTARK Thm 8), proven for a random oracle as the
Merkle compression. The in-proof MMCS does **not** compress with a collision-resistant
function: nodes are `TruncatedPermutation` `c(a, b) = first12(π(a ‖ b))` without feed-forward,
and since π is a public permutation, `π⁻¹(y ‖ z)` for any `z` is a preimage of `y`, so
free-start preimages and collisions of a single node are trivial. The term instead rests on the
argument behind Plonky3's `PseudoCompressionFunction` (`p3-symmetric/src/compression.rs`:
collision resistant only "in hash-tree like settings where the preimage of a non-leaf node must
consist of compression outputs"), applied to the tree as a whole with π an ideal permutation
that the adversary queries forwards and backwards (`T` queries). Leaves are
`PaddingFreeSponge<π, 24, 12, 12>` digests of fixed-length rows (hiding MMCS: row ‖ 5-element
salt) started from the zero 12-element capacity; the challenger is a duplex sponge with the
same capacity (sponge indifferentiability: Bertoni, Daemen, Peeters, Van Assche, Eurocrypt
2008). A committed root fails to bind (two different openings of one position, or an opening
whose leaf was not fixed when the root was sent) only if one of these events occurs: (i) two queries with equal 12-element truncated
outputs, or a forward output equal to an earlier chaining value; (ii) an inverse query whose
result has the zero capacity of a leaf sponge, i.e. a sponge preimage; (iii) a forward
(leaf or node) output equal to half of an earlier inverse-query result. Each has probability at
most `T²/|F|¹²` (`T/|F|¹²` for (ii)). Without them every node the prover can open was computed
forwards from leaves before the root was sent, so the extraction argument of BCS16 goes through
with the random-oracle collision term replaced by `≲ 3T²/|F|¹²`, the same form as
`3(T² + 1)/2^κ` with κ = min(node digest, sponge capacity) = 12·log2 p = 371.9 bits (both are
12 elements). The term stays ≈ 184 bits (a constant factor 4 in the bad-event count costs one
bit), 56 bits above the query-phase bottleneck, so **the proven λ (128.56 for both shapes;
128.53 / 128.56 before D153) and the Fiat–Shamir bound do not change**. This transfers BCS16 to the ideal-permutation model (the
assumption Plonky3 makes for its Poseidon2 Merkle trees); it is not a published theorem for this
exact construction. The QROM line likewise assumes a random oracle; quantum security of
permutation-based Merkle trees with inverse queries is not covered by CMS19. The statement
hashes inside the AIR (`H`, `H2` with feed-forward) are not affected.

Plonky3's own `p3-security` proven report agrees (`cargo run --release -p kd-circuit
--example circuit -- info --n-in 2|8`, `hw-slot-raw/m2-bench.log`): UDR terms ALI 144.00 /
143.94, DEEP 138.83 / 137.83, LDT 129.56 / 129.56, batching 130.97 / 129.97 (before D153: ALI
144.55 / 144.46, 144.56 / 144.47 before D64, DEEP 140.83 / 138.83, LDT 129.53 / 129.56, batching
133.06 / 131.06); it caps the total at its credited 128-bit collision resistance of the
commitment hash.

Margins: the batching and fold terms have ≥ 0.55 bits of slack over the query phase (≥ 2.5 bits
before D153), so no grinding is needed before the batching, folding or out-of-domain challenges
(out-of-domain grinding must stay 0 anyway: the recursive verifier does not check it). One query
fewer (131) gives 127.73 bits for both shapes (127.70 / 127.73 before D153).

## 4. D191: Poseidon1, the authors' reference instance (measured 2026-11-17)

Build server (Xeon E5-2695 v4, 36 vCPU, shared), release, `-C target-cpu=native` (AVX2),
`cargo run --release -p kd-circuit --example circuit -- info|bench`. The AIR keeps its shape
(81 + 5 columns, heights 2 048 / 4 096, 1 022 / 1 070 constraints of degree 4), so the soundness
calculator inputs and results are unchanged:

```
python3 -I refimpl/soundness/fri_soundness.py --p koalabear --ext-degree 5 --columns 86 \
  --constraints 1022 --constraint-degree 5 --quotient-chunks 8 --batched-polys 262 --fold-arity 8 \
  --final-degree 511 --trace-log 12 --log-blowup 3 --queries 132 --grinding 20 --regime unique \
  --digest-elems 12                                      # 2->2: 128.56 proven bits
... --constraints 1070 --final-degree 1023 --trace-log 13 ...   # 8->2: 128.56 proven bits
```

(bottleneck: the query phase, 129.56 bits after 20 bits of grinding; ALI 144.95 / 144.88, DEEP
139.77 / 138.77, batching 131.92 / 130.92, fold 131.11 / 130.11; hash term 184.43.)

| | 2→2 | 8→2 | Poseidon2 (`p2-analysis` base run, same server) | Plonky3 Poseidon1 instance (first D191 draft) |
|---|---|---|---|---|
| prove, 1 thread, no grinding (median of 20) | 1 835 ms | 3 649 ms | 731 / 1 500 ms | 1 620 / 3 128 ms |
| prove, 8 threads, consensus parameters (median of 1 000) | 516 ms | 823 ms | 216 ms (2→2, of 100) | 464 / 716 ms |
| verify (median of 50) | 46–47 ms | 52 ms | 19–21 ms (2→2) | 35–36 / 40–42 ms |
| proof size over 1 000 proofs: min / mean / max | 267 575 / 275 437 / 281 111 | 297 351 / 304 513 / 310 071 | D154: mean 275 554 / 304 594, max 282 839 / 309 927 | max 281 303 / 310 311 |
| peak RSS | 56 MB | 107 MB | | |

`WITNESS_MAX` (D48 procedure: largest witness = proof + 5 bytes, rounded up to 4 KiB, + 10 %)
from this sample would be 310 887 / 342 426 bytes; the proof size does not depend on the hash and
the 2→2 difference to D154's 315 392 is sampling (D154's sample had a larger maximum), so the
consensus values stay 315 392 / 342 426 bytes and the block capacity is unchanged (D191).
Proving and verification are about 2.5× slower than with Poseidon2: the dense 24 × 24 matrix in
all 31 rounds (natively a dense product; Plonky3's circulant used a convolution) for the Merkle
commitments and the challenger, and eight dense matrix products per row in the constraint
evaluation.

Against spec 04 §4.1: the proof size (maximum 281 111 / 310 071 bytes) meets the goal ≤ 320 KB
and the single-threaded verification (46–47 / 52 ms on this server) the goal < 60 ms on one
core, both set by D198 (owner decision 2026-11-20) in place of the original ≤ 120 KB (acceptable
≤ 250 KB) and < 15 ms on one desktop core, which this circuit misses. Goals, not consensus
limits: `WITNESS_MAX` is unchanged.
