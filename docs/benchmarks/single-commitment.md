# One commitment for the quotient chunks and the randomization polynomial

Status: **integrated (2026-10-21)**: the independent review (`docs/reviews/plonky3-single-commitment.md`)
found no soundness or implementation doubt, so the option is on in `ProofParams::V1` (spec 04
§4.1 proof layout; D44, D49 amended); recursion patch 0005 is applied in-tree, the review
findings are fixed (`vendor/patches/plonky3/0003`, `vendor/patches/0006`), `WITNESS_MAX` (D48)
and the epoch verifier keys are regenerated. Measured transaction proofs: `circuit.md` §1
(−12.7 / −14.3 %). The text below is the pre-integration argument. This note is the
soundness and zero-knowledge argument the user's D44 decision asks for ("reduce the proof by one
commitment … only if an independent review finds no soundness or implementation doubt"); it is
written by the implementer and is input to that review, not a substitute for it.

## 1. The change

A hiding uni-STARK proof of Plonky3 0.9.0-rc.2 (`HidingFriPcs`, `p3-uni-stark`) commits four
things in three Merkle trees of salted leaves:

| tree | matrices (2→2 / 8→2 transaction circuit) | committed height |
|---|---|---|
| trace | 1 matrix, 73 + 5 columns (trace, random codewords) | `2N·8` |
| quotient | 8 chunk matrices, 5 + 5 columns each | `2N·8` |
| randomization | 1 matrix `R`, 5 + 5 columns | `2N·8` |

Every FRI query opens one row of every matrix and sends, per tree, the salts of that row and a
(pruned, shared across queries) Merkle authentication path. With
`StarkConfig::with_randomizer_in_quotient_commitment(true)` (`RandomizationLayout::InQuotient`)
the matrix `R` becomes the 9th matrix of the quotient tree; the proof carries no randomization
commitment (`Commitments::random = None`) and one Merkle path set fewer. Nothing else changes:
same polynomials, same opened values, same salts per matrix row, same FRI.

Code (patch `vendor/patches/plonky3/0002-randomizer-in-quotient-commitment.patch`):

* `p3-commit`: `UnivariateStarkPcs::get_opt_randomization_poly_ldes` (default `None`): the LDEs of
  the randomization polynomial, uncommitted.
* `p3-fri`: `HidingFriPcs` implements it with the very routine of
  `get_opt_randomization_poly_commitment` (now a shared helper: same hiding-budget check, same
  `num_random_codewords + D` uniformly random columns over the extended trace domain from the PCS
  RNG, the inner scheme's coset LDE). A test checks that committing these LDEs reproduces the
  separate randomization commitment bit for bit for identical seeds.
* `p3-uni-stark`: `StarkGenericConfig::randomizer_in_quotient_commitment` (default `false`),
  `StarkConfig::with_randomizer_in_quotient_commitment`, `RandomizationLayout::{None, Separate,
  InQuotient}` derived from the configuration (never from a proof). The prover appends the
  randomization LDEs to the quotient-chunk LDEs and commits them with one `commit_ldes`; it opens
  all 9 matrices at `ζ`. The verifier requires `commitments.random` to be absent exactly in this
  layout and adds the claim `(extended trace domain, ζ, R(ζ))` as the last matrix of the quotient
  commitment. With the option off, prover, verifier, proof bytes and transcript are unchanged
  (all upstream tests of the three crates pass, including the 0.8.0 proof fixtures).

## 2. Degree bounds and heights

All matrices of the merged tree have the same height `2N · 2^log_blowup` and the same degree
bound:

* quotient chunk `i`: `q_i(X) + v_{H_i}(X)·t_i(X)` with `deg q_i < N` and a random `t_i` of degree
  `< N` (Haböck–Al Kindi, eprint 2024/1037 §4.2), so degree `< 2N`; LDE of `2N` coefficients,
  blowup 8 (`get_quotient_ldes`);
* `R`: uniformly random evaluations on the extended trace domain of size `2N`, so degree `< 2N`;
  coset LDE with the same blowup.

So the merged tree is not a mixed-height tree, and nothing new is asked from the MMCS or from FRI:
in both layouts the FRI batch consists of exactly the same 246 functions
`(f(X) − f(z))/(X − z)` (2·(73 + 5) trace at `ζ`, `ζg`, 8·(5 + 5) quotient, 1·(5 + 5)
randomization; `p3-security`'s `num_batched_openings` gives the same count), all on the same
domain of size `2N·8`, with one degree bound. FRI reduces openings per height anyway (the batched
codeword of a height is folded in at that height), so even a mixed-height merge would leave each
function's degree bound enforced; it simply does not arise here. Only the order in which the
batching challenge's powers are assigned changes (the randomization columns move from the first
round to the end of the quotient round), which does not affect the powers-batching bound (distinct
exponents `0 … 245` in both cases). The degree of every column is enforced by the same low-degree
test as before.

The hiding-MMCS leaf of a row is `H(row_0 ‖ salt_0 ‖ … ‖ row_8 ‖ salt_8)` with each `row_m` pinned
to the verifier's own width of matrix `m` (`MerkleTreeHidingMmcs::verify_batch` →
`check_widths`); widths come from the verifier's claims, never from the proof. This is the same
construction the 8-chunk quotient tree already uses; the randomization row is one more fixed-width
segment.

## 3. Fiat–Shamir order: what `R` protects and when it must be committed

Upstream transcript (`p3-uni-stark` `transcript.rs`, unchanged pattern apart from the optional
step):

```
trace commitment, public values -> alpha -> quotient commitment, [randomization commitment]
  -> [OOD grinding] -> zeta -> opening argument (claims at zeta, FRI batching grind and
  challenge, folding, queries)
```

`R` is not part of the constraint identity. It is a random polynomial of the full degree that is
added to the FRI batch and opened at `ζ` like any committed column, so that the batched DEEP
codeword — whose folded layers, final polynomial and query values the verifier sees — is masked
(2024/1037; the per-matrix random codewords mask the extension-field batching). Its soundness
requirement is that of every opened oracle: fixed before `ζ` (the point it is opened at) and
before the FRI batching challenge. Its zero-knowledge requirement is only that it is uniform and
independent of the witness; when it is sent is irrelevant for ZK.

Upstream already commits `R` **after** `alpha` and in the same round as the quotient (two
commitments absorbed back to back, no challenge in between). Merging therefore moves `R` neither
later nor earlier: it is still committed after `alpha`, before `ζ` and before every FRI
challenge. In IOP terms the prover's round-2 message is the pair `(quotient chunks, R)` in both
layouts; the merged layout is the standard BCS compilation of that round (one Merkle tree per
prover round) rather than two trees for one round. The condition "if merging forces the
randomizer to be committed later than required, stop" does not apply.

Domain separation: the transcript description loses the randomization-commitment step
(`StarkShape::has_randomization = false`). The merged-ZK seed differs from the separate-ZK seed
(different step pattern) and from a non-ZK seed of the same AIR (the instance label binds
`log_ext_degree = log_degree + 1`). The layout itself is not a separate label: the verifier never
reads it from the proof, so a proof is checked under exactly one layout, and a proof carrying a
randomization commitment in the merged layout (or lacking one in the separate layout) is rejected
before the transcript is replayed. A one-line instance label for the layout would be harmless
hardening; it was not added, to keep the patch minimal.

## 4. Soundness terms

No parameter of the soundness analysis changes: same AIR, constraints, trace and quotient
degrees, field, rate, queries, folding, final polynomial, grinding, number of batched functions
(`N_b = 246`), and digest size. The project calculator (`crates/kd-circuit/scripts/soundness.sh`,
BCIKS20 unique decoding) reproduces `docs/benchmarks/circuit-raw/soundness-calculator.log` byte
for byte (checked 2026-10-21, on the pre-slot shapes; the script and the log were updated to the
slot shapes of D153 on 2026-11-19, `circuit-params.md` §3):

| term (2→2 / 8→2) | bits |
|---|---|
| ALI | 145.51 / 145.41 |
| DEEP | 141.77 / 139.77 |
| FRI batching (`N_b = 246`, powers, BCIKS20 Thm 1.2) | 134.01 / 132.01 |
| FRI fold round | 134.33 / 131.11 |
| FRI query phase (132 queries + 20 bits) | 129.53 / 129.56 |
| → round-by-round | **128.53 / 128.56** |
| Merkle/hash (BCS16 Thm 7.1, 12-element digests) | 184.43 |

The batching term depends on the number of batched functions, which is unchanged (the
randomization columns were batched before as well). The hash term depends on the digest size and
the query budget, not on the number of trees; one tree fewer means fewer hash evaluations by the
verifier, i.e. no new collision opportunities. Knowledge extraction (BCS) works per prover
round: from the merged tree the extractor reads the same oracle `(quotient chunks, R)` as from
the two trees.

## 5. Zero knowledge

The verifier's view in the merged layout is a function of the view in the separate layout plus
fresh random-oracle outputs:

* opened values at `ζ` and `ζg`: identical sets (`R(ζ)` stays in `OpenedValues::random`, its
  random-codeword coordinates in the hiding proof's hidden openings);
* query openings: the rows of the same 10 matrices at the same positions (the positions are
  transcript outputs; the hiding-budget checks per matrix — `N ≥ 2·(q + 5·points)` — are the same
  and run on the merged prover data);
* salts: one fresh 5-element salt per matrix row, as before (the hiding MMCS salts each matrix
  separately, so the salt count does not change);
* Merkle data: one root and the pruned siblings of one tree instead of two; every unopened leaf
  digest is a random-oracle output on an input that contains salts never revealed (155 bits per
  matrix row, 9 such salts per merged leaf), so siblings are simulated by uniform digests, exactly
  as for the existing 8-matrix quotient tree;
* FRI layers and final polynomial: the same function of the same batched codeword.

The simulator of the separate layout therefore simulates the merged layout (with uniform digests
for the merged tree). The private prover data of the merged commitment may be opened once
(`HidingFriPcsProverData::opened`), as before. The masking is statistically, not perfectly,
zero-knowledge, as upstream notes for `R`; this is unchanged.

The statistical smoke test `opened_randomization_values_look_uniform` checks that `R(ζ)` and the
queried randomization rows of fresh proofs of one fixed witness are distinct and look uniform
(mean and low 8 bits within 6σ) in both layouts.

## 6. Tests

`vendor/plonky3/` (build server, release; 0.9.0-rc.2 upstream tests of the three crates all pass):

* `p3-fri` `hiding_pcs`: `randomization_ldes_commit_to_the_randomization_commitment` (LDE path ≡
  separate commitment, identical seeds), `randomization_ldes_reject_short_domain` (budget).
* `p3-uni-stark` `tests/randomizer_in_quotient.rs` (our tx geometry: KoalaBear, quintic, salted
  width-24 Poseidon2 Merkle trees with 12-element digests and 5-element salts, rate-12 challenger,
  5 random codewords; toy AIR with 73 columns and 8 quotient chunks): layout follows the config;
  honest proofs verify in both layouts with the expected shapes (2 vs 3 commitments, 9 quotient
  matrices); a proof verifies only under its own layout; 21 tamperings of a merged proof are
  rejected (opened `R(ζ)` values, quotient/trace openings, swapped `R`/chunk openings, hidden
  random-codeword openings of `R` and of a chunk, queried `R` row values incl. a random-codeword
  column, dropped `R` row, `R` and chunk leaf salts, first/last Merkle siblings of the merged
  tree, a trace-tree sibling, foreign / trace quotient commitment, an added randomization
  commitment, an added separate randomization opening round, removed `R` opening); ZK smoke test;
  proof sizes.

## 7. Proof size

Toy AIR of the transaction circuit's width (73 columns, 8 chunks) at the V1 parameters (rate 1/8,
132 queries, one folding round, final polynomial 2^8 / 2^9, 12-element digests; query grinding
off, which changes no size), postcard encoding, mean of 4 proofs
(`merged_layout_shrinks_the_proof`):

| shape | separate | merged | change |
|---|---|---|---|
| N = 512 (2→2) | 257 081 B | 222 669 B | **−13.4 %** (−34.4 KB) |
| N = 2048 (8→2) | 315 613 B | 271 157 B | **−14.1 %** (−44.5 KB) |

The separate-layout sizes match the measured transaction proofs (256 774 / 316 034 bytes,
`circuit.md`), so the reduction carries over; final numbers come from `kd-circuit` after
integration (WITNESS_MAX, D48, must then be re-measured).

## 8. Recursion (epoch circuit)

The in-circuit uni-STARK verifier of Plonky3-recursion builds its claims from a planned opening
layout (`input_contract::stark_layout`), so it needs the same change; it is prepared as
`vendor/patches/pending/0005-randomizer-in-quotient-commitment.patch` (applies to the current
tree, checked by `vendor/verify.sh`; not applied, because applying it requires the workspace to use
`vendor/plonky3`):

* `NativeStarkLayout::with_random_in_quotient`: the randomization matrix follows each instance's
  chunks in the quotient commitment (route `Random`, same height, width and single point); refuses
  a layout that also has a separate random commitment;
* `verify_p3_uni_proof_circuit`, `plan_uni_native_layout*`, `replay_uni_stark_transcript`, the
  in-circuit claim collection and the transcript seed take the layout from the configuration
  (`RandomizationLayout::of`) and reject a proof whose random commitment presence disagrees;
  `StarkLayoutPolicy` carries the flag for prepared inputs;
* the recursion workspace patches `p3-commit`, `p3-fri`, `p3-uni-stark` to `../plonky3`;
* test `recursion/tests/randomizer_in_quotient.rs`: a toy hiding proof in our geometry (D=1
  width-24 Poseidon2 table, salted 12-element-digest trees, quintic) verifies in-circuit in both
  layouts; cross-layout proofs are refused; tampered merged proofs (opened `R(ζ)`, a chunk, a
  hidden random opening of `R`, queried `R` row values, an `R` leaf salt, the quotient
  commitment) are rejected natively and in-circuit with genuine Merkle witnesses.

In-circuit cost goes down: one commitment fewer absorbed, and per query one Merkle path of
`log2(2N·8)` compressions fewer (the leaf hash of the quotient tree absorbs 15 more elements).

## 9. Integration (after the sponge change has merged and the review is done)

1. Root `Cargo.toml`: `[patch.crates-io]` `p3-commit`, `p3-fri`, `p3-uni-stark` →
   `vendor/plonky3/<crate>`; `Cargo.lock` then lists them as path packages (all other `p3-*`
   crates, the vendored recursion included, resolve to the patched copies). With the option off
   this changes no proof byte (to be confirmed by the existing `kd-circuit` / `kd-epoch` tests and
   pinned keys before step 3).
2. Move `vendor/patches/pending/0005-…` to `vendor/patches/0005-…` and apply it in-tree to
   `vendor/plonky3-recursion` (its `[patch.crates-io]` hunk only matters for the recursion's own
   workspace); `verify.sh` then checks it as part of the series. Add the regression rows to
   `crates/kd-epoch/tests/patches.rs` (patch table in its header) and `vendor/README.md`.
3. `kd_circuit::config::ProofParams::config`: `.with_randomizer_in_quotient_commitment(true)` —
   a consensus change of the transaction proof format: spec 04 §4.1 (proof layout: two
   commitments, 9 quotient-tree matrices) and the D44/D49 entries (decision log), then
   `docs/benchmarks/circuit.md` / `circuit-params.md` (sizes, byte breakdown).
4. `kd_circuit::codec`: canonical decoding already re-encodes, so a proof with a randomization
   commitment is rejected by the verifier (shape check); add a codec/verifier test for that case.
5. Re-measure the proof-size distribution (1 000 proofs per shape) and recompute `WITNESS_MAX`
   (D48) and the block capacity at `Z`.
6. `kd-epoch`: the leaf circuit takes the layout from `TxKey::config` (built by
   `ProofParams::config`), so it follows step 3 automatically; the leaf relations change, so the
   epoch verifier keys must be regenerated and re-pinned (`epoch-tool keygen`,
   `crates/kd-epoch/src/keys.rs` / `keys_v1.rs`) and the epoch benchmarks re-run.
7. `docs/dependencies.md`: list the vendored Plonky3 crates and their patch series.

## 10. Residual points for the reviewer

* The patched code is consensus-critical and is now ours to maintain (D47 policy); the option is
  not in upstream Plonky3. Upgrading Plonky3 means re-porting `0002`.
* `get_opt_randomization_poly_ldes` reuses the inner scheme's `get_quotient_ldes` as its coset-LDE
  routine (for `TwoAdicFriPcs` that is exactly the LDE `commit` hashes; the bit-identity test pins
  it).
* No layout label in the transcript seed (§3); the layout is fixed by the verifier configuration.
* `p3-batch-stark` ignores the option (epoch node proofs are not zero-knowledge, so it never
  applies there).
