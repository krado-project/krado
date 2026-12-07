# PQ128 epoch proofs: recursion at 128-bit quantum soundness

> Record: its node parameters and costs were superseded by D376–D377 (BHT hashes; `vk` and `VK_C` 13 elements, 52 bytes), D386–D389 (rate 1/8, 162 queries) and D393–D396 (leaf profile `[16, 11, 18, 17, 12]`, keys and `VK_C`, `MAX_EPOCH_PROOF_BYTES` 3 955 917); current values: `spec/README.md` (D337–D396), `docs/benchmarks/q128.md` §9, `docs/benchmarks/epoch-q128.md` §7.

Status: **in progress** (D360–D363). Plan and inventory:
`docs/design/pq128.md` §2.3. Target: the leaf relations verify Q128 transaction proofs in-circuit,
and the node proofs (inner, chain) use a Q128-class geometry themselves.

## 1. Geometry of Q128 node proofs

Node proofs (inner `I_k`, boundary `B`, chain `C`, and the leaves' own proofs) are non-ZK
batch-STARKs on the Q128 transaction geometry without salts (`crates/kd-epoch/src/config.rs`):

| item | V1 node | Q128 node |
|---|---|---|
| challenge field | quintic | `X^16 − 3` (patch 0010) |
| Merkle leaf / node | `PaddingFreeSponge<π,24,12,12>` / `TruncatedPermutation` | `RateSqueezeSponge<π,24,11,13>` / `CompressionFunctionFromHasher<_,2,13>` |
| challenger | `DuplexChallenger<π,24,12>` | `DuplexChallenger<π,24,11>` |
| FRI | rate 1/4, 165 q | **rate 1/8, 285 q**; grinding 20 (query), 8 (batch), 4 (fold), 4 (LogUp); arity 8; constant final poly |

Query count chosen by `refimpl/soundness/fri_soundness.py` (`--p koalabear --ext-degree 16
--digest-elems 13 --constraint-degree 3 --fold-arity 8 --grinding 20 --grind-batch 8
--grind-commit 4 --grind-lookup 4 --regime unique`), quantum work-normalised ≥ 128 bits:
log_blowup 2 / 3 / 4 needs 348 / 285 / 259 queries, independent of the shape (trace 2^17–2^22,
2 859–6 000 columns, 5 758–12 000 batched polynomials): at degree 16 every algebraic term is
> 450 bits and the query phase is the only binding term. Rate 1/8 with 285 queries: query term
2^−256.57 → QROM work-normalised 128.3 bits; classical 199.93 bits (Merkle, κ = 405.8 for 13
elements). Rate 1/8 was chosen over 1/16 (259 q): the LDE of the inner relation already peaks at
83 GB (§4).

Node statements and vk stay 12-element digests (proof digest, CNS 2^148.8). A node's 13-element
preprocessed commitment enters the chain statement as `vk = S12(DS_VK, commit)` with
`DS_VK = 32` (`chain::vk_of_key`, native and in-circuit); `VK_C` stays 48 bytes.

## 2. Library work (vendor/plonky3-recursion)

### 2.1 Degree-16 circuits

Patch `vendor/patches/0013-degree-16-circuits.patch` (test `crates/kd-epoch/tests/q128_d16.rs`).

- **What was missing.** The ALU AIR already multiplies in any binomial extension
  (`circuit-prover/src/air/alu_air.rs`, `W` from `ExtractBinomialW`, `W = 3` for `X^16 − 3`).
  Only the runtime dispatch stopped at degrees 1, 2, 4, 5, 6 and 8.
- **Degree dispatch.** `TableProver::batch_instance_d16` defaults to `None`, and
  `impl_table_prover_batch_instances_from_base!` forwards it to the base implementation.
  `dispatch_by_ext_degree!`, the trusted-artifact constructor, the prove-instance match and the
  proof-metadata checks accept 16.
- **Permutation table.** Only the KoalaBear width-24 D=1 Poseidon1 table gets a 16-wide witness
  bus (`Poseidon1CircuitAirKoalaBearD1Width24WitnessBus16`); every other D=1 table keeps the
  upstream bus dimensions 1 and 5.
- **Other tables.** The recompose and statement preprocessors gain degree 16 (KoalaBear only),
  and so does the native replay of batch transcripts.
- **V1 is unchanged.** No existing arm changed, so V1 relations, keys and proofs stay
  byte-identical: `keys.rs` pins, `v1_keys_regenerate_to_their_pins`.
- **Cost.** A degree-16 ALU row has 4 · 16 value columns instead of 4 · 5. Multiplication is
  the 256-term schoolbook product reduced by `W`, against 25 terms for the quintic field
  (≈ 10×). Every extension wire the D=1 permutation table sends or receives is 16 wide on the
  bus, with 15 zero coefficients.
- **Tests (build box).**
  - Arithmetic (`·`, `+`, `−`, `/`, `mul_add`, `X^16 = 3`) agrees with native `K`; a wrong
    output in any position makes the run fail.
  - Decomposition and recomposition round-trip, and the width-24 sponge agrees with
    `statement::sponge12`.
  - A degree-16 relation proves and verifies under a batch-STARK config with the Q128 node
    geometry (rate-11 challenger, rate-squeeze 13-element Merkle digests).
  - Tampered statements, ALU coefficients and permutation lanes are refused.

### 2.2 The rate-11 Poseidon1 table

No new table. The Q128 sponges (challenger and Merkle hash) have rate 11 and capacity 13; they
run on the existing D=1 width-24 Poseidon1 table `KOALA_BEAR_D1_W24` (`π`, table rate 12) by
feeding the sponge's lane 11 themselves and keeping the table's own length tag at 0 (§2.3,
§2.4). The table, its AIR and its preprocessing are unchanged, so no AIR soundness argument is
new; what is new is the feeding discipline: on a compact chain-start row the AIR pins only lanes
12..24, so every gadget feeds all lanes 0..12 explicitly (lane 11 = tag or zero). Degree-16
circuits use the table through the 16-wide witness bus of §2.1.

### 2.3 Rate-squeeze Merkle gadgets

Patch 0015, module `recursion::pcs::rate_squeeze`; tests `crates/kd-epoch/tests/q128_mmcs.rs`.
The Q128 transaction proofs commit with `RateSqueezeSponge` (rate 11, 13-element digests,
`kd_circuit::q128`, [RISK] in docs/design/pq128.md); V1's table-Merkle rows hash at the table
rate 12 with 12-element digests, so the leaf needs its own gadget on the same D=1 width-24 table:

- `add_rate_squeeze_hash(n elements)`: ⌈n/11⌉ + 1 rows (absorb blocks of 11, then a squeeze),
  no ALU; the empty input is one squeeze row from zero. Lane 11 is fed an explicit zero on
  every chain start and left unfed (AIR-chained) on continuations; table `absorb_len` stays 0.
- `add_rate_squeeze_compress(l, r)`: 4 rows (absorb 11, 11, 4, squeeze).
- `verify_batch_rate_squeeze_circuit`: plain and hiding (9 salts) openings, cap selection as V1
  (`select_cap_entry`); per level 4 rows + 40 ALU ops to order the children by the index bit;
  mixed heights: the leaf hashes the tallest padded height, each shorter group is injected as
  `compress(digest, hash(rows))` at its layer (p3-merkle-tree 0.9's rule; that crate panics
  unless a shorter height is ⌈max/2^k⌉). Per injected group (⌈len/11⌉ + 1) + 4 rows.
- `..._from_extension_opened`: degree-16 rows split by the coefficient decompose, 2·16 − 1 ALU
  ops per element.

Soundness notes: rows of one sponge must stay adjacent (builder order; nothing else is added
between them). Index bits are not range-checked by the gadget — the FRI caller passes bits from
`decompose_to_bits` (booleanity and binding to the query index). Siblings, salts and opened
values are bound to the base field only by the D=1 table lookups (higher coefficients sent as
zero), which only a proving run exercises.

Wiring (patch 0016): V1 feeds siblings as private data of Merkle-mode rows
(`set_fri_mmcs_private_data`); rate-squeeze rows take no private data, so siblings become witness
targets of the FRI proof targets, and every place that assumes digest = table rate (fri/targets.rs
`validate_cap_packing`, fri/verifier.rs, pcs/mmcs.rs extension hash and path private data,
kd-epoch `DIGEST` parameters in leaf.rs / slot.rs, gadgets/basic.rs) takes the geometry.

### 2.4 Challenger at rate 11

Patch 0014, `recursion/src/challenger/circuit.rs`; tests `crates/kd-epoch/tests/q128_challenger.rs`.
`CircuitChallenger::<24, 11, _>::new_koalabear_poseidon1_w24_rate11()` replays the native Q128
challenger `DuplexChallenger<F, π, 24, 11>` (`kd_circuit::q128`) on the existing D=1 width-24
table (rate 12). `duplexing_base_p1` branches only when `RATE < config.rate_ext()`; the table's
own length tag is set to 0 (it would land on lane 12) and `narrow_rate_inputs` carries the
sponge's tag on lane 11:

- chain start: every table rate lane is fed over CTL — lanes 0..11 the sponge rate, lane 11
  the constant tag. The AIR pins only lanes 12..24 of a compact chain start; an unfed rate lane
  would be bound to nothing, so the explicit feed is a soundness requirement, not a convenience.
- absorbing continuation: lanes 0..11 fed, lane 11 = `prev_out[11] + tag` (one ALU add), lanes
  12..24 chained by the AIR.
- squeeze: nothing fed, every lane chained.

Chaining is by row adjacency: no other row of the D=1 table may sit between two duplex steps of
one transcript (the builder emits the rows in order). Cost: one table row per native
permutation; +1 ALU add per absorbing continuation; `sample_bits` / `check_pow_witness` about
70–90 ALU ops (bit decomposition and canonicity). Degree-16 samples are 16 base `sample()`s
packed by one recompose; `observe_ext` is one coefficient-checked decompose. The generic
verifiers (`stark.rs`, `batch_stark.rs`) build `CircuitChallenger::<WIDTH, RATE, _>::new(cfg)`,
so RATE = 11 flows through unchanged; arms with `RATE == rate_ext` (12/12, 8/8) are untouched,
so V1 rows and keys are byte-identical.

Tests: 16 random and 7 edge scripts (13-element digests, degree-16 observations and samples,
`sample_bits` 1..24, PoW 1..6 bits, bursts 0..40) equal native, with permutation rows equal to
the native call count; tampered observations and wrong PoW witnesses fail; a degree-16
transcript proves, and tampered statement coefficients and permutation inputs (rows 0, 1,
last; lanes 11, 12, 23) are refused.

## 3. kd-epoch

Leaves (`src/leaf.rs`, `src/native/*`): `TxKey` verifies Q128 transaction proofs
(`kd_circuit::q128::config`, hiding PCS: 9 salts, 16 random codewords, 285 queries, 20-bit query
grinding, heights 4 096 / 8 192, statement 72 / 126) with `MmcsHashGeometry::RateSqueeze`;
`kd_epoch::leaf::TxProof = q128::Q128Proof`; siblings come from `TxKey::sibling_values`, appended
after the proof's private values. No V1 transaction path is left. The hiding PCS verifier checks
the query grinding in-circuit (`check_pow_witness`); `tests/leaf_pow.rs` refuses a real 20-bit
proof with a wrong PoW witness, natively and in the circuit. Fixed along the way: the BL/CL
recompose row took 5 coefficients (quintic) instead of 16; miner outputs weigh `pd_bytes` = 44.

Nodes (`src/slot.rs`, `chain.rs`, `system.rs`, `testing.rs`): slots verify child node proofs on
the Q128 node config; `Slot::pack` appends the rate-squeeze siblings (`Slot::set_mmcs` is gone);
codecs are `artifact::custom_q128` (patch 0016). Batch, fold, query and LogUp grinding are all
checked in-circuit; `tests/node_pow.rs` uses non-zero bits at every site (5 / 4 / 3 / 4) and
refuses three wrong witnesses per site. The chain step C takes the child's 13-element commitment
as private input, proves `S12(DS_VK, key) = vk` and pins the previous slot to that key. Roots-W
chunks are 13 elements (DS_ROOTKEYS input 23 × 13 = 299).

Fixed table heights `[CONST, PUBLIC, ALU, Poseidon1, recompose]` (max of natural heights):
leaves `[17, 12, 19, 18, 12]` (L2 `[16,12,19,18,12]`, L8 `[17,12,19,17,12]`), inner profile
`[12, 9, 21, 20, 14]` (I02; B `[12,8,20,19,13]`). Leaf sizes at Q128: L2 (2 tx) 2 392 703 ALU ops,
143 926 Poseidon rows; L8 (1 tx) 1 729 705 / 78 367; BL 401 269 / 7 996; CL 311 798 / 4 929.
One in-circuit tx verification costs ≈ 61 k Poseidon rows and ≈ 0.97 M ALU ops for its FRI queries
alone (285 × 215 rows, 285 × 3 406 ops; measured).

## 4. Keys, measurements, RAM by role

Measured costs: `docs/benchmarks/epoch-q128.md`. Keygen takes 2 h 38 min and peaks at 93.5 GB. A node
proof is about 6.0 MB and takes 333–373 s to prove (24 threads). Proving one `I_2` standalone
peaks at 83.4 GB, and a leaf needs about 17–22 GB. Verifying a node proof takes 0.48 s.
At today's capacity a full epoch takes about 565 h on one 32-vCPU box, so about 24 boxes are
needed per 24 h epoch.
Constants derived from these numbers (D363): `MAX_EPOCH_PROOF_BYTES` = 6 618 727 and
`EPOCH_PROOF_WEIGHT` = 1 800 000 (epoch-proof bytes are weighed like witness bytes).

## 5. Open points

- Chain-start rate lanes: on a compact D=1 chain-start row the Poseidon1 AIR pins only lanes
  12..24. Lanes 0..12 are bound only because the builder feeds them, through
  `zero_fed_start_lanes` and the explicit feeds of patches 0014/0015. Every new gadget must
  feed explicit zeros on chain starts. An upstream table built without this helper would be
  unsound.
- `RateSqueezeSponge` (rate 11, 13-element digests) is still [RISK]: it needs external review
  (docs/design/pq128.md), and the node proofs now rest on it as well.
- Proving cost: about 24 boxes per epoch (§4). Size knobs are not pursued because the
  owner decided proof size does not matter (one claim per epoch).
- Unbounded recursion stays a heuristic (Q17).
