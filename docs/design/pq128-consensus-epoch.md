# PQ128: what the epoch proofs take from the consensus branch

> Record: its transaction-proof numbers were superseded by D384/D385 and D390–D392, the node parameters by D386–D389, the leaf profile, keys and costs by D393–D396; current values: `spec/README.md` (D337–D396), `docs/benchmarks/q128.md` §9, `docs/benchmarks/epoch-q128.md` §7.

Status: what the epoch relations need from the consensus step (D350–D352),
2026-12-04. The numbers are those of the transaction AIR of D337–D349 (trace heights 4 096 /
8 192, 88 + 16 committed columns), on which the D48 sample was re-run; they are final for that AIR.

## 1. Transaction proofs the leaves verify (D350)

`system_id = 1` now means Q128 (`crates/kd-circuit/src/q128.rs`, spec 04 §4.1):

| item | V1 (what the leaves verify today) | Q128 (consensus since D350) |
|---|---|---|
| challenge field | quintic `X^5 + X^2 − 1` | `X^16 − 3` (`BinomialExtensionField<F, 16>`, vendored patch 0010) |
| Merkle leaf / node | `PaddingFreeSponge<π,24,12,12>` / `TruncatedPermutation<π,2,12,24>` | `RateSqueezeSponge<π,24,11,13>` / `CompressionFunctionFromHasher<leaf, 2, 13>` (4 π per node) |
| digest, salt, random codewords | 12, 5, 5 | 13, 9, 16 |
| challenger | `DuplexChallenger<π,24,12>` | `DuplexChallenger<π,24,11>` |
| FRI | rate 1/8, 132 queries, 20-bit query grinding, arity 8, final poly 2^9 / 2^10 | same, **285 queries**; final poly 2^10 / 2^11 |
| trace height / `degree_bits` | 2 048 / 4 096; 12 / 13 | 4 096 / 8 192; 13 / 14 |
| batched polynomials, quotient chunks | 262, 8 | 496, 8 (columns 88 + 16; constraints 1 100 / 1 154) |
| proof bytes (1 000 proofs, max) | 281 111 / 310 071 | 1 065 698 / 1 177 462 |

Rust names (kd-circuit): the consensus types are `kd_circuit::q128::{Config, Challenge, Perm,
MerkleHash, MerkleCompress, ValMmcs, ChallengeMmcs, Pcs, Challenger, RATE, DIGEST, SALT_ELEMS,
RANDOM_CODEWORDS, EXT_DEGREE, PARAMS, GEOMETRY, config, Q128Proof}`; decode a witness proof with
`kd_circuit::codec::decode_as::<q128::Q128Proof>`. `kd_circuit::config::*` and
`codec::{TxProof, encode, decode}` keep the **V1** meaning only so that kd-epoch compiles
unchanged until its leaves move; `ProofParams::fri_for` / `trace_height_for` take the Q128 FRI
layer type and extension degree. `StarkProver` (any test that builds a transaction proof for a
leaf) now writes Q128 proofs; `kd_circuit::v1::V1Prover` still writes V1 proofs.

## 2. Consensus constants the leaf relations bake in

| constant | source | V1 | now |
|---|---|---|---|
| `WITNESS_MAX(shape)` | `kd_consensus::params::WITNESS_MAX`, `Params::witness_max` (D351) | 315 392 / 342 426 | 1 175 962 / 1 297 613 |
| `nominal_base` (plain 2→2 195 B / plain 8→2 411 B since D337) | `gadgets/items.rs` `Consts::of` → `weight::nominal_weight` | 81 712 / 91 543 (179 B / 371 B) | 297 111 / 330 980 |
| `kem_weight` (per first-contact output) | `PERM_MULT · KEM_CT_BYTES` | 17 920 | 17 920 (unchanged) |
| `nominal_max(shape)` | `nominal_base + 2 · kem_weight` | 117 552 / 127 383 | 332 951 / 366 820 |
| `PERM_MULT`, `FEE_TIERS`, `Z`, `WITNESS_DISCOUNT`, `F_min` formula | `Params` (D352: unchanged) | 16; 1, 5, 25, 1000; 4 000 000; 4 | unchanged |
| `MAX_PROOF_BYTES` | `kd_core::types` | 4 MiB | 4 MiB (Q128 proofs ≤ 1.18 MB) |
| `MAX_EPOCH_LEAVES` | `Params::max_epoch_leaves` | 12 000 000 | unchanged |

`Consts::v1()` reads `Params::mainnet()`, so the leaf circuits already compute the new nominal
weights: the leaf relation descriptors, their keys (`keys_v1.rs`, `keys/v1/*.key`) and `VK_C`
(`kd_consensus::params::VK_C`) no longer match the circuits and must be regenerated
(`epoch-tool keygen --set v1`). Each later change of `LARGEST_SAMPLED_PROOF`
(`crates/kd-consensus/src/params.rs`) does this again; regenerate keys once, after the final
D48 sample.

## 3. Limits that constrain the epoch proofs

- `EPOCH_PROOF_WEIGHT` (2 100 000) counts the proof at 1 unit per byte plus a maximum payee
  section (86 096 units). During slow start a block weighs at most `Z` = 4 000 000, so a claim
  fits only while `EPOCH_PROOF_WEIGHT ≤ Z − header − coinbase`, i.e. `MAX_EPOCH_PROOF_BYTES`
  ≲ 3.9 MB; Q128 node proofs estimated at 3.5–5 MB (`docs/design/pq128.md` §2.3) would need
  either a smaller proof or a spec change of the slow-start rule (05 §5.8). After slow start a
  block of weight `2·Z` holds one claim of ≤ 5 MB.
- Frames: epoch proofs travel in the block (1 unit per byte), so they never break the
  one-frame bound of D352 (≤ 4 bytes per unit).
- The consensus weight of a claim does not depend on transaction proofs; only the leaf fee and
  weight arithmetic does (§2).
