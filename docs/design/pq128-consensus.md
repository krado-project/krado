# PQ128, consensus part: Q128 transaction proofs, `WITNESS_MAX`, weights and limits

> Record: the 285-query numbers of D350–D352 were superseded by D384/D385 (rate 1/16, 133 queries, `WITNESS_MAX` 657 818 / 720 896); D390–D392 removed the signature slot (`WITNESS_MAX` 540 672 / 653 312), D393–D396 re-pinned the epoch side; current values: `spec/README.md` (D337–D396), `docs/benchmarks/q128.md` §9, `docs/benchmarks/epoch-q128.md` §7.

Status: consensus step, 2026-12-04. Decisions D350–D352
(`spec/README.md`). Plan and inventory: `docs/design/pq128.md`; measurements:
`docs/benchmarks/q128.md`. Sizes, weights and times are those of the transaction AIR of
D337–D349 (trace heights 4 096 / 8 192, 88 + 16 committed columns); §5 records what was redone
when that AIR landed.

## 1. What changed

- **D350.** `system_id = 1` means the Q128 geometry (spec 04 §4.1): `kd_circuit::StarkProver`
  / `StarkVerifier` (`TxProver`, `ProofVerifier`) prove and verify only Q128. V1 remains as
  `kd_circuit::v1::{V1Prover, V1Verifier}` (no `system_id`, not `TxProver` / `ProofVerifier`):
  the benchmark baseline (`examples/circuit.rs --profile v1`, `scripts/soundness.sh v1`).
  `kd_circuit::config` and `codec::{TxProof, encode, decode}` keep their V1 meaning only so that
  kd-epoch compiles until its leaves verify Q128 (`docs/design/pq128-consensus-epoch.md`).
- **D351.** `WITNESS_MAX` = 1 175 962 / 1 297 613 bytes by the D48 procedure (§2).
- **D352.** `Z`, `WITNESS_DISCOUNT`, `PERM_MULT` and the fee factors stay; a block holds
  ≈ 3.6× fewer transactions, every limit stays within one frame (§3); paging is an open owner
  decision (§4).

## 2. `WITNESS_MAX` by the D48 procedure (D351)

Procedure (spec 05 §5.1, D48, D154): 1 000 proofs per shape, release build of
`examples/circuit.rs` with the default target (no `-C target-cpu=native`), the largest witness
(one proof plus 5 bytes of framing: count, `system_id`, 3-byte varint length, 03 §3.5),
rounded up to 4 KiB, plus 10 %, rounded up to a byte. Script:
`crates/kd-circuit/scripts/witness_max.sh` (prints `LARGEST_SAMPLED_PROOF` for
`crates/kd-consensus/src/params.rs`, where `WITNESS_MAX` is computed by `witness_max_d48`;
the unit test reproduces D48's and D154's values from their samples).

Sample: build box (32 vCPU, rustc 1.94), 12 rayon threads, `testkit::honest(n_in, 1)`, OS
randomness, 2026-12-04, transaction AIR of D337–D349:

| | 2→2 | 8→2 |
|---|---|---|
| proof bytes, min / mean / max | 1 047 966 / 1 058 373 / **1 065 698** | 1 155 934 / 1 167 849 / **1 177 462** |
| largest witness | 1 065 703 | 1 177 467 |
| rounded up to 4 KiB | 1 069 056 (261 · 4 096) | 1 179 648 (288 · 4 096) |
| **`WITNESS_MAX`** (+10 %) | **1 175 962** | **1 297 613** |
| V1 (D154, AIR before D337) | 315 392 | 342 426 |
| first sample (AIR before D337) | 1 081 344 | 1 166 951 |
| prove, 12 threads, median of 1 000 | 1 233 ms | 2 264 ms |
| prove, 1 thread, median of 3 | 10.9 s | 18.2 s |
| verify, median of 5 | 109 ms | 126 ms |
| peak RSS | 188 MB | 377 MB |

Where the bytes go (2→2 / 8→2): query rows 450 306, query Merkle paths and salts 311 328 /
340 864, FRI values 127 968, FRI Merkle 69 544 / 84 260, final polynomial 65 539 / 131 075,
out-of-domain values 20 496, randomizer openings 11 288, commitments 107. The spread over 1 000
proofs is under 2 % (V1: 5 %), so the 10 % margin is ample.

`MAX_PROOF_BYTES` (4 MiB, decoder ceiling) holds a Q128 proof with 3.5× headroom; it stays.


## 3. Weights, capacity and limits (D352)

`nominal_weight = PERM_MULT · |Tx| + ⌈WITNESS_MAX / WITNESS_DISCOUNT⌉` (spec 05 §5.8), fees
`FEE_TIERS[tier] · F_min · nominal_weight`:

| transaction | bytes | nominal weight Q128 (V1) | per block at `Z` (V1) | at `2·Z` | fee factor vs V1 |
|---|---|---|---|---|---|
| 2→2, plain | 195 | 297 111 (81 968) | 13 (48) | 26 | ×3.62 |
| 2→2, one first contact | 1 315 | 315 031 (99 888) | 12 (40) | 25 | ×3.15 |
| 8→2, plain | 411 | 330 980 (92 183) | 12 (43) | 24 | ×3.59 |

(V1 columns: the same transactions with V1 proofs and D154's `WITNESS_MAX`.) At `Z` that is
≈ 9 400 plain 2→2 transactions a day (≈ 0.11 tx/s; V1 ≈ 34 600). A plain 2→2
at tier 1 and `M_L = Z` pays ≈ 0.026 coin at genesis (`G = 0`, `F_min` = 87 961) and
≈ 0.00045 coin at the tail reward (`F_min` = 1 500); V1: ≈ 0.0072 / 0.00012. A full block of
weight `Z` at tier 1 still pays `10/1000 · base_full` (D148): the fee per weight unit does not
change, only the units per transaction.

**Why the frame still holds.** A transaction carries at most `WITNESS_DISCOUNT` = 4 bytes per
nominal weight unit (`|Tx| + WITNESS_MAX ≤ 4 · nominal`), header, coinbase and epoch proofs at
most one byte per unit. The largest block at the minimum median (`2·Z` = 8 000 000 units)
therefore encodes to at most 32 000 000 bytes plus length prefixes, below `MAX_FRAME_LEN` =
33 554 432 (pinned by `weight::tests::a_block_at_twice_z_fits_one_frame`). This bound does not
depend on `WITNESS_MAX`, so every limit derived from the frame is unchanged:

| limit | where | value | with Q128 |
|---|---|---|---|
| relayed block, partial-block budgets | `kd-node/src/net/relay.rs:26-30` | 1 / 2 / 8 frames | unchanged |
| reply budget of a page of witnesses | `kd-node/src/net/peer.rs:107` | 32 MiB − 1 KiB | ≈ 25–28 Q128 witnesses per page instead of ≈ 100 |
| largest `Tx` frame, sync witness reservation, RPC transaction body | `peer.rs`, `net/sync.rs`, `rpc/guard.rs` | from `WITNESS_MAX` | follow automatically (≈ 1.2–1.3 MB) |
| decoder ceiling `MAX_PROOF_BYTES` | `kd-core/src/types.rs:22` | 4 MiB | holds |
| mempool / stem pool budgets | `kd-node/src/node.rs` | weight units | ≈ 3.6× fewer transactions, same bytes |

Node and wallet changes that follow from the slower verification and the larger proofs (verify
time estimate, submission batches, RPC bodies) are listed in the branch commit of kd-node /
kd-wallet; none changes consensus.


## 4. Open owner decision: restore the V1 transaction count with paged block frames

Not built (decision 2026-12-04, D352). To carry ≈ 48 plain 2→2 transactions per block of weight
`Z` again, the witness bytes per block must grow ≈ 3.6×:

| option | per block at `Z` (plain 2→2) | largest block at `2·Z` | consequence |
|---|---|---|---|
| D352 (shipped): `Z` 4 000 000, `WITNESS_DISCOUNT` 4 | 13 | 32.0 MB | one frame, no change to the peer protocol |
| `WITNESS_DISCOUNT` 14 | 45 | 112 MB | 3.5 frames; the fee per transaction stays ≈ V1's |
| `WITNESS_DISCOUNT` 15 | 49 | 120 MB | 3.75 frames |
| `Z` 14 500 000 | 48 | 116 MB | 3.6 frames; `F_min` falls with `Z / M_L²`, so fees per unit drop |

What paging needs (estimates, not derived in code):
- `BlockData` and the compact-block fallback split into pages under `MAX_FRAME_LEN` (06 §6.2);
  `relay.rs` partial-block budgets (2 / 8 frames today) grow ≈ 3.5×, i.e. ≈ 230 / 900 MB of
  memory per peer / in total at today's multiples.
- Sync and relay memory: `MAX_BUFFERED_BYTES` (512 MiB) holds ≈ 4–5 such blocks instead of 16.
- Bandwidth at the V1 count: ≈ 1.06 MB of proof per transaction, ≈ 34 600 transactions a day at
  `Z` → ≈ 37 GB/day of witnesses per full node (V1 ≈ 9.5 GB/day).
- Verification: ≈ 48 proofs × 110–130 ms ≈ 6 s of one core per block at `Z`, ≈ 12 s at
  `2·Z` (parallel across cores; V1 ≈ 1 s / 2 s).

The dynamic weight already lets capacity grow with demand (`M_S` up to `10 · M_L`), so D352
loses launch capacity, not ceiling. A frame-size change is a wire break in its own right and
can follow at the relaunch if the owner wants the V1 count.


## 5. Redone when the PQ128 transaction AIR landed (D337–D349)

Done on 2026-12-04. The steps, for the next change of the AIR:

1. Combine the AIR change with the consensus code; the transaction-proof vectors
   (`crates/kd-circuit/tests/vectors/tx_proof_{2,8}to2.bin`) change on both sides and are
   rewritten on the combined tree (`KD_WRITE_PROOF_VECTORS=1 … --test proof_vectors -- --ignored`).
2. Calculator on the new shapes (`circuit info` prints the inputs; `scripts/soundness.sh`):
   with the real inputs (committed trace-log 13 / 14, 104 columns, 1 100 / 1 154 constraints,
   496 batched polynomials, final polynomial 2^10 / 2^11) 285 queries give 128.28 bits and 284
   give 127.87, so 285 stays the minimum; the masking budget `2·(285 + 16·2) = 634` stays far below the used
   rows. `log_final_poly_len` [9, 10] was size-optimal for heights 2 048 / 4 096 (D153); for
   4 096 / 8 192 it is [10, 11] (one folding round of arity 8, as before), pinned in
   `q128::PARAMS` and `parameters_are_the_documented_set`.
3. `crates/kd-circuit/scripts/witness_max.sh` with 1 000 proofs per shape → new
   `LARGEST_SAMPLED_PROOF`; then the pins that follow: `params.rs` test, `weight.rs`
   `nominal_weights_of_the_spec`, `refimpl/kd_ref/chain.py`, `refimpl/independent/d65_ref.py`,
   `refimpl/tests/test_m9.py`, the `m9` and `d65` vectors (generators of `docs/testing.md`),
   spec 03 §3.5, 04 §4.1, 05 §5.1 / §5.8, 06 §6.1, README D351 / D352 and this note.
4. kd-node's verification-time default and the wallet notes follow the measured times.
5. Epoch relations: new leaf relations, keys and `VK_C` once, after step 3
   (`docs/design/pq128-consensus-epoch.md`).

