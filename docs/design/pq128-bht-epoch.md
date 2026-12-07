# PQ128 BHT — epoch relations on the new protocol hashes

> Record: the keys and benchmarks it lists as open were done under D377–D389 (node proofs rate 1/8, 162 queries) and re-pinned by D393–D396 after D390; current values: `spec/README.md` (D337–D396), `docs/benchmarks/q128.md` §9, `docs/benchmarks/epoch-q128.md` §7.

Status: step 1 (hashes, widths) done; transaction-AIR merge, keys and
benchmarks pending. Decision-log ids D376–D379 (D376 here; D377–D379 reserved, see §6).
Base: the BHT hashes and widths of D368–D372 (spec 01 §1.2), `docs/design/pq128-bht.md` §4.

## 1. What changes for the epoch circuit

| Object | Before (Q128, D360) | Now (BHT) | Source |
|---|---|---|---|
| protocol sponge `H` in-circuit | rate 12, plain `Sponge12` | rate 11 / capacity 13, prefix `[ds, len]`, 9 or 13 outputs (2nd squeeze block for 13) | D368 |
| tree node | `H2` = `first10(π(a‖b‖0^4) + ·)`, 1 row | MD2 `node(a,b)` = 2 `f` rows | D371 |
| nullifier leaf | `H2(v‖[DS,0], u‖0^2)` | one `f(v‖[DS_NFLEAF]‖u‖0^5)` row | D371 |
| proof digest / `vk` / `VK_C` | 12 elements / 48 B | 13 elements / 52 B | D370, D377 |
| node / chain statement | 56 = 4·12 + 4 + 2 + `0^2` | 58 = 4·13 + 4 + 2, no tail | D376 |
| `σ` / `acc` / header record | 42 / 53 / 77 | 47 / 55 / 78 | D369, D370 |

Statement length 58 vs a padded 60 (decided: 58, D376). The `0^2` tail of the 12-element layout
was a remainder of earlier zero elements (two of which became `[c] ‖ [d]`, D83); nothing needs
an even or padded count: the recursion exports any number of public values and kd-core's
`CHAIN_STATEMENT_LEN` is already 58 with D368–D372. Padding would add two always-zero public
values that every verifier must check. Offsets are now derived from `DIGEST = 13`
(`crates/kd-epoch/src/statement.rs`, modules `node`, `chain`, with `const` asserts).


## 2. Table layout and what pins what (vendor patches 0019, 0020)

One Poseidon1 width-24 table (D=1, compact rows) serves every hash of the epoch circuit: the
rate-11 challenger and rate-squeeze Merkle hash (patches 0014/0015/0017, unchanged), `H`, and `f`.
No second table, no gating for old keys (by decision: no compatibility with the earlier width-24 keys).

- **0019** (table/AIR/executor): a capacity-fed sponge chain start takes **all 12** capacity
  lanes 12..24 from the witness bus (0007/0018 took 8 / 10 and zero-pinned the rest) and exposes
  **13** output lanes (lane 12 is a capacity lane). The `capacity_fed_sponge` flag has its own
  preprocessed column (row 90 → 93 preprocessed columns, 35 → 38 lookup tuples; measured by
  `tests/patches.rs::p0001_w24_table_shape`). The padding row's chain-boundary flag is tail
  column 2 (fixed with a regression test after a first version read `width − 2`).
- **0020** (recursion gadgets, `rate_squeeze.rs`): `add_rate_squeeze_hash_out` (rate 11 /
  capacity 13, 1..22 outputs; with the caller's `[ds, len]` prefix it is `H`, 9 outputs: no
  squeeze row, 13 outputs: one squeeze row) and `add_truncated_ff_compress` (`f`, one row).

What pins what:
- `f` row: every one of the 24 input lanes is a bus read — unset lanes are fed the constant zero
  by the builder (explicit zero feeding of chain-start lanes, as in 0007) — so the permutation
  input is exactly `x`; outputs 0..13 are bus-checked post-state lanes; the feed-forward is 13 ALU
  additions on the same targets. Row kind (chain start, capacity-fed) is preprocessed, so a prover
  cannot turn it into a continuation (tests `p0007_tampered_*`, re-laid for 0019).
- `H` rows: ordinary rate-only chain start (AIR zero-pins capacity lanes 12..24) followed by
  continuations; the length/domain prefix `[ds, len(x)]` are circuit constants, so input length
  and domain are fixed by the key. The squeeze row is a continuation with no absorbed input.
- `node(a, b)` = two `f` rows: `f(a ‖ b[0..11])`, then `f(t ‖ b[11..13] ‖ [DS_NODE] ‖ 0^8)`;
  the domain constant and zero lanes are explicit bus-fed constants.


## 3. kd-epoch on the new widths

- Native: `statement::{s12, h, h2, nf_leaf}` delegate to kd-crypto (`sponge_proof`, `sponge`,
  `node`, `nf_leaf`) — one source of truth; `S12` of 04/05 now names `H` with 13 outputs.
- In-circuit: `gadgets::basic::{s12_circuit, h_circuit, h2_circuit}` and `trees::nf_leaf`
  delegate to `gadgets::hash` (0020); call sites unchanged.
- `DIGEST = PROOF_DIGEST_LEN = 13`; `σ` 47 = 3·13 + 8 (`SIGMA_LEN`), `acc` 55, header record 78
  (`rl` offsets derived, `R_h` 13 elements), queue / record / payee digests 13 elements.
- `vk = H(DS_VK, K)` and `VK_C` are 13 elements / 52 bytes (`PROOF_DIGEST_BYTES`): D360's
  12-element `vk`/`VK_C` is **superseded** (D377). `keys_v1.rs` carries a zero `VK_C`
  placeholder until the one keygen of step 3.
- Byte widths come from kd-core constants (`WIDE_BYTES`, `PROOF_DIGEST_BYTES`, `KEM_CT_BYTES`);
  the native `tx_len` no longer hard-codes 120 output bytes (it had silently kept the 44-byte
  `cm`: implied fee 130 666 446 690 vs consensus 130 779 032 930 in `native_chain`, now equal).


## 4. Verification (build box, release, kd-circuit with a local uncommitted compile stopgap)

- `tests/hash_gadgets.rs`: `H` (9/13 outputs, lengths 1..58), `f`, `node`, `nf_leaf` proved and
  verified against kd-crypto on the D=1 W24 table; a tampered input is rejected. Pass.
- Vendor tests (cols 17, AIR 22, p3-circuit 443, prover lib 163) pass; `vendor/verify.sh` identical.
- kd-epoch non-ignored suite: lib 7, chain 5, cycle 1 (399 s), inner 1, decode 1, merkle_cap 2,
  native_chain 2, node_pow 1, patches 0001/0007 tests, q128_artifact, leaf_gadgets 9 pass.
  Fail as expected until step 2: every test that makes a transaction proof (kd-circuit was
  mid tx-AIR migration (D373): "non-canonical field element in Merkle sibling") and
  `keys.rs` pins (keys not yet regenerated).


## 5. Left

1. Step 2: take the BHT transaction AIR (D373) once it lands (statement 78 / 132, new shapes,
   new `WITNESS_MAX`); move the leaf's in-circuit tx verification to the new shapes.
2. Step 3: one keygen on the build box, pins + kd-consensus `VK_C`, heavy `--ignored` suites, leaf /
   node proof time, RSS, bytes into `docs/benchmarks/epoch-q128.md` (D363 rule for
   `MAX_EPOCH_PROOF_BYTES`).
3. Spec 04 §4.5, 05/08 rows, decision log.


## 6. Decision ids

- D376: epoch relations on `H`/`f`/MD2 (patches 0019/0020), statements 58 elements (no tail).
- D377: `vk`, `VK_C` 13 elements / 52 bytes (supersedes the 12-element part of D360).
- D378, D379: reserved for step 2/3 (leaf tx-verification shapes; new keys, `VK_C`, measured
  proof sizes and `MAX_EPOCH_PROOF_BYTES`).

