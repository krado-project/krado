# Ambiguities found by `d65_ref.py` (D65 state, header records, economics, payees)

Written from spec 01 §1.1–1.3, 03 §3.1/§3.6, 04 §4.5, 05 §5.1–5.11, 06 §6.7 and D64–D82 only
(no Rust source, no other agent's code). Primitives (`H`, `H2`, `E_k`, coinbase `cm`) match the
Rust m1b vectors. Since D82 the reference follows the revised spec text, and it agrees with every
entry of the native `crates/kd-consensus/tests/vectors/d65.json` (branch `d65-native`, checked
with `check_d65_vectors.py --vectors PATH`).

## Resolved by D82

B1–B15 were reported here and are resolved in the spec by D82. The reference implements the
resolution of each one, and a self-test in section `d82` (or `economics` for B1) checks it.

| # | Spec location | Was | Resolution (D82), as implemented |
|---|---|---|---|
| B1 | 05 §5.4 rule 4, §5.7 | Header rules did not bound `fees_h`, so `AGG[E]` and `claimed(h)` of a header-valid chain could exceed `2^128`. | New header rule `fees_h ≤ G(h)`, the first check of rule 4. The old overflow chain (fees `2^128 − 1` per block) is now rejected at block 1. A maximum-fee chain (`fees_h = G(h)`) is valid, and the bounds of 05 §5.4 hold on it (`G(h+1) ≤ G(h) + base'(h)`, `0 ≤ cb_total < 2^128`, `AGG < 2^119`). Rules 2–5 are evaluated in order and the first failure is reported. Python integers are unbounded, so there is no overflow. |
| B2 | 05 §5.3, 04 §4.5.2–4.5.3 | The literal 60 stood for `COINBASE_MATURITY`. | `COINBASE_MATURITY` and `CBQ_SLOTS` everywhere (`maturing_height`, `cbq_slot_of`, `cbq_stale_and_pending`). Tested with v1 values and with maturity 7 / 16 slots. |
| B3 | 05 §5.4, §5.7, 04 §4.5.1 | `k_0` was undefined. | `epochs_proven_{−1} = 0`, `k_0 = 0`, no claims, `cb_total(0) = 0`; the genesis header is exempt from the header rules. |
| B4 | 01 §1.2 | The table lacked the D65 rows and carried a stale "not yet assigned" note. | Table followed. A self-test logs every `H` call of the D65 code and checks `(ds, len(x), width)` against the table. |
| B5 | 04 §4.5.3 | `D(ρ)` reused `DS_STATE`. | `DS_RUNSTATE = 29`. |
| B6 | 05 §5.3 | Digest order versus byte order. | Element order: element 7 most significant, each element an integer `< p`. Byte-sorted payee lists are rejected. See B16 for the remaining wording problem. |
| B7 | 05 §5.10, 03 §3.6 | Varint widths of `n_payees`, `n_i`, `units` were not stated. | u64 varints, then bounded. |
| B8 | 05 §5.10, 03 §3.6 | Decoding failure or validity failure? | All of these are decoding failures: a non-canonical payee list, a malformed claims section, `n_claims > MAX_EPOCH_PROOFS_PER_BLOCK`. They raise `DecodeError`. The checker requires `DecodeError` for every `*_invalid` vector. |
| B9 | 04 §4.5.7, 05 §5.10 | Native `Σ < 2^30` versus in-circuit `u < 2^27`. | Clarified. `UNITS_SUM_BOUND` and `UNITS_CIRCUIT_BOUND`; a list with `units = 2^27` is well-formed natively. |
| B10 | 05 §5.10 | `leaves(E)` counts slots. | Clarified: counted in slots, and `CL` leaves never span a block boundary. |
| B11 | 05 §5.3, 04 §4.5.1 | Empty slots. | Clarified: zero only at the leaf level; nodes above empty slots are hashed normally. |
| B12 | 05 §5.2 | `version ≠ 1`. | Rejected by the decoders. The `require_version` option is removed. |
| B13 | 05 §5.8 | The `n_claims` byte with `k_h = 0`. | Clarified: the byte is part of the payee section. |
| B14 | 05 §5.3 | Nullifier bytes. | The 8 canonical elements (`nullifier_from_bytes`). |
| B15 | 04 §4.5.4 | `VK_C`. | Placeholder `0^12` until the chain relation exists after P0 (`VK_C_PLACEHOLDER`). |

## Open

| # | Spec location | Question | Resolution in `d65_ref.py` |
|---|---|---|---|
| B16 | 05 §5.3 "This is neither the byte order of the encoding nor its reverse (D82)" | The second half is false under the natural reading. Element 7 is bytes 28–31, little-endian, so its most significant byte is byte 31. Comparing the **reversed** 32-byte string lexicographically is therefore exactly the element order. Equivalently, the element order is the order of the encodings read as 256-bit little-endian integers. The self-test checks this on 2 000 random pairs. Only the forward byte order differs. The old B6 note in this file made the same mistake, and the D82 sentence probably came from it. | Element order as specified. **Suggest:** "equivalently, the 32-byte encodings compared as little-endian 256-bit integers; this is not their lexicographic byte order". |
| B17 | 06 §6.7 size limits, `CompactBlock` 31 721 962 B | The other examples include the type byte (`Ping` 9 = 1 + 8, `EpochProof` 1 604 753 = 1 + 1 604 752). On that basis the payload is `1 + 263 + 45 655 + 1 + 16 · 1 604 752 + 8 + varint_len(10^6) = 3 + 10^6 · 6 = 31 721 963` B, one more than the spec value. Either the type byte was left out here, or `n` was counted as a 2-byte varint. Harmless: both values are below `MAX_FRAME_LEN`. | Reported as a `NOTE` by the self-tests, not as a failure (`compact_block_bound`). |
| B18 | 05 §5.4 "The checks of rules 2–5 are evaluated in the order listed" | The order of the sub-checks inside one rule is not stated. Rule 3 has three sub-checks, and rule 4 has `fees ≤ G`, `payout < 2^64` and the `cb_total` interval. It is also not stated whether evaluation stops at the first failure. Validity is the same either way. Only the reported reason, and whether `base'` (undefined above `2·M_S`) is ever evaluated, depend on it. | First failure wins. Sub-checks are evaluated in the order written. |

## Vector coverage gaps (native `d65.json`, branch `d65-native`)

The D82 items are covered by native vectors:

- header rule 4: `economics` cases `fees = G(h) (valid)` and `fees = G(h) + 1` (invalid);
- `D(ρ)` with `DS_RUNSTATE`: section `running_state` (one closed state, `D = R_h`, and three open ones).

The native vectors already cover `k_0 = 0` (genesis row) and the `n_claims` byte with `k_h = 0` (`payee_section_size = 1` for the chain blocks 0 and 1).

## Genesis constants (confirmed by the native `d65.json` `genesis` section)

`python3 -I refimpl/independent/d65_ref.py --constants`:

- `note_root_0 = E_32` = `dd365673…ca327434` (equal to the m9 genesis `note_root`)
- `nf_root_0` = `a352fa6d7dcee21645ae710d40c69954d4cb9a25b36de1680ff627531f579b63eee43a5dbb284c30`
- `q_0 = S12(DS_CBQ, 0^4 ‖ [0])` = `42489801d73fcc1d9f059016efc5e8153844655aefdaf6762272be5e61a68f01e059fd5926977f13b5f73a5b36bcb112`
- `cbq_root_0` = `8888ee2cfd694276a5552412f94b0a643b7404631480d27b5553e86751b8d301a88efb22b2fafa1124c64d2a02297254`
- `R_0` = `9a8e526070b0303092bc766bad5e516d4d94732bf63c0770d8311c0f90a4e20780715a52ca80c82bdb7f1e55dfefb335`

## Positional payees (D76 amended, D81, D83, D84)

Added when the payee mechanism of `d65_ref.py` was replaced by the positional one (04 §4.5.3
"Canonical packing (packing v1) and tree shape", §4.5.4, §4.5.7; 05 §5.1, §5.4 rule 5, §5.7,
§5.8, §5.10; 03 §3.6; 01 §1.2; D76 amended, D81, D83, D84). The statement above that the
reference agrees with every entry of the native `d65.json` refers to the D82 vectors. The
sections changed by D83 (`coinbase`, `epoch_proof`, `chain_statement`, `split`, and the new
`payee_positions`, `payee_digest`, `packing`) still have to be checked against regenerated vectors.

Obsolete since D83: B6 (its payee-list part; positional lists are not sorted), B9 (no units on
chain), B17 (06 §6.7 no longer gives a `CompactBlock` figure). B7 now applies to the leaf counts:
`n_leaves` is read as a u64 varint, then bounded.

| # | Spec location | Question | Resolution in `d65_ref.py` |
|---|---|---|---|
| B19 | 03 §3.6 "every `n` a u64 varint with `1 ≤ n < 2^23`" vs. the `Coinbase` box in the same section, 05 §5.10 (`1 ≤ n_leaves ≤ 2^23`) and 06 | The prose in 03 excludes `n = 2^23`, which every other place allows. `I_24` covers `2^23` leaves and `d(2^23) = 24`, so `2^23` is provable. | `1 ≤ n ≤ 2^23` everywhere, for the coinbase claims and for `EpochProof.n_leaves` (resolution given by the caller). A count outside this range is a decoding failure. **Suggest:** change 03 §3.6 to `≤ 2^23`. |
| B20 | 04 §4.5.3 "Position `(k, i)` exists iff `i · 2^(k−1) < n`" | The condition has no level bound. Read literally, `(d(n) + 1, 0)` would exist too. | A position exists iff `1 ≤ k ≤ d(n)` and `i · 2^(k−1) < n` (`position_exists`). A brute-force tree built with the `I_k` shape rule (unpadded iff `c > 2^(k−2)`) has exactly these positions and padding flags for every `n < 300` and for chosen larger `n`. **Suggest:** add "`1 ≤ k ≤ d(n)`". |
| B21 | 05 §5.8 payee section and `W'_h` ("miner outputs") when `n_out < Σ P(n_i)` | Body rule 5 makes such a coinbase invalid. The size of its payee section, and which of its outputs are miner outputs, are still undefined. | Only the outputs present count towards the payee section, and the miner outputs are `outputs[Σ P(n_i):]` (an empty list here). This matters only for diagnostics of an invalid block. |
| B22 | 04 §4.5.7 "the chain statement's `Y` is a function of `n` and the positional list only" | `Y` depends on `n` only through the positions above the task level. Two leaf counts with the same positions and padding give the same `Y` for the same list: `n = 65` and `n = 66` (the task node ignores `c`). This is not a hole, because the statement carries `[n]` and the root's `c` is pinned. It is worth saying so, though, since the units (and the split) do differ between such `n`. | A self-test checks that `Y(65, L) = Y(66, L)` and that the two chain statements differ in `[n]`. |
| B23 | 01 §1.2 usage table, rows `DS_PAYEE` and `DS_PAYEE_CH` | These rows are stale. The `DS_PAYEE` row still gives the D77 list digest (`12·n` inputs), and the `DS_PAYEE_CH` row is still there (45 inputs), although the constants table retires that constant. | Followed the constants table and 04 §4.5.7: `DS_PAYEE` takes 8, 20 or 32 elements (1, 2 or 3 permutations), and `DS_PAYEE_CH` is never used. The `H`-use self-test (B4) checks these lengths. **Suggest:** change the `DS_PAYEE` row to "positional payee digest, 8 / 20 / 32 inputs, 1 / 2 / 3 permutations" and drop the `DS_PAYEE_CH` row. |
| B24 | 04 §4.1, "Fiat–Shamir" row | The row is stale. It gives the statements as `limbs16_u64(E) ‖ R ‖ A ‖ vk ‖ Y ‖ 0^4` and `D_in ‖ D_out ‖ P ‖ limbs16_u64(E) ‖ Y ‖ 0^4`, and calls `Y` "the payee-list digest". Since D83 they end in `‖ Y ‖ [n] ‖ [d] ‖ 0^2` and `‖ Y ‖ [c] ‖ [d] ‖ 0^2` (§4.5.3, §4.5.4). | Followed §4.5.3 and §4.5.4 (`chain_statement(E, R, A, vk, Y, n)`, `node_statement(…, Y, c, d)`). **Suggest:** update the row. |
| B25 | 04 §4.5.2 item 3 vs. 05 §5.4 rule 5 and §5.7 | The same symbol means two things. In 04 §4.5.2, `n_i` is the size of payee group `i` (`1 ≤ n_i ≤ MAX_EPOCH_PAYEES`, which the circuit leaves free). In 05 it is the claim's leaf count, and the group size there is `P_i = P(n_i)`. | Natively the group size is `P(n_i)` with `n_i` the leaf count. The circuit's free group sizes are not modelled. **Suggest:** rename the circuit's group size (e.g. `g_i`) in 04 §4.5.2. |

Notes (consistent with the spec, recorded because they are easy to get wrong):

- For `n ≤ 64` (`K = 1`), a task position (one leaf) has `U_LEAF = 2` units, fewer than an upper
  position or the chain position (5 each). The remainder of the split then goes to the first
  upper position, `(2, 0)` at index `S = n`, and not to a task. Example: `n = 1`, payout 100 →
  `[16, 43, 41]`.
- For `n = 1`, `d = 2`: the leaf is the task position, the root `(2, 0)` is a padded upper
  position, and `P(1) = 3`, `U(1) = 12`.
- The 05 §5.10 bound `n(E) ≤ ⌊2 · leaves(E) / 3⌋ + 34 · EPOCH_LEN + 2` holds on 400 random epochs
  when the epoch's block count replaces `EPOCH_LEN`. Alternating 2→2 and 8→2 transactions reach
  the `2/3` term.

## Registry tree and the 54-element σ (D101–D110)

*Removed by D132 (2026-10-23): σ is the 40-element (160 B) vector again, `R_h` absorbs 44
elements and `D(ρ)` 97; `RegistryTree`, `reg_leaf` and the `registry_tree` / `registry_leaf`
vector sections are gone (`DS_REGLEAF = 30` is retired); `R_0` is the D68 value
`9a8e526070b0303092bc766bad5e516d4d94732bf63c0770d8311c0f90a4e20780715a52ca80c82bdb7f1e55dfefb335`
again. The items below are history.*

Written from 01 §1.1–1.3, 05 §5.3, §5.4 tx rule 4, §5.8–5.9, 04 §4.5.3 (`RegistryTree`,
`reg_leaf`, `reg_root_from_set`, `sigma_vector`, `State.check_block`).

Genesis constants after D105 (`d65_ref.py --constants`; awaiting the regenerated `d65.json`):

- `reg_root_0` = `42dd0c03eaca9c3f33083d2ef271bd09e0d33a5f16b818754f0f2f7d523e34053b2fdf5ef9ad2217`
  (depth-32 root over the single leaf `H(30, 0^22)`)
- `R_0` = `8f7eff1b90da4d364d74541e67c3e0308102354d073684780f2e435101d9ba6c1ddd9a4407cef94d5948826994fabf33`
  (the D68 value `9a8e5260…dfefb335` above is superseded)

| # | Spec location | Question | Resolution in `d65_ref.py` |
|---|---|---|---|
| B19 | 05 §5.3 "comparing the 11 elements with element 10 most significant is exactly the order of κ" | Holds because each 3-byte chunk is read little-endian and the last chunk holds bytes 30–31 (`< 2^16`). Checked on 500 random pairs (with shared high bytes). | As specified. |
| B20 | 05 §5.3 insertion, §5.4 tx rule 4 | A failing registry insertion makes the transaction and the block invalid; whether a node may apply the block's earlier state updates first is not a question for validity. | `State.apply_block` checks every nullifier and registry key of the block (new, not repeated in the block, non-zero, tree not full) before changing anything; a failing block leaves the state unchanged. |
| B21 | 05 §5.3 "`κ = 0` is the sentinel and is never a registry key" | A record whose `reg_key` is `0^32` is a SHA3 preimage, so the rule never fires in practice. | Insertion of `κ = 0` fails (no low leaf), as for `0^8` in the nullifier tree. |
