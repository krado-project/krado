# M9 reference implementation: spec ambiguities and the choices made

Scope: `refimpl/kd_ref/chain.py`, `refimpl/kd_ref/p2p.py`, `refimpl/check_m9_vectors.py`
(spec 03 §3.4–3.6, 05 §5.2–5.11, 06 §6.7). Each item says what is unclear and what the
Python code does.

1. **Which digest checks belong to decoding.** 06 §6.7 says the consensus encodings are
   decoded "including their canonical-digest checks". Chosen: the decoders reject
   non-canonical nullifiers, output `cm`, coinbase `pd`, header `note_root`, epoch proof
   `pd_agg` and the `pd` of records in `RegistryBucket`. The registry record attached to a
   transaction (pd canonical + FIPS 203 check, 05 §5.9) is checked as a *validity* rule, not
   by the Tx decoder (matching the vector schema's layer split).
2. **Witness "total size" (05 §5.4 tx rule 5).** Chosen: the length of the whole serialized
   `Witness` (`n_proofs`, `system_id`, `len` varint and the proof bytes) is compared with
   `WITNESS_MAX(shape)`, not only the proof bytes.
3. **`n_proofs = 0`.** The decoding bound (06 §6.7) is only an upper bound (≤ 4 proofs of
   ≤ 1 MiB since D385), so a witness with 0 proofs decodes; the v1 rule (`n_proofs = 1`, `system_id = 1`)
   rejects it.
4. **Bare suffix as an anonymity host.** 06 §6.7: "`[a-z0-9.-]` host with that suffix". Read
   literally, the host `.onion` consists of allowed characters and ends in `.onion`, so it is
   accepted. **The Rust vectors reject it** (`message_invalid` "Peers: bare suffix",
   `040110062e6f6e696f6e`). The spec should say whether a non-empty label before the suffix is
   required (and, if so, whether labels may be empty, e.g. `a..onion`, or start/end with `-`).
   **Resolved:** 06 §6.7 now says the host must be longer than the suffix (`.onion` alone is
   invalid; labels are otherwise not checked) and the port is `1…65535`; `kd_ref.p2p` follows.
5. **Port range of anonymity address strings.** The spec says "optional decimal port without
   leading zeros" and "port 0 is invalid" but gives no upper bound. Chosen: 1..65535 (a
   `u16`, like the binary port fields).
6. **`RegistryBucket.prefix ≥ 4096`.** The bound `prefix < 4096` is listed only for
   `GetRegistryBucket`. Chosen: rejected in `RegistryBucket` too (a 12-bit prefix cannot be ≥
   4096). The decoder does *not* check that the records hash into the bucket (06 §6.7 calls
   that a receiver check against the *requested* bucket; `p2p.record_in_bucket` provides it)
   and applies only "`pd` canonical" to the records, not the FIPS 203 key check.
7. **`Witness` message bound.** Only `start + n ≤ MAX_TXS` is listed (not `start < MAX_TXS`),
   so `start = 10^6, n = 0` decodes. `GetWitness` requires `start < MAX_TXS`.
8. **Duplicate short ids in `CompactBlock`.** 06 §6.7 calls them "invalid data". Following the
   M9 schema update, the message decoder accepts them and a separate check
   (`p2p.check_short_ids_distinct`) rejects them after decoding.
9. **Hello address.** Either suffix is accepted whatever the service bits or the transport (the
   D42 rule about which connection may carry it is behaviour, not decoding). Unknown service
   bits are accepted. The length must be exactly `53 + address_len`.
10. **Payloads above `MAX_FRAME_LEN`** (32 MiB) are rejected by the message decoder itself;
    the other per-type maxima follow from the count and decoding bounds already enforced.
11. **Median windows and other constants in the `chain` section.** Its `params` do not carry the
    median windows (100 000 / 100), `EPOCH_MIN_DEPTH`, `TAIL_REWARD`, `MONEY_SUPPLY` or
    `EMISSION_SPEED_FACTOR`. Chosen: those come from spec 05 §5.1 and every listed field
    (`z`, `slow_start`, `epoch_len`, `coinbase_maturity`, …) comes from the chain's `params`.
12. **Coinbase commitments at maturity (05 §5.3).** `rho` and `rcm` use the height of the block
    that *contains* the coinbase (`h − COINBASE_MATURITY`) and the output index `k` (counting
    aggregator outputs too), not the height of the block where they enter the tree.
13. **Incl fee of epoch proofs.** `incl_i = F_min(h) · |EpochProof_i|` uses `F_min` of the
    including block and the encoded length of the epoch proof. Epoch-proof handling is coded
    but not exercised by the vectors (the chain has none, and proofs are not verified).
14. **Penalty for `W > 2·M_S`.** Undefined in the spec (the block is invalid first);
    `reward_split` raises a `ValidityError` instead of producing a value.
15. **Genesis block (05 §5.11).** The witness body is empty, `witness_root = root([])`,
    `epoch_root = root([])`, `note_root = E_32`, and the genesis is applied to the state like
    any block (`G(1) = 0`, its weight enters the medians, `F_min(0)` is recorded for anchors at
    height 0).
16. **Anchor at height 0.** A transaction in block `h = 0` has an empty window and never resolves;
    `F_min(anchor_height)` is the `F_min` computed with the state before block `anchor_height`.

## Positional payees (D76 amended, D83, D84) — `kd_ref/epoch.py`, `chain.py`, `p2p.py`

17. **Leaf-count bound.** 03 §3.6 says `1 ≤ n < 2^23` in its decoding-rules sentence, while its
    structure comment and 05 §5.10 say `1 ≤ n_leaves ≤ 2^23`. Chosen (resolved by the caller):
    `1 ≤ n ≤ 2^23` in the coinbase claims and in `EpochProof`; `0` and `2^23 + 1` are decoding
    failures. `P(2^23) = 128` and `d(2^23) = 24 = MAX_DEPTH`, so the inclusive bound is
    consistent with 04 §4.5.3.
18. **Stale statement layouts elsewhere in the spec.** 04 §4.1 (Fiat–Shamir row) still writes
    the chain statement as `… ‖ vk ‖ Y ‖ 0^4` and the transition statement as `… ‖ Y ‖ 0^4`;
    04 §4.5.3/§4.5.4 and 05 §5.10 have `… ‖ Y ‖ [c]/[n] ‖ [d] ‖ 0^2`. 01 §1.2's hash-use table
    still lists `Y = H(DS_PAYEE, e_0 ‖ … ‖ e_{n−1})` with `12·n` inputs and a `DS_PAYEE_CH` use,
    while its constant table says inputs of 8, 20 or 32 elements and `DS_PAYEE_CH` retired.
    Followed 04 §4.5.4/§4.5.7 and 05 §5.10.
19. **`VK_C` and the `B` relation.** 05 §5.10 verifies every epoch proof (also `E = 0`, under
    the key of `B`) against a statement containing `VK_C`; `VK_C = 0^12` (placeholder, D82 B15)
    is used for all epochs. The pre-D83 Rust mock statements agreed on `E`, `R`, `A_E` and
    `VK_C = 0^12` (elements 0…39), which cross-checks `rec_h`, `P_E` and `A_E`.
20. **Header record inputs.** `W'_h` in `rec_h` is computed from the header with the 05 §5.8
    formula (`weight − PERM_MULT·(|Header| + 2 + varint_len(h)) − k_h·EPOCH_PROOF_WEIGHT`);
    `F_min`, `cb_total`, `payout_i` come from the header economics; genesis has `k_0 = 0`,
    `cb_total(0) = 0`. `P_E` is computed sparsely (empty slots `0^12` at the leaf level only).
21. **Packing v1 inputs.** `m_h` counts *all* coinbase outputs of block `h − COINBASE_MATURITY`
    (payee outputs included; `n_out(0) = 0`), `o_h` all outputs of `h`; epoch 0 starts at block 1.
    "Every leaf receives at least one unit" is asserted (it always holds for the greedy rule).
    The bound `n(E) ≤ ⌊2·leaves(E)/3⌋ + 34·EPOCH_LEN + 2` of 05 §5.10 holds on random epochs in
    the self-tests.
22. **Order of the claim checks.** Body rule 4 (epoch = `E_i`, `system_id = 2`,
    `n_leaves = n(E_i)`, statement) is checked before rule 5 (claims section, `n_i = n(E_i)` and
    `= n_leaves`, `pd` = positional list, values = split, `n_out ≥ Σ P_i`, miner outputs
    `≥ MIN_COINBASE_OUTPUT`, sum = `cb_total`). With mock proofs a positional list that differs
    from the payee outputs therefore fails at its statement (`Y`) first. The rule set, not the
    order, is normative. In the sync exception / history replay (05 §5.10)
    `check_coinbase_payees(..., epoch_proofs=None, leaf_counts=None)` checks only the form and
    the split.
23. **Epoch limit.** `MAX_EPOCH_LEAVES = 12 000 000` (D84) in `MAINNET_PARAMS`; the limit is now
    checked natively with the chain's parameters (not by the D65 reference). Item 13 above
    (inclusion fee by encoded length) is superseded: `incl_i = min(AGG[E_i], F_min(h) ·
    EPOCH_PROOF_WEIGHT)` comes from the header economics.
24. **Mock epoch proofs in the `chain` section.** The checker treats a proof as valid iff its
    bytes are the 56 statement elements, 4 bytes little-endian each (224 B), of the statement it
    computes with the proof's own `n_leaves`; `n_leaves = n(E)` is checked separately.

## Registry tree, buckets and the registry snapshot part (D101–D110) — `kd_ref/registry.py`, `p2p.py`, `chain.py`

*Removed by D132 (2026-10-23): the registry, its messages and `kd_ref/registry.py` no longer
exist; items 25–32 are kept as history only. See item 33.*

25. **`RegistryRoots` when unavailable.** The 06 §6.7 table shows `… ‖ n_reg_chunks ‖ n ‖ n × 40 B`
    without a condition, but the text says an unavailable reply is "`n_reg_chunks = 0` (and
    `block_id = 0^32`, nothing else)", as for `SnapshotManifest`, where the roots list is
    conditional. kd_ref: with `n_reg_chunks = 0` the body **ends** after `n_reg_chunks`
    (no `n`), and `block_id` must be zero; a trailing `n = 0` is invalid. With
    `n_reg_chunks > 0`: `start + n ≤ n_reg_chunks`. **Suggest:** write "if `n_reg_chunks > 0`:
    `n ‖ …`" in the table.
26. **`RegistryBucket` empty reply.** "a bucket with `block_id = 0^32`, `n = 0` and no nodes":
    kd_ref's decoder rejects `block_id = 0^32` with `n > 0` (as `SnapshotManifest` rejects an
    unavailable manifest with a block id); `n = 0` with a non-zero `block_id` decodes (a page
    past the end); `n_nodes ≤ 32 · n` forces `n_nodes = 0` when `n = 0`.
27. **Multiproof nodes are canonical digests.** 06 §6.7 lists `σ`, frontier entries, queue
    digests, chunk roots and leaf values as canonical, not the 40-byte multiproof nodes of
    `RegistryBucket`. kd_ref rejects a non-canonical node at decoding (it could never verify).
    The `next` fields (32-byte reg_keys, SHA3 outputs) have no canonicity rule.
28. **Records in a bucket proof are not checked against 05 §5.9 / 01 §1.6.** 06 §6.6 says the
    client "decodes every record with the payload checks of 01 §1.6 before using it". kd_ref
    treats that as a condition for *using* a record (the wallet step 5 of 07 §7.9), not for the
    validity of the proof: a registered record may legitimately fail the wallet-level
    small-order X25519 check, and the vector records `vec_record` fail the FIPS 203 check.
    Proof validity = the brief's list (multiproof per page, entry sequence, end condition at
    the last entry of the last page, pairwise distinct leaf indexes over the whole proof,
    `leaf_index < reg_count`, page `start` = entries before it, non-empty pages, ≤ 1024 entries
    per page); `leaf_index = 0` ⇔ no record.
29. **"Entirely at or above `reg_count`".** The sibling at level `ℓ`, index `s`, covers the leaf
    slots `[s · 2^ℓ, (s + 1) · 2^ℓ)`; it is omitted (taken as `E_ℓ`) iff `s · 2^ℓ ≥ reg_count`.
30. **`chain.params.registry_mult`.** The brief adds `registry_mult` to the top-level `params`
    and says the `chain` section has no other change. The checker requires it at the top level
    and, if `chain.params` lacks it, uses 64 and prints a note (every other chain parameter is
    still required).
31. **Block-level duplicate keys.** 05 §5.4 tx rule 4: a key already registered, or registered by
    an earlier transaction of the same block, or `κ = 0`, makes the transaction and the block
    invalid; `ChainState` checks this before the state update, which then cannot fail half-way.
32. **Bucket parameters.** `b = smallest b ∈ [0, 32]` with `N ≤ 256 · 2^b`, else 32 (for
    `N > 2^40`); intervals `[max(1, i·W), (i+1)·W)`; `κ = 0` (the sentinel) lies in bucket 0 by
    `bucket(κ)` but in no interval. The `registry_bucket` vectors are checked as `b(n)`,
    `bucket(κ)` with that `b`, and the interval of that bucket.

## Registry removal (D132)

33. **Kind bit 3 after D132.** 03 §3.5 says bit 3 "MUST be 0" and 05 §5.4 tx rule 1 says
    "reserved `kind` bits are zero" (a validity rule), while kd_ref already treated bits 6–7 as
    a decoding failure. Chosen: bit 3 joins bits 6–7 (`KIND_RESERVED = 0xC8`) and is rejected by
    the Tx decoder (`DecodeError`), so a transaction with bit 3 never decodes (its length could
    no longer be inferred anyway once the record field is gone). `check_tx_format_v1` keeps the
    same check as a validity rule for hand-built `Tx` objects.
34. **Vectors that still carry `registry: false` / `registry_record: null`.** Tolerated by the
    checker (`_no_registry`); `registry: true`, a record, `params.registry_mult`, the
    `registry_record` / `registry_bucket` / `registry_set` / `bucket_proof` /
    `snapshot_reg_chunk` / `snapshot_reg_root` sections or `reg_root` / `reg_count` in
    `snapshot_state` are reported as stale.
