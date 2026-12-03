# kradod audit — consensus validation correctness

Internal technical review, not an external audit. Cited external sources retain their own attribution.

Audited: `main` @ historical-commit-022 (worktree `<local worktree>`, removed after the audit).
Scope: `crates/kd-consensus/src/*` and how `crates/kd-node/src` (node.rs, chain.rs, pow.rs,
node/headersync.rs, node/boundary.rs, node/history.rs, node/tailproofs.rs, node/recent.rs) applies
them; the kd-core encodings they depend on (types.rs, wire.rs, ids.rs, payee.rs, statement.rs,
tree.rs); kd-pow seed height. Spec: 05-consensus.md, 03-transactions.md, 04 §4.2 and §4.5.1/4.5.3,
decision log up to D175. Method: reading only (no build); every finding was checked against the
exact code path.

## Summary

| Severity | Count |
|---|---|
| critical | 0 |
| high | 1 |
| medium | 1 |
| low | 3 |
| quality | 2 |
| missing tests | 2 |

---

## H1 (high) — A snapshot-synced node rejects, and marks invalid, a valid block that claims an epoch at or below its base together with a later epoch

**Where.**
- `crates/kd-node/src/node.rs:1568-1572` (`connect`) chooses the validation mode for the whole block:
  `FullProofsOptional` only if `proofs_optional(header)`, i.e. `header.epochs_proven <= base.epoch + 1`
  (`node.rs:1456-1459`); otherwise `Full`.
- `crates/kd-consensus/src/state.rs:921-924`: `unknown_n_ok` is true only for
  `FullProofsOptional | WithoutWitnesses`.
- In `Full` mode an unknown `n(E)` is an error: `state.rs:1008-1012` (`"n_leaves differs from n(E)"`,
  body rule 4) and `state.rs:834-839` (`check_coinbase`, `"leaf count of the claimed epoch unknown"`,
  body rule 5).
- The resulting `BlockError` becomes `NodeError::Invalid` and `reorg_to_best` calls
  `tree.mark_invalid(id)` (`node.rs:1852-1854`).

**Spec.** 05 §5.10 step 4 (D93): "A block after the base that carries its proofs for an epoch ≤ E* is
validated with all rules except `n_leaves = n(E)` (rule 4) and `n_i = n(E_i)` (rule 5) **where the node
lacks that epoch's bodies**." The exemption is per claimed epoch, not per block. After
`install_snapshot` the state holds no leaf counts at all (`headersync.rs:600-603`,
`leaf_counts: BTreeMap::new()`), so for every epoch ≤ base epoch `leaf_count()` is `None` until the
`HISTORY` replay finishes (`history_check_tail` → `add_leaf_counts`); a `--state-only` node never
learns them.

**Failure scenario.** Provers lag by more than one epoch, so a backlog is claimed in batches (05 §5.8
allows up to 3 claims per block after slow start; this is the designed stall behaviour). Block `X`
claims epochs `{E', E'+1}` (`k = 2`). A new node syncs from the snapshot of `E'`, which is legitimate:
`snapshot_candidates` (`headersync.rs:411-456`) returns up to four claimed epochs, and the sync
manager falls back to the next one when the highest is not obtainable
(`net/manager/snapsync.rs:524-540`, `snap_next_epoch`; spec 05 §5.10 step 2). Block `X` is in the
node's tail with its proofs. `header.epochs_proven = E'+2 > E'+1`, so `connect` uses `Full`. For
claim 0 (`E'`) `leaf_count(E')` is `None` and `unknown_n_ok` is false, so validation fails with
`Epoch{0, "n_leaves differs from n(E)"}`. The block is marked invalid, and so are all of its
descendants. The node refuses the honest chain and stays on its own fork: it never accepts the
network's chain again until an operator steps in. The same happens without a fallback when the base
is `E*` and a reorg inside the undo horizon replaces the block that claims `E*` with one that claims
`E*` and `E*+1` (possible when the first claim of `E*` came more than `EPOCH_LEN` late).
Every node that synced in that window is affected in the same way, so this splits the network
between snapshot-synced nodes and the rest.

**Fix direction.** Decide "unknown `n(E)` allowed" per claimed epoch: allowed iff the epoch is ≤ the
base epoch and its leaf count is not held. For example, pass the covered epoch to `validate` instead
of the block-level `Validation` variant. Also check the matching branch in `check_coinbase`.

**Confidence.** Confirmed by reading the exact code path. The trigger needs a multi-claim block that
spans the base epoch: rare, but reachable on an honest chain. There is no test for it (see T1).

---

## M1 (medium) — A local RandomX allocation failure makes a valid block permanently invalid on that node

**Where.** `crates/kd-node/src/pow.rs:44-49`: `RandomxVerifier::pow_hash` returns `[0xff; 32]` when
the 256 MiB cache, the light VM or the cache mutex is unavailable (`self.caches.lock().ok()?` also
yields `None` forever once the mutex is poisoned). `connect` (`node.rs:1545-1548`) recomputes the PoW
with it, so `ChainState::check_header` returns `BlockError::Pow` (`state.rs:745-746`). That becomes
`NodeError::Invalid` and `reorg_to_best` marks the block, and every descendant, invalid
(`node.rs:1852-1854`). The restore path calls `connect` again with the same hasher
(`node.rs:1872-1876`).

**Spec.** 05 §5.4/§5.5: validity is a property of the block. A resource failure on the local machine
must not be recorded as invalidity.

**Failure scenario.** Memory pressure while a reorg needs a new seed cache. A block on a branch with
a different RandomX seed epoch evicts one of the 2 cache slots and allocates a new 256 MiB cache;
this is also the case for the first blocks after a seed switch at `h ≡ 64 mod 2048`. The allocation
fails, the honest block is marked invalid, and the node forks off until it restarts. The same failure
during `submit_block_with`/`check_header` (`node.rs:1519-1521`, `1414-1416`) is reported as
`BadHeader("insufficient proof of work")`, which may cause honest peers to be penalised.

**Fix direction.** Make `PowHasher::pow_hash` fallible. Report an unavailable hasher as a
retryable/local error (as `NodeError::Store` is today), never as `BlockError::Pow`. A poisoned mutex
should be recovered with `into_inner` (or the node should abort).

**Confidence.** The code path is confirmed. The trigger depends on the environment (OOM or a
poisoned mutex).

---

## L1 (low) — Fork choice among equal-work branches after `mark_invalid` depends on HashMap iteration order

`crates/kd-node/src/chain.rs:156-166`: when the best tip is invalidated, the new best is the first
node with strictly greater work found while iterating `self.nodes: HashMap`, whose order is
randomised per process. With several valid tips of equal cumulative work, two nodes (or one node
across restarts) pick different tips. This contradicts the "ties keep the first-seen tip" rule in
`insert` (`chain.rs:126-130`). It does not affect validity and resolves with the next block, so it
is not a consensus split, but it makes behaviour nondeterministic. Fix: break ties by first-seen
(keep an insertion sequence number) or by a deterministic key. Confidence: confirmed.

## L2 (low) — A tail block stored without its epoch proofs is reconnected in `Full` mode once the base is cleared

`history_failed` (`node/history.rs`, base set to `None`) and any future path that clears
`self.base` make `proofs_optional()` false. A stored tail block that was accepted without its proofs
and is reconnected afterwards (by `reorg_to_best` / the restore loop) is then validated in `Full`
mode and fails `"number of epoch proofs differs from k_h"`, so it is marked invalid. In the current
code this needs a stored branch above the base that does not descend from the block that failed the
replay, so it is practically unreachable. It is noted because H1's fix touches the same mode
selection: decide from the block (proofs present or not, epochs covered by a verified chain proof),
not from the node's current base. Confidence: plausible (edge case).

## L3 (low) — Mainnet parameters are still placeholders and nothing refuses to run with them

`crates/kd-consensus/src/params.rs` `Params::mainnet()` has `genesis_time: 0` and `initial_target:
U256::MAX >> 20`. `config.rs:84-88` uses Bitcoin hash placeholder byte `1`. `--network mainnet`
starts a chain from these values. The spec marks them "set at launch" (05 §5.1, §5.11), so this is
a launch-checklist item, not a code bug. A compile-time or startup guard ("mainnet parameters not
finalised") would prevent an accidental mainnet with a 1970 genesis. Confidence: confirmed.

## Q1 (quality) — `ConsensusCrypto::s12` and `PoseidonCrypto` replace non-canonical input with a zero digest in release builds

`state.rs:55-62`, `crypto.rs:27-33`. Every consensus input is canonical today. All decoders check
this; I verified `Header.state_root`, `Tx.nullifiers`/`cm`, coinbase `pd`, epoch-proof payees, and
that `pack_fixed`/limbs are `< 2^24`. A future caller that passes an unchecked in-memory digest
would silently get `0^12` instead of an error, and nodes could then disagree with the circuit. A
`Result` here, mapped to `BlockError`, would be safer. No current exploit.

## Q2 (quality) — `apply_block_with` relies on the caller for FTL and PoW-seed correctness

`ChainState::check_header` checks the PoW against the `pow_hash` passed in. The seed is the
caller's responsibility (`connect` uses `seed_id`; `rebuild` and history replay pass `[0; 32]` with
an always-passing target check, which is correct because those blocks were PoW-checked as headers).
This is fine as designed but undocumented at the API: a future caller that passes a hash computed
with the wrong seed would accept or reject blocks wrongly. Consider a debug assertion or making
`pow_hash` an enum `{Checked, Value(..)}`.

---

## Missing tests for critical rules

- **T1.** No test where a block after a snapshot base claims an epoch ≤ the base epoch together with
  a later one, with or without proofs (H1). The `late_claims_source` tests claim epochs 4 and 5 in
  separate blocks (`kd-node/tests/snapshot_sync.rs:550-558`). Add: sync from `E'` while a block
  claims `{E', E'+1}`, and a reorg that replaces the claim of `E*` with a `{E*, E*+1}` claim.
- **T2.** No test that a failing or unavailable PoW hasher is not recorded as block invalidity (M1).

---

## Checked and found correct (coverage)

**Encodings (malleability).**
- Canonical LEB128 varints (u64 ≤ 10 bytes with the 10th byte ≤ 1; u128 ≤ 19 bytes with the last
  byte ≤ 3; no overlong forms).
- Header, coinbase and tx `version = 1`; tx `kind` reserved bits 3, 6 and 7.
- Canonical field-element digests: `state_root`, nullifiers, `cm`, coinbase `pd`, epoch payees.
- `n_claims ≤ 4`, leaf counts in `1..=2^23`, `n_out ≤ 1024`, `extra_nonce ≤ 64`, epoch proof
  `len ≤ 2 000 000`.
- `BlockBody::decode` and `Header::decode` finish with no trailing bytes. The node re-checks that
  the body round-trips before storing it.
- `txid`/`wtxid`/`tx_root`/`witness_root`/`epoch_root` bind the bytes; the epoch verifier re-encodes
  proofs canonically.

**Header rules (05 §5.4, §5.6, §5.7, §5.8).**
- Height, `prev_id`, MTP over the last `min(h, 11)` timestamps with genesis included (upper median
  for an even count), `< 2^40`. FTL is node policy only, never stored as invalidity.
- The ASERT formula matches aserti3-2d. Checked: i128 vs i64 equivalence for all reachable inputs,
  truncating division, floor shift, the cubic factor fits u64 (max ≈ 0.99999·2^64), clamp to
  `[1, MAX_TARGET]`, then `min(POW_LIMIT)`, and work computed from the capped target.
- Seed height `s(h)` and the per-branch seed lookup in `header_jobs` / `sync_header_jobs` / `connect`.
- Rule 2 runs before any reward computation (slow-start `≤ Z`).
- Rule 3: `k ≥ 0`, `k ≤ 4`, `last(E_i) + EPOCH_MIN_DEPTH ≤ h`.
- Rule 4: `fees ≤ G(h)`, `payout_i < 2^64`, the `cb_total` bounds in U256.
- Rule 5: `W' ≥ 0`. Rules are evaluated in the listed order.
- Overflow analysis of `penalty` (product < 2^174), `f_min`, `miner_cap`, `claimed`, AGG accumulation.

**Economics.**
- `base_full`, slow start (multiply first), `agg = ⌊base'/100⌋ + ⌊fees/4⌋`,
  `incl = min(AGG, F_min·EPW)`, `cb_total` and the supply identity.
- Medians: padded windows, LTW from `M_L(b)`, `M_S ≤ SHORT_TERM_CAP·M_L`. `SortedWindow`
  indexing never goes out of bounds.
- `F_min` uses the unscaled reward and the anchor's height.
- `EconTip::next` list maintenance.
- Header records `rec_h` (72 elements in spec order), `P_E` slot range, `A_E` recursion with
  `A_{-1} = 0`. The recent-record capacity (1024) covers `EPOCH_LEN + ANCHOR_WINDOW`.

**Body rules.**
- `tx_root`, witness count and root, `k` proofs and `epoch_root`.
- Anchor resolution (window, `mod 256`, genesis).
- Implied fee `< 2^64`; nominal weight from the encoded size.
- Witness: exactly one proof, `system_id`, size ≤ `WITNESS_MAX`.
- `block_weight` with the payee section (including the `n_claims` byte when `k = 0`) and fees
  equality.
- Epoch limit.
- Coinbase:
  - height, `n_claims = k`, `n_i = n(E_i)`, `n_i` equals the proof's `n_leaves`;
  - payee outputs per position with the positional `pd`, split by units with the remainder at the
    lowest index with the most units, `Σ = payout`;
  - miner outputs `≥ MIN`, total `= cb_total`.
- `state_root` from the native transition in spec order (matured coinbases, then per tx nullifiers
  then outputs, then `q_h`).
- Expensive proofs are verified last.

**Proof-statement binding.**
- `TxStatement` = `pool_id`, anchor `root`, all nullifiers, both `cm_out`, the implied `fee`,
  `txid`, serialised in 04 §4.2 order. The STARK verifier picks the shape from the nullifier count.
- `ChainStatement` = `limbs(E) ‖ R_last(E) ‖ A_E ‖ VK_C ‖ Y ‖ [n] ‖ [d(n)] ‖ 0^2`. `Y` is computed
  natively from the positional list, the root's `pd` is reused for the chain step (D145), and
  `B`/`C` are selected by the epoch.

**State structures.**
- Nullifier IMT:
  - order with element 7 most significant;
  - sentinel; zero nullifier refused; in-block duplicates refused; `2^40` capacity checked before
    insertion;
  - the overlay commits leaves in ascending order; undo restores the low leaves and truncates;
  - `from_leaves` validates the sorted list. HashMap use is order-independent.
- Note frontier append and root; `TreeFull`.
- CBQ: slot `h mod 64`, pending lists, maturing exactly the block `h − 60`, snapshot form for `b < 63`.
- `σ` encoding: limbs `< 2^16`, elements canonical.

**Undo and reorg.**
- `BlockUndo` restores the econ state (windows, tip, recent records, epoch commitments), frontier,
  nullifier tree, queue, `σ` window, timestamps, epoch leaves, packer and leaf counts exactly.
- Node disconnect mirrors storage, returns proofs to the pending pool, and fixes claim heights and
  pruned-epoch bookkeeping.
- Reorg depth is limited to `undo_horizon = max(100, 60, 2·EPOCH_LEN) ≤ PRUNE_DEPTH`.
- `rebuild_to` from a boundary, `BaseDisconnected` below the base, and the restore after a failed
  reorg.
- Nothing pruned (witnesses or proofs) is ever reconnected within the horizon.

**Snapshot, history and tail proofs.**
- `install_snapshot` checks:
  - the chain proof against the header-derived statement;
  - chunk roots → `nf_root`, the leaves as one sorted list, the frontier and the CBQ against `σ_b`;
  - `σ_b` against `state_root(b)`, and the `min(100, b)` earlier `σ_h` each against its header;
  - timestamps taken from the header chain.
- History replay: `tx_root`, every body rule except witnesses and proofs, `n(E)`; on failure the
  block is invalidated and the node falls back to the replay state.
- `history_check_tail` checks the tail claims' `n_i`.
- `late_epoch_proof_statements` checks `n(E)` per epoch correctly (contrast with H1).

**Panics on untrusted input.** None found in kd-consensus non-test code. All indexing was checked:
`kth_padded`, `values[short..]`, `level[0]`, `w.proofs[0]` after the length check, `b.witnesses[i]`
after the count check. `debug_assert`s are only on validated parameters. Packing (greedy rule,
3-unit look-ahead, `BL`/`L2`/`L8`/`CL` slot filling) matches 04 §4.5.3.

**No floats** in consensus. No `usize`/`u64` truncation in consensus paths: casts are bounded or
done with `try_from`.
