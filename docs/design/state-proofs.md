# Succinct state: epoch proofs that prove the state transition (D65) — design proposal

**Spec status: written into `spec/` in commit `historical-commit-050`** (2026-10-21). Changelog against this
document:

- Decisions renumbered +1 (D66 was taken by an interim sync fix): this document's D66–D74 are
  spec D67–D75. User answers of §12 are recorded as user decisions inside D70–D73, D75.
- §3.4 `MAX_EPOCH_TXS` became `MAX_EPOCH_LEAVES = 16 000 000`, counted in leaf slots
  (2→2 = 1, 8→2 = 2), per the user's answer 5.
- §6.2 the snapshot manifest also carries the 4 stale queue-slot digests (`q_j`,
  `j = b − 63 … b − 60`): the 60 pending lists alone cannot reproduce `cbq_root`, since slots are
  not cleared on maturity. The fixed part of the manifest is sent only on page `start = 0`.
- §3.5 `A_0 = S12(DS_HIST, 0^12 ‖ P_0 ‖ limbs16_u64(0))` (4 zero limbs, as for every `E`).
- §3.3 the running-state digest got a concrete 47-element `acc` encoding (04 §4.5.3).
- The fallback of §12 answer 4 is in 04 §4.5.6 / 05 §5.10, marked "selected after P0": the
  `T_E` root carries `pd_agg` in its last 16 statement elements, and the proof bytes start with
  the root level `d`.
- §6.1 step 4: a tail block's epoch proof for an epoch `≤ E*` that no peer still has is accepted
  as absent (state already implied by the verified chain proof).
- `BlockData` keeps its layout; `n_ep = 0` means "epoch proofs pruned". `MAX_EPOCH_PROOF_BYTES`
  is kept as the name of the new 1 600 000-byte bound.
- 01 §1.2 (D64 merge) lists `DS_STATE` = 19, `DS_NFLEAF` = 20, `DS_CBQ` = 21, `DS_PREC` = 22,
  `DS_HIST` = 23, `DS_PAYEE` = 24, `DS_PAYEE_CH` = 25 (18 is `DS_STMTNODE`, the D64 statement-tree node used by the current epoch
  code); the statement-tree uses (`DS_STMT`, `DS_STMTROOT`, `DS_STMTNODE`, `S_E`) are marked
  "used until D65 is implemented". Still open: the raw `Sponge12` uses (`P_E`/`cbq_root` nodes,
  `q` chaining) need their own `H` domains under D64.
- **P0 done (§13): cyclic recursion GO; state gadgets fit the leaf profile; `H2` is not provable
  on the vendored Poseidon2 table — a vendor patch (§13.4) is a prerequisite of S4.**
- **D76 (user decision, later the same day): reward splitting among subtree provers is in v1**
  (no longer "future", §5.3). Every node statement carries the digest `Y` of its subtree's payee
  list in 12 of its last 16 elements; the chain statement's `limbs16(pd_agg)` becomes `Y ‖ 0^4`;
  `EpochProof.pd_agg` becomes a payee list; see §4.5 below and 04 §4.5.7 (D77–D81).
- **D76 amended (user decision, 2026-10-21): positional payees** (D83, D84). Packing v1 is
  consensus (it defines the leaf count `n(E)` and the tree shape); only the ≤ 64 task positions
  at level `max(1, d − 6)`, the positions above them and the chain step carry a `pd`; node
  statements are `… ‖ Y ‖ [c] ‖ [d] ‖ 0^2`; the sorted-list merge of D77 and `DS_PAYEE_CH` are
  gone; `MAX_EPOCH_LEAVES` becomes 12 000 000 (the old bound did not fit `2^23` leaves). §4.5
  below is rewritten accordingly.

**Note (2026-11-19): numbers in this document are those of their date.** Current values
(D126, D191 step 2, D192, D193; `docs/benchmarks/epoch-params.md`):
- `MAX_EPOCH_PROOF_BYTES` is 2 000 000 bytes since D126 (the 1 600 000 below was the bound
  of the time).
- Node proofs are on the Poseidon1 `π` since D191 step 2 and grind 4 bits before the LogUp
  challenges (D192): proven soundness at 165 queries is **129.30** bits (inner and chain
  relations) and **130.30** bits (leaves), not 128.17 / 128.23 / 129.55.
- Proof sizes (16-thread bench, "Poseidon1 node proofs"): `I02` 1 558 336 – 1 570 096 B,
  `B` / `C` 1 565 008 – 1 581 472 B, ≥ 20.9 % below the bound.
- Proving takes ×1.50 (leaf) to ×1.61 (`B`) as long as with Poseidon2 (16 threads: leaf
  7.44 s, `I02` / `B` / `C` 18.42–18.79 s); every core-second, core-minute and per-transaction
  estimate below is a Poseidon2 number and low by about that factor (open item A9).
- Verification: 211–226 ms per node proof, 296–310 ms per chain verification (`B_0`, `C_1`,
  `C_2`), not ≈ 0.1 s; peak RSS while proving ≈ 6.0 GB.

Original status: **proposal**, not yet in `spec/`. It implements user decision **D65** (Mina-style
succinct state, v1) and proposes implementation details sub-decisions **D66–D74** (§10). Open questions for
the user: §12. Nothing here changes behaviour until the specification is updated.

Inputs: spec 01–08 at `historical-commit-047`, `docs/benchmarks/epoch-aggregation.md` §10,
`docs/benchmarks/epoch-params.md`, `crates/kd-epoch`, `crates/kd-consensus/src/state.rs`,
`crates/kd-node/src/node.rs`, and a measurement made for this document (appendix A).

Priorities applied (user + GOAL §5): decentralization (cheap aggregators, cheap nodes) → security
→ smallest permanent weight → simplest.

---

## 0. Summary

| Topic | Choice |
|---|---|
| What is proven | Every epoch proof proves that the **consensus state** at the end of epoch `E` is the result of applying the epoch's blocks to the state at the end of `E − 1`, with every state-changing rule, and recursively that the previous epoch proof is valid. |
| Proven state `σ` | note tree (root + count), **nullifier set as an indexed Merkle tree** (depth 40, `H2`, wide digests), coinbase-maturity queue. Everything else is carried in or derived from headers. |
| Header | `note_root` (40 B) is replaced by `state_root` (48 B) = digest of `σ` after the block; new varints `weight`, `fees`, `generated`, `epochs_proven` (≈ +28 B per header). All economic arithmetic (medians, penalty, `F_min`, `G`, `AGG`, payouts) becomes computable **from headers alone**; the circuit only proves sums and equalities against these values. |
| Proof structure | **Transition proof `T_E`**: the existing per-epoch binary tree, now chaining a running state (`out_L = in_R`) instead of hashing statements. **Chain proof `C_E`**: one small relation that verifies `C_{E−1}` and `T_E` (cyclic recursion, base relation `B` for epoch 0). Only `C_E` goes on chain. |
| Binding to the PoW chain | `C_E` exports `(E, R_E, A_E, vk_C, pd_agg)`; `R_E` must equal `state_root` in the header of the epoch's last block, `A_E` is an accumulator of per-block **header records** (block id, state root, economics) of all epochs, recomputed by the verifier from headers. |
| Liveness | Expensive `T_E` work is independent per epoch and can run ahead; only the cheap wrap `C_E` (≈ one inner node: 3.3 s on 36 threads, ≈ 35 core-seconds) is sequential. Claims are in epoch order. Empty epochs need a proof too (≈ 2 min on the server, ≈ 19 core-minutes) and are paid by their own `AGG[E]`; the rollover rule goes. A stalled proof chain breaks nothing: witnesses are kept and sync falls back to validating the unproven tail. |
| Cost | Measured gadgets (appendix A): +485 Poseidon2 rows / +37 k ALU ops per 2→2 transaction, +1 463 / +122 k per 8→2 (nullifier insertion dominates). Leaf profiles stay unchanged by pairing 2→2 transactions and putting each 8→2 in its own leaf. ≈ **3.0 s per transaction** on the 36-thread server (today 2.4 s), ≈ **31 core-seconds** single-threaded (today 25). An 8-core/32 GB desktop keeps up with ≈ 25–40 k tx/day (estimate). |
| Permanent weight | Epoch proofs become prunable (−1.46 MB/day, −0.53 GB/year permanent); headers +28 B (+7 MB/year). |
| Sync | headers → latest chain proof → state snapshot (verified chunk by chunk against `state_root`) → blocks after the last proven epoch with witnesses. Replaces the D61/D62 witnessless-sync / backfill machinery. Snapshot ≈ 64 B per nullifier ever spent (≈ 1.7 GB per year at 25 000 tx/day). |
| History | Permanent bodies are needed by wallets only. Nodes advertise `HISTORY` (all bodies, default) and `SNAPSHOT`; `--state-only` nodes keep headers, state and the unproven tail. `HISTORY` nodes replay bodies natively against the proven roots, which closes the one gap of proof-only sync (§3.8). |

---

## 1. What D65 changes, honestly

Today (D30, D61) an epoch proof only aggregates transaction proofs; every node, new ones
included, recomputes the state natively from all permanent data. D65 replaces "download all
permanent data and replay it" by "verify one proof and download the current state".

Gains:

1. **Sync is O(state + unproven tail)** instead of O(history). Headers (~55 MB/year) are still
   needed for proof of work.
2. **Epoch proofs leave the permanent chain**: only the latest one is ever needed (Q13 is
   resolved). That is the largest permanent-weight item after transactions (0.53 GB/year).
3. **Nodes can drop history** (state-only nodes); history is a service for wallets.
4. **Header-only validation of economics** (a side effect of §2.2): a node can reject a block
   with a wrong weight, reward or supply before downloading its body.

Non-gains, stated so that expectations are right:

* The **nullifier set grows with history** (one 32-byte value per spent input, dummies
  included). The snapshot is therefore 40–45 % of the permanent history, not a constant (§6.3).
* The **unproven tail** (blocks after the last proven epoch, ≈ 1 epoch) must still be validated
  with witnesses: ≈ 6–7 GB at 25 000 tx/day. This dominates sync bandwidth for the first years,
  exactly as in D61.
* Wallets still scan all outputs since their birthday (Zcash-style notes), so history must stay
  available somewhere.

---

## 2. Consensus state and its commitment

### 2.1 Inventory of today's `ChainState` (`crates/kd-consensus/src/state.rs`)

| Item | Today | D65 | Why |
|---|---|---|---|
| `tip`, `timestamps` (11) | native | **headers** | header-only rules (MTP, ASERT) |
| `weights` (100), `ltw` (100 000) | native from bodies | **headers** (new `weight` field) | a 100 000-block median in-circuit is prohibitive; natively it is trivial |
| `roots` (anchor window, 100) | native | **derived**: in-circuit from `σ_a` behind `state_root_a` (§3.3); natively from the node's own state history | anchors may point into the previous epoch |
| `fmins` (100) | native | **headers** (derived from `generated`, medians) | 128/256-bit division in-circuit avoided |
| `frontier` (note tree) | native | **proven** (`note_root`, `note_count`); the 32-digest frontier travels in the snapshot | |
| `nullifiers` (`HashSet`) | native | **proven** as an indexed Merkle tree (§2.4) | non-membership must be provable |
| `generated` (`G`) | native | **header** (`generated` = `G(h+1)`) | base reward and `F_min` become header-derivable |
| `agg` (`AGG[E]`) | native | **derived from headers** (`fees`, `weight`, `generated`, `epochs_proven`) | no proven ledger needed |
| `proven` | native set | **header** (`epochs_proven`, claims are in order) | |
| `epoch_stmts`, `epoch_shapes` | native | **dropped** | the statement tree `S_E` disappears (§3) |
| `pending_coinbase` (60 blocks) | native | **proven** (coinbase-maturity queue `cbq`) | coinbase contents are body data |
| registry | not state (05 §5.9) | not state | unchanged |

### 2.2 Header (05 §5.2) — D66

```
Header {
  version        : u8 = 1
  height         : varint
  timestamp      : varint
  prev_id        : 32 B
  tx_root        : 32 B
  witness_root   : 32 B
  state_root     : 48 B     NEW, replaces note_root: R_h of §2.3 (12-element digest)
  epoch_root     : 32 B     commits the epoch proofs of the block (now prunable data, §4.1)
  weight         : varint   NEW: block_weight(h) (05 §5.8, as amended in §4.5)
  fees           : varint   NEW: fees(h), u128 canonical varint
  generated      : varint   NEW: G(h + 1), u128 canonical varint
  epochs_proven  : varint   NEW: number of epochs proven on this chain after this block
  nonce          : u64
}
```

Typical size ≈ 213 B (185 − 40 + 48 + ≈ 20). `weight` covers the header itself; a miner finds the
fixed point (the varint length of `weight` changes at most once per template). `nonce` stays the
last field (Stratum convention D54). Extra-nonce changes do not change `state_root` (the coinbase
`extra_nonce` is not part of `σ`), so a template computes `state_root` once.

**Header-derived quantities.** For every header `h` a node computes from headers only (no
bodies): `M_L(h)`, `M_S(h)` (from `weight`), `G(h)` = `generated` of `h − 1` (`G(1) = 0`),
`base_full(h)`, `base(h)`, `base'(h)` (penalty with `weight_h`, `M_S(h)`), `F_min(h)`,
`agg(h) = floor(3 · base'(h)/100) + floor(fees_h/2)` (D367), `k_h = epochs_proven_h − epochs_proven_{h−1}`,
the claimed epochs `E_i = epochs_proven_{h−1} + i` (`i < k_h`),
`AGG[E] = Σ_{h ∈ E} agg(h)`, `incl_i = min(AGG[E_i], F_min(h) · EPOCH_PROOF_WEIGHT)`,
`payout_i = AGG[E_i] − incl_i`, `miner_cap(h) = base'(h) + fees_h − agg(h) + Σ incl_i`,
`claimed(h) = Σ AGG[E_i]`, and
`cb_total(h) = G(h+1) − G(h) + fees_h − agg(h) + claimed(h)` (signed, ≥ 129-bit).

**Header rules** (new, checked on headers before bodies are downloaded, 06 §6.8):
`weight_h ≤ 2·M_S(h)` (and `≤ Z` in slow start); `0 ≤ k_h ≤ MAX_EPOCH_PROOFS_PER_BLOCK`;
`last(E_i) + EPOCH_MIN_DEPTH ≤ h`; every `payout_i < 2^64`;
`Σ payout_i ≤ cb_total(h) ≤ Σ payout_i + miner_cap(h)`; `G(h+1) ≥ 0`;
`W'_h ≥ 0` with `W'_h = weight_h − PERM_MULT·(|Header_h| + 2 + varint_len(h)) − k_h·EPOCH_PROOF_WEIGHT`
(the body-dependent part of the weight; `2 + varint_len(h)` are the coinbase's version byte,
height and extra-nonce length byte).

**Body rules that tie a body to its header** (full nodes, every block): the body's actual
weight, fees and coinbase total equal `weight_h`, `fees_h`, `cb_total(h)`; coinbase outputs
`0 … k_h − 1` are `(pd_agg_i, payout_i)`; the other outputs are each `≥ MIN_COINBASE_OUTPUT`;
`state_root` equals the natively computed `R_h`; the block carries exactly `k_h` epoch proofs,
for the epochs `E_i`, each valid (§3.7).

*Alternative rejected:* keep economics in the proven state and compute base reward, penalty
(`R·(2MW − W²)/M²`, 256-bit) and `F_min` in-circuit. That needs multi-limb division with range
checks in every block slot and an in-circuit 100 000-entry median structure: much more circuit
code (under-constraint risk) for 20 bytes per header.

### 2.3 Proven state `σ` and `state_root` — D67

```
σ_h = note_root (10) ‖ limbs16_u64(note_count) (4) ‖ nf_root (10) ‖ limbs16_u64(nf_count) (4) ‖ cbq_root (12)
R_h = S12(DS_STATE, limbs16_u64(h) ‖ σ_h)                                   12-element digest = state_root
```

`S12(ds, x)` is the D64 sponge (Sponge12 geometry, rate 12 / capacity 12, domain `ds` and length
bound; until D64 is specified: `Sponge12([ds, len(x)] ‖ x)` as for `s_i` today). New domain
constants (01 §1.2): `DS_STATE`, `DS_NFLEAF`, `DS_CBQ`, `DS_PREC`, `DS_HIST` (values from the
reserved range 18–63).

* **Note tree** — unchanged (append-only, depth 32, `H2`, wide digests, empty roots `E_k`).
  `σ` carries the root and the count; the 32-digest frontier is enough to continue appending and
  is part of the snapshot.
* **Nullifier tree** — §2.4.
* **Coinbase-maturity queue** `cbq`: a Merkle tree of `CBQ_SLOTS = 64` slots (depth 6, nodes
  `node(l, r) = Sponge12(l ‖ r)`, empty slot = zero digest). Slot `j mod 64` holds the digest of
  the coinbase commitments of block `j`:
  `q ← S12(DS_CBQ, limbs16_u64(j) ‖ [n])`, then `q ← Sponge12(q ‖ cm_k)` for `k = 0 … n−1`
  (2 permutations per output). At the end of block `h` slot `h mod 64` is overwritten with `q_h`
  (its previous content `q_{h−64}` matured at `h − 4`). At the start of block `h ≥ 60` the
  commitments of slot `(h − 60) mod 64` are inserted into the note tree in order (05 §5.3,
  rule 1, unchanged) and must re-hash to the stored `q_{h−60}`.
* Genesis: `σ_0 = (E_32, 0, nf_root_0, 1, cbq_root_0)` where `nf_root_0` is the tree holding
  the sentinel leaf (§2.4) and `cbq_root_0` has slot 0 = `q_0` (the genesis coinbase has no
  outputs, `n = 0`) and all other slots empty. `R_0` is therefore a protocol constant, independent
  of the launch parameters.

### 2.4 Nullifier set structure — D68

Requirement: per inserted nullifier, an in-circuit proof of **non-membership + insertion**
against a root, at the lowest cost, with no new hash assumption.

| Structure | In-circuit work per insertion | Native storage | Notes |
|---|---|---|---|
| **Sparse Merkle tree** keyed by the 248-bit nullifier | 2 paths × 248 levels ≈ **496 permutations**, ≈ 43 k ALU ops (estimated from the measured per-level cost) | ~2 nodes per leaf | the key cannot be shortened (a key-prefix collision would make two distinct nullifiers collide → spurious double spend) |
| **Indexed Merkle tree** (Aztec style; append-only tree of sorted-linked-list leaves) | low-leaf membership + low-leaf update + empty-slot check + append = 4 paths × 40 levels + 3 leaf hashes = **163 permutations, 14 242 ALU ops** (measured, appendix A) | leaves in insertion order + cached upper levels | non-membership is "a leaf `L` with `L.value < v < L.next`"; duplicates inside a block are handled because insertions are sequential |
| **Sorted Merkle tree with range proofs** | non-membership is 1 path, but an insertion shifts every later position: the whole tree changes | — | only usable for static sets; rejected |
| RSA / class-group accumulators | — | — | not post-quantum, not hash-based; rejected |

**Choice: indexed Merkle tree (IMT).**

* Depth `NF_TREE_DEPTH = 40`. (A pool with 2^32 notes may need up to 2^34 nullifiers when all
  transactions are 8→2; 40 leaves ample headroom. Each extra level costs 4 permutations per
  insertion.)
* Leaf `(v, u)`: `v` the nullifier (8 elements), `u` the next larger nullifier in the set
  (`u = 0^8` means +∞). `leaf_hash = H2(v ‖ [DS_NFLEAF, 0], u ‖ [0, 0])`. Nodes use **`H2`** and
  wide digests, exactly as the note tree: no new assumption (D35), one permutation per level.
  Empty slot = `0^10`, empty subtrees `E_k` as for the note tree. No `next_index` field: it is
  not needed for soundness, only for lookups, which nodes do with a native index.
* Order: `v < w` lexicographically with element 7 most significant (each element canonical,
  `< p`). In-circuit by 31-bit decompositions (part of the measured 14 k ALU ops).
* Initial tree: sentinel leaf `(0^8, 0^8)` at index 0, `nf_count = 1`. A nullifier `0^8` can
  never be inserted (probability 2^-247).
* Insertion of `v` at `n = nf_count`: (1) `L = (lv, lu)` at index `i` opens to the root; (2)
  `lv < v` and (`lu = 0^8` or `v < lu`); (3) replace `L` by `(lv, v)`; (4) slot `n` is empty in
  the intermediate root; (5) write `(v, lu)` at `n`; `nf_count += 1`.
* The truncated-permutation compression of the proof-internal MMCS (D45, 12-element digests)
  costs the same here (13 896 ALU ops, 163 rows measured) but is invertible as a compression
  function on its own; `H2`'s zero lanes and feed-forward avoid that question. A later
  optimisation can move the path selects into the Poseidon2 table's native Merkle mode (≈ −90 %
  of the ALU ops of a path) once sibling sharing between the old and new path is exposed over
  the CTL bus; this is not needed for v1 (§5.2).

Native cost: ≈ 163 permutations per insertion (≈ 0.25 ms on one core), i.e. ≈ 20 s per day at
25 000 tx/day. Storage ≈ 37 B per nullifier (value + position in a sorted index) plus a cache of
the tree above level 6 (recomputing the bottom 6 levels from 64 leaves per update).

---

## 3. What the epoch circuit proves

### 3.1 Objects — D69

* **Transition proof `T_E`** (aggregator-internal, never on chain): a binary tree of node proofs
  over the epoch's *item stream* in chain order. Every node proof exports
  `D_in (12) ‖ D_out (12) ‖ P_E (12) ‖ limbs16(E) (4) ‖ 0^16` (56 elements). For the root:
  `D_in = R_{last(E−1)}`, `D_out = R_{last(E)}`.
* **Chain proof `C_E`** (the on-chain `EpochProof`, `system_id = 2`): exports
  `limbs16(E) (4) ‖ R_E (12) ‖ A_E (12) ‖ vk_C (12) ‖ limbs16(pd_agg) (16)` (56 elements), with
  `A_E = S12(DS_HIST, A_{E−1} ‖ P_E ‖ limbs16(E))`, `A_{−1} = 0^12`.

All relations share one statement width (56) so that a chain relation can use any
inner-profile relation as its structural template (§3.6).

### 3.2 Header records `P_E` (computed natively from headers)

For every height `h`:

```
rec_h = S12(DS_PREC, limbs16(h) (4) ‖ pack_fixed(block_id_h) (11) ‖ R_h (12) ‖ limbs16(F_min(h)) (8)
                     ‖ limbs16(W'_h) (4) ‖ limbs16(fees_h) (8) ‖ limbs16(cb_total(h)) (8) ‖ [k_h] (1)
                     ‖ limbs16(payout_0) … limbs16(payout_3) (16))                     72 elements
```

`P_E` = Merkle root (`Sponge12` nodes, D46 style) over the 1 024 slots
`j ↔ h = first(E) − ANCHOR_WINDOW + j` (heights `< 0` and `> last(E)` are zero digests). It
covers the 100 blocks before the epoch so that anchors into the previous epoch resolve. A lookup
is 27 permutations / 490 ALU ops (measured).

### 3.3 Running state and items

Inside an epoch the circuit carries a running state

```
ρ = (h, σ, acc) with acc = (fees_acc: u128, weight_acc: u64, cb_acc: u128, out_index, phase, q_new, q_mat, matured_left)
D(ρ) = R_h when acc is the "closed block" value, otherwise S12(DS_STATE, …ρ…)
```

The item stream of epoch `E`, starting from `ρ = (last(E−1), σ_{last(E−1)}, closed)`:

for each block `h ∈ E` (block 0 is genesis and is not processed):

1. **Open(h)**: `h ← h + 1`; if `h ≥ 60`, read slot `(h−60) mod 64` (`q_mat`, expected count).
2. **Matured(cm)** × n: append `cm` to the note tree (empty-slot check + new root, 64 `H2`),
   absorb into `q_mat`; after the last one `q_mat` must equal the slot value.
3. **Tx** × n_tx (shape 2→2 or 8→2), each:
   * verify the transaction proof in-circuit (as today) against its statement
     `(pool_id = 1, root, nf[], cm_out[2], fee, txid)`, `txid` free;
   * anchor: witness `a`, check `max(0, h − ANCHOR_WINDOW) ≤ a ≤ h − 1`; open `rec_a` in `P_E`,
     witness `σ_a` and check `S12(DS_STATE, limbs16(a) ‖ σ_a) = rec_a.R`; `root = σ_a.note_root`;
   * fee: witness `tier ∈ 0..4` (one-hot) and kind bits `fc0, fc1, reg`;
     `nominal = c_shape + 16·1120·(fc0 + fc1) + 16·1248·reg` (03 §3.5 sizes, 05 §5.8);
     `fee = FEE_TIERS[tier] · nominal · F_min(a)` with `F_min(a) = rec_a.F_min` and `fee < 2^64`;
   * insert every `nf[i]` into the IMT in order (§2.4);
   * append `cm_out[0]`, `cm_out[1]` to the note tree;
   * `fees_acc += fee`, `weight_acc += nominal`.
4. **CoinbaseOut(k, pd, v)** × n_out: `rho = S12(DS_CBRHO, limbs16(h) ‖ [k])`,
   `rcm = S12(DS_CBRCM, …)`, `cm = S12(DS_CM, pd ‖ limbs(v) ‖ rho ‖ rcm)` (D64 forms of 03 §3.6);
   `k < k_h` ⇒ `v = payout_k`, else `v ≥ MIN_COINBASE_OUTPUT`; `cb_acc += v`;
   `weight_acc += 16·(32 + varint_len(v))`; absorb `cm` into `q_new`.
5. **Close(h)**: open `rec_h`; check `fees_acc = fees_h`, `cb_acc = cb_total(h)`,
   `weight_acc + 16·(varint_len(n_out) + |extra_nonce|) = W'_h` (`|extra_nonce| ≤ 64` witness),
   `n_out ≥ k_h`, `n_out ≤ MAX_COINBASE_OUTPUTS`; write `q_new` (with `j = h`, `n = n_out`) into
   slot `h mod 64`; check `R_h(σ) = rec_h.R`; reset `acc` to closed.

`ρ` is committed as `D(ρ)` at every leaf boundary; inner nodes only compare digests.

### 3.4 Relations of the transition tree

All leaves keep **today's leaf profile** `[CONST 2^17, PUBLIC 2^11, ALU 2^17 (4 lanes),
Poseidon2 2^15, recompose 2^11, statement 1]` (so leaf prove times and the D58 soundness
analysis are unchanged). From the measurement (appendix A) a leaf with two 8→2 transactions and
the state operations would need ≈ 778 k ALU ops against a capacity of 524 k, so:

| Leaf | Content (every slot may be inactive; inactive = identity on `ρ`) | ALU ops (cap. 524 288) | Poseidon2 rows (cap. 32 768) |
|---|---|---|---|
| `L2` | 2 boundary slots, 2→2 tx, 1 boundary slot, 2→2 tx, 1 boundary slot | ≈ 357 k (68 %) | ≈ 21.4 k (65 %) |
| `L8` | 2 boundary slots, 8→2 tx, 2 boundary slots | ≈ 410 k (78 %) | ≈ 13.4 k (41 %) |
| `BL` | 32 boundary slots | ≈ 362 k (69 %) | ≈ 7 k (21 %) |
| `CL` | 64 coinbase slots (each `Matured` or `CoinbaseOut`) | ≈ 215 k (41 %) | ≈ 4.3 k (13 %) |

A *boundary slot* is `Close(h) + Open(h+1)` with up to 2 inline coinbase outputs and 2 inline
matured commitments (≈ 215 permutations, ≈ 11 k ALU ops, estimated from the measured gadgets);
larger coinbases (P2Pool payouts, up to 1 024 outputs) continue in `CL` leaves. The aggregator
packs the stream greedily; any packing is valid because only state chaining is checked.

* **Inner relations `I_k`, `k = 2 … 24`**: as today (pinned child commitments, one-hot over the
  four leaf relations at level 2, padding flag), but the combine is
  `check L.D_out = R.D_in, L.P = R.P, L.E = R.E; export (L.D_in, R.D_out, P, E)` — no hashing.
  With the padding flag the right child is ignored and `D_out = L.D_out`.
* The tree root is any `I_k` with `k ≥ 2` (one-leaf epochs use `I_2` with padding), so `C`
  verifies roots of a single profile.
* `MAX_EPOCH_TXS = 16 000 000` (consensus, body rule): with one leaf per transaction in the worst
  case plus `BL`/`CL` leaves the tree stays within `MAX_DEPTH = 24`. An epoch can therefore always
  be proven; under D65 an unprovable epoch would stall the chain of proofs.

### 3.5 Chain relations `C` and `B` (cyclic recursion)

`C` verifies two inner-profile proofs:

1. `prev`: a proof of `B` or of `C` — one-hot over `{commit(B)` (constant), `vk` (public input)`}`;
   constrain `prev.vk = vk`, `prev.E + 1 = E`;
2. `t`: a transition root — one-hot over `{commit(I_2) … commit(I_24)}` (constants);
   constrain `t.E = E`, `t.D_in = prev.R`;

and exports `(E, R = t.D_out, A = S12(DS_HIST, prev.A ‖ t.P ‖ limbs16(E)), vk, pd_agg)`.
`pd_agg` is a free public input bound by Fiat–Shamir (as today).

`B` (epoch 0) has the same tables and statement layout; its first slot verifies a copy of `t`
(ignored), and it constrains `E = 0`, `t.D_in = R_0` (constant), `A = S12(DS_HIST, 0^12 ‖ t.P ‖ 0)`.
`vk` is passed through unconstrained (the verifier pins it).

The verifier of a chain proof checks `vk = VK_C` (the pinned commitment of `C`) and the relation
key is that of `C` (or `B` for `E = 0`). Cyclic recursion avoids the self-reference problem by
taking `vk` as a public input instead of a constant; building `C` needs a template for its own
child structure, which is any relation with the inner profile and the 56-element layout
(e.g. `B`), because the vendored verifier circuit depends on the child's table structure and not
on its commitment (inner relations already differ only in the commitment, D57). **This is the
main implementation risk** (P0 in §11). *P0 result: the cycle works on the vendored stack
without changes, with `T` as the structural template; see §13.*

Cost of `C`: one inner node plus 3 permutations — measured inner node 0.95 s run + 2.2–3.4 s
prove (36 threads), 1.0 + 5.3 s (8 threads), 1.0 + 34.4 s (1 thread), ≈ 3.5–4.5 GB RAM; proof
≈ 1.46 MB; native verification ≈ 0.1 s.

### 3.6 Relation to the PoW chain

A node that has validated the header chain (PoW, timestamps, ASERT and the header rules of §2.2)
accepts `C_E` iff it verifies under the pinned key with the statement
`(E, state_root of header last(E), A_E computed from headers, VK_C, pd_agg)`. Hence:

* the state `R_E` is bound to a PoW-covered header;
* every block of epochs `0 … E` entered the proof through `rec_h` (block id, state root,
  economics), so the proof cannot be about another header chain;
* a full node additionally checks `state_root` natively in every block, so on an honest-majority
  chain the roots in headers are correct regardless of the circuit (§8.1).

### 3.7 Validity of an epoch proof in a block (replaces 05 §5.10 first items)

A block at height `h` with `k_h > 0` carries `k_h` `EpochProof`s (in the prunable part of the
body, committed by `epoch_root`) for the epochs `E_i = epochs_proven_{h−1} + i` in order; each
must verify as in §3.6, and coinbase output `i` pays `(pd_agg_i, payout_i)`. Nothing else
(no `S_E`, no `m`, no leaf shapes; D60 is obsolete).

### 3.8 What the proof does and does not cover

The circuit proves the existence of block bodies consistent with the header records that
satisfy every **state rule**: transaction proofs, nullifier uniqueness, anchors, implied fees,
weight, coinbase amounts and maturity, supply (`G`) and aggregator payouts, the note tree and
the nullifier set. It does **not** prove properties of the **byte encodings** of historical
bodies: `tx_root` / `witness_root` / `epoch_root` against the bodies, `txid` against the
transaction bytes, canonical encodings, first-contact ciphertext lengths, the registry-record key
check (05 §5.9), `WITNESS_MAX`, and *who* a coinbase pays (the amounts are proven).

These rules do not affect the state. A node that syncs from a proof therefore accepts exactly the
chains whose state is valid; it differs from a full validator only on a chain that contains a
block whose body encoding is invalid but whose state transition is valid — which requires a
dishonest hash-power majority for more than an epoch and gains the attacker nothing but a split
between old and new nodes. D61 already accepted the same gap for `witness_root`.

The gap is closed by every node that has the bodies: **`HISTORY` nodes replay permanent bodies
natively** (D72) — `tx_root`, encodings and the full state transition without witnesses — and
compare `R_h` at each proven epoch boundary. A mismatch makes the offending block invalid for
that node (disconnected, as D61's fallback does today). Binding the SHA3 roots inside the circuit
is possible with the vendored Keccak table but is a separate trade-off (open question 1).

---

## 4. Liveness and incentives — D70

### 4.1 Claims in order; proofs are prunable

* A block may claim only the next unproven epochs (`epochs_proven` in the header). Each claim
  carries its `C_E`. The reward of each claimed epoch is its own `AGG[E]` (3 % of the epoch's
  emission + 50 % of its fees, D18, D367; 1 % + 25 % before).
* **The rollover rule (`AGG[E+1] += AGG[E]` for transaction-free epochs) is removed**: every
  epoch changes the state (coinbase maturity), needs a proof and is paid by its own reward.
* `EpochProof` bytes move from the permanent body to the prunable part (with the witnesses).
  Their weight becomes a constant `EPOCH_PROOF_WEIGHT = 1 600 000` units per claim, with
  `|proof| ≤ 1 600 000` bytes (replaces `MAX_EPOCH_PROOF_BYTES`; measured proofs are
  ≤ 1 466 864 bytes); `incl_i = min(AGG[E_i],
  F_min(h)·EPOCH_PROOF_WEIGHT)`. A constant makes the weight provable without the proof bytes,
  and `min` guarantees that no epoch can become unclaimable (which would stall the chain).
* Theft: `pd_agg` sits only in `C_E`. The expensive `T_E` never leaves its aggregator, so a
  relayed `C_E` cannot be re-wrapped for another `pd_agg` (malleability of `C_E` itself is Q3, as
  today). *Superseded by D76 (§4.5): payee lists bound in every node statement.*

### 4.2 Parallelism and the sequential step

* `T_E` depends only on chain data and `R_{last(E−1)}`, which every full node computes natively.
  It can be proven for any epoch as soon as its blocks are final enough (`last(E) +
  EPOCH_MIN_DEPTH`), in parallel with other epochs, and its subtrees on different machines.
* Only `C_E` is sequential: once `C_{E−1}` is known (pending pool or chain), `C_E` is one inner
  node (≈ 4 s on the server, ≈ 7 s on 8 threads, ≈ 35 core-seconds). An aggregator that
  pre-proved `T_{E+1}, T_{E+2}, …` claims them minutes after `C_E` appears, up to
  `MAX_EPOCH_PROOFS_PER_BLOCK = 4` per block.
* A pending `C_{E+1}` can be verified and relayed before `C_E` is in a block (its statement is
  header-derived); miners include `C_E` first. At most one pending proof per epoch is relayed
  (06 §6.3, unchanged).

### 4.3 Empty epochs

An epoch without transactions is 720 boundary slots → 23 `BL` leaves + 22 inner nodes + `C`:
≈ 2 min on the 36-thread server, ≈ 3.5 min on 8 threads, ≈ 19 core-minutes single-threaded. Its
reward is 1 % of 720 blocks' emission (≥ 4.3 coin at the tail, ≈ 250 coin at launch), several
orders of magnitude above the inclusion fee; aggregators of later epochs are additionally
motivated because their own rewards wait for it.

### 4.4 Stalls

If no `C_E` arrives:

* nothing in block validation depends on it; `AGG[E]` stays claimable;
* witnesses of `E` and later epochs are kept by every node (the pruning rule only deletes
  witnesses of proven epochs, §7.1), so validity never depends on a missing proof;
* new nodes sync from the snapshot of the last proven epoch and validate all later blocks with
  witnesses (more bandwidth, same security);
* the node reports the proof lag (RPC) and warns when it exceeds 3 epochs.

There is deliberately no consensus deadline: it cannot force a proof, and any penalty would be
paid by miners who cannot prove. A *permanently* unprovable epoch can only come from a
disagreement between the native and the in-circuit verifier or transition (a consensus bug, fixed
by an upgrade: 08 §8.7). `MAX_EPOCH_TXS` (§3.4) removes the only legitimate cause.

### 4.5 Reward split among provers (D76, added after the spec was written; positional since D83)

User decision D76: the epoch's payout is split in the protocol among the provers of the epoch's
tree, by fixed work units (`U_LEAF = 2`, `U_INNER = 5`, `U_CHAIN = 5`, from the measured
15 / 35 / 35 core-seconds of §5.2). Amended the same day to **positional payees** (user decision;
sub-decisions D83, D84). Normative text: 04 §4.5.3, §4.5.7, 05 §5.7, §5.10.

* **Canonical shape.** Packing v1 (the overlay's greedy rule) is consensus: it defines the leaf
  count `n(E)`, computed natively from permanent bodies. The tree is the left-complete tree over
  `n` leaves with root level `d = max(2, 1 + ⌈log2 n⌉)`; node statements carry the leaf count `c`
  and `d` (`… ‖ Y ‖ [c] ‖ [d] ‖ 0^2`), inner nodes check the shape, `C` exports `n` and `d`, the
  verifier pins them.
* **Payee positions.** The ≤ 64 task positions at level `K = max(1, d − 6)`, every position above
  them and the chain step: at most 64 + 63 + 1 = 128 by construction. Nodes below `K` export
  `Y = 0^12` and carry no `pd`.
* **Commitment.** Task: `Y = S12(DS_PAYEE, pd)`; above: `S12(DS_PAYEE, pd ‖ Y_L ‖ Y_R)` (padded:
  `pd ‖ Y_L`); chain: `S12(DS_PAYEE, pd ‖ t.Y)`. No sorting, merging or multiset check.
* **Binding.** Changing a position's `pd` needs new proofs of that node and of all its ancestors;
  a task position needs its two children (kept by the task prover) or the whole task, so
  assemblers of upper nodes cannot strip task payees. Duplicated work stays possible, like mining.
* **Payout.** The `EpochProof` carries `n` and the positional `pd` list (level-major, chain last);
  the claiming block repeats it as one payee output per position plus `n` in the coinbase; units
  are computed natively per position from `n` (a task position gets its whole subtree's work);
  position `p` gets `floor(payout · u_p / U(n))`, the remainder to the position with the most units.
  The circuit proves each claim's group sum only; the split is a native body rule. The payee
  section (≤ 5.4 KB per claim) is covered by `EPOCH_PROOF_WEIGHT` (1 700 000).
* **Lost.** Provers of nodes below the task level are not paid by the protocol (a task is proven
  by one party or a sub-pool).
* **Cost.** Like the P0 placeholder (§13.1): ≲ 6 Poseidon2 rows and ≲ 200 ALU operations per node;
  profiles, statement width, proof size and verification time unchanged.
* **Privacy.** Payee `pd` and units are public; aggregator software SHOULD use a fresh
  subaddress per epoch and job (07 §7.8).

---

## 5. Aggregator cost

### 5.1 Added in-circuit work (appendix A: measured gadgets on the production table)

| Operation | Poseidon2 rows | ALU ops |
|---|---|---|
| note append (`H2`, depth 32: empty-slot check + new root) | 64 | 3 222 |
| nullifier insertion (IMT, `H2`, depth 40) | 163 | 14 242 |
| header-record lookup in `P_E` (depth 10, 72-element record) | 27 | 490 |
| coinbase commitment (`rho`, `rcm`, `cm`, range check of `v`) | 5 | 124 |
| **per 2→2 transaction** (2 nullifiers, 2 appends, anchor + `σ_a` opening, fee) | **≈ 485** | **≈ 37 k** |
| **per 8→2 transaction** | **≈ 1 463** | **≈ 122 k** |
| per boundary slot (2 + 2 inline coinbase commitments, queue update, checks) | ≈ 215 | ≈ 11 k |

For comparison, verifying one transaction proof in-circuit costs ≈ 9.8 k rows / 120 k ALU ops
(2→2, from `L22`) and ≈ 11 k / 244 k (8→2, from `L88`). The state transition adds ≈ 5 % rows
and ≈ 30 % ALU ops for 2→2, ≈ 13 % / 50 % for 8→2 (nullifier insertion dominates). Measured
production relations: `L22` 239 430 ALU ops / 19 520 Poseidon2 rows, `L88` 488 720 / ≈ 22 k,
`I02` 656 663 / 89 384.

*P0 (§13.5), measured inside real leaves: per 2→2 transaction +35.8 k ALU ops / +938 Poseidon2
rows, per 8→2 +121.9 k / +2 906 rows, with `Sponge12` trees (2 rows per level) because `H2`
needs a vendor patch (§13.4); with `H2` the rows are those of this table. `L2` uses 59 % of the
leaf ALU capacity and 68 % of the Poseidon2 rows, `L8` 70 % / 45 %.*

### 5.2 Prove time

*Measured in P0 (§13.6, §13.7): ≈ 3.1 s per transaction on 36 threads, ≈ 6.1 s on 8 threads;
chain step ≈ 3.7 s / 6.5 s; the estimates below are confirmed.*

Node prove times are fixed by the profiles (strict heights), which do not change; witness
generation ("run") grows with the op count (leaf ≈ 0.3 → 0.4 s). Per node (server, Xeon E5-2695
v4, `m8-bench.log`): leaf ≈ 1.55 s / inner ≈ 3.3 s (36 threads), 2.7 / 6.3 s (8 threads),
15 / 35.4 s (1 thread).

| | today (36 thr / 1 thr) | D65 (36 thr / 1 thr) |
|---|---|---|
| per 2→2 tx (paired in `L2`) | 2.4 s / 25 core-s | 2.4 s / 25 core-s |
| per 8→2 tx | 2.4 s / 25 core-s (paired in `L88`) | 4.9 s / 50 core-s (own `L8` leaf) |
| per tx, mix 85 % 2→2 / 15 % 8→2, +10 % pairing loss | 2.4 s / 25 core-s | **≈ 3.0 s / ≈ 31 core-s** (+24 %) |
| fixed per epoch: block boundaries | 0 | 0 if `m ≥ 360` (absorbed in tx leaves), else ≤ 2 min |
| fixed per epoch: chain step `C_E` | 0 | ≈ 4 s / 35 core-s, ≈ 4.5 GB RAM |
| empty epoch | no proof | ≈ 2 min / ≈ 19 core-min |

Per epoch at **25 000 tx/day**: one 36-thread job ≈ 21 h; four concurrent 9-thread jobs ≈ 14 h;
25 single-thread jobs (112 GB RAM) ≈ 8.6 h. One server keeps up with ≈ 70 000 tx/day, more
servers split subtrees. Critical path (tree depth ≈ 14 levels × 3.3 s + `C`): ≈ 1 minute.

**Desktop (estimate, not measured: local builds are not allowed in this session).** An
8-core/16-thread desktop (e.g. Ryzen 7 5700X, 32 GB) has ≈ 1.5–1.7× the per-thread speed of the
server's 2.1 GHz Broadwell cores; RAM limits it to ≈ 6–9 concurrent jobs (inner ≈ 4.5 GB, leaf
≈ 1.4 GB). ≈ 31 server-core-seconds per transaction then give **≈ 25 000–40 000 tx/day**; a
16-core/64 GB machine ≈ 2×. Uncertainty ±50 %; to be measured on such a machine (§11, S4).

### 5.3 Decentralization

* The sequential part is one cheap node per epoch; the expensive part stays embarrassingly
  parallel and independent across epochs. No operator needs to keep up with the chain alone: an
  aggregator can prove any subset of epochs.
* Leaf profiles are unchanged: the same 1.4–4.5 GB per job as today, so ordinary desktops remain
  viable.
* Full nodes do no proving: they verify one chain proof per epoch (0.1 s) and compute `σ`
  natively (≈ 20 s/day at 25 000 tx/day).
* Further reductions if needed (none required for v1): IMT paths in the Poseidon2 table's Merkle
  mode (≈ −100 k ALU ops per 8→2 transaction, would let 8→2 pair again); a cheaper root
  profile. Reward splitting between subtree provers is in v1 (D76, §4.5).

---

## 6. Sync protocol — D71

### 6.1 Procedure for a new node

1. **Headers**: download and check the header chain (PoW, timestamps, ASERT, header rules of
   §2.2, which now include weights and economics) — ≈ 213 B per block, ≈ 56 MB per year.
2. **Chain proof**: pick `E*` = the highest epoch claimed on the best header chain (or the
   highest for which a valid `C_E` is offered, `E ≤` that claim count); fetch `C_{E*}`
   (`GetChainProof`), verify it against `state_root(last(E*))` and `A_{E*}` computed from the
   headers (≈ 4 s per year of headers for the `P_E` roots, 0.1 s for the proof).
3. **Snapshot** at `last(E*)` from `SNAPSHOT` peers: manifest first (`σ` must hash to
   `state_root`; the note frontier must give `note_root` with `note_count`; the queue's 60 lists
   must give `cbq_root`; the chunk roots must give `nf_root`), then nullifier chunks in parallel
   from several peers, each verified on arrival against its chunk root.
4. **Tail**: download blocks `last(E*) + 1 …` with witnesses and validate them fully, as a live
   node does (06 §6.4). These are blocks of unproven epochs or of epochs proven less than
   `PRUNE_DEPTH` ago, which every honest node keeps.
5. Optional (`HISTORY` role, default): backfill permanent bodies from genesis from `HISTORY` peers
   in the background, check them against `tx_root`, replay them natively without witnesses and
   compare `R_h` at every proven boundary (§3.8, D72).

### 6.2 Snapshot format

```
SnapshotManifest {
  epoch          : varint          E*
  block_id       : 32 B            last(E*)
  sigma          : σ               (§2.3, 40 field elements)
  frontier       : [wide digest; popcount-dependent ≤ 32]   left siblings of the next note slot
  cbq            : 60 × (n: varint, n × wide digest)        coinbase commitments of the last 60 blocks
  n_chunks       : varint          ceil(nf_count / 2^16)
  chunk_roots    : [wide digest; page]                     paged, ≤ 2^16 per message
}
SnapshotChunk {
  epoch : varint, index : varint, n : varint (≤ 2^16),
  leaves: n × (value: 32 B, next: 32 B)                    IMT leaves index·2^16 … in insertion order
}
```

A chunk is the subtree of height 16 at position `index`; its root must equal
`chunk_roots[index]` (64 B per leaf so that each chunk verifies alone — with values only, a
receiver could compute the `next` fields only after the whole set has arrived and could not tell
which peer sent a bad chunk). Chunks are ≤ 4 MiB.

### 6.3 Sizes (25 000 tx/day, 85 % 2→2, 15 % 8→2 ⇒ ≈ 2.9 nullifiers per tx)

| Item | per year | after 5 years |
|---|---|---|
| headers | 56 MB | 0.28 GB |
| nullifiers (26.5 M/year) in the snapshot (64 B) | 1.7 GB | 8.5 GB |
| manifest (frontier, queue, chunk roots) | < 1 MB | < 5 MB |
| **snapshot total** | **≈ 1.7 GB** | **≈ 8.5 GB** |
| tail with witnesses (≈ 1 epoch, 266 KB/tx) | ≈ 6.7 GB (constant) | ≈ 6.7 GB |
| for comparison: permanent history (≈ 430 B/tx incl. 20 % first contacts) | ≈ 3.9 GB | ≈ 20 GB |

### 6.4 P2P messages (06 §6.2, §6.7)

| Type | Message | Body | Bound |
|---|---|---|---|
| `0x50` | `GetSnapshotManifest` | `epoch ‖ start` (chunk-root page) | — |
| `0x51` | `SnapshotManifest` | as §6.2, chunk roots `start …` | frame |
| `0x52` | `GetSnapshotChunk` | `epoch ‖ index` | — |
| `0x53` | `SnapshotChunk` | as §6.2 | `n ≤ 65 536`, 4 MiB |
| `0x54` | `GetChainProof` | `epoch` | — |
| `0x55` | `ChainProof` | `EpochProof` | 1 600 000 B + 48 B |
| `0x56` | `GetStateFields` | `block_id ‖ n` | `n ≤ 2 000` |
| `0x57` | `StateFields` | `n × σ` (160 B each) for consecutive blocks | frame |

An unavailable snapshot or proof is answered with an empty reply (like `Witness`). Services
(06 §6.2): `FULL` 0, `ARCHIVE` 1 (all witnesses), **`HISTORY` 2** (all permanent bodies; replaces
`PRUNED`), `REGISTRY` 3, `ONION` 4, `I2P` 5, **`SNAPSHOT` 6**.

**Budgets (06 §6.8 additions):** `GetSnapshotChunk` token bucket 16 burst / 4 per second per peer;
at most 4 peers served snapshot data at once (others get empty replies); chunks count against
the outgoing byte budget; a receiver keeps at most 64 chunks in flight (256 MiB) and verifies
each on arrival (wrong data: 50 points; a manifest not matching `state_root`: 100). The
manifest's queue lists are bounded by `60 × MAX_COINBASE_OUTPUTS`. `GetChainProof` 8 / 1 per
second. Verification of chain proofs counts against the existing verification limit.

`SNAPSHOT` nodes keep the snapshot of every proven epoch whose last block is within
`undo_horizon + EPOCH_LEN` of the tip (≤ 3 boundaries): the live IMT plus an undo log of the
`next` fields changed since (≈ 37 B per nullifier inserted since), and the corresponding chain
proofs.

### 6.5 What it replaces (D61/D62) — code to delete

* `crates/kd-node/src/net/backfill.rs` (whole module) and its use in `net/manager.rs` (state,
  `backfill_tick`, `on_backfill_witness`, `on_backfill_checked`, `Event::BackfillChecked`).
* `crates/kd-node/src/net/sync.rs`: the witnessless download decision (`prune_rule`,
  `unwitnessed` flags, `witnesses_may_be_pruned` use); `net/mod.rs` trait methods
  `submit_block_unwitnessed`, `prepare_backfill`, `commit_backfill`.
* `crates/kd-node/src/node.rs`: `witnesses_may_be_pruned`, `submit_block_unwitnessed`,
  `NodeError::{WitnessesRequired, Unverified}`, `STATUS_UNVERIFIED`, the `unverified` map and
  `unverified_count/epochs/blocks/entry`, `PreparedBackfill`, `prepare_backfill`,
  `commit_backfill`, `reject_unverified`, `verified_by_proofs`, the unverified branches of
  `replay`/`connect`/`disconnect`, the template refusal on unverified chains; `rebuild_to`
  (replay from genesis) is replaced by a rebuild from the base snapshot.
* `crates/kd-node/src/rpc.rs`: the unverified count in `get_info` (replaced by proof lag).
* `crates/kd-consensus/src/state.rs`: `epoch_stmts`, `epoch_shapes`, `epoch_statements`,
  `epoch_shapes()`, `unproven_epochs` (replaced), `carry_at` and the rollover, the `HashSet`
  nullifier set, `check_epoch_proof` (rewritten); `ConsensusCrypto::{statement_hash,
  statement_root, statement_tree_root}`.
* `kd-core::statement::EpochStatement` (`S_E`, `S_E'`, `leaf_shapes`, D60).
* `crates/kd-epoch`: statement tree, `Binding`, leaf modes, `keys_v1.rs` (all 27 keys are
  regenerated), the depth-1 leaf-key rule.
* `crates/kd-aggregator`: statement fetching (replaced by item-stream assembly).
* Tests and docs of D61/D62 (`docs/testnet.md` sync section, sync-without-witnesses tests).

---

## 7. Pruning and history

### 7.1 What a node keeps

| Data | `FULL` (every node) | `HISTORY` (default) | `ARCHIVE` | `SNAPSHOT` (default) |
|---|---|---|---|---|
| headers | all | all | all | all |
| state `σ` + IMT + frontier | tip, with per-block undo within `undo_horizon` | same | same | + ≤ 3 boundary snapshots |
| permanent bodies | blocks after the base snapshot | **all** | all | — |
| witnesses | blocks of epochs not yet covered by a chain proof `PRUNE_DEPTH` deep | same | **all** | — |
| chain proofs | latest + those within `undo_horizon` | same | all | same |

Pruning rule (05 §5.10): witnesses of epochs `≤ E` may be deleted once a block claiming `E` (or a
later epoch) is `PRUNE_DEPTH` deep; `PRUNE_DEPTH ≥ undo_horizon` (D63) stays. A state-only node
(`--state-only`) advances its base snapshot to newer proven boundaries once they are
`undo_horizon` deep and then deletes older bodies.

### 7.2 Who serves history

Wallets need permanent bodies (detection by tags / KEM over all outputs since the birthday, own
spends by nullifier). The reference node keeps them by default (`HISTORY`; ≈ 3.9 GB/year at
25 000 tx/day) and replays them (§3.8); `--state-only` is for operators who only validate. Light
wallets and restores select `HISTORY` peers (06 §6.6).

### 7.3 Wallets

* **Restore from seed** (07 §7.4): unchanged algorithm; bodies from the birthday come from
  `HISTORY` peers; the wallet verifies them against `tx_root` and its recomputed `note_root`
  against `state_root` via `StateFields` (`σ_h` hashing to the header's `state_root`).
* **Light wallets** (06 §6.6): as today, except that `note_root` is checked through `σ_h`
  (160 B per checked block) instead of a header field. A light wallet may also verify the latest
  chain proof (0.1 s) and so need no trust in full nodes for transaction validity up to `E*`.
* No nullifier non-membership queries are offered (they would reveal which notes a wallet owns).

---

## 8. Reorgs

* Claims are made at `≥ last(E) + EPOCH_MIN_DEPTH`; a reorg that replaces blocks of `E` also
  disconnects the claim (as today). Disconnected `C_E` return to the pending pool (D63); a
  pending `C_E` whose `A_E` no longer matches the chain is dropped.
* Undo per block: note count/root, the appended IMT leaves, the previous `next` of each low leaf,
  the queue slot. Economics need no undo (header-derived).
* `PRUNE_DEPTH ≥ undo_horizon` (D63) keeps "a reorg never disconnects the proof of a pruned
  epoch".
* A snapshot at `last(E*)` stays valid as long as that block is on the chain; its `R` and `A`
  bind it to the branch. A node whose base snapshot is disconnected (only possible for a freshly
  synced node, by a reorg deeper than `tip − last(E*)` but within `undo_horizon`) re-syncs from an
  older boundary snapshot, which `SNAPSHOT` nodes keep for exactly this window (§6.4).

---

## 9. Security analysis

### 9.1 Soundness of chaining

* Each step verifies exactly one previous chain proof and one transition root; the per-proof
  soundness error is that of the node proofs (≥ 128 proven bits, D58; 165 queries per the user's
  D58 review). An adversary must break some step; with `q` proof attempts its success probability
  is ≤ `q · 2^-128` independently of the chain length: **the security level does not decay with
  depth** under the standard assumption below.
* **Caveat (honest).** Recursive composition needs *knowledge* soundness (the prover "knows" the
  previous proof), and for unbounded depth no proof of security is known for hash-based
  recursion: the extractor argument of recursive composition degrades with depth (Valiant 2008;
  Bitansky–Canetti–Chiesa–Tromer 2013 restrict to constant depth), and the in-circuit verifier
  replaces the random oracle by the concrete Poseidon2, so the ROM/QROM analyses of BCS/Micali
  (Chiesa–Manohar–Spooner 2019) do not apply to the recursive statement; Chiesa–Ojha–Spooner
  (Fractal, 2020) and the PCD-from-accumulation line (Bünz–Chiesa–Mishra–Spooner 2020) give
  security only under this heuristic instantiation and for bounded depth. Every deployed recursive
  chain (Mina, Plonky2/3 cyclic recursion, rollup recursion) relies on the same heuristic. This
  goes into 08 §8.6 as an open item next to Q3.
* **Defence in depth** (replaces 08 §8.5 item 5): every full node computes `σ` natively and
  rejects a block whose `state_root` is wrong. On an honest-majority chain a forged proof is
  useless (it would have to reproduce the honest `R_E` from the honest `R_{E−1}` with a different
  transition — a hash collision). Exploiting a circuit soundness bug therefore still requires
  out-mining the honest chain for more than an epoch, as today. What D65 changes: a node synced
  from a proof cannot detect an invalid *history* without `HISTORY` replay (§3.8).
* Differential tests native ⇄ in-circuit transition (every native rejection must be an in-circuit
  rejection) become as important as the D47 recursion tests.

### 9.2 Binding of the state to the chain

`R_E` is the header's `state_root`; `A_E` hashes every block id and header record since genesis;
`C_E` checks `t.D_in = prev.R` and per-block `R_h` against `rec_h`. A proof for another branch
fails `A_E`. Statement replay across epochs fails `E` and `A_E`.

### 9.3 DoS

* Snapshot manifests are verified against a PoW-covered `state_root` and a verified chain proof
  before any chunk is requested; every chunk verifies on arrival; bounded in-flight data.
* Serving: token buckets, ≤ 4 concurrent snapshot peers, outgoing budgets (§6.4). Snapshot reads
  are sequential 4 MiB reads.
* Chain proofs: ≤ 1.6 MB, verified under the global verification limit; at most one pending per
  epoch.
* Header-only economic rules let a node reject an over-weight or over-paying block before its
  body.

### 9.4 Privacy

Nullifiers, note commitments and their order are public data already. Snapshots add nothing.
`StateFields` requests reveal a block range (as header requests do). Nullifier non-membership
proofs are not offered.

---

## 10. Spec impact and decisions

### 10.1 Sections to change

| Section | Change |
|---|---|
| README | design summary items 4, 5, 8 (state proofs, prunable epoch proofs, nullifier tree); decision entries below; Q13 closed |
| 01 §1.1–1.2 | new domain constants; `H2` also for the nullifier tree; `Sponge12`/D64 uses (`R_h`, records, queue, `A_E`) with their lengths |
| 03 §3.6 | coinbase payout outputs (`payout_i`, may be 0) |
| 04 §4.1 | Fiat–Shamir inputs of epoch proofs = the 56-element statements |
| 04 §4.5 | rewritten: item stream, running state, leaves `L2, L8, BL, CL`, inner `I_2 … I_24` (state chaining), chain relations `B`, `C`, keys (≈ 29 relations), parameters (profiles unchanged, 165 queries) |
| 05 §5.1 | `NF_TREE_DEPTH = 40`, `CBQ_SLOTS = 64`, `EPOCH_PROOF_WEIGHT`, `MAX_EPOCH_TXS`; `MAX_EPOCH_PROOF_BYTES` replaced |
| 05 §5.2 | header (§2.2), body split (epoch proofs prunable), header size |
| 05 §5.3 | state `σ`, `state_root`, IMT, queue; header-derived quantities |
| 05 §5.4 | header rules vs body rules; `state_root` check; nullifier check via IMT |
| 05 §5.7 | `G` and `AGG` from headers, in-order claims, `incl_i = min(…)`, rollover removed |
| 05 §5.8 | weight of epoch proofs = `EPOCH_PROOF_WEIGHT` per claim |
| 05 §5.10 | rewritten: epoch proofs, pruning, sync from snapshot; D61 text removed |
| 05 §5.11 | genesis `state_root`, new header fields |
| 06 §6.2, §6.7 | messages `0x50–0x57`, services `HISTORY`, `SNAPSHOT` (no `PRUNED`) |
| 06 §6.5, §6.6 | bandwidth; light wallets via `StateFields` |
| 06 §6.8 | snapshot/chain-proof budgets; header economic checks before bodies |
| 06 §6.9 | rewritten (snapshot sync) |
| 07 §7.4 | restore through `HISTORY` peers |
| 08 §8.2, §8.5, §8.6 | validity of history = PoW + chain-proof soundness (+ `HISTORY` replay); item 5 rewritten; new open item "unbounded recursion heuristic"; Q7 updated |

### 10.2 Decision entries

| # | Decision | Alternatives |
|---|---|---|
| **D65** (user) | Mina-style succinct state in v1: each epoch proof proves the state transition and recursively the previous epoch proof; new nodes verify the latest proof and download the state. | — |
| D66 | Header carries `state_root` (replaces `note_root`), `weight`, `fees`, `generated`, `epochs_proven`; all economics are header-derived; new header-only rules. | economics in the proven state with in-circuit 256-bit arithmetic and medians; state root only at epoch boundaries (weaker defence in depth, no light-client state checks) |
| D67 | Proven state `σ` = note tree (root, count), nullifier IMT (root, count), coinbase-maturity queue (64 slots); `R_h = S12(DS_STATE, h ‖ σ)`. | frontier inside `σ` (larger statement, no gain); coinbase digest in headers instead of the queue (+48 B per header) |
| D68 | Nullifier set = indexed Merkle tree, depth 40, `H2` nodes, leaves `(value, next)`. | sparse Merkle tree (3× the permutations); sorted tree (no cheap insertion); truncated-permutation nodes (same cost, invertible compression) |
| D69 | Epoch proof = transition tree `T_E` (state chaining, header records `P_E`, existence-of-bodies semantics) + chain proof `C_E`/`B` (cyclic, `vk` as public input); only `C_E` on chain; leaf family `L2, L8, BL, CL` on the unchanged leaf profile. | `T` root verifies the previous proof directly (same cost, no separate object); per-epoch proofs verified one by one by syncing nodes (O(epochs) download, no recursion); larger leaf ALU profile keeping 8→2 pairs |
| D70 | Claims in epoch order; per-epoch `AGG[E]` without rollover; epoch proofs prunable with constant `EPOCH_PROOF_WEIGHT`; `incl = min(AGG, F_min·EPOCH_PROOF_WEIGHT)`; no deadline. | independent per-epoch claims with off-chain chaining (open question 2); keep the rollover (empty epochs then unpaid but still needed) |
| D71 | Sync = headers → latest chain proof → verified snapshot chunks (64 B/leaf) → tail with witnesses; messages `0x50–0x57`; services `HISTORY`, `SNAPSHOT`; D61/D62 machinery removed. | values-only chunks (half the size, verification only after the whole set); keep D61 as a second sync mode (two code paths) |
| D72 | `HISTORY` nodes (default) replay permanent bodies natively and compare `R_h` at proven boundaries; a mismatch invalidates the block. | no replay (state-only guarantee for everyone); in-circuit SHA3 (open question 1) |
| D73 | Coinbase weight proven exactly (in-circuit `varint_len`), no change to the weight formula except the constant epoch-proof weight. | nominal coinbase weight (simpler circuit, changes fees slightly) |
| D74 | `MAX_EPOCH_TXS = 16 000 000` so that every epoch is provable within `MAX_DEPTH`. | larger `MAX_DEPTH` (more relations) |

---

## 11. Implementation plan

| # | Milestone | Crates | Exit criteria / tests | Effort |
|---|---|---|---|---|
| P0 | **Risk prototype** (before the spec is changed) — **done, GO (§13); `H2` vendor patch needed before S4** | `kd-epoch` (branch), build server | cyclic `C`/`B` relations build with an inner-profile template and prove a 3-epoch chain over dummy transition roots; negative tests: wrong `vk`, wrong `E`, wrong `D_in`, child of an unpinned relation; IMT + note-append gadgets inside a real `L2`/`L8` leaf within the profile; desktop timing of leaf/inner/`C` on an 8-core machine | 1–1.5 weeks |
| S1 | Spec | `spec/` | all sections of §10.1; decision entries; `docs/state-of-project.md` | 3–4 days |
| S2 | State and economics | `kd-core` (IMT, `σ`, records), `kd-consensus` | header fields and rules, header-derived economics module, IMT with property tests (random insert sequences vs a sorted set), `R_h` vectors; independent Python reference (`refimpl/`, written from the spec) for IMT, `R_h`, `rec_h`, `P_E`, `A_E`, economics | 2 weeks |
| S3 | Storage | `kd-storage` | persistent IMT, per-block undo, boundary snapshots + undo logs of `next`, base snapshot; crash-recovery tests | 1 week |
| S4 | Circuits — **done (2026-10-22, branch `s4`; `docs/benchmarks/epoch-aggregation.md` §11, `epoch-params.md`)** | `kd-epoch` | gadgets; `L2, L8, BL, CL`; `I_k` with state chaining; `B`, `C`; deterministic keygen and pinned hashes; item-stream packer; a negative test for every transition rule of §3.3 (one violated rule each); differential tests native ⇄ circuit run on random chains (run-only, no proving); soundness re-check (statement width, one-hot sizes) | 3–4 weeks |
| S5 | Aggregator | `kd-aggregator` | `T_E` ahead of time, `C_E` when `C_{E−1}` is known, resumable store, in-order submission; benchmark m up to 10^4 on the server — **done 2026-10-22** (D120–D124; real-proof tests `tests/real_solo.rs`, `tests/real_overlay.rs`; `docs/benchmarks/epoch-aggregation.md` §12) | 1 week |
| S6 | Node and P2P | `kd-p2p`, `kd-node` | messages and budgets, snapshot serving and fetching, services, pruning, rebuild from base snapshot, removal of §6.5; RPC proof lag | 2 weeks |
| S7 | Wallet | `kd-wallet` | `StateFields` check for light wallets; restore via `HISTORY` peers | 3 days |
| S8 | End-to-end (heavy, `--ignored`) — **v1 e2e done 2026-10-22 (branch `s8`, `kd-node/tests/v1_e2e.rs`, `docs/benchmarks/v1-e2e.md`): real proofs, S5 binary, claims + payouts, pruning, snapshot sync (default and `--state-only`), HISTORY replay, light-wallet restore, reorg across a boundary after a claim; the bad-chunk, forged-manifest, forged-chain-proof and other-epoch cases are covered with mock proofs in `snapshot_net.rs` / `snapshot_sync.rs`; S8b (branch `s8b`, `v1-e2e.md` §7) adds to the real-proof run the stall (witnesses kept, sync from the old claimed snapshot + tail, in-order catch-up, pruning resumes), the reorg across a fresh node's base (re-sync from an older claimed boundary), a short address resolved through a registry bucket, and the node RPC `get_epoch_manifest`** | workspace | devnet (epoch_len 20): 3 nodes + aggregator prove epochs 0…3 with **real proofs**; a **fresh node syncs from the snapshot of epoch 2** (chain proof verified, chunks verified) plus the tail with witnesses and reaches the same `state_root`; a `HISTORY` node replays from genesis and agrees; tests for a bad chunk (peer banned, chunk refetched), a forged manifest, a chain proof for another branch, an epoch that is never proven (stall: witnesses kept, sync via tail), a reorg across a claim and across the base snapshot; light-wallet restore | 1 week |
| | Review rounds (GOAL §4.2, incl. Python reference) | | | 1 week |

Total ≈ 11–14 weeks. P0 decides the go/no-go of cyclic recursion; if it fails, the fallback of
open question 4 keeps everything else of this design.

---

## 12. Open questions for the user

1. **Binding of historical bodies.** The proof shows that the state is valid; it does not tie
   historical bodies to the SHA3 roots in the headers (§3.8). Options: (a) accept the gap for
   proof-only nodes and close it on `HISTORY` nodes by native replay (D72); (b) prove SHA3 in the
   circuit with the vendored Keccak table (txid from the transaction bytes, `tx_root`): ≈ +5–10 %
   leaf cost, a seventh table type in every relation, new soundness analysis, ≈ 3–4 weeks;
   (c) replace `tx_root` by a Poseidon root (changes D32). **Recommendation: (a)** — the gap
   cannot affect funds or supply and needs a dishonest majority; revisit (b) before mainnet if an
   audit asks for it.
2. **Where chaining happens.** (a) the chain proof is the on-chain object, claims in epoch order
   (this design); (b) only per-epoch transition proofs on chain (independent, any order, as
   today), chaining done off chain by volunteers. **Recommendation: (a)** — (b) leaves sync
   dependent on unpaid volunteers; the ordering cost of (a) is one cheap node per epoch.
3. **Default node role.** (a) `HISTORY` + `SNAPSHOT` by default, `--state-only` optional;
   (b) state-only by default. **Recommendation: (a)** — wallets need history, and replay by
   history nodes is what closes question 1's gap; the cost is ≈ 3.9 GB/year at 25 000 tx/day.
4. **Fallback if cyclic recursion fails in P0.** (a) ship D65 with syncing nodes verifying every
   epoch's transition proof `T_E` in sequence (no recursion between epochs; `SNAPSHOT` nodes keep
   all `T_E`, ≈ 0.53 GB/year; ≈ 37 s of verification per year of history) and add the chain
   relation later; (b) postpone D65. **Recommendation: (a)** — same state model, same snapshot,
   only the proof download is O(epochs).
5. **8→2 cost.** Keeping leaf profiles unchanged doubles the aggregation cost of an 8→2
   transaction (4.9 s vs 2.4 s on the server). (a) accept (this design; +24 % overall at a 15 %
   8→2 share); (b) a larger leaf ALU profile for all leaves (≈ +15 % for every transaction,
   8→2 back to the 2→2 cost, new leaf soundness check); (c) raise the 8→2 fee tier weight.
   **Recommendation: (a)**, revisit with testnet shape statistics.

**User answers (2026-10-21):**
1. **(a)**, plus a normative wallet rule: a wallet MUST recompute the SHA3 `tx_root` (and the
   other SHA3 body roots) of every block body it downloads and compare them with the header,
   whose PoW it checks; a mismatch means a dishonest history node (try another).
2. **(a)** — chain proof on chain, claims in epoch order.
3. **(a)** — `HISTORY` + `SNAPSHOT` by default, `--state-only` optional.
4. **(a)** — if P0 fails, ship with sequential verification of every `T_E`.
5. **(a)**, with the per-epoch limit counted in **leaves** (an 8→2 transaction counts as 2), so
   an epoch full of 8→2 transactions is never more expensive to prove than the limit allows.

---

## 13. P0 results (build server, 2026-10-21)

Branch `p0-chain`. Prototype code behind the cargo feature `p0` of `kd-epoch` (off by default,
no production path uses it): `crates/kd-epoch/src/p0/` (`slot.rs` — child slots with commitment
sources, a child module of `inner`; `chain.rs` — `T`, `B`, `C`; `gadgets.rs` — IMT, note append,
anchor, native models; `state_leaf.rs` — `L2`/`L8`, a child module of `leaf`; `pipeline.rs`),
`crates/kd-epoch/tests/p0_chain.rs`, `tests/p0_leaf.rs`, `examples/p0_bench.rs`. Run:
`cargo test --release -p kd-epoch --features p0 --test p0_chain --test p0_leaf` (≈ 35 s on the
server, `ParamSet::TEST` node parameters with real V1 transaction proofs and the consensus leaf
profile) and `cargo run --release -p kd-epoch --features p0 --example p0_bench -- --queries 165`.
Raw output: `docs/benchmarks/epoch-aggregation-raw/p0-tests.log`, `p0-bench.log`.

**Verdict: GO for cyclic recursion; GO for the state transition in leaves, with one blocking
finding — `H2` cannot be proven on the vendored Poseidon2 table (§13.4) and needs a vendor
patch before S4.** *Resolved by vendored patch 0007 (§13.9): the prototype leaves now use real
`H2` trees.*

### 13.1 What was built

* **State leaves** `L2` (two 2→2 transactions) and `L8` (one 8→2 transaction, the user's
  "own leaf" rule), prepared in strict mode under the unchanged leaf profile. Per transaction:
  the in-circuit transaction-proof verifier (as today), the anchor (`rec_a` opened in `P_E`,
  `S12(DS_STATE, limbs16(a) ‖ σ_a) = rec_a.R`, `σ_a.note_root` against the statement's root), the
  IMT insertion of every statement nullifier (depth 40: low-leaf membership, `lv < v < lu` with
  the `+∞` case, update with the same siblings, empty-slot check at `nf_count`, append, count
  increment), the append of both output commitments (depth 32: empty-slot check at
  `note_count`, new root, count increment). Leaves export the 56-element transition statement
  `D_in ‖ D_out ‖ P_E ‖ limbs16(E) ‖ Y ‖ 0^4` with `D = S12(DS_STATE, limbs16(h) ‖ σ)`. Not
  built (cost estimates of §5.1 stand): block boundaries / coinbase / maturity queue, fees and
  weight accumulators, the anchor window, inactive slots.
* **`T`** — the state-chaining inner node over `{L2, L8}` (one-hot pinned commitments, padding
  flag; `L.D_out = R.D_in`, `L.P = R.P`, `L.E = R.E`), the real production shape of `I_2`.
* **`B`** — verifies one `T` proof (pinned), `t.E = 0`, `t.D_in = R_0` (constant), exports
  `E ‖ t.D_out ‖ A_0 ‖ vk ‖ Y ‖ 0^4`; `vk` free. (B does **not** need the ignored copy of `t` of
  §3.5 / 04 §4.5: with strict heights a one-slot relation has the same structure.)
* **`C`** — `prev` slot: commitment `sel_B · commit(B) + sel_C · vk` (one-hot private selectors,
  `vk` = the 12 statement elements `vk`, public inputs of `C`); `t` slot pinned to `commit(T)`;
  `prev.vk = vk`; `E = prev.E + 1` over 16-bit limbs (range checks, three boolean carries, no
  overflow); `t.E = E`; `t.D_in = prev.R`; `A = S12(DS_HIST, prev.A ‖ t.P ‖ E)`.
* **D76 placeholder** (coordinator request): every node takes its prover's `pd` as a witness and
  exports `Y = S12(DS_PAYEE, Y_children ‖ limbs16(pd) ‖ [1])` (leaf: no children; `T`: `L.Y` and
  `R.Y` or `0^12` when padded; `B`, `C`: `t.Y` only, `prev.Y` is not merged). Cost: 2 Poseidon2
  rows per leaf, 4 rows + 40 ALU ops per `T`, 3 rows + 16 ALU ops per `B` / `C`. The spec's
  sorted-list merge with the logUp check (04 §4.5.7, ≈ 390 rows / ≲ 50 k ALU ops per inner node)
  is not prototyped; it fits the measured headroom below. *(Since D83 the spec uses positional
  payees, whose digest has the same form as this placeholder; the merge no longer exists.)*
* A 3-epoch chain `B_0 → C_1 → C_2` over real transition roots (epoch 0: `L2`, epoch 1: `L8`,
  epoch 2: `L2`), each verified natively by the chain verifier, with `R_2` equal to the natively
  computed state after epoch 2 and `A_2` equal to the native history accumulator.

### 13.2 The cycle and why it is sound

* `C`'s circuit never contains its own commitment. The `prev` slot is an in-circuit batch-STARK
  verifier built from a **structural template** (`T`: same inner profile, same six tables, same
  56-element statement layout); everything the vendored verifier takes from the template
  (table AIRs, heights, statement layout, non-statement table public values, FRI parameters) is
  identical for `T`, `B` and `C`; only the preprocessed commitment comes from the child, and it
  is constrained to `commit(B)` or `vk`. After `C` is prepared, `check_cycle` asserts the fixed
  point: `B` and `C` have exactly the template's structure (`check_compatible` + equal fixed
  table values) and different commitments. So a child accepted with commitment `X` is a valid
  proof of *the* relation whose key is (template structure, `X`).
* The chain verifier pins `vk = VK_C = commit(C)` and uses `B`'s key for `E = 0`, `C`'s otherwise.
  Induction on `E`: an accepted `C_E` has `prev` with commitment `commit(B)` — a `B` proof, hence
  `prev.E = 0` and `E = 1` — or `vk = VK_C` — a `C` proof with `prev.vk = VK_C` (constrained) and
  `prev.E = E − 1`, to which the hypothesis applies. Limbs are canonical by induction (`B`
  exports `0`, `C` range-checks its `E`), so `E` strictly decreases and the chain ends in `B`.
  State continuity (`t.D_in = prev.R`) and the history (`A`) are constrained at every step.
* The negative test with a self-consistent twin chain (`B' → C'`, `C'` = `C` with another base)
  shows what the native pin is for: `C` *does* prove a step over a `C'` proof when its `vk`
  input is `commit(C')` — the cycle is relative to `vk` — and only `vk = VK_C` in the verifier
  rejects it.
* Same caveats as §9.1 (knowledge soundness of unbounded recursion is heuristic) and as today's
  pinning tests: the negative tests below fail at witness generation (a violated `connect` is a
  witness conflict) or at native transcript replay; one case proves the traces of an unpinned
  twin under the pinned relation (rejected). A full differential test of the recursion stack
  stays an audit item.

### 13.3 Tests (all pass)

`p0_chain` — honest chain: `T` over `L2` and over `L8`, `B_0`, `C_1` (prev = `B_0`), `C_2`
(prev = `C_1`: a `C` proof verified inside `C`), statements equal to the native ones, chain
verification of all three. Rejected:

| case | how it fails |
|---|---|
| `B` proof presented for epoch 1, `C` proof for epoch 0; wrong `R`, `A`, payee digest `Y`, `Y` of another chain prover | native chain verifier |
| child with another `vk` (a valid `B` proof made with `vk = 0`) | witness conflict (`prev.vk = vk`) |
| `C` proof under the `B` selector; `B` proof under the `vk` selector; `C` proof presented with `B`'s key | witness conflict / transcript replay |
| non-one-hot `prev` selectors `[0,0]`, `[1,1]`, `[2,−1]` | witness conflict |
| non-consecutive epochs: `E ∈ {1, 3, 0, 2^16 + 1}` after epoch 1; `B_0` followed by the epoch-2 root | witness conflict (carry chain / range) |
| discontinuous state: an epoch-2 transition root starting from the genesis state | witness conflict (`t.D_in = prev.R`) |
| transition root of another epoch: `T` for `E = 3` with the right `D_in` at epoch 2; the epoch-1 root at epoch 2 | witness conflict (`t.E = E`) |
| unpinned compatible `T'` (same tables and statement, other commitment) in the `t` slot, with `T`'s key and its own | transcript replay / witness conflict |
| unpinned compatible base `B'` in the `prev` slot as `B` (both keys) | transcript replay / witness conflict |
| twin chain `B' → C'`: `C'_1` as `C`'s `prev` with `vk = VK_C` | witness conflict; with `vk = VK_C'` the proof exists but the chain verifier rejects |
| traces of the twin `C'` proven under `C` | prover / verifier |
| a `T` proof as a leaf child of `T` | input shape |

`p0_leaf` — both leaves prove and verify against the natively computed statement; rejected
(witness conflicts): a double spend with the predecessor as low leaf (`v < lu` fails) and with
the leaf of `v` itself (`lv < v` fails); a wrong low-leaf sibling; a wrong new-slot sibling
(empty-slot check); a note append into an occupied slot (claimed `note_count − 1`); an IMT append
into an occupied slot (`nf_count − 1`); an anchor whose note root is not the transaction's (with
a consistently rebuilt `P_E`); a record outside `P_E`. Unit tests: native `H2` equals
`kd_crypto::poseidon::h2`; the native IMT rejects duplicates and keeps the linked order.
`h2_rows_are_refused_by_the_vendored_table` pinned the finding of §13.4; since patch 0007 it is
`h2_rows_are_accepted_and_correct` (§13.9).

### 13.4 Finding: `H2` is not provable on the vendored Poseidon2 table

*Resolved by vendored patch 0007 (option 1 in its minimal form), §13.9.*

The vendored compact D=1 width-24 table (patch 0001) accepts witness inputs on **one 12-lane
half per row**: sponge rows take them in the rate (the capacity is zero on a chain start or
chained), Merkle rows in one half with the other half chained from the previous Merkle output
or a *free* private sibling, and capacity-fed Merkle rows must have direction bit 0. `H2`
(`π(a ‖ b ‖ 0^4)` with 20 witness lanes) therefore builds but is refused at preparation
("capacity input slots must be empty on compact D=1 sponge rows"). Appendix A only built the
circuits (op counts), so it did not see this. The only bound 2-to-1 compression of two
witness digests the table offers is a sponge over `l ‖ r`: `Sponge12(l ‖ r)` in 2 rows, or the
D64 form `S12(ds, l ‖ r)` (26 elements) in 3 rows. The table's native Merkle mode cannot be used
for updates (free siblings: the old and new path could use different siblings).

Consequences: the nullifier tree of spec 05 §5.3 (`H2` nodes) and — unavoidably — the note tree
(`H2`, fixed by the transaction circuit and wallets, D35) need `H2` in the epoch circuit. The
prototype leaves use `Sponge12(l ‖ r)` trees with 12-element digests (`TreeHash::Sponge`) as a
stand-in of the same ALU cost and twice the Poseidon2 rows; the anchor compares the first 10
elements of the anchored note root with the transaction's root (placeholder).

Options (for the user / S1):

1. **Vendor patch (recommended):** let compact D=1 W24 sponge rows take CTL inputs in the
   capacity half too (12 more per-limb `in_ctl` preprocessed columns and 12 more input lookups
   per row; the index columns already exist). `H2` then costs 1 row as in appendix A. Every
   relation key changes (the keys are regenerated for D65 anyway); the LogUp fraction count
   grows by 12 per Poseidon2 row (+0.4 M leaf, +1.6 M inner, ≈ −0.3 bit on the LogUp term of
   `epoch-params.md`, to be recomputed; the inner term stays ≈ 129 bits); the patch needs its
   own negative tests and review (it touches the table every in-circuit verifier uses).
   Estimate 3–5 days.
2. Nullifier tree on `S12(DS_NFNODE, l ‖ r)` nodes (possible today: 3 rows per level,
   ≈ 490 rows per insertion) — does not help the note tree, so option 1 is needed anyway.
3. Change the note-tree compression in the transaction circuit — rejected (wallets, D35, proof
   cost of every transaction).

### 13.5 Measured costs (op counts of the built circuits)

Gadgets alone (`gadgets::gadget_counts`; ALU ops / Poseidon2 rows):

| gadget | `H2` trees (proven since patch 0007, §13.9) | `Sponge12` trees (proven) | appendix A |
|---|---|---|---|
| note append (depth 32, incl. count increment) | 3 371 / 64 | 3 237 / 128 | 3 222 / 64 |
| nullifier insertion (depth 40, incl. `+∞`, increment) | 14 687 / 163 | 14 348 / 326 | 14 242 / 163 |
| anchor (`P_E` depth 10 with `S12(DS_PRECNODE)` nodes + `σ_a` opening) | 690 / 41 | 694 / 42 | 490 / 27 |

Relations (ALU ops / `npo` rows = Poseidon2 + recompose + statement; capacity: leaf 524 288 /
32 768 Poseidon2, inner 1 048 576 / 131 072):

| relation | 161 queries | 165 queries | share of profile (161) |
|---|---|---|---|
| `L2` (2 × 2→2 + state) | 311 110 / 22 429 | same | 59 % / 68 % |
| `L8` (1 × 8→2 + state) | 366 223 / 14 600 | same | 70 % / 45 % |
| `T` (state-chaining inner over `L2`/`L8`) | 684 665 / 102 835 | 701 169 / 105 235 | 65 % / 78 % |
| `B` | 355 174 / 54 481 | 363 746 / 55 757 | 34 % / 42 % |
| `C` | 710 463 / 108 955 | 727 607 / 111 507 | 68 % / 83 % |

All relations prepare under the strict profiles: leaves `[17, 11, 17, 15, 11]`, `T`/`B`/`C`
`[9, 9, 18, 17, 14]`, also at 165 queries. State transition per transaction (against today's
`L22` 239 430 / 20 533 and half of `L88` 244 360 / 11 694): **2→2 +35.8 k ALU ops / +938 rows,
8→2 +121.9 k / +2 906 rows** with `Sponge12` trees (with `H2`, option 1: ≈ +485 / +1 463 rows as
in §5.1). The ALU estimates of §5.1 are confirmed; with `Sponge12` trees the row counts double
but stay within the leaf profile.

### 13.6 Timings, memory, proof sizes

Build server (36 vCPU Xeon E5-2695 v4), **shared: load average 16–23 from other jobs during the
runs**, so the times are pessimistic. "8 threads" = `taskset -c 0-7` + `RAYON_NUM_THREADS=8`
(desktop proxy; the user's PC was not used). "run" (witness generation) is single-threaded.
Release, `-C target-cpu=native`, `NodeParams::V1` with 161 or 165 queries.

| node | run | prove 36 thr (161 / 165 q) | prove 8 thr (161 / 165 q) | verify | proof bytes (161 / 165 q) |
|---|---|---|---|---|---|
| `L2` | 0.28–0.33 s | 1.35–1.37 / 1.28–1.41 s | 2.43–2.59 / 2.74–2.85 s | 0.06 s | 1 427 008–1 435 456 / 1 454 240–1 461 968 |
| `L8` | 0.19–0.20 s | 1.25–1.28 / 1.33 s | 2.26–2.39 / 2.87 s | 0.06 s | 1 428 016–1 433 680 / 1 455 104–1 457 456 |
| `T` | 0.86–1.06 s | 2.42–2.58 / 2.73–2.82 s | 5.62–6.67 / 4.99–5.33 s | 0.07 s | 1 506 464–1 522 208 / 1 538 192–1 553 696 |
| `B` | 0.51–0.57 s | 2.47 / 2.74 s | 5.86–6.14 / 5.07 s | 0.07 s | 1 509 920–1 518 176 / 1 546 016–1 551 632 |
| `C` | 0.99–1.15 s | 2.46–2.92 / 2.70–2.84 s | 5.10–5.70 / 5.12–5.32 s | 0.07 s | 1 507 760–1 525 664 / 1 549 040–1 551 920 |

Relation build + preparation (once per process): leaves ≈ 4.4 s for both, `T` 3.6 + 1.9–2.7 s,
`B` 1.7 + 1.2–2.2 s, `C` 3.9–4.2 + 1.9–2.8 s. Native chain verification (`verify_chain`) 0.07 s.

**Peak RSS** (process high-water mark, reset before each step; the benchmark keeps every
relation of the run resident): leaf proving 1.7–1.9 GB; `T` proving 4.2–4.4 GB (both leaves and
`T` resident); `B`/`C` proving 6.0–6.5 GB (`L2`, `L8`, `T`, `B`, `C` resident; proving adds
≈ 1.9–2.0 GB to ≈ 4.1–4.5 GB resident). A job that holds only `C` (and the verifiers of `B`, `T`)
should stay within the 3.5–4.5 GB of today's inner jobs (not measured separately).

**Proof size.** Every statement element costs ≈ 5 KB of proof (the statement table and its
lookup columns are opened in every query): the 56-element statements of D65 make leaf and
inner/chain proofs ≈ 55–60 KB larger than today's 44-element ones, and 165 queries add 2.4 %. **Chain proofs are 1.54–1.55 MB at 165 queries**, 3 % below `MAX_EPOCH_PROOF_BYTES =
1 600 000` (spec 04 §4.5 says ≈ 1.47–1.5 MB: to be corrected). *(Done: 04 §4.5.5 carries the
measured sizes, and the bound is 2 000 000 bytes since D126.)* The margin is enough for the
payee-list merge (no statement change) but not for a larger statement or profile; exporting a
12-element digest of the statement instead (the parent re-hashes the fields it reads) would save
≈ 0.2 MB per proof if needed.

### 13.7 Updated cost estimates (replace §5.2)

Per node including witness generation (36 threads / 8 threads, 161 queries; 165 queries ≈ +5 %):
leaf ≈ 1.65 s / 2.8 s (`L2`), 1.45 s / 2.5 s (`L8`); inner `T` ≈ 3.4 s / 6.9 s; chain step `C`
≈ 3.7 s / 6.5 s.

| | 36 threads | 8 threads (desktop proxy) |
|---|---|---|
| per 2→2 transaction (paired in `L2`, + half an inner node) | ≈ 2.5 s | ≈ 4.9 s |
| per 8→2 transaction (own `L8` leaf + one inner node) | ≈ 4.9 s | ≈ 9.4 s |
| per transaction, 85 % 2→2 / 15 % 8→2, +10 % pairing loss | **≈ 3.1 s** (design: 3.0 s) | **≈ 6.1 s** |
| chain step `C_E` (sequential, once per epoch) | ≈ 3.7 s | ≈ 6.5 s |

At 25 000 tx/day an epoch costs ≈ 21.5 h of one 36-thread job (unchanged from §5.2) or ≈ 42 h of
8 server threads; one 8-thread job keeps up with ≈ 14 000 tx/day on the server's cores. A
desktop's cores are ≈ 1.5–1.7× faster per thread: ≈ 21 000–24 000 tx/day per 8-thread job, and
a 16-thread / 32 GB machine runs two such jobs (≈ 4.5 GB each for inner nodes) — consistent with
the lower half of the §5.2 estimate (25 000–40 000). With option 1 (`H2` rows) the leaves get
cheaper in Poseidon2 rows only; prove times are fixed by the profiles. These are server-proxy
numbers under load; an actual desktop run remains for S4.

### 13.8 Go / no-go and follow-ups

* **Cyclic recursion: GO.** The cycle needs no change to the vendored recursion; `C` is one inner
  node in cost (2.5–2.9 s prove at 36 threads, 5.1–5.7 s at 8) and size (1.51–1.55 MB). The
  fallback of §12 answer 4 is not needed.
* **State transition in leaves: GO** — the IMT and note-append gadgets fit the unchanged leaf
  profile with room for block boundaries (`L2` 59 % ALU / 68 % rows, `L8` 70 % / 45 %; with
  real `H2` trees after patch 0007 and single-commitment transaction proofs: 60 % / 55 % and
  70 % / 34 %, §13.9). The `H2` vendor patch
  (§13.4 option 1) is done (patch 0007, soundness recounted); it still needs the independent
  vendored-patch review before S4.
* Spec follow-ups (S1, implementation details fixes for the coordinator): `B` without the ignored copy of
  `t`; the chain-proof size note (1.54–1.55 MB at 165 queries); the D64 node cost (`S12(ds, l ‖ r)`
  = 3 rows; `P_E` lookup 41 rows instead of 27); statement exports must be public inputs or
  computed values and every private input must enter an ALU op (implementation rules for S4).

### 13.9 `H2` on the Poseidon2 table: vendored patch 0007

**What exactly the table lacked.** `H2(a, b) = first10(π(a ‖ b ‖ 0^4) + (a ‖ b ‖ 0^4))` needs
one permutation whose input lanes 0..20 are bound to witnesses. The compact D=1 width-24 layout
binds witnesses on one 12-lane half per row only: a sponge row looks up its rate lanes and pins
the capacity of a chain start to zero (plus the length tag), a Merkle row looks up one half and
takes the other from the chain or a free sibling. The input layout itself (`b` straddling the
halves) is not the problem: any one-permutation compression of two 10-element digests needs ≥ 20
bound lanes, i.e. both halves, so a protocol-side re-layout (`a` in lanes 0..10, `b` in 12..22)
would still need a table change and would also change the transaction circuit, wallets and
every note-tree root (rejected). The feed-forward is not a table matter either: it is 10 ALU
additions (the feed-forward of `b` and of the zero lanes does not reach the first 10 outputs).
A Sponge12 node costs 2 permutations per level (rejected for the transaction AIR, whose trace
heights would grow, and the trees would lose D35's 10-element digests).

**The patch (minimal option 1).** A sponge **chain-start** row of the width-24 table may take
capacity lanes 12..20 (all eight) from the witness bus; lanes 20..24 keep the zero pin, a length
tag or a continuation row is refused. The preprocessed layout is unchanged: the 8 witness
indices go into the capacity-indexed input index columns (present in the compact layout but
never read upstream) and the index column of lane 20 carries the flag `capacity_fed_sponge`;
every row without capacity inputs keeps its preprocessed values. The AIR adds 8 sends
(`(idx_j, in_j)` with multiplicity `capacity_fed_sponge`) and gates the zero pin of lanes 12..20
by `new_start · (1 − merkle_path) − capacity_fed_sponge` (degree 3 as before; any other flag
placement only over-constrains). The executor registers the 8 bus reads, the builder zero-fills
unset capacity input lanes of such a row. Only the width-24 shape is affected (the upstream
width-16 compact layout is byte-identical). Details: `vendor/README.md`.

**Soundness.** +8 LogUp fractions per Poseidon2 row (33 tuples instead of 25, 120 permutation
columns instead of 100, +8 constraints): fractions 3 586 092 (leaf profile) / 9 143 340 (inner
profile). Proven bits (`epoch-params.md`, `h2patch-soundness.log`), 161 / **165** queries: leaf
relations 128.17 / **129.55** (LogUp 130.55, before 130.66), inner and chain relations (`I_k`,
`T`, `B`, `C`, also with the 56-element D65 statement) 128.17 / **128.23** (LogUp 129.23, before
129.40). Leaf keys are unchanged; the in-circuit verifier of a node proof sees the new sends, so
the inner keys `I02 … I24` were re-pinned.

**Tests.** `kd-epoch/tests/patches.rs`: `p0007_h2_rows_prove_and_match_native` (four `H2` rows,
one with a short `b`, next to ordinary sponge rows; proofs verify against `kd_crypto::poseidon::h2`;
every tampered output is rejected by the native verifier; with outputs constrained to the native
value, tampered inputs in lanes 0, 9, 10, 11, 12, 19 are rejected in-circuit),
`p0007_tampered_h2_traces_are_rejected` (a prover that changes lane 0, 11, 12, 15, 19, 20 or 23
of the `H2` row and recomputes the permutation is rejected), `p0007_capacity_input_layouts_are_restricted`
(lanes 20..24, a continuation row, a length tag are refused at preparation); vendored AIR unit
tests `w24_d1_*` (degree 3, 33 tuples; the capacity-fed start satisfies the AIR, non-zero lanes
20..24 and an unflagged capacity do not); `p0_leaf::h2_rows_are_accepted_and_correct`; the full
`p0_leaf` / `p0_chain` suites with `H2` trees; upstream shards on the patched tree.

**Measured with real `H2` trees** (165 queries; ALU ops / `npo` rows). The middle column is the
same code base as §13.5; the last two columns are after merging the single quotient/randomizer
commitment of the transaction proofs (smaller in-circuit transaction verifier,
`p0-bench-h2.log`):

| relation | `Sponge12` trees (§13.5) | `H2` trees | `H2` trees, single-commitment tx proofs | share of profile |
|---|---|---|---|---|
| `L2` (2 × 2→2 + state) | 311 110 / 22 429 | 312 994 / 21 517 | 312 468 / 18 081 | 60 % / 55 % |
| `L8` (1 × 8→2 + state) | 366 223 / 14 600 | 369 199 / 13 165 | 368 936 / 11 183 | 70 % / 34 % |
| `T` | 701 169 / 105 235 | 708 061 / 105 679 | same | 68 % / 81 % |
| `B` | 363 746 / 55 757 | 367 192 / 55 979 | same | 35 % / 43 % |
| `C` | 727 607 / 111 507 | 734 499 / 111 951 | same | 70 % / 85 % |

Gadgets (one row per `H2` node): note append 3 371 / 64, nullifier insertion 14 687 / 163,
anchor 690 / 41. State transition per transaction against `L22` / half of `L88`: **2→2
+36.8 k ALU ops / +492 rows, 8→2 +124.8 k / +1 471 rows** (design §5.1: ≈ +485 / +1 463 rows).
The leaves' ALU cost rises slightly (+1.9 k / +3.0 k: the feed-forward additions and the anchor
now compares a real 10-element root), their Poseidon2 rows fall by 912 / 1 435. `T`, `B`, `C`
grow by ≈ 1 % (the in-circuit verifier of the 8 new sends per child table). Proof sizes grow by
≈ 10–30 KB: leaves 1.47–1.48 MB, `T`/`B`/`C` 1.55–1.57 MB, **chain proofs up to 1 570 288 bytes
(1.9 % below `MAX_EPOCH_PROOF_BYTES = 1 600 000`)**. Timings of this run are not comparable
(load average 40–60 from other jobs).

---

## Appendix A. Measurement (build server, 2026-10-21)

Op counts of production relations and prototype gadgets, built with the vendored Plonky3-recursion
D=1 width-24 table (`P2_CONFIG`) and the consensus parameter set `ParamSet::V1`. Source: a
throw-away example (`crates/kd-epoch/examples/d65_counts.rs`, not committed) run in
`private benchmark working directory (path omitted)` (rustc 1.96.1, `-C target-cpu=native`); log
`private benchmark working directory (path omitted)`. Counts are the ops of the built circuit
(after the builder's deduplication); "npo" are Poseidon2 rows plus recompose/statement rows.
ALU capacity of a table of height `2^k` with 4 lanes is `2^(k+2)` ops.

```
H2 x1: {"alu": 10, "const": 1, "npo": 1}
note append (H2, depth 32: empty-slot check + new root): {"alu": 3222, "npo": 64, "public": 32}
nullifier IMT insert (H2 / wide, depth 40): {"alu": 14242, "hint": 24, "npo": 163, "public": 80}
nullifier IMT insert (trunc / 12, depth 40): {"alu": 13896, "hint": 24, "npo": 163, "public": 80}
header-record lookup (Sponge12 nodes, depth 10, 78-element record): {"alu": 490, "npo": 27}
coinbase cm (Sponge12 rho, rcm, cm; 16-bit range of v): {"alu": 124, "hint": 4, "npo": 5}
L22: {"alu": 239430, "const": 19016, "hint": 2326, "npo": 20533, "public": 761}
L88: {"alu": 488720, "const": 77088, "hint": 3894, "npo": 23387, "public": 1369}
L22 traces: alu rows 239430, npo [1012, 19520, 1]          (recompose, Poseidon2, statement)
I02 (2 allowed leaf relations): {"alu": 656663, "hint": 17864, "npo": 100171, "public": 410}
I02 traces: alu rows 656663, npo [89384, 10786, 1]          (Poseidon2, recompose, statement)
```

The IMT gadget includes the two lexicographic comparisons over 31-bit decompositions; the
`+∞` test (`next = 0^8`) adds ≈ 20 ops. Boundary-slot, fee and accumulator costs in §5.1 are
estimates composed from these gadgets.
