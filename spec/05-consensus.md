# 05 — Consensus

## 5.1 Parameters

| Name | Value | Status |
|---|---|---|
| `BLOCK_TIME` | 120 s | fixed (D8) |
| `ATOMIC_PER_COIN` | 10^12 | fixed (D16) |
| `MONEY_SUPPLY` | 2^64 − 1 atomic | fixed (D7) |
| `EMISSION_SPEED_FACTOR` | 19 | fixed (D7) |
| `TAIL_REWARD` | 600 000 000 000 (0.6 coin) | fixed (D7) |
| `SLOW_START` | 10 080 blocks (~14 days) | provisional |
| `AGG_EMISSION_SHARE` | 3% of the post-penalty base reward | fixed (D18, D367) |
| `AGG_FEE_SHARE` | 50% of fees | fixed (D18, D367) |
| `COINBASE_MATURITY` | 60 blocks; MUST be < `CBQ_SLOTS` | fixed |
| `MIN_COINBASE_OUTPUT` | 10^6 atomic (10^-6 coin) | provisional (testnet value confirmed, D150) |
| `MAX_COINBASE_OUTPUTS` | 1024 | fixed |
| `ANCHOR_WINDOW` | 100 blocks; MUST be < 256 and `ANCHOR_WINDOW + EPOCH_LEN ≤ REC_SLOTS` | provisional |
| `NOTE_TREE_DEPTH` | 32 | fixed |
| `NF_TREE_DEPTH` | 40: depth of the nullifier tree (5.3, D69) | fixed |
| `CBQ_SLOTS` | 64: slots of the coinbase-maturity queue, a power of two (5.3, D68) | fixed |
| `REC_SLOTS` | 1024: slots of the per-epoch header-record tree `P_E`, a power of two (04 §4.5, D70) | fixed |
| `EPOCH_LEN` | 720 blocks (~1 day) | provisional |
| `EPOCH_MIN_DEPTH` | 60 blocks: an epoch can be claimed from height `last(E) + EPOCH_MIN_DEPTH` on (5.10) | provisional |
| `MAX_EPOCH_PROOFS_PER_BLOCK` | 4 (epochs claimed per block) | provisional |
| `MAX_EPOCH_PROOF_BYTES` | 3 955 917 bytes: decoding bound of `EpochProof.proof.bytes` (04 §4.5), by the D48 procedure on the node proofs of the D394 keys (rate 1/8, 162 queries, leaf profile of D393): the largest of the measured node proofs (`I_k` keygen samples and bench proofs, `I_k`, `B`, `C`: 3 559 632 – 3 594 316 bytes, largest `I_17`, 04 §4.5.5), rounded up to 4 KiB, + 10 % (D363 rule, D395; re-derived whenever the node geometry or a node relation changes; 3 951 412 under D388, 6 618 727 under D363, V1: 2 000 000, D126) | provisional |
| `EPOCH_PROOF_WEIGHT` | 1 200 000 weight units per claimed epoch, independent of the proof's actual size and of the number of payees: the proof bytes weighed like witness bytes (prunable, 5.10), `⌈MAX_EPOCH_PROOF_BYTES / WITNESS_DISCOUNT⌉` = 988 980, plus a maximum-size payee section at `PERM_MULT` (`1 + 7 878` bytes, 5.8, D372) = 126 064, 1 115 044 units, rounded up (D363 rule; D388 re-derived it from the D386 node proofs: 1 800 000 before; D395 keeps it: 1 113 917 units under D388). Consequences of the rule at D388: the miner's inclusion cap per claim `F_min · EPOCH_PROOF_WEIGHT` (5.8 rule 4) falls by one third, a claim takes 30 % of `Z` instead of 45 %, and `2Z` holds 6 claims by weight instead of 4 (a block still carries at most `MAX_EPOCH_PROOFS_PER_BLOCK` = 4; 6 maximal claims, 23.8 MB, would still fit one frame) | provisional |
| `MAX_EPOCH_PAYEES` | 128: most payee positions per claimed epoch; the positional rule gives at most `64 + 63 = 127` by construction (the chain step is not a payee position, D145), so this is a derived check; it also bounds a payee group in the leaf relations (04 §4.5.2) and therefore stays 128 (04 §4.5.7, D79, D83) | provisional |
| `PAYEE_DEPTH` | 6: the task level of an epoch's transition tree is `max(1, d − PAYEE_DEPTH)` for root level `d`, so it has at most `2^PAYEE_DEPTH = 64` task positions and `P(n) ≤ 2^(PAYEE_DEPTH+1) − 1 < MAX_EPOCH_PAYEES` payee positions (04 §4.5.7, D83) | provisional |
| `U_LEAF` / `U_INNER` / `U_CHAIN` | 2 / 5 / 5 work units per leaf / inner node / chain step; a task position is credited the leaves and inner nodes of its canonical subtree, an upper position `U_INNER`, the root position `U_INNER + U_CHAIN` (its node and the chain step, which has no payee position of its own; 04 §4.5.7, D78, D145) | provisional |
| `MAX_EPOCH_LEAVES` | 12 000 000 leaf slots per epoch, a 2→2 transaction counting 1 and an 8→2 transaction 2 (5.10, D75, D84), so that every epoch has `n(E) < 2^23` canonical leaves and is provable within `MAX_DEPTH = 24` (04 §4.5) | fixed |
| `PRUNE_DEPTH` | 1 440 blocks; MUST be ≥ `max(ANCHOR_WINDOW, COINBASE_MATURITY, 2·EPOCH_LEN)`, the deepest reorganisation a node accepts (06 §6.8 `undo_horizon`), so that no accepted reorg disconnects the claim of an epoch whose witnesses were pruned (D63) | provisional |
| `WITNESS_MAX(shape)` | 540 672 bytes (2→2), 653 312 bytes (8→2) for Q128 proofs with the parameters of D384 on the transaction AIR of D390/D391 (04 §4.1, D350, D351, D392): the largest witness over 1 000 measured proofs per shape (D48 procedure: one proof plus 5 bytes of witness framing, 03 §3.5), rounded up to 4 KiB, plus 10 %, rounded up to a byte; largest proofs 487 730 / 590 530 bytes (`crates/kd-circuit/scripts/witness_max.sh`, derivation `scripts/witness_max.py`, D392). D385 (with the signature slot): 657 818 / 720 896, largest proofs 596 782 / 651 635. D374 (rate 1/8, 285 queries): 1 180 468 / 1 297 613, largest proofs 1 069 598 / 1 176 006 on the transaction AIR of D373 (1 065 698 / 1 177 462 on the AIR of D337–D349). V1 on the AIR before D337: 315 392 / 342 426 (D154) | provisional |
| `PERM_MULT` | 16 weight units per permanent byte | provisional (testnet value confirmed, D150) |
| `WITNESS_DISCOUNT` | 4 witness bytes per weight unit | provisional (testnet value confirmed, D150) |
| `Z` (full reward zone) | 4 000 000 weight units | provisional (testnet value confirmed, D150) |
| `FEE_NUM` / `FEE_DEN` | 10 / 1000 (D148; 4 / 1000 before): the ×5 fee tier pays for growing a block past the median (`docs/design/parameters-q5-q9.md` §3.4) | provisional |
| `FEE_TIERS` | 1, 5, 25, 1000 | provisional (testnet value confirmed, D150) |
| `SHORT_TERM_CAP` | 10: the short-term median is at most `SHORT_TERM_CAP · M_L` (5.8), so a block weighs at most `20 · M_L` (D149; Monero's 50 before) | provisional |
| `ASERT_HALF_LIFE` | 17 280 s (144 blocks) | fixed (D150, by simulation) |
| `FTL` | 900 s | fixed (D150, by simulation) |
| `MTP_WINDOW` | 11 blocks | fixed |
| `MAX_TARGET` | 2^256 − 1 | fixed |
| `T_A` | ASERT anchor target `⌊MAX_TARGET / N⌋` for the initial difficulty `N` (5.6, 5.11): set at launch from the testnet's hash rate; testnet and devnet below | provisional |
| `POW_LIMIT` | `MAX_TARGET` (no cap): the easiest target a block may have, 5.6 (D118); testnet and devnet below | fixed |
| `RX_EPOCH` / `RX_LAG` | 2048 / 64 blocks | fixed |

**Networks.** Testnet uses the mainnet values with its own `GENESIS_TIME` (1 800 000 000), genesis Bitcoin hash placeholder and `network_id` (06 §6.7), and its own difficulty (D146, D147), compiled in (no override, 5.11):

| Name | Testnet value |
|---|---|
| `TESTNET_DIFFICULTY` `N` | 120 s × the hash rate of the miners committed to mine from `GENESIS_TIME`, measured with `xmrig --bench=1M --algo=rx/xkd` just before the release (any integer, not rounded); until measured `2^22` (≈ 35 kH/s) |
| `T_A` | `⌊MAX_TARGET / N⌋` (`2^234 − 1` for `N = 2^22`) |
| `POW_LIMIT` | `⌊MAX_TARGET / ⌊N / 16⌋⌋`: a minimum difficulty of `N/16` expected hashes per block (`2^238 − 1` for `N = 2^22`), inert while the hash rate stays above 1/16 of the launch estimate; it limits the burst of catch-up blocks after an outage (≈ 20 instead of ≈ 900 per minute after 72 hours, `docs/design/parameters-q5-q9.md` §2.4) |

The **devnet** (local test networks only; never mainnet or testnet) differs in these values (D118):

| Name | Devnet value |
|---|---|
| `SLOW_START` | 10 blocks |
| `EPOCH_LEN` | 20 blocks |
| `EPOCH_MIN_DEPTH` | 3 blocks |
| `PRUNE_DEPTH` | 100 blocks |
| `GENESIS_TIME` | 1 700 000 000 |
| `T_A` (5.6) | `POW_LIMIT` |
| `POW_LIMIT` | `MAX_TARGET >> 9` = 2^247 − 1: on average 512 hashes per block, ≈ 1–3 s for one CPU core in RandomX v2 fast mode (≈ 190–280 H/s per core on the build server depending on its load, D133), ≈ 14 s in light mode (≈ 38 H/s) |

Every other parameter has its mainnet value. The devnet genesis lies years behind its 120 s schedule, so its ASERT target alone is `MAX_TARGET` (every hash a block); `POW_LIMIT` keeps a fixed minimum difficulty until the devnet catches up with the schedule, after which ASERT raises it as on mainnet.

**All consensus arithmetic is exact integer arithmetic** (no floating point anywhere). Intermediate widths are given where they matter; signed quantities are marked.

Epoch notation: epoch `E` covers the heights `first(E) = E · EPOCH_LEN` … `last(E) = (E + 1) · EPOCH_LEN − 1`; `epoch(h) = floor(h / EPOCH_LEN)`.

## 5.2 Block

```
Header {
  version        : u8      = 1
  height         : varint
  timestamp      : varint  seconds since Unix epoch
  prev_id        : 48 B
  tx_root        : 48 B    root([leaf(SHA3("krado/v1/coinbase" ‖ coinbase)), leaf(txid_1), …, leaf(txid_n)])
  witness_root   : 48 B    root([leaf(wtxid_1), …, leaf(wtxid_n)])
  state_root     : 52 B    R_h, the commitment to the consensus state σ_h after this block (5.3; 13 field elements, D370)
  epoch_root     : 48 B    root([leaf(epoch_proof_id_1), …, leaf(epoch_proof_id_k)])  (k = k_h, 5.7; may be empty)
  weight         : varint  block_weight of this block (5.8), u64
  fees           : varint  fees(h): sum of the implied fees of the block's transactions, u128
  generated      : varint  G(h + 1): value in existence after this block (5.7), u128
  epochs_proven  : varint  number of epochs claimed on this chain up to and including this block (5.10), u64
  nonce          : u64
}
block_id = SHA3-384("krado/v1/block" ‖ serialize(Header))                    48 bytes (D340)

Block {
  header, coinbase,
  n_tx : varint, txs : [Tx; n_tx],
  epoch_proofs : [EpochProof; k_h]       k_h = epochs_proven − epochs_proven of the parent (5.7); prunable (5.10)
  witnesses    : [Witness; n_tx]          committed by witness_root, prunable (5.10)
}
```

Serialisation: the **permanent body** is `coinbase ‖ n_tx ‖ txs`; the **prunable part** is the `n_tx` witnesses in transaction order and the `k_h` epoch proofs in claim order. They are stored and transferred separately (06 §6.7 carries the epoch proofs as `n_ep: u8 ‖ n_ep × EpochProof` with `n_ep = k_h`, or `n_ep = 0` where a peer no longer has them). `Header.nonce` is 8 bytes little-endian and stays the last field (07 §7.8); `state_root` is 13 field elements of 4 bytes each, every one canonical (01 §1.1); all other integers in headers, coinbases and epoch proofs are canonical varints unless shown as `u8`. The u64 fields (`height`, `timestamp`, `weight`, `epochs_proven`) are at most 10 bytes, the u128 fields (`fees`, `generated`) at most 19 bytes; larger or non-canonical varints are invalid. Every structure MUST consume exactly its bytes. Decoders reject a header, coinbase or transaction whose `version` is not 1 (a decoding failure, D82).

**SHA3 Merkle roots:**

```
leaf(x)     = SHA3-384("krado/v1/leaf" ‖ x)
node(l, r)  = SHA3-384("krado/v1/node" ‖ l ‖ r)
tree_root   : leaves padded with 48 zero bytes to the next power of two (an empty list is one zero leaf), then node() pairwise
root(list)  = SHA3-384("krado/v1/root" ‖ u64le(len(list)) ‖ tree_root)
```

Header size ≈ 281 bytes typical, 259 bytes at least, 331 bytes at most (D67, D344, D372: four 48-byte ids and the 52-byte `state_root`; within the 408-byte blob of the miners' `rx/2` job). `weight` includes the header itself, so the miner chooses `weight` as a fixed point of the weight formula (the varint length of `weight` changes at most once per template). The coinbase `extra_nonce` is not part of the state `σ`, so varying it changes `tx_root` but not `state_root`.

## 5.3 State

The consensus state has two parts (D65, D67, D68):

| Part | Component | Structure | Updated by |
|---|---|---|---|
| **proven state `σ`**, committed by `state_root` | note tree | append-only Merkle tree, MD2 `node` nodes (01 §1.2, D371), wide digests, depth `NOTE_TREE_DEPTH = 32`; empty leaf = zero wide digest, empty subtree roots `E_0 = 0^13`, `E_{k+1} = node(E_k, E_k)`; `σ` holds its root `note_root` and its leaf count `note_count` | note commitments |
| | nullifier tree | indexed Merkle tree (below), MD2 `node` nodes, wide digests, depth `NF_TREE_DEPTH = 40`; `σ` holds its root `nf_root` and leaf count `nf_count` | nullifiers |
| | coinbase-maturity queue | Merkle tree of `CBQ_SLOTS = 64` slots (below); `σ` holds its root `cbq_root` | coinbases |
| **header-derived** (5.7, 5.8) | `G`, `AGG[E]`, claimed epochs, block weights and medians, `F_min` | computed from the header fields `weight`, `fees`, `generated`, `epochs_proven` of the chain | headers |

Nodes keep `σ` (or at least `note_root`) of the last `ANCHOR_WINDOW` blocks for anchors.

**Notation.** `S12(ds, x)` is the protocol sponge (01 §1.2, D64) with domain constant `ds` over the field-element sequence `x`, with its length binding, returning a 13-element proof digest (D370; the name is historical). Every hash here is domain- and length-bound (D64); the raw sponge is not used directly. `limbs16_u64(x)` (4 elements) and `limbs16_u128(x)` (8 elements) are the 16-bit little-endian limbs of an unsigned integer; `[x]` is a single field element `< p`. The domain constants `DS_STATE`, `DS_NFLEAF`, `DS_CBQ`, `DS_CBQSTEP`, `DS_CBQNODE`, `DS_PREC`, `DS_PRECNODE`, `DS_HIST` are those of 01 §1.2. `pack_fixed` is the fixed-length byte packing of 01 §1.1 (32 bytes → 11 elements, each `< 2^24`, the last `< 2^16`).

**State vector and `state_root`** (D68; the registry fields that D105 appended were removed by D132). The state after block `h` is the 47-element vector (D337, D369, D370)

```
σ_h = note_root (13) ‖ limbs16_u64(note_count) (4) ‖ nf_root (13) ‖ limbs16_u64(nf_count) (4) ‖ cbq_root (13)
R_h = S12(DS_STATE, limbs16_u64(h) ‖ σ_h)                       13-element digest; Header.state_root = R_h
```

Byte encoding of `σ` (P2P, 06 §6.7): the 47 elements, 4 bytes each, 188 bytes; every element canonical and every limb `< 2^16`.

**Nullifier tree** (D69). An indexed Merkle tree: an append-only tree of leaves that form a linked list sorted by value.

- Leaf `(v, u)`: `v` a nullifier (9-element digest), `u` the next larger nullifier in the set, `u = 0^9` meaning "none" (+∞). `nf_leaf(v, u) = f(v ‖ [DS_NFLEAF] ‖ u ‖ 0^5)` (one permutation of `f`, 01 §1.2; 9 + 1 + 9 + 5 = 24 elements, D371). An empty slot is `0^13`; empty subtrees are the note tree's `E_k`. The root `nf_root` is the depth-40 Merkle root over the slots `0 … 2^40 − 1` with MD2 `node` nodes.
- Order: digests compare as their 36-byte encodings (01 §1.1) read as **288-bit little-endian integers**, i.e. exactly the lexicographic order of the **reversed** encoding (byte 35 most significant). Equivalently, by field elements: element 8 most significant, each element compared as an integer `< p` (the elements are the 4-byte little-endian words of the encoding). It is not the lexicographic order of the encoding itself (D82). Nullifiers enter the tree as their 9 canonical elements.
- Initial tree: the sentinel leaf `(0^9, 0^9)` at index 0, `nf_count = 1`. The sentinel is not a nullifier; the **nullifier set** is the set of values `v` of all other leaves.
- **Insertion** of a nullifier `v` (`n = nf_count`): there is a leaf `(lv, lu)` at some index `i < n` with `lv < v` and (`lu = 0^9` or `v < lu`) — this is the non-membership proof; it is replaced by `(lv, v)`; then the empty slot `n` receives `(v, lu)` and `nf_count = n + 1`. If no such leaf exists (`v` is already in the set, or `v = 0^9`), the insertion fails; a nullifier `0^9` is therefore never accepted. A block that would make `nf_count` exceed `2^40` is invalid.

Nodes need not store the tree structure beyond what they use: the native set semantics ("absent from the set, then added") are exactly those of a sorted set, and the root follows from the leaves in insertion order.

**Coinbase-maturity queue** (D68). Slot `j mod CBQ_SLOTS` holds the digest `q_j` of the coinbase commitments of block `j`:

```
q ← S12(DS_CBQ, limbs16_u64(j) ‖ [n])                       n = number of coinbase outputs of block j
q ← S12(DS_CBQSTEP, q ‖ cm_k)   for k = 0 … n − 1           cm_k as in 03 §3.6 (26 elements per step)
q_j = q
```

`cbq_root` is the depth-6 Merkle root over the 64 slots with nodes `S12(DS_CBQNODE, left ‖ right)`; an empty slot is the zero digest `0^13`. At the end of block `h` slot `h mod 64` is overwritten with `q_h`; slots are not cleared when their commitments mature, so at the end of block `h` the slots of blocks `h − CBQ_SLOTS + 1 … h − COINBASE_MATURITY` hold already matured (stale) digests and those of `h − COINBASE_MATURITY + 1 … h` the pending ones (with the v1 values: `h − 63 … h − 60` and `h − 59 … h`). Empty slots are `0^13` at the leaf level only; nodes above them are hashed normally (D82).

**Genesis state.** `σ_0 = (E_32, 0, nf_root_0, 1, cbq_root_0)`, where `nf_root_0` is the tree holding only the sentinel leaf and `cbq_root_0` the queue with slot 0 = `q_0` (the genesis coinbase has no outputs, `n = 0`) and all other slots empty. `R_0` is therefore a protocol constant, independent of the launch parameters (5.11).

**Order of state updates in block `h`:**
1. Matured coinbase commitments (`h ≥ COINBASE_MATURITY`): all outputs of the coinbase of block `h − COINBASE_MATURITY`, in output order, appended to the note tree. They re-hash to `q_{h−COINBASE_MATURITY}` in slot `(h − COINBASE_MATURITY) mod CBQ_SLOTS`. Coinbase notes are not in the tree before maturity, so they cannot be spent early.
2. For each transaction in block order: its nullifiers `nf[0] … nf[n_in − 1]` inserted into the nullifier tree in order, then `cm_out[0]`, `cm_out[1]` appended to the note tree.
3. The coinbase of block `h`: `q_h` written to slot `h mod 64`.

`σ_h` is the state after these steps; `R_h` its commitment.

## 5.4 Block and transaction validity

Validity is split into **header rules**, which a node checks on headers alone before it downloads a body (06 §6.8), and **body rules**, which tie a body to its header (D67). A block at height `h > 0` is valid iff all of the following hold.

**Header rules** (using the header-derived quantities of 5.7 and 5.8, computed from the header chain):

1. Canonical encoding, `version = 1`, `height = h`, `prev_id` = id of the parent, timestamp rules (5.6), PoW (5.5).
2. `weight_h ≤ 2 · M_S(h)`; during slow start (`h < SLOW_START`) additionally `weight_h ≤ Z`.
3. `epochs_proven_h ≥ epochs_proven_{h−1}` and `k_h ≤ MAX_EPOCH_PROOFS_PER_BLOCK`; for every claimed epoch `E_i`: `last(E_i) + EPOCH_MIN_DEPTH ≤ h`.
4. `fees_h ≤ G(h)` (D82); every `payout_i < 2^64`, and `Σ_i payout_i ≤ cb_total(h) ≤ Σ_i payout_i + miner_cap(h)`.
5. `W'_h ≥ 0` (5.8).

Bounds (D82). The fees of a valid block are paid from notes created before it, so `fees_h ≤ G(h)` holds on every valid chain; as a header rule it bounds every economic quantity of a header chain that passes the header rules, before any body is checked: rule 4 gives `G(h + 1) ≤ G(h) + base'(h)`, hence `G < 2^110`, `agg(h) < 2^110` (`agg(h) ≤ 3 · base'(h) / 100 + G(h) / 2`, D367), `AGG[E] < 2^120` (`EPOCH_LEN < REC_SLOTS`), `claimed(h) < 2^122`, and `0 ≤ cb_total(h) < 2^128`. Implementations MUST still evaluate the header rules without overflow on arbitrary header field values (e.g. with ≥ 256-bit intermediates). The checks of rules 2–5 are evaluated in the order listed; the genesis header is exempt (5.11) and its derived quantities use `G(0) = 0`, `epochs_proven_{−1} = 0`, `k_0 = 0`.

**Body rules:**

1. `tx_root` and `witness_root` match the body; `n_tx` transactions have exactly `n_tx` witnesses; the block carries exactly `k_h` epoch proofs and `epoch_root` matches them.
2. Every transaction is valid (below), applied in block order (nullifiers inserted as they are applied).
3. The epoch limit of 5.10 holds for `epoch(h)` after this block.
4. The epoch proofs are valid (5.10): proof `i` is for epoch `E_i`.
5. Coinbase (D76, D83): `n_claims = k_h`; for every claim `i` the coinbase's leaf count `n_i` equals `n(E_i)` (5.10) and the `n_leaves` of epoch proof `i`, and the payee outputs (5.7) — group `i` being the next `P_i = P(n_i)` outputs after the groups `0 … i − 1`, starting at output 0 — are `(pd_{i,p}, v_{i,p})` for `p = 0 … P_i − 1` with `pd_{i,p}` the `p`-th entry of that proof's positional list; `n_out ≥ Σ_i P_i`; every other output has `v ≥ MIN_COINBASE_OUTPUT`; the sum of all coinbase values equals `cb_total(h)` (5.7).
6. `block_weight(b) = weight_h` (5.8) and the sum of the implied fees of the transactions equals `fees_h`.
7. `state_root = R_h` computed natively by the updates of 5.3.

A transaction in block `h` is valid iff:

1. It is canonically encoded; `version = 1`; reserved `kind` bits are zero.
2. The anchor resolves (03 §3.5) to a height `a`, and `root` is the `note_root` of `σ_a`.
3. Each nullifier can be inserted into the nullifier tree (5.3), in order, after the nullifiers of the earlier transactions of the block — i.e. all nullifiers are pairwise distinct, absent from the nullifier set and from earlier transactions of the same block.
4. First-contact outputs have a 1120-byte ciphertext.
5. Its committed witness has `n_proofs = 1`, `system_id = 1`, total size `≤ WITNESS_MAX(shape)`, and the proof verifies against the statement of 04 §4.2 assembled from chain data (with the implied fee of 5.8).

A block that fails any rule is invalid. Because witnesses are committed, a node that receives a witness not matching `witness_root` (or an epoch proof not matching `epoch_root`) discards that data and the peer that sent it, not the block. Blocks at or below the base of a node synced from a snapshot (5.10) are covered by the verified chain proof instead of these rules.

## 5.5 Proof of work

- Hash function: **RandomX v2 with a project-specific configuration** (D12, D39, D133): upstream RandomX at master commit `a901d5bff16517ecf5c98c92c233e8480e259fc4` (release v2.0.1 plus the later fixes), RandomX **v2** algorithm (`RANDOMX_FLAG_V2`: 384-instruction programs, the v2 CFROUND rule, AES mixing of the F/E registers, prefetch two iterations ahead), with `RANDOMX_ARGON_SALT = "kradoRX\x01"` (8 bytes); all other parameters are the upstream defaults (256 MiB cache, ~2 GiB dataset). There is no RandomX v1 rule.
- Seed key for height `h`: the **first 32 bytes** of `block_id` at seed height `s(h) = 0` if `h ≤ RX_EPOCH + RX_LAG`, else `(h − RX_LAG − 1) & ~(RX_EPOCH − 1)` (D344: `block_id` has 48 bytes since D340; the RandomX key is a public dataset selector, no security bound rests on its width, and miners' `rx/2` jobs take a 32-byte seed).
- Hashing blob: `serialize(Header)`. Miners vary `nonce` and the coinbase `extra_nonce` (which changes `tx_root`).
- Proof-of-work value: the RandomX v2 commitment `pow = Blake2b-256(blob ‖ RandomX_v2(seed, blob))` (32-byte Blake2b output; upstream `randomx_calculate_commitment(blob, hash)`, the value xmrig's `rx/2` compares with the target).
- Valid iff `pow`, read as a 256-bit little-endian integer, `≤ target(h)`.
- Fork choice: the valid chain with the greatest cumulative work `Σ floor(2^256 / (target + 1))`.
- Reference node storage (not consensus): disconnect only the exact current canonical tip and require its stored main-chain row to match. If reversing a failed trial or reconnecting its incumbent fails to commit, stop the restoration at the last committed tip. Report the local failure without proceeding to an earlier disconnect or a later reconnect (D330). Reconstruct missing undo by replaying the intact incumbent through its exact tip before attempting a disconnect. A failed trial then uses normal restoration instead of implicitly settling at a prefix rebuild (D331). Retire stored own transactions only on the settled chain under the existing retention rule. Update the in-memory own-transaction map only after the storage update commits (D332). Corrective HISTORY and snapshot installations reconcile indexes by the rows' recorded block owners, so missing bodies cannot leave stale indexes. Keep the existing rejection of corrupted bodies where required for HISTORY correction. Commit the reconciliation together with the canonical change (D333).
- No merge mining. The genesis block has no PoW (5.11).
- **Checkpoints** (D179, as Monero's `checkpoints.cpp`). Validity never depends on checkpoints, but each release of the reference node carries, per network, a list of `(height, block_id)` of blocks buried far below the undo horizon and a **minimum chain work** (the cumulative work of the block at the highest checkpoint). A node never accepts a header or block chain that contradicts them: a header at a checkpoint height with another id is invalid for it, a header forking off its main chain below the highest checkpoint the main chain has passed is refused (not stored), and a stored main chain that contradicts a checkpoint of a new release leaves the main chain from that height on (the node rebuilds its state below it). A header chain with less cumulative work than the minimum is not the best chain for sync decisions: the header sync does not decide on it whether to sync from a snapshot, and no block of such a branch is downloaded unless the branch passes a checkpoint (06 §6.8, §6.9). Networks not launched yet have no checkpoints and a zero minimum.

## 5.6 Difficulty (ASERT) and time

Absolutely scheduled exponentially rising targets, following the `aserti3-2d` reference algorithm of Bitcoin Cash, except that targets are full 256-bit integers (no compact encoding).

```
anchor:  genesis (height 0), target T_A, anchor parent time t_A = GENESIS_TIME − BLOCK_TIME

target(h + 1), given parent at height h with timestamp t_h:
  exponent = ((t_h − t_A − BLOCK_TIME · (h + 1)) · 65536) / ASERT_HALF_LIFE    # signed 64-bit, truncating division
  shifts   = exponent >> 16                                                    # arithmetic shift (floor)
  frac     = exponent − shifts · 65536                                         # 0 ≤ frac < 65536
  factor   = 65536 + ((195766423245049·frac + 971821376·frac² + 5127·frac³ + 2^47) >> 48)    # u64 arithmetic as in the reference
  if shifts ≥ 256:  target = MAX_TARGET
  elif shifts ≤ −256: target = 1
  else:
    num    = T_A · factor                                                      # < 2^273
    next   = (num << shifts) >> 16 if shifts ≥ 0 else (num >> −shifts) >> 16  # exact arbitrary-precision integers
    target = clamp(next, 1, MAX_TARGET)
  target = min(target, POW_LIMIT)                                              # D118; no-op where POW_LIMIT = MAX_TARGET
```

`T_A ≤ POW_LIMIT`. On mainnet `POW_LIMIT = MAX_TARGET`, so the last line changes nothing and the algorithm is exactly `aserti3-2d`; the testnet (D147) and the devnet (5.1) have a lower limit, a fixed minimum difficulty like Bitcoin's `powLimit`. Block work (5.5) is computed from the capped target.

`T_A = ⌊MAX_TARGET / N⌋` for an initial difficulty `N` = expected hashes per block = 120 s × the hash rate expected at `GENESIS_TIME` (D146): on the testnet `N` is measured from the miners committed to mine from `GENESIS_TIME` (5.1); the mainnet's `N` is set at launch from the testnet's hash rate. Being too easy by 2× or too hard by 2× costs a few hours of fast or slow blocks; being too hard by 16× costs a day (`docs/design/parameters-q5-q9.md` §2.6). Block 1 always has `T_A`, but every second between `GENESIS_TIME` and the first block eases block 2's target, so the launch miners SHOULD run from `GENESIS_TIME` on (the project's own miner does).

**Timestamp rules** for a block at height `h ≥ 1`:
- `timestamp > MTP(h)`, where `MTP(h)` is the element at index `floor(n/2)` of the ascending-sorted timestamps of the last `n = min(h, MTP_WINDOW)` blocks (genesis included; for `h = 1` this is `GENESIS_TIME`). This is Bitcoin's median-time-past rule; it is deliberately not the §5.8 median.
- `timestamp ≤ local_time + FTL` (not part of block validity for archived blocks: a node rejects such a block only while it is in the future, and may accept it later).
- `timestamp < 2^40` (keeps every ASERT intermediate inside signed 64-bit range).

Nodes SHOULD warn when their clock deviates from the median of peers by more than `FTL / 3`. Because ASERT targets an absolute schedule, blocks produced ahead of real time make the difficulty rise exponentially, and honest nodes accept no block before `GENESIS_TIME − FTL`.

## 5.7 Emission and coinbase

All economic quantities are computed **from headers alone** (D67): `weight_h`, `fees_h`, `generated_h`, `epochs_proven_h` denote the fields of the header at height `h` of the chain in question. All values u128 unless marked signed.

```
For a block at height h ≥ 1:
G(h)         = generated_{h−1}                                   value in existence before block h; G(1) = generated_0 = 0
raw(h)       = (MONEY_SUPPLY − min(G(h), MONEY_SUPPLY)) >> EMISSION_SPEED_FACTOR
base_full(h) = max(TAIL_REWARD, raw(h))
base(h)      = floor(base_full(h) · min(h, SLOW_START) / SLOW_START)   # multiply first
base'(h)     = penalty(base(h), weight_h, M_S(h))                       # 5.8
fees(h)      = fees_h
agg(h)       = floor(3 · base'(h) / 100) + floor(fees(h) / 2)          # AGG_EMISSION_SHARE, AGG_FEE_SHARE (D367)
k_h          = epochs_proven_h − epochs_proven_{h−1}                   number of epochs claimed by block h (header rule 3: ≥ 0)
E_i          = epochs_proven_{h−1} + i,   i = 0 … k_h − 1             the claimed epochs, in order
AGG[E]       = Σ agg(h') over the heights h' of epoch E with h' ≥ 1   aggregator reward of epoch E (complete once last(E) < h)
incl_i       = min(AGG[E_i], F_min(h) · EPOCH_PROOF_WEIGHT)           inclusion fee for epoch proof i (≥ 256-bit intermediate)
payout_i     = AGG[E_i] − incl_i                                       paid to the aggregator; may be 0
claimed(h)   = Σ_i AGG[E_i]
miner_cap(h) = base'(h) + fees(h) − agg(h) + Σ_i incl_i                most the miner may take
cb_total(h)  = G(h + 1) − G(h) + fees(h) − agg(h) + claimed(h)         signed, ≥ 130-bit; G(h + 1) = generated_h
```

`cb_total(h)` is the total value of the coinbase outputs that the header declares; the body must match it exactly (5.4 body rule 5). For the genesis header `fees = 0`, `generated = 0`, `epochs_proven = 0` (5.11), and the formulas give `agg(0) = 0` (`base(0) = 0`).

**Split among payee positions** (D76, D81, D83). The payout of claim `i` is split among the `P_i = P(n_i)` payee positions of the canonical transition tree of `n_i` leaves (`n_i` the claim's leaf count, 03 §3.6) in proportion to their work units `u_{i,p}` (04 §4.5.7; `p` the position's index in the positional list). These quantities depend on the body (the coinbase's payee section), not on headers alone:

```
U_i      = Σ_p u_{i,p} = U(n_i)                               P_i ≤ MAX_EPOCH_PAYEES, U_i < 2^26
v_{i,p}  = floor(payout_i · u_{i,p} / U_i)                     (≥ 90-bit intermediate)
r_i      = payout_i − Σ_p v_{i,p}                              remainder, 0 ≤ r_i < P_i
p*_i     = the smallest p with u_{i,p} = max_p' u_{i,p'}
v_{i,p*_i} ← v_{i,p*_i} + r_i                                  so that Σ_p v_{i,p} = payout_i exactly
```

Coinbase rules (5.4): the first `n_pay = Σ_i P_i` outputs are the **payee outputs** `(pd_{i,p}, v_{i,p})`, claim by claim (group `i` after group `i − 1`) and within a claim in positional order, **one output per position** even where several positions have the same `pd`; they are exempt from `MIN_COINBASE_OUTPUT` (`v = 0` allowed). The remaining outputs (miner outputs) each have `v ≥ MIN_COINBASE_OUTPUT` and sum to `cb_total(h) − Σ payout_i`, which header rule 4 bounds by `miner_cap(h)`. The epoch circuit proves each group's sum `payout_i`; the split inside a group is checked natively (04 §4.5.2).

Supply accounting: `G` counts notes plus unclaimed aggregator rewards. The header's `generated` makes it explicit, and the definition of `cb_total` is equivalent to

```
G(h + 1) = G(h) + Σ (all coinbase v) − fees(h) + agg(h) − claimed(h)
```

If the miner claims everything, `G` grows by exactly `base'(h)`; value it does not claim is never generated (it is burned, including the corresponding share of fees). A header whose `generated` would require a negative coinbase total fails header rule 4.

**No rollover** (D71). Every epoch, also one without transactions, changes the state (coinbase maturity) and needs its own proof; its reward is its own `AGG[E]`. The earlier rule that moved the reward of a transaction-free epoch to the next epoch is removed.

Slow start does not destroy coins: what is not emitted early stays in `MONEY_SUPPLY − G` and is emitted later by the same formula. The main emission reaches the tail after ~2.13 M blocks (~8.1 years); after that, 0.6 coin per block forever.

## 5.8 Weight, penalty and fees

```
nominal_weight(kind) = PERM_MULT · |Tx(kind)| + ceil(WITNESS_MAX(shape) / WITNESS_DISCOUNT)
block_weight(b)      = PERM_MULT · (|Header| + |Coinbase| − |payee section|) + Σ nominal_weight(tx) + k_h · EPOCH_PROOF_WEIGHT
W'_h                 = weight_h − PERM_MULT · (|Header_h| + 2 + varint_len(h)) − k_h · EPOCH_PROOF_WEIGHT     (signed)
```

`nominal_weight` depends only on `kind` (values in 03 §3.5), so it stays a per-kind constant in the epoch circuit (04 §4.5.2) and in the implied fee below.

**Capacity with Q128 proofs (D352).** `Z`, `WITNESS_DISCOUNT`, `PERM_MULT` and the fee factors keep their values. A transaction of nominal weight `n` carries at most `tx_bytes + WITNESS_MAX ≤ WITNESS_DISCOUNT · n` bytes, header and coinbase carry at most one byte per unit, and a claim (its `EpochProof` object, ≤ 3 962 540 bytes) at most `WITNESS_DISCOUNT` bytes per unit of `EPOCH_PROOF_WEIGHT` (D363), so the bytes a block can carry per weight unit do not depend on the proof system: a block of weight `2 · Z` (the largest at the minimum median) encodes, witnesses included, to at most 32 000 000 bytes plus its length prefixes, below one frame of the peer protocol (`MAX_FRAME_LEN` = 33 554 432 bytes, 06 §6.7), exactly as before D350, and every node limit derived from `WITNESS_MAX` or from the frame (06 §6.7, §6.8) stays consistent without paging. What changes is the transaction count: the nominal weights grow from 82 224 / 100 144 / 92 439 (the same transactions with V1 proofs) to 138 544 / 156 464 / 170 160 (plain 2→2 / 2→2 with a first contact / plain 8→2, 03 §3.5; D392, rate 1/16 and 133 queries of D384 on the AIR without the signature slot; 167 831 / 185 751 / 187 056 with the slot, D385; 298 493 / 316 413 / 331 236 with the 285-query proofs of D374), so a block of weight `Z` holds 28 / 25 / 23 transactions instead of 48 / 39 / 43 (`⌊2·Z / n⌋` = 57 / 51 / 47 at the median limit; 23 / 21 / 21 under D385, 13 / 12 / 12 under D374), about 0.23 transactions per second at `Z`, and the implied fee of a transaction at a given tier and `F_min` grows by the same factor, ×1.68 / ×1.56 / ×1.84. Restoring the V1 count (`Z` × ≈ 1.7 or `WITNESS_DISCOUNT` = 7, computed for D392) would make the largest block ≈ 53–56 MB at `2 · Z`, more than one frame, and needs paged block transfer; it is an open owner decision (`docs/design/pq128-consensus.md` §4), not part of D352.

`|Header|` and `|Coinbase|` are their exact serialised sizes (the coinbase weight is exact, not nominal, D74). The **payee section** of a coinbase is its `n_claims` byte, its leaf counts and its payee outputs (5.7, 03 §3.6); it is not weighed byte by byte but covered by `EPOCH_PROOF_WEIGHT`, which includes a maximum-size section (per claim ≤ 4 bytes of leaf count and `P(2^23)` = 127 outputs of ≤ 62 bytes, 7 878 bytes, plus the shared `n_claims` byte, which belongs to the payee section also when `k_h = 0`; D80, D83), so that the weight of a claim does not depend on how many payee positions it has. `W'_h` is the body-dependent part of the weight: the transactions' nominal weights plus `PERM_MULT` times the coinbase bytes other than its version byte, height, extra-nonce length byte and payee section, i.e. `PERM_MULT · (varint_len(n_out) + Σ_{miner outputs k} (52 + varint_len(v_k)) + |extra_nonce|)`. The epoch proofs, which are prunable (5.10), weigh a constant `EPOCH_PROOF_WEIGHT` per claimed epoch (D71), so that the weight follows from the header and the permanent body even where the proof bytes are gone; like witnesses, their bytes count `1 / WITNESS_DISCOUNT` unit each (D363; a 16× multiplier would make a ~6 MB proof, 04 §4.5, far exceed `Z`). At the minimum median `M_S = Z` a block can carry at most two claims during slow start (`3 · EPOCH_PROOF_WEIGHT > Z`; one claim leaves 2 200 000 units, ≈ 7 plain transactions) and at most four afterwards (`weight_h ≤ 2 · M_S`, also `MAX_EPOCH_PROOFS_PER_BLOCK`), so a backlog of proven epochs is claimed over consecutive blocks (D126, D363).

**Medians.** For block `h`, the windows are the blocks `[h − N, h − 1]` with the weights in their headers (`weight`, genesis included); positions before genesis are filled with `Z`. Weights are `u64`. `median` of a list: sort ascending; odd length → middle element; even length → `floor((a + b) / 2)` of the two middle elements.

```
M_L(h)  = max(Z, median(LTW over the window of 100 000 blocks before h))
LTW(b)  = min(weight_b, floor(14 · M_L(b) / 10))          long-term weight of block b
M_S(h)  = min(max(Z, median(weight over the window of 100 blocks before h)), SHORT_TERM_CAP · M_L(h))
```

- `weight_h ≤ 2 · M_S(h)`; during slow start (`h < SLOW_START`) additionally `weight_h ≤ Z` (header rule 2). This check comes before any reward computation, so `penalty` is only evaluated for `W ≤ 2·M`.
- If `W = weight_h > M_S(h)`: `penalty(R, W, M) = floor(R · (2·M·W − W²) / M²)` (256-bit intermediates); otherwise `penalty = R`.
- Minimum fee per weight unit (uses the **unscaled** reward, so fees are meaningful during slow start): `F_min(h) = max(1, ceil(FEE_NUM · base_full(h) · Z / (FEE_DEN · M_L(h)²)))`, with `base_full(h)` from `G(h)` and `M_L(h)` from the window before `h` (i.e. the headers *before* block `h`), computed with ≥ 256-bit intermediates. `F_min(h) ≤ base_full(h) < 2^128`. `F_min(0)` uses `G(0) = 0` and the window of `Z` before genesis.
- **Implied fee** of a transaction: `fee = FEE_TIERS[tier] · F_min(anchor_height) · nominal_weight(kind)`. There is no fee field, so no other fee is possible. A transaction whose implied fee is `≥ 2^64` is invalid (the fee is a u64 statement input, 04 §4.2).

## 5.9 Registry (removed)

There is no address registry (D132; it held the short-address records of D28/D102 in the proven state). Kind bit 3 of a transaction, which marked a registry record, is reserved and MUST be 0 (03 §3.5, transaction rule 1 of 5.4).

## 5.10 Epoch proofs, pruning and sync

Each epoch proof proves the **state transition** of its epoch and, recursively, the previous epoch proof (D65): a valid epoch proof of `E` shows that `σ` at `last(E)` results from the genesis state by valid transitions of all blocks `1 … last(E)`, consistent with the headers of the chain. Its construction is 04 §4.5 (transition proof `T_E`, chain proof `C_E`; D70).

```
EpochProof {
  epoch    : varint
  n_leaves : varint                                       1 ≤ n_leaves ≤ 2^23: the leaf count n of the proof's transition tree
  payees   : [ pd: 52 B ; P(n_leaves) ]                   the positional payee list (04 §4.5.7, D76, D83; wide `pd`, D338)
  proof    : (system_id: u8, len: varint, bytes)          len ≤ MAX_EPOCH_PROOF_BYTES
}
epoch_proof_id = SHA3-384("krado/v1/epoch" ‖ serialize(EpochProof))
```

The positional list replaces the former single `pd_agg`: one payout destination per payee position of the canonical tree of `n_leaves` leaves, in level-major order (task positions, upper positions level by level, the root position last; there is no chain position, D145; 04 §4.5.7). Its length `P(n_leaves) ≤ MAX_EPOCH_PAYEES` follows from `n_leaves`; entries may repeat; every `pd` MUST be a canonical digest and `n_leaves` (a u64 varint) within its bounds, otherwise the epoch proof is malformed (a decoding failure). The units are not encoded: they follow from `n_leaves` (04 §4.5.7). The list's digest `Y` is computed by the native rule of 04 §4.5.7 (the chain step bound to the root position's `pd`, so a chain proof made with any other `pd` does not verify). The block that claims the proof repeats the list in its permanent body (the `pd` as payee outputs, one per position, and `n_leaves` in the coinbase, 03 §3.6), so it survives the pruning of the proof.

**Claims in epoch order** (D71; the order is a user decision). Epochs are claimed one after the other: the header field `epochs_proven` counts the claimed epochs, and block `h` claims `E_i = epochs_proven_{h−1} + i` for `i < k_h` (5.7), each at the earliest at height `last(E_i) + EPOCH_MIN_DEPTH` (header rule 3). Block 0 belongs to epoch 0 but is not a transition; epoch 0 proves blocks `1 … last(0)` from `σ_0`.

**Validity of an epoch proof.** Epoch proof `i` of block `h` is valid iff `epoch = E_i`, `n_leaves = n(E_i)` (the canonical leaf count, below), `system_id = 2`, `len ≤ MAX_EPOCH_PROOF_BYTES`, and the proof verifies under the pinned key of the chain relation (`B` for `E_i = 0`, `C` otherwise; 04 §4.5; keys and `VK_C` of D394) against the 58-element statement (D376)

```
limbs16_u64(E_i) ‖ R_{last(E_i)} ‖ A_{E_i} ‖ VK_C ‖ Y_i ‖ [n] ‖ [d(n)]          n = n_leaves
```

where `R_{last(E_i)}` is the `state_root` of the header at height `last(E_i)` of this chain and `A_{E_i}` is the header accumulator of 04 §4.5, computed by the node from the headers of this chain, `d(n) = max(2, 1 + ⌈log2 n⌉)` and `Y_i` is the digest of the proof's positional list (04 §4.5.7). The statement depends only on the headers and on `n_leaves`, so a pending proof can be verified as soon as the headers up to `last(E)` are known; `n(E)` depends on the bodies of `E`, which every node that connected the blocks of `E` holds. For sync (step 2 below) a proof is verified with its own `n_leaves`: the state it proves does not depend on `n`, which matters only for the payout. Payee group `i` of the same block's coinbase pays the list's entries their shares `v_{i,p}` of `payout_i` (5.7).

**Rewards.** Each claimed epoch pays its own `AGG[E]` (3% of the post-penalty emission and 50% of the fees of its blocks, D18, D367): `incl_i` to the miner that includes the proof, the rest `payout_i` split among the proof's payee positions by work units (5.7; D76: the provers of the task positions and of the upper positions, the chain step credited to the root position's prover, 04 §4.5.7, D145). Because `incl_i = min(AGG[E], F_min(h) · EPOCH_PROOF_WEIGHT)`, no epoch is ever unclaimable for lack of reward (an empty epoch still pays ≥ 3% of 720 blocks' emission, far above the inclusion fee). The expensive transition proofs of different epochs can be computed in parallel and ahead of time; only the cheap chain step is sequential (04 §4.5).

**No deadline, stalls** (D71). Nothing in block validity depends on an epoch being claimed: if no proof arrives, `AGG[E]` stays claimable, every node keeps the witnesses of the unproven epochs (pruning below only deletes data of claimed epochs), and new nodes sync from the last claimed epoch and validate the rest with witnesses. Nodes report the proof lag (`tip`'s epoch minus `epochs_proven`) and SHOULD warn when it exceeds 3 epochs. A permanently unprovable epoch can only result from a disagreement between the native rules and the circuit (a consensus bug, fixed by an upgrade, 08 §8.7); the epoch limit removes the only legitimate cause:

**Epoch limit** (D75, counting in leaves is a user decision; value D84). `leaves(E) = n_2→2(E) + 2 · n_8→2(E)`, the number of transactions of each shape in the blocks of `E`, MUST NOT exceed `MAX_EPOCH_LEAVES`; a block that makes it exceed the limit is invalid. Then the canonical leaf count (below) satisfies `n(E) ≤ ⌊2 · leaves(E) / 3⌋ + 34 · EPOCH_LEN + 2 ≤ 8 024 482 < 2^23`, so `d(n(E)) ≤ 24` and every epoch is provable within `MAX_DEPTH = 24` (`I_24` covers `2^23` leaves): every `L8` leaf holds one 8→2 transaction; an `L2` leaf holds two 2→2 transactions unless its one 2→2 transaction is directly followed by an 8→2 transaction, a `B` unit or a run of coinbase `C` units — charging it to that follower gives at most `n_8→2 + (n_2→2 + min(n_2→2, n_8→2))/2 + EPOCH_LEN + 1 ≤ 2 · leaves(E)/3 + EPOCH_LEN + 1` transaction leaves (2→2 and 8→2 transactions in alternation cannot share leaves, since items are applied in chain order); at most `EPOCH_LEN + 1` `BL` leaves (each holds a `B` unit); and at most 32 `CL` leaves per block (at most two runs of ≤ 1 022 `C` units, or one of ≤ 2 044).

**Leaf count** (D83). `n(E)` is the number of leaves of the canonical packing (packing v1, 04 §4.5.3) of epoch `E`. It is computed natively from permanent bodies: the unit sequence needs only, per block `h` of `E`, `o_h = n_out(h)`, `m_h = n_out(h − COINBASE_MATURITY)` and the shapes of the transactions in block order; nodes maintain it incrementally as they connect blocks (like `leaves(E)` below). It fixes the shape of `T_E`, its payee positions and their units (04 §4.5.3, §4.5.7).

**What an epoch proof establishes** (D73). The proof shows the existence of block bodies, consistent with the headers, that satisfy every **state rule**: transaction proofs, nullifier uniqueness, anchors, implied fees, weight, coinbase amounts and maturity, supply (`G`) and the sum paid to each claim's payees, the note tree, the nullifier tree and the queue. It does **not** cover the **byte encodings** of historical bodies: `tx_root`, `witness_root` and `epoch_root` against the bodies, `txid` against the transaction bytes, canonical encodings, first-contact ciphertext lengths, `WITNESS_MAX`, and *who* a coinbase pays — including how a claim's payout is split among its payee positions and that the claim's leaf count is `n(E)` (the amounts per miner output and per payee group are proven; the proof binds its positional list and its tree's leaf count). These rules do not affect the state. The gap is closed by every node that holds the bodies (`HISTORY` replay below) and by every wallet, which MUST check the SHA3 body roots of every body it downloads (07 §7.1, D73).

**Pruning.**
- *Witnesses and epoch proofs.* A node MAY delete the witnesses and epoch proofs of the blocks of epochs `≤ E` once a block claiming `E` or a later epoch is at least `PRUNE_DEPTH` blocks deep (the reference node does, unless run as an archival node, D59). Since `PRUNE_DEPTH ≥ undo_horizon`, a reorganisation within the undo horizon never disconnects such a claim (D63); what a node pruned never changes which reorganisations it accepts or which blocks it considers valid. Every node keeps the epoch proof of the **highest claimed epoch** of its main chain and the epoch proofs of all blocks within `undo_horizon` of the tip; only the latest epoch proof is ever needed for sync, so epoch proofs are not permanent data.
- *Permanent bodies.* `HISTORY` nodes (the default, D73) keep all permanent bodies from genesis. A node run as `--state-only` (06 §6.9) keeps headers, the state and the bodies above its **base**: the last claimed boundary `last(E)` whose snapshot it holds; it MAY move its base to a newer claimed boundary once that is `PRUNE_DEPTH` deep and then delete the bodies at or below it.
- Archival nodes (`ARCHIVE`) keep all witnesses and epoch proofs.
- Pruned blocks are never re-validated: a node restarts from its stored state, and reorganisations (bounded by `undo_horizon ≤ PRUNE_DEPTH`) never reach them.

**Sync** (D72; protocol in 06 §6.9). A new node:
1. Downloads and checks the header chain (PoW, timestamps, ASERT and every header rule of 5.4, including the economic rules).
2. Picks `E*` = the highest epoch claimed on the best header chain (`epochs_proven − 1` of the tip), fetches its epoch proof and verifies it as above. If none is claimed or none is obtainable, it uses the next lower claimed epoch whose proof it can obtain, or syncs from genesis. A node that already holds a state syncs this way only when it needs to (D91): when some block above its tip may have pruned witnesses on honest nodes, i.e. a claim of the epoch of that block is at least `PRUNE_DEPTH` deep on the best header chain; otherwise it downloads the blocks above its tip with their witnesses. The predicate is evaluated on the best header chain the node knows, not once: a node that decided against a snapshot (its first peers were new or behind) or that fell behind while running evaluates it again on the header chains its normal sync learns, and syncs from a snapshot as soon as it holds (06 §6.9). Archival nodes, which keep every witness, always do the latter.
3. Obtains the state `σ` at `last(E*)` — from a snapshot whose every part is verified against `R_{last(E*)}` (06 §6.9), or by replaying the permanent bodies `1 … last(E*)` natively without witnesses, checking each block's `state_root` — and takes `last(E*)` as its base. With a snapshot it also obtains `σ_h` of the `min(ANCHOR_WINDOW, last(E*))` blocks before the base, each checked against its header's `state_root` (`StateFields`), for the anchors of the first blocks after the base (D90).
4. Validates every block after the base with all rules of 5.4 (with witnesses), as a live node does. Honest nodes hold these witnesses: the blocks belong to unclaimed epochs or to epochs whose claim is less than `PRUNE_DEPTH` deep. Exception: an epoch proof in such a block for an epoch `≤ E*` is already implied (for the state) by the verified proof of `E*`; if no peer has it, the block is accepted without it (its `epoch_root` and the binding of the coinbase's payee outputs to the proof's list unchecked, and `n_i = n(E_i)` unchecked where the node lacks that epoch's bodies; the section's form and split, 5.7, are still checked), and the node fetches it when available (06 §6.9, D115): proofs that arrive later and match `epoch_root` are checked with the rules skipped here (rule 4 with the proof's `n_leaves` where `n(E)` is unknown, and the binding of rule 5), and if they fail the block is invalid, as for a failing block of the history replay below. A block after the base that carries its proofs for an epoch `≤ E*` is validated with all rules except `n_leaves = n(E)` (rule 4) and `n_i = n(E_i)` (rule 5) where the node lacks that epoch's bodies: its chain statement uses the proof's `n_leaves`, and `n_i` must still equal it (D93). A node does not relay or include in templates an epoch proof whose `n(E)` it does not know (06 §6.3).
5. As a `HISTORY` node (default), downloads the permanent bodies `1 … base` in the background and replays them (below).

**Already verified prefix with a pruned claim proof** (D232). If the next block of the current checked tip is bound and passes header/PoW checks but cannot proceed for lack of epoch proofs, a sufficiently deep instance of that exact block on the best verified header chain may have lost its proofs under ordinary pruning. Where a newer covering epoch proof already ends at or below that checked tip, verify it against the same locally held boundary and header statement, including its locally known leaf count. Record it separately from the snapshot base. It permits the existing step 4 exception only after its boundary and only on descendants of that boundary; known leaf counts and all other checks remain in force. The verified tip, rollback floor, and stored bodies are unchanged. The certificate survives restart only after rechecking it on the retained chain.

Blocks at or below the base are accepted because the verified epoch proof of `E*` covers their state transitions (soundness of the proof system and the recursion, 08 §8.2); the D61/D62/D66 rules for blocks synced without witnesses are superseded and no longer exist.

**History replay** (D73, user decision). A `HISTORY` node that synced from a snapshot replays the permanent bodies from genesis natively, without witnesses: it checks each body against `tx_root`, every body rule of 5.4 except those that need witnesses or epoch proofs (rule 1 for `witness_root`/`epoch_root`, rule 4, transaction rule 5, and in rule 5 the equality of the coinbase's payee outputs and leaf counts with the epoch proofs' — its form, `n_i = n(E_i)` and the split of 5.7 are checked), and that its natively computed `R_h` equals the header's `state_root` at every block. A block that fails is **invalid** for that node: the node selects the best chain without it (rebuilding its state from the replay state, however deep), reports the failure and does not build templates on the invalid chain. When the replay reaches the base, the node knows `n(E)` of every epoch `≤ E*` and checks `n_i = n(E_i)` of the claims in the blocks after the base that step 4 accepted without it; the first block that fails is invalid in the same way (D93). On an honest-majority chain no block fails.

A snapshot proof does not supersede a node's definitive native `HISTORY` rejection (D207). Retain the rejected block id atomically with the corrective rollback; ordinary side-block cleanup may discard its data but not this verdict. Snapshot header admission, staged branch selection and final snapshot publication must exclude a path containing a locally known invalid block. Apply a definitive replay verdict to staged headers when it becomes known, including descendants already selected. If the sync root is rejected, abandon that attempt. Recheck local invalidity before inserting asynchronously verified headers (D222). Ordinary block and checkpoint rejections invalidate staged descendants too; do not extend a locally rejected staged parent or use its branch's work for proof selection (D256). This record is for a completed local consensus check, not a peer assertion, a depth refusal, or a failure to read stored data. Recheck that the stored body is bound to the header before evaluating either the replay rules or the post-replay claim counts (D212). A local commitment mismatch or missing required input is a storage error, not a verdict about the committed block. If replay completion is stored but the post-replay claim check is still pending on restart, inspect the bound claims using the replayed counts at the recorded base before normal tip rebuild. On a definitive rejection rebuild only the valid prefix, and publish the rollback and rejection together. If a separate late-proof rewind is already recorded, inspect this pending HISTORY check only within its proposed surviving prefix. An earlier rejection shortens that rewind and discharges the later intent atomically, retaining both established rejections (D254). An unsuccessful local correction does not complete the pending check or allow the rejected view to be served (D223). A running node keeps an unacknowledged post-replay check pending and does not advertise HISTORY completion. Local pre-verdict and completion-marker errors can retry on a later tick. If a definitive post-replay tail rejection cannot be applied, the reference daemon must stop serving before releasing the invalid view; it exits nonzero under the core lock so normal startup recovery can retry (D224). For a definitive native rejection at or below the base, record an intent bound to the exact canonical block and base before corrective publication (D247). If correction is interrupted, restore the existing checked replay checkpoint or genesis and replay the bound prefix only through the rejected block's parent before serving. Publish the corrected chain and retained rejection while clearing the intent in the same transaction. Once the checked prefix is committed without a snapshot base, a valid HISTORY tip can serve its permanent bodies and rebuild its snapshots despite the retained previous failure diagnostic (D303). A local failure applying or recording the correction stops service; an unavailable store cannot establish a durable intent.

**Reorganisations.**
- Claims are made at `≥ last(E) + EPOCH_MIN_DEPTH`; a reorganisation that replaces blocks of `E` also disconnects every claim of `E` and later. Epoch proofs of disconnected blocks return to the pending pool (D63) and are announced to peers again (06 §6.3); a pending proof whose statement (`R_{last(E)}` or `A_E`) no longer matches the new chain is dropped. A pending proof of `E + 1` stays valid when only the claim block of `E` is replaced (its statement does not depend on which proof of `E` was included).
- Undo per block: note count and root, the appended nullifier leaves and the previous `next` of each low leaf, the overwritten queue slot. Economics need no undo (header-derived). When the reference node must rebuild a prefix and discard a stored tail, stream the detached bodies one at a time into the single corrective transaction instead of retaining their decoded contents together. A late local failure discards the entire transaction and does not publish the rebuilt state or detached proof entries (D229). Do not apply undo, boundary, witness or proof retention cleanup to a trial tip or the intermediate rebuild used to get there. Prune only against the settled checked tip, and recheck the newest retained claim after rolling back a trial (D302). If an authenticated best candidate is already stored and failed to connect because the local database or PoW checker was temporarily unavailable, a paced, byte-matching resubmission can retry it while it is still the best candidate. Validate the retained data, not a replacement, and keep local errors independent of the resubmitting peer (D310).
- A node whose base is disconnected (a reorganisation deeper than `tip − base` but within `undo_horizon`, possible only shortly after a snapshot sync) re-syncs from an older claimed boundary (06 §6.9). If a deep rollback of catch-up claims moved the winning chain's newest claimed boundary outside snapshot retention, `HISTORY | SNAPSHOT` nodes rebuild its snapshot by replay of permanent bodies (D200); the syncing node retries while reconstruction runs. If no verified replacement can be installed, report that recovery is blocked rather than implying a normal snapshot-free catch-up. A retained tip known invalid locally cannot supply mining templates, serve snapshot payloads or chain proofs, or advertise checked HISTORY/ARCHIVE service; its rejected block ids are not marked verified in the wallet view while a replacement is pending (D248). This does not turn a valid but displaced branch into an invalid one. An operator can stage a separate full archive sync from explicitly named peers, checking an independently selected `(height, id)` on the fully checked candidate (D251). After shutdown, reopen only the staging database without networking and verify its canonical anchor and configured checkpoint/work constraints before issuing a receipt for its stored tip (D252). Staging does not adopt that candidate or authorize replacing the existing database; automatic archive recovery is separate.
- A reorganisation deeper than `undo_horizon` is refused by local policy (D63). The branch it would switch to is not invalid: the node leaves it out of fork choice without recording it as invalid and without penalising the peers that send it or build on it, and reports the refusal loudly (its chain differs from a chain with more work; the checkpoints of a release, above, keep a node from being put on a cheap chain from the start).

**Alternative: sequential transition proofs** (D70 fallback, user decision; it was to be **selected after milestone P0** only if the cyclic chain relation of 04 §4.5 could not be built; P0 built it, so the alternative is not selected and is kept for reference, 04 §4.5.6). The on-chain epoch proof is then the transition proof `T_E` itself (04 §4.5, "Alternative"), verified against `state_root(last(E − 1))` (`R_0` for `E = 0`), `state_root(last(E))`, `P_E` and `E`; claims, rewards, weights, limits and replay are unchanged. A syncing node verifies the epoch proofs of all epochs `0 … E*` in sequence (≈ 0.1 s each) instead of one; therefore `SNAPSHOT` nodes keep the epoch proofs of all claimed epochs (≈ 0.53 GB per year), and only witnesses are pruned. The chain-proof text above is normative.

## 5.11 Genesis and launch

- Announced in advance (D15): `GENESIS_TIME`, a Bitcoin block height `H_btc` that will be mined shortly before `GENESIS_TIME`, `T_A`, and the final software version.
- The genesis block is **deterministic**: `version = 1`, `height = 0`, `timestamp = GENESIS_TIME`, `prev_id = 0^48`, coinbase `{version 1, height 0, no outputs, extra_nonce = hash of Bitcoin block H_btc}` (32 bytes in the order block explorers and `getblockhash` display them, D128), no transactions, no epoch proofs, `tx_root`, `witness_root`, `epoch_root` per 5.2, `state_root = R_0` (5.3, a protocol constant), `fees = 0`, `generated = 0`, `epochs_proven = 0`, `weight` = the smallest fixed point of `block_weight` of this block (5.8), `nonce = 0`. It is exempt from PoW and from the header rules; its `block_id` is the RandomX seed of the first epoch.
- Release procedure: as soon as Bitcoin block `H_btc` is mined, the genesis is computed and the binaries embedding it are published; anyone can recompute it from the announced parameters. Blocks before `GENESIS_TIME` are impossible (5.6).
- A **devnet** (only) may override `GENESIS_TIME` and the Bitcoin hash at startup, for private networks that start now with the real ASERT schedule (D128), and its ASERT anchor target `T_A` as an **initial difficulty** `N ≥ 2^DEVNET_POW_SHIFT` expected hashes per block, `T_A = ⌊MAX_TARGET / N⌋` (D129; `POW_LIMIT` stays the devnet's); testnet and mainnet nodes refuse overrides. The P2P `network_id` covers the genesis id (06 §6.7, D134), so nodes of devnets with different genesis overrides refuse each other at the handshake. `T_A` is not committed by the genesis block (nor by the network id): every node and wallet of such a devnet must use the same value.
- No premine, no founders' reward, no dev fund (D7). Slow start and ASERT remove the advantage of mining immediately after launch.

## 5.12 Pools and upgrades

- v1 has a single pool (`pool_id = 1`): one note tree, one nullifier tree, supply counter `G`.
- A cryptographic upgrade (new hash, new circuit, new owner types that require it) creates pool `k + 1`. Pool `k` stays spendable forever, but only into pool `k + 1`, through migration transactions whose migrated value is **public**.
- **Turnstile:** consensus enforces `Σ migrated_out(k) ≤ issued(k)`, with `issued(1) = G − Σ_{E ≥ epochs_proven} AGG[E]` (the value held in notes; the sum runs over the unclaimed epochs, the current one with its partial sum). Counterfeit value created by an undiscovered bug in pool `k` therefore cannot leave it unnoticed. Wallets SHOULD migrate in fixed denominations to limit linkage.
- Activation of upgrades is by height, announced in advance (hard fork).
