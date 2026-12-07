# Aggregator overlay: sharing one epoch's proof tree among independent provers — design proposal

Status: **proposal, not normative**. The overlay protocol itself is not consensus. It builds on
D65/D70 (transition tree `T_E` of node proofs plus the chain proof `C_E`, 04 §4.5), D76 (payee
positions, work units, 04 §4.5.7, 05 §5.7, §5.10) and the network rules of 06. Open questions for
the user are in §16 (answered). Implemented in `crates/kd-agg-net` (normative text 06 §6.10,
decision D98) with the deviations listed in §17.

**Revision 2026-11-13 — no chain position (D145).** The chain step is no longer a payee
position: its `U_CHAIN` goes to the root position (`U_INNER + U_CHAIN`), its proof uses the
root's `pd` and carries the root's list unchanged, and an epoch has at most `64 + 63 = 127`
payee positions. The chain step stays claimable (level `0xFF`) to coordinate the work, with
no credit of its own. Where the text below credits the chain step's prover, read "the root's
prover".

**Revision 2026-11-19 — later decisions (pointers only).** I2P support was removed by D139
(2026-11-12): every "Tor/I2P" below reads "Tor"; the overlay's onion endpoints are D138.
Node proofs are on the Poseidon1 `π` since D191 step 2 and grind before the LogUp challenges
(D192): the core-second and core-hour figures below were measured with Poseidon2 node proofs;
proving a node proof now takes ×1.50 (leaves) to ×1.61 (`B`) as long
(`docs/benchmarks/epoch-params.md` "Poseidon1 node proofs").

**Revision 2026-10-21 — positional payees (D76 amended by the user; D83, D84).** Packing v1
(§3.1), the positions and the task level (§3.2, §6) are now **consensus** (04 §4.5.3, §4.5.7,
05 §5.10): the leaf count `n(E)` is computed natively from the blocks, the tree shape is enforced
in-circuit, only task positions (level `k_task = max(1, d − 6)`), the positions above them and the
chain step carry a `pd`, and units are computed natively per position. Consequences for this
design, applied below: the 128 cap is structural, so the seat rule, seat projection and
`SEAT_MARGIN` disappear; proofs **below the task level must never be published** (whoever holds
the two children of a task position can prove it under another `pd` and take the whole task's
credit), so lease evidence by checkpoint proofs and takeover with a previous claimant's
checkpoints are dropped; payee lists in messages become positional sublists. Earlier text that
the revision makes obsolete is removed or marked.

Notation: a **participant** is one operator running `kd-aggregator` next to its own full node.
`n` is the number of leaves of the epoch's canonical packing (§3), `d` the root level, `S` the
number of task subtrees (§6). Sizes: a node proof is ≈ 1.37–1.47 MB (leaf ≈ 1.37 MB, inner and
chain ≈ 1.45–1.47 MB, `docs/benchmarks/epoch-aggregation.md` §10). Prove times per node: leaf
≈ 15 core-s, inner ≈ 35 core-s (1 thread); ≈ 2.7 s / 6.3 s on 8 threads (`state-proofs.md` §5.2).

---

## 0. Summary

* D76 makes it *safe* for many people to share an epoch (nobody can remove another's entry), but
  gives them no way to *agree on the work*, *avoid duplicates* or *exchange* intermediate proofs.
  This document adds an **opt-in overlay** between `kd-aggregator` processes. Ordinary full nodes
  are untouched: they never see a node proof, only the final `EpochProof` as today (06 §6.3).
* **Work is defined canonically from chain data.** The consensus packing rule ("packing v1",
  04 §4.5.3) turns the epoch's item stream into `n = n(E)` leaves. Every tree position `(k, i)`
  then has a fixed leaf range, a fixed statement prefix `(D_in, D_out, P_E, E, c, d)` and, if it is
  a payee position, fixed units. All participants compute the same **manifest** and compare its
  32-byte id.
* **Tasks** are the payee positions at the consensus task level `k_task = max(1, d − 6)`
  (`S ≤ 64` of them); the positions above it and the chain step are assembled. The final list has
  at most 64 + 63 + 1 = 128 positions by construction (04 §4.5.7), whatever the participants do.
* **Claims are hints, completed proofs win.** A claim is a free, unauthenticated lease with a short
  expiry sized to the task. Claims order work; they never keep idle capacity idle. Under a claim
  flood the group degrades to uncoordinated proving (bounded duplication), never to a stall.
* **Proofs move on demand.** Inventory (`AggHave`, ≈ 100 B plus the positional sublist) is gossiped; the
  1.4 MB proofs are fetched only by whoever assembles the parent, verified before they are served
  again. At 25 000 tx/day an epoch moves ≈ 60–120 proofs (≈ 90–175 MB) across the whole overlay.
* **Assembly by anyone.** Upper nodes and `C_E` are proven by whoever gets there first; by default
  the prover of one child assembles the parent. Credit follows D76 exactly: each payee position's
  prover gets its units (a task position the units of its whole subtree).
* **Transport:** the same TLS 1.3 / `X25519MLKEM768` stack and frame format as 06 §6.1/§6.7, a
  separate ALPN `krado-agg/1`, service bit `AGGREGATOR` (bit 7), Tor/I2P as in 06 §6.1 (I2P
  removed by D139).
  Bounds and ban scores follow 06 §6.8.
* **Fallback / hybrid:** a pool operator is evaluated in §11. Under D76 a coordinator need not be
  custodial; a closed-group configuration of the same overlay is the recommended pool mode.

---

## 1. Problem and requirements

D76 lets anyone prove any node of `T_E` and get paid for it. With 100 independent participants and
no coordination, each would pick work at random, prove overlapping subtrees, and nobody would know
where the others' proofs are. Requirements for the overlay:

| # | Requirement |
|---|---|
| R1 | Non-consensus and opt-in. No change to block validity, to the circuits or to the relay rules of ordinary full nodes. |
| R2 | Work units are identified canonically from chain data; two honest participants agree without talking. |
| R3 | Coordination reduces duplicate work, but cannot be used to stall the epoch. In the worst case the result is no worse than no coordination. |
| R4 | Intermediate node proofs are exchanged among participants only, fetched on demand and verified before being served again. |
| R5 | Anyone may assemble any upper node and the chain step. Credit is exactly D76: one entry per payee position, to whoever proved it. |
| R6 | The 128-payee cap (D79) never makes an honest epoch unassemblable (structural since D83). |
| R7 | Bounded resources (06 §6.8 style); privacy of participants (IP ↔ `pd`); Sybil-tolerant without identities or reputation in the protocol. |
| R8 | Implementable in `kd-aggregator` without new cryptographic primitives. |

Non-goals: preventing duplicated work (D76 accepts it, like mining); preventing an outsider from
proving the whole epoch alone; any fairness beyond "credit per proven node".

---

## 2. Architecture

```
           full node (unchanged except two RPCs)          full node            full node
                 │ RPC (loopback)                             │                    │
        ┌────────┴─────────┐   overlay (TLS, ALPN    ┌────────┴────────┐   ┌───────┴────────┐
        │  kd-aggregator A │◄─ krado-agg/1) ──►│ kd-aggregator B  │◄─►│ kd-aggregator C │ …
        │ scheduler, store │   claims, inventory,    └─────────────────┘   └────────────────┘
        │ provers, overlay │   node proofs on demand
        └──────────────────┘
                 │ submit_epoch_proof (RPC) → main network relays the EpochProof (06 §6.3)
```

* Each participant runs its own full node (it needs the epoch's witnesses for the leaves it proves
  and its state to compute the manifest). A participant without a full node can still assemble
  upper nodes (it needs only the manifest), but cannot prove leaves.
* The overlay is a separate peer-to-peer network of `kd-aggregator` processes. A full node never
  accepts or opens overlay connections (different ALPN). The main network keeps relaying only
  finished `EpochProof`s.
* `C_{E−1}` comes from the local node (pending pool or chain, already relayed by 06 §6.3); the
  finished `C_E` is submitted to the local node, which relays it as today.

---

## 3. Canonical work units

### 3.1 Item stream and packing v1

*Since D83 this rule is consensus and normative in 04 §4.5.3 (which also fixes the sub-slot
contents of a `B` unit); the text below is the original sketch.* The consensus fixes the leaf
count `n(E)` and the tree shape; the circuit still checks only the chaining of `ρ` inside the
leaves, so a proof that packs the items of a position differently into the same number of leaves
is valid on chain and usable in the overlay if its `D_in`/`D_out` match the position's (§5.2).
For coordination everyone uses the canonical leaf boundaries.

**Units of the stream.** The item stream of 04 §4.5.3 is first grouped into slot units:

* `T2`: one 2→2 transaction; `T8`: one 8→2 transaction;
* `B`: one block transition. For every transition `h → h+1` inside the epoch, the coinbase outputs
  `k = 0 … n_out−3` of block `h` become `C` units, then one `B` unit carries the last
  `min(2, n_out)` coinbase outputs, `Close(h)`, `Open(h+1)` and the first `min(2, n_mat)` maturing
  commitments of `h+1`, then the remaining maturing commitments become `C` units. The first unit
  of the epoch is a `B` with `Open(s(E))` only (and its matured inline), the last a `B` with
  `Close(last(E))` only (preceded by its coinbase `C` units). This is the sub-slot use that the
  boundary slot of 04 §4.5.3 allows; the exact sub-slot order follows the leaf relation and is
  fixed by packing v1 test vectors.
* `C`: one `Matured` or `CoinbaseOut` item for a `CL` slot.

**Templates** (04 §4.5.3): `L2 = [B, B, T2, B, T2, B]`, `L8 = [B, B, T8, B, B]`,
`BL = [B × 32]`, `CL = [C × 64]`.

**Greedy rule.** Repeat until the units are consumed:

1. Let `r` be the number of `B` units at the head of the remaining stream and `v` the first unit
   after them (or end).
2. Template: `BL` if `r ≥ 3`; else `L2` if `v = T2`; else `L8` if `v = T8`; else `BL` if `r ≥ 1`
   (`v` is `C` or end); else `CL` (`r = 0`, `v = C`).
3. **First fit in slot order:** for each slot of the template in order, if the next unit matches the
   slot's kind it is placed there, otherwise the slot stays inactive. The leaf ends after its last
   slot.

Every leaf gets at least one active slot (the template is chosen from what comes next), so the
rule always progresses. It is not optimal, only canonical; since it is consensus, a packing v2
would be a hard fork (`packing_version` stays in the manifest id).

Worked size (25 000 tx/day, 85 % 2→2, 15 % 8→2): ≈ 10 600–11 700 `L2` and ≈ 3 750 `L8` leaves,
boundaries almost all absorbed, a few `CL`: **`n ≈ 15 500` leaves, root level `d = 15`**.

### 3.2 Positions, padding and canonical units

*Consensus since D83 (04 §4.5.3, §4.5.7).* Leaves are level 1. Position `(k, i)` covers the
leaves `[i·2^(k−1), min((i+1)·2^(k−1), n))` and exists iff `i·2^(k−1) < n`. The root is `(d, 0)`
with `d = max(2, 1 + ⌈log2 n⌉)`. A position `(k, i)`, `k ≥ 2`, whose right child `(k−1, 2i+1)` does
not exist is **padded** (04 §4.5.3 padding flag); there is at most one per level.¹

The node of `(k, i)` is a proof of `I_k` (a leaf relation for `k = 1`) with statement

```
D_in = D_{i·2^(k−1)}   D_out = D_{min((i+1)·2^(k−1), n)}   P = P_E   E   Y   c = min(2^(k−1), n − i·2^(k−1))   d
```

where `D_0 = R_{s(E)−1}`, `D_n = R_{last(E)}` and `D_j` is the running-state digest `D(ρ)` of
04 §4.5.3 at leaf boundary `j`. Everything except `Y` is fixed by the manifest; `Y` is `0^12`
below the task level and otherwise the positional digest of the `pd`s of the payee positions in
the node's subtree (04 §4.5.7).

**Units** (04 §4.5.7): a task position `(k_task, i)` is credited `U_LEAF` per leaf and `U_INNER`
per inner node of its subtree (`7 · 2^(k_task−1) − 5` for a full task), an upper position
`U_INNER`, the root additionally the chain step's `U_CHAIN` (D145); nodes below the task level
carry no credit of their own.
Units are fixed by `n`, so the former check "unit sum `≤ U(k, i)`" is unnecessary.

¹ *Resolved by D84:* with leaves at level 1, `I_k` covers at most `2^(k−1)` leaves, so `I_24`
covers `2^23`. The earlier estimate "≈ 8 023 063 leaves" assumed perfect pairing of 2→2
transactions; alternating 2→2 / 8→2 transactions cannot share a leaf, so the old
`MAX_EPOCH_LEAVES = 16 000 000` could need ≈ 10.7 M leaves. It is now 12 000 000, which bounds
`n(E) ≤ 8 024 482 < 2^23` (05 §5.10).

### 3.3 The manifest

The **manifest** of epoch `E` is the list of leaves (template, first and last unit, i.e. the item
range and the heights it touches) and the boundary digests `D_0 … D_n`. It needs only permanent
bodies and the state at `last(E−1)`: every full node can compute it natively, without witnesses.

```
manifest_id = SHA3-256("krado/v1/agg-manifest" ‖ u8(packing_version) ‖ varint(E)
                       ‖ block_id(last(E)) ‖ P_E ‖ varint(n) ‖ n × u8(template) ‖ (n+1) × D_j)
```

(`P_E` and `D_j` as 12 field elements, 4 bytes LE each.) `block_id(last(E))` and `P_E` bind the
manifest to one branch. Participants exchange `manifest_id` (`AggStatus`, §7.3) and ignore each
other's messages for an epoch whose id differs (a different branch or a packing bug; logged, not
penalised).

**When.** Positions cannot be proven before `P_E` exists, i.e. before `last(E)` is known. The
manifest is published once `last(E)` is `MANIFEST_DEPTH = 10` blocks deep (≈ 20 min; the claim
is allowed from depth 60). A reorganisation that replaces a block of `E` changes `P_E` and the
manifest id; all overlay work for the old id is dropped (a bounded loss, as for any reorg).

**Source.** A new node RPC `get_epoch_manifest(E)` returns it (≈ 60 B per leaf, ≈ 1 MB at
`n = 15 500`); the computation lives in `kd-epoch` (the same packing code the prover uses), so the
node and the aggregator cannot disagree.

---

## 4. Claims and leases

### 4.1 Semantics

A **claim** says "I am working on position `(k, i)` of manifest `M`". It has no author identity,
no signature, no stake, and costs nothing to send. Therefore:

* **A claim never blocks.** It only orders other participants' work: they prefer unclaimed work,
  but an idle participant never stays idle because of a claim (§4.3).
* **A claim expires** after a lease sized to the task (§4.2); it can be renewed once.
* **Completed proofs win.** A position is *done* for a participant when it holds a verified proof
  for it. An announcement of someone else's proof that it has not verified yet counts as a
  strong claim, not as done.

Claims are allowed only on **task positions** (level `k_task`, §6.1), on positions above them, and
on the chain step (claimable, but no payee position since D145) — at most `P(n) ≤ 127` payee
positions plus the chain step per epoch (§6), so the claim table is tiny and its bounds are trivial.

### 4.2 Leases

* `AggClaim` carries a random 16-byte `claim_id` and a declared `lease_s ≤ LEASE_MAX`.
  Receivers cap it: a task claim expires at `received + min(lease_s, LEASE_MAX)` with
  `LEASE_MAX = 4 · t_ref(task)` (the task's units times a reference time per unit for an 8-thread
  job, ≈ 2.7 h for a full task at 25 000 tx/day); a claim on an upper position or the chain step
  at `max(children available, received) + ASM_LEASE` (300 s; an inner node is ≈ 6 s on 8 threads,
  ≈ 35 s on one).
* **No proof evidence** (revision D83). Proofs below the task level are never published, since
  they would let others take the task (§0 revision note). A claimant may re-send its claim to
  renew it once before expiry; after that the task is open again (§4.3). Claims stay pure hints:
  the defence against fake claims is work stealing (§4.3 step 3), whose cost is duplicated work,
  never a stall.
* `AggRelease` gives up a claim (e.g. on shutdown) so others need not wait for expiry.
  *(D144: the claim id is `SHA3-256("krado/v1/agg-claim" ‖ secret)[..16]` of a random secret of
  the claimant, and `AggRelease` carries the secret, so only the claimant can release a claim;
  06 §6.10.3.)*

### 4.3 Task selection

Each participant keeps, per epoch, the state of every task position: *open*, *claimed* (lease,
claim time, renewed or not), *announced* (an unverified proof exists), *done* (verified
proof held). A worker that becomes free picks, in this order:

1. an **open** task, in a per-participant random order (`SHA3(seed ‖ manifest_id ‖ i)`), so that
   participants that cannot hear each other rarely start the same task;
2. a task whose claim **expired**, re-proving the task alone;
3. **work stealing**: the claimed task with the oldest claim, proven in full as a duplicate;
4. a duplicate of an *announced* but unverified task (rare; only when nothing else is left).

Step 3 is what makes free claims harmless: when every unclaimed task is gone, idle capacity
duplicates the oldest claims. Against honest claimants this only happens at the end of an epoch
(the straggler phase), where it shortens the epoch's completion time; an assembler prefers the live claimant's
proof and otherwise takes the first one it verified (§5.2), so a claimant whose claim expired can
lose its task (positional credit cannot be shared below the task level).

**Claim sizing.** A participant claims only what it expects to finish in the group's typical
time: it measures its own throughput and claims at most `ceil(T_TARGET / t_task)` tasks at once
(`T_TARGET` default 2 h, `t_task` its measured time per task), adding more as it finishes.
A fast server thus holds several tasks under one `pd`; a slow laptop holds one.

### 4.4 Upper levels and the chain step

An upper position `(k, i)`, `k > k_task`, becomes provable when both children have verified proofs
(or the left one, if padded). Default assembler: **the participant that proved the child whose
`proof_id` is smaller** claims the parent immediately (it holds one child and fetches only the
other; it may reuse its `pd` or take a fresh one, since every position has its own output). Everybody else waits
`ASM_GRACE = 120 s` after both children became available before claiming the parent themselves.
The `proof_id` order is pseudo-random, so inner-node credit is spread fairly among task provers.

The root's prover proves `C_E` next (it holds the root; `C_{E−1}` comes from its node) and submits
it with `submit_epoch_proof`. It also announces the root in the overlay, so that someone else can
do `C_E` if it disappears (`ASM_GRACE` again). Competing chain proofs differ only in the entries of
the upper nodes they re-proved; the main network keeps the first valid one (06 §6.3), so a race at
the top costs a few units, not the epoch.

### 4.5 Griefing analysis

| Attack | Effect | Bound |
|---|---|---|
| Fake claims on every task (one peer or many Sybils) | Honest participants see no open task | Step 3 of §4.3: idle workers steal at once; the group behaves like an uncoordinated one (random order, duplicates). No stall. |
| Renewed fake claims | Leases look alive for up to `2 · LEASE_MAX` | One renewal per claim; then the task is open; stealing (step 3) applies at any time when idle. |
| Claims on upper positions, never proven | Assembly delayed | `ASM_LEASE` (300 s) after the children exist; everyone else waits only `ASM_GRACE`. |
| Announce a proof, never serve it (`HELD` withholding) | Assembler waits | Fetch timeout (60 s) then other holders or re-proving; 20 ban points per unserved `HELD` (§8). The original prover always serves its own proofs. |
| Invalid proofs | CPU | Verified under the global verification limit (06 §6.8); 100 ban points. ≈ 0.1 s per verification. |
| Claim and genuinely prove slowly (straggler) | Tail latency | Stealing duplicates the task; the first verified proof wins the position. |
| Steal a task by proving its root from its children | Takes a task's credit | Impossible unless the task prover leaks proofs below the task level, which it never publishes (07 §7.8). |

What a griefer can achieve is to remove the benefit of coordination, never to stop proving: the
worst case is R3's "no coordination" baseline. Adding a price to claims (hashcash) or identities
(signed claims, reputation) would raise the griefer's cost but adds a reputation system and
linkability; this design deliberately does without (Q3, §16).

---

## 5. Publication and fetch of node proofs

### 5.1 Announce, fetch, verify before relay

* **Which positions are announced:** the payee positions only — task positions, everything
  above, and the root. Leaves and all other nodes below the task level stay private to their
  prover (publishing them would let others take the task). That is at most `P(n) − 1 ≤ 127`
  positions per epoch.
* **`AggHave`** (§7.3) carries `(epoch, manifest_id, level, index, rel, proof_id, claim_id or 0,
  positional sublist, flag)` with flag `HELD` ("I hold it, verified, and serve it") or `HINT`
  ("someone announced it to me"). A participant sends `HELD` only for proofs it has verified; it
  forwards others' announcements as `HINT` with a hop count (≤ 4). The positional sublist (the
  `pd`s of the payee positions in the node's subtree, level-major, ≤ 127 × 32 B) lets a receiver
  check `Y` and see who would be paid without fetching the proof.
* **`AggGetNode(proof_id)` → `AggNode`** fetches the proof from a `HELD` announcer. A peer asked
  for a proof it knows only as a `HINT` MAY fetch it itself (bounded concurrency), verify it and
  then serve it — so proofs travel only along request paths, and data volume follows demand.
* **Verification** of a received `AggNode`: the manifest gives `D_in`, `D_out`, `P_E`, `E`, `c`,
  `d` of the position; `Y` is computed natively from the carried sublist (04 §4.5.7), which must
  have exactly as many canonical digests as the subtree has payee positions; `rel` must be `I_k`
  (or one of the four leaf relations for `k = 1`); the proof must decode canonically and verify
  under the pinned key (04 §4.5.5); `proof_id` must match. Anything else is invalid data.

```
proof_id = SHA3-256("krado/v1/agg-node" ‖ varint(E) ‖ u8(level) ‖ varint(index) ‖ u8(rel)
                    ‖ varint(n_payees) ‖ payees ‖ varint(len) ‖ artifact)
```

### 5.2 Choosing among competing proofs of one position

Several proofs of one position can exist (different provers or `pd`s, or packings below it).
Units are positional, so all valid proofs of a position are worth the same; an assembler picks
the proof of the position's live claimant if it has one, else the first one it verified, then
the smaller `proof_id`.

A proof built with another packing below the position is accepted if its statement matches the
position's (`D_in`, `D_out`, `c`, `d`); the overlay does not need everyone to run packing v1
inside their tasks, only at the boundaries it coordinates.

### 5.3 Storage, retention and bandwidth

* **Store:** content-addressed by `proof_id`, indexed by `(E, manifest_id, level, index)`; at most
  4 `HELD` alternatives per position (selection order of §5.2 decides which to keep); own proofs
  are never evicted before the epoch is done. A prover keeps only the frontier of its own subtree
  plus what it announced (a task's root ≈ 1.5 MB), not every internal node.
  Default disk cap 4 GiB for others' proofs.
* **Retention:** until the epoch's claim is `undo_horizon` deep (06 §6.8), after which a
  reorganisation can no longer bring the epoch back; dropped at once when the manifest id is
  invalidated by a reorg.
* **Bandwidth per epoch** (25 000 tx/day, `S = 61`): inventory ≈ 120 announcements × ≲ 4 KB per
  peer link; proof transfers one to two children per upper node (the default assembler already holds
  one), ≈ 60–120 × 1.5 MB ≈ 90–180 MB in the whole overlay. The full nodes carry none of it.

---

## 6. The 128-payee cap (D79) — structural since D83

*Revised for positional payees.* The earlier seat rule (one seat per distinct `pd`, seat
projection, `SEAT_MARGIN`, single-`pd` tasks, rescue only with slack, re-proving to free seats)
is obsolete: payee entries are positions, not distinct `pd`s, and their number is fixed by `n`.

### 6.1 Task level

The task level is consensus (04 §4.5.7):

```
d = max(2, 1 + ⌈log2 n⌉)      k_task = max(1, d − PAYEE_DEPTH)      PAYEE_DEPTH = 6
S = ceil(n / 2^(k_task−1)) ≤ 64
```

This is the earlier `k_task = smallest k ≥ 1 with S ≤ 64`, written as a function of the root
level. Example: `n = 15 500` → `d = 15`, `k_task = 9` (256 leaves per task), `S = 61`; a full task
is `7 · 256 − 5 = 1 787` units, ≈ 12 800 core-s (≈ 3.5 core-hours, ≈ 40 min on 8 threads;
Poseidon2 node proofs, ×1.5–1.6 since D191 step 2, see the 2026-11-19 revision note). An
empty epoch (`n = 23`) has `d = 6`, `k_task = 1`: every leaf is a task.

### 6.2 The bound

Level `k_task + j` has at most `2^(6−j)` positions, so there are at most `64 + 63` positions at
or above the task level, plus the chain step: `P(n) ≤ 128 = MAX_EPOCH_PAYEES` for every `n`, by
construction. *(D145: the chain step is no longer a payee position, so `P(n) ≤ 64 + 63 = 127 <
128 = MAX_EPOCH_PAYEES`, 04 §4.5.7.)* No assignment of `pd`s, and no behaviour of other participants, can make an epoch
unassemblable for payee reasons.

### 6.3 Client strategy

1. **A fresh `pd` per epoch** (07 §7.8), optionally a fresh one per position (each position has
   its own output, so nothing is lost by it).
2. **Whole tasks.** A participant proves a task with its entire subtree; nothing below the task
   level is ever announced or served (§5.1).
3. **Assembly.** The default assembler (§4.4) is a child's prover; any participant may assemble.

### 6.4 More than ~64 independent participants

At most `S ≤ 64` task positions exist per epoch, so at most 64 independent task provers per epoch
(each doing ≥ 1/64 of the epoch's leaves, ≈ 3.5 core-hours at 25 000 tx/day with Poseidon2 node
proofs, ×1.5–1.6 since D191 step 2), plus assemblers of
the 63 upper positions and the chain step. Beyond that:

* **Several epochs.** Tasks of different epochs are independent (only `C` is sequential); during a
  backlog, participants spread over epochs.
* **Sub-pools** (hybrid, §11): a task prover coordinates helpers under its `pd` and pays them
  itself — trust inside the sub-pool only.
* **Competition**: extra participants duplicate tasks and the faster proof wins the position.
* Or a consensus change: `PAYEE_DEPTH = 7` with `MAX_EPOCH_PAYEES = 256` (≈ 10.8 KB permanent
  per claim instead of ≈ 5.4 KB), allowing 128 tasks (Q1, §16).

---

## 7. Transport, discovery and messages

### 7.1 Transport

* TCP + TLS 1.3 with `X25519MLKEM768` only, ephemeral self-signed certificates, exactly as 06 §6.1
  (the `kd-p2p` transport is reused with a different ALPN): **ALPN `krado-agg/1`**. A full
  node refuses it (ALPN mismatch); an overlay endpoint refuses `krado/1`.
* Frames and encoding as 06 §6.7 (`len: u32 LE ‖ type ‖ body`, canonical, bounded, no serde);
  `Hello` as 06 §6.7 with the same `network_id` (it covers the genesis, D134), overlay protocol
  version 1, and the service bit **`AGGREGATOR` = bit 7**, which an overlay `Hello` MUST set. Reserving bit 7 in 06 §6.2 keeps
  the services field unambiguous; a main-network node MAY set it when the same host also accepts
  overlay connections on the same address (discovery aid, §7.2), and receivers that do not care
  ignore it (06 §6.7: unknown bits are ignored).
* Tor and I2P exactly as 06 §6.1 (outbound SOCKS5, inbound onion service / server tunnel,
  canonical `.b32.i2p`). *(I2P removed by D139; onion endpoints: D138, 06 §6.10.1.)*

### 7.2 Discovery

* Configured peers (`--overlay-peer`) and a release seed list of overlay endpoints, as the main
  network bootstraps;
* overlay `GetPeers`/`Peers` (overlay endpoints only), with the address-table rules of 06 §6.8;
* optionally (`--overlay-discover-via-node`): the attached node reports which of its direct
  main-network peers set `AGGREGATOR` in their `Hello` (RPC `get_peers` with services), and the
  aggregator tries the overlay ALPN on those addresses. This only finds overlay endpoints that share
  a host with a full node (privacy: see §9).

### 7.3 Messages

Overlay-only type space; `0x01–0x04` reuse the main-network bodies.

| Type | Message | Body | Bound |
|---|---|---|---|
| `0x01`/`0x02` | `Ping`/`Pong` | as 06 §6.7 | 9 B |
| `0x03`/`0x04` | `GetPeers`/`Peers` | as 06 §6.7, overlay endpoints only | `n ≤ 1000` (≤ 250 sent) |
| `0x60` | `AggStatus` | `n` ‖ `n × (epoch ‖ manifest_id ‖ packing_version: u8 ‖ n_leaves)` | `n ≤ 8` |
| `0x61` | `AggClaim` | `epoch ‖ manifest_id ‖ hops: u8 ‖ n ‖ n × (level: u8 ‖ index ‖ claim_id: 16 B ‖ lease_s: u32le)` (`level = 0xFF`: chain step) | `n ≤ 16`, `hops ≤ 4`, `lease_s` capped by the receiver (§4.2) |
| `0x62` | `AggRelease` | `epoch ‖ n ‖ n × claim_id` (D144: `n × claim_secret`) | `n ≤ 16` |
| `0x63` | `AggHave` | `epoch ‖ manifest_id ‖ n ‖ n × (flag: u8 ‖ hops: u8 ‖ level: u8 ‖ index ‖ rel: u8 ‖ proof_id ‖ claim_id ‖ n_payees ‖ n_payees × pd)` (the positional sublist of the node's subtree, 04 §4.5.7; `claim_id = 0^16` if none) | `n ≤ 8`, `n_payees ≤ 127`, `hops ≤ 4` |
| `0x64` | `AggGetNode` | `n ‖ n × proof_id` | `n ≤ 4` |
| `0x65` | `AggNode` | `epoch ‖ level: u8 ‖ index ‖ rel: u8 ‖ n_payees ‖ n_payees × pd ‖ len ‖ artifact` | `len ≤ MAX_EPOCH_PROOF_BYTES`; ≈ 1 604 1xx B |
| `0x66` | `AggNotFound` | `n ‖ n × proof_id` | `n ≤ 4` |

`rel`: 0–3 = `L2, L8, BL, CL`, 4 = `I_k` (with `k = level`). `AggClaim` and `AggHave` are flooded to
overlay peers with de-duplication by `claim_id` / `proof_id` and a decremented hop count; messages
for an epoch outside the window (§8) or with an unknown `manifest_id` are dropped silently.

---

## 8. Resource bounds and misbehaviour (06 §6.8 style, provisional)

* **Connections:** ≤ 16 outbound and ≤ 32 inbound overlay connections; ≤ 2 per IP, ≤ 4 per /24
  (IPv6 /64); onion/I2P inbound counted separately as in 06 §6.8 (I2P removed by D139).
* **Epoch window:** only epochs `E` with `last(E)` on the local best chain at depth ≥
  `MANIFEST_DEPTH`, not yet claimed `undo_horizon` deep, at most 8 of them.
* **Claims:** per epoch at most 4 live claims per claimable position (newest replace oldest);
  per peer at most 8 live claims (others ignored, not relayed).
* **Inventory:** per position at most 4 `HELD` and 4 `HINT` alternatives; seen-sets of
  `claim_id`/`proof_id` bounded per epoch (≤ 8 192 entries).
* **Token buckets** (burst / per second, per peer): `AggClaim` 64/2 entries, `AggHave` 64/4
  entries, `AggGetNode` 8/1 ids, `GetPeers` once per connection. A request that would wait more
  than 2 s is dropped.
* **Serving:** at most 4 concurrent `AggNode` uploads in total, at most 1 per peer; outgoing
  budget 64 MiB per peer, 512 MiB in total (06 §6.8). Proxy-fetches for `HINT`s (§5.1): at most 2
  at once.
* **Receiving:** at most 4 proofs in flight; a fetch times out after 60 s; received proofs are
  verified under the global verification limit (one per CPU, two per peer).
* **Ban scores** (06 §6.8 scale, decay 1/min, ban at 100 for 24 h): invalid or non-canonical
  message, invalid proof, proof not matching its `proof_id` or its position's statement 100;
  `HELD` announced but `AggNotFound` or timeout 20; unsolicited `AggNode` 5.

---

## 9. Privacy

* **What is public anyway:** the final positional list is on chain (each position's `pd` and,
  derived from `n`, its units).
* **What the overlay adds:** a network observer or overlay peer learns which IP announced which
  proofs, hence which `pd` (the proof's list) and when. Combined with the on-chain payout it
  links an IP to an amount earned in epoch `E`.
* **Recommendations** (reference defaults where possible):
  * run the overlay over **Tor** (outbound via SOCKS5, inbound via an onion service); the reference
    `kd-aggregator` warns when it runs the overlay on clearnet;
  * a **fresh `pd` per epoch** (07 §7.8), from the participant's wallet via wallet RPC
    `create_address`, never reused across epochs, never the operator's public address;
  * keep the overlay endpoint **separate from the full node's clearnet address** (default; the
    discovery aid of §7.2 is opt-in because it links them);
  * claims carry no `pd` and no identity; `claim_id` is random per claim.
* Since every position has its own output, a participant MAY use a fresh `pd` per position
  (there is no seat rule any more); with one `pd` per epoch its positions in that epoch are linked.
  Across epochs nothing links them except network-level identifiers, which Tor removes.
* Timing of announcements reveals a participant's proving speed (a hardware fingerprint); minor,
  and hidden among other participants of similar hardware.

---

## 10. Sybil and incentive considerations

* **No identities, no reputation in the protocol.** Every protocol-relevant decision is based on
  verified proofs; claims are hints. Local, per-session peer scores (ban points, delivered proofs)
  exist only as in 06 §6.8.
* **Sybil claimants** can only reduce coordination (§4.5). Seat exhaustion no longer exists: the
  positions are fixed by `n`, and taking one needs a real, verified proof of it.
* **Eclipse** of a participant in the overlay: it hears no claims and gets no proofs, so it proves
  alone (the solo baseline). It still learns the finished `EpochProof` from the main network.
* **Free riding.** Assembling others' published task proofs is allowed and credited only for the
  upper positions proven (D76). Publishing anything below one's task positions is *not*
  incentive-compatible (it lets others take the task), so clients never do it.
* **Defection at the top** (re-proving others' tasks to take their units): a transfer at full
  cost, slower than cooperating, and the main network keeps the first valid chain proof.
* **Outsiders** may prove the whole epoch alone under their own `pd` and race the group; the group
  has far more throughput, so this succeeds only if the group is slow — the same competition D76
  accepts.

---

## 11. Alternative: pool operator, and the hybrid

**P1 — non-custodial coordinator.** One operator runs a scheduler; helpers connect only to it,
get assignments, prove under **their own `pd`** and upload proofs; the coordinator assembles the
top and submits. Because of D76 the payout is still on chain per helper: the coordinator never
holds funds. It is trusted for liveness, fair assignment and inclusion (it can drop a helper's
subtree and re-prove it, at full cost), and it learns every helper's IP and `pd`.

**P2 — custodial pool.** Helpers prove under the **pool's `pd`**; the pool keeps share accounting
(verified node proofs per helper) and pays out itself. No position limit for helpers, tiny
contributions possible, smooth payouts — but helpers trust the pool with their earnings, and it is
the mining-pool centralisation pattern.

**H — hybrid.** The overlay connects task provers; any task prover may internally be a P1 or P2
pool. P1 needs no extra protocol: it is the overlay in **closed mode** (`--overlay-closed`: peer
only with configured endpoints; helpers follow the coordinator's claims as assignments,
`--follow-assignments-from`). P2 needs accounting and payout logic outside the protocol.

| | Overlay (this design) | P1 coordinator | P2 custodial pool | Hybrid |
|---|---|---|---|---|
| Decentralisation | no special node | single point of failure/censorship | as P1, plus custody | overlay between task provers |
| Trust for funds | none (D76) | none (D76) | full | only inside a P2 sub-pool |
| Griefing by fake claims | bounded (§4.5) | none (authoritative assignments) | none | bounded |
| Duplicate work | low, not zero | ≈ none | ≈ none | low |
| Payee cap | ≤ 64 independent task provers per epoch (plus assemblers) | same | unlimited helpers (one task each) | ≤ 64 tasks × helpers |
| Privacy | IP ↔ `pd` visible to overlay peers (Tor) | coordinator sees all | pool sees all; one public `pd` | per sub-pool |
| Effort in `kd-aggregator` | stages 1–4 (§13) | closed mode, small | accounting + payouts, large | = overlay + P1 |

**Recommendation:** the overlay as the default; P1 as a configuration of the same code (cheap,
useful for one operator's own machines and for small trusted groups); P2 left to third parties
(Q4).

---

## 12. Changes in `kd-aggregator` (and around it)

Prerequisite: the D65/D76 rewrite of `kd-epoch` (the current `kd-aggregator` and `kd-epoch` still
implement the M8 tree with `S_E`/`pd_agg`). The overlay needs from `kd-epoch` a **per-node API**:
`prove_leaf(manifest, position, items, pd)`, `prove_inner(level, left, right_or_padding, pd)`,
`prove_chain(prev, root, pd)`, `verify_node(position, statement, list, proof)`, and the packing v1
/ manifest code (§3), shared with the node.

* **Node RPC:** `get_epoch_manifest(E)` (§3.3); `get_witnesses` by leaf range or block range (exists
  by block); `get_peers` reporting `Hello` services (for §7.2); `get_pending_epoch_proof(E)` to
  learn `C_{E−1}` and whether `C_E` already exists.
* **Wallet RPC:** a fresh subaddress per epoch (`create_address`), registered for coinbase
  detection (07 §7.8).
* **`manifest`** (thin wrapper over the consensus code of `kd-epoch`): positions, padding, units,
  `k_task`, `S`, `P(n)`.
* **`scheduler`**: per-epoch task graph (states of §4.3), local worker pool with a RAM budget (leaf
  ≈ 1.4 GB, inner ≈ 4.5 GB per job), selection policy, claim sizing, assembler preference and
  grace (§4.4), chain step and submission. A solo
  participant uses the same scheduler with an empty overlay.
* **`store`**: replaces `FileStore` (`L<level>-<index>.proof` per epoch) by a content-addressed store
  (`proof_id`), index by `(E, manifest_id, level, index)`, own/others' quotas, retention and GC
  (§5.3), atomic writes, verification on load (as today).
* **`overlay`** (P2P client and server): `kd-p2p` transport with an ALPN parameter, SOCKS5/Tor/I2P (I2P removed by D139),
  the codec of §7.3 (canonical, bounded, fuzzed), peer manager and address table, token buckets,
  budgets and ban scores (§8), gossip with hop counts and seen-sets, fetch manager (timeouts,
  alternative holders, proxy-fetch of `HINT`s).
* **CLI / config:** `--overlay-listen`, `--overlay-peer`, `--overlay-proxy` (Tor), `--overlay-onion`,
  `--overlay-closed`, `--follow-assignments-from`, `--max-parallel-jobs`, `--ram-budget`,
  `--task-target-time`; status RPC/metrics (tasks by state, duplication,
  units credited, bytes served).

---

## 13. Staged implementation plan

| Stage | Content | Exit criterion |
|---|---|---|
| 0 | `kd-epoch` D65/D76 per-node API; packing v1 + manifest in `kd-epoch`; node RPC `get_epoch_manifest`; packing vectors | node and aggregator compute identical `manifest_id`s on devnet chains |
| 1 | Local scheduler + content-addressed store; solo mode on top of them (replaces today's level-by-level loop) | solo epoch proofs as before; resumable across restarts |
| 2 | Overlay transport, `Hello`, peer exchange, `AggStatus`, `AggHave`/`AggGetNode`/`AggNode` (no claims; random task order) | N processes finish one epoch together; proofs only on overlay links |
| 3 | Claims, leases, work stealing, assembler preference | duplication ratio target met (§14); adversarial tests pass |
| 4 | Tor/I2P (I2P removed by D139) for the overlay, per-epoch `pd` via wallet RPC, privacy defaults and warnings | overlay over Tor on devnet; fresh `pd` per epoch |
| 5 | Closed mode / assignments (P1), docs for operators | one coordinator + helpers on devnet |

The [2026-11-24 private devnet run](../benchmarks/tor-356-overlay-20261124.md) met the
stage-4 Tor transport criterion (A6) with real proof work. It did not validate per-epoch payout
address rotation or the separate P2Pool workload (PP5).

Spec work before stage 2 (§15).

---

## 14. Test plan

**Unit and property tests**

* Packing v1 (now a consensus test, shared with the node): vectors (streams with empty blocks,
  large coinbases, matured lists, alternating 2→2 / 8→2, an epoch with one leaf); an independent
  Python reference in `refimpl/` recomputes the vectors, `n(E)` and `manifest_id`.
* Positions: existence, padding (≤ 1 per level), units sum to `U(n)`, `P(n) ≤ 127` (D145; was 128 with the chain position) for every
  `n ≤ 2^23`, `Y` vectors.
* Codec: round trip, non-canonical varints, over-bound counts, trailing bytes, oversize frames for
  every message of §7.3 (as for 06 §6.7); fuzz target.
* Claim table: expiry, renewal-once, per-peer limits, release.
* Selection (§5.2) on constructed alternatives.

**Simulation** (no proofs; a mock node prover with configurable durations; in `kd-aggregator`
tests): 100 participants of mixed speed (1–36 threads), `n = 15 500`. Assert: the epoch completes;
duplication ratio (nodes proven in total / nodes in the final tree) ≤ 1.10 with honest
participants; completion time ≤ 1.2 × the ideal (`total work / total capacity` + critical path).
Adversarial runs: 10 % Sybils claiming every task and renewing; withholders; stragglers; a
partitioned participant. Assert completion within `1.5 × honest time + 2 · LEASE_MAX` — for
every seed of a fixed range (`tests/sim.rs`: seeds 1–64; `griefing_sweep`, ignored: 1–400), not
for one seed.

**Multi-process integration** (devnet, mock epoch backend; the backend is a devnet-only, explicit
opt-in like the transaction mock): one node, N = 8 `kd-aggregator` processes on localhost overlay
TLS, short epochs, `--task-level` forced low so each process gets several tasks. Assert:

1. each epoch is claimed once, with one payee output per position;
2. **every process is paid proportionally:** each process logs the payee positions it proved; for
   each of them its coinbase output equals `floor(payout · u_p / U(n))` (plus the remainder for
   the position with the most units, 05 §5.7);
3. no node proof crossed the full node (`get_net_stats`: no message type carrying node proofs;
   `EpochProof` traffic only);
4. killing one process mid-epoch: others re-prove its unfinished tasks after the lease; the
   killed process keeps the units of the positions it had completed and announced;
5. a griefer process (claims everything, proves nothing) and a withholder: the epoch is still
   claimed and the honest processes are paid.

**Heavy test** (`--ignored`, build server): N = 4 processes with real proofs, one epoch of ≈ 64
leaves, same payout assertions as above.

---

## 15. Spec impact (to be done with a decision-log entry before stage 2)

* 06 §6.2/§6.7: reserve service bit 7 `AGGREGATOR` and ALPN `krado-agg/1`; one sentence that
  the aggregator overlay is a separate, non-consensus protocol (reference: this document).
* 07 §7.8: packing v1 as the coordination convention and never publishing proofs below the task
  level — *done with D83* (packing v1, positions and the task level are consensus).
* A decision `Dnn` *(implementation details — pending user review)* recording the overlay transport,
  messages and claim semantics, with the alternatives of §11 and §16 — *done: D98, accepted in the user review of 2026-10-22*.
* 04 §4.5.3 wording on leaves per level — *done (D83, D84)*.

---

## 16. Open questions for the user

**Q1. More independent provers per epoch than 64?** The seat rule caps independent single-`pd`
tasks at 64 per epoch (each ≈ 1/64 of the epoch).
(a) keep `MAX_EPOCH_PAYEES = 128`, `S_MAX = 64`, more participants spread over epochs or join
sub-pools — no consensus change; (b) raise `MAX_EPOCH_PAYEES` to 256 (D79 alternative: ≈ 12 KB
instead of ≈ 6 KB permanent per claim, 2× merge cost in every inner node), allowing `S_MAX = 128`;
(c) finer tasks with best-effort assembly (risk of having to re-prove near the cap).
**Recommendation: (a)** for v1; revisit with testnet participation data (raising it later is a
circuit-key change, so it would have to happen before mainnet).

**Q2. Discovery of overlay peers.**
(a) overlay-internal only: release seeds + configured peers + overlay peer exchange, optional
discovery via the attached node's direct peers — zero load on full nodes; (b) additionally carry
service bits in the main network's address gossip so that any node's address book can point to
aggregators (a 06 wire change; publicly marks aggregator endpoints); (c) small relayed endpoint
adverts on the main network (a new message every full node relays).
**Recommendation: (a)**: it mirrors how the main network bootstraps, keeps full nodes untouched,
and after bootstrap the overlay is self-sustaining; (b) can be added before testnet if bootstrap
proves fragile.

**Q3. Claim semantics.**
(a) free, unauthenticated hints with short evidence-extended leases; claims never block idle
capacity (this design); (b) as (a) plus a hashcash stamp per claim to price griefing; (c) persistent
participant identities (PQ signatures) with reputation.
**Recommendation: (a)**: the worst case is already "no coordination", (b) adds cost for honest
low-end participants for little gain, (c) adds linkability and a reputation system, against
decentralisation and privacy.

**Q4. Pool support in the reference software.**
(a) overlay plus closed mode / assignments (non-custodial coordinator, same code); (b) also a
custodial pool mode (pool `pd`, off-chain share accounting and payouts); (c) overlay only.
**Recommendation: (a)**: D76 already makes coordinators non-custodial; a custodial pool is a
centralising pattern the reference software need not ship.

**User answers (2026-10-21):** questions 1–4 all (a). Q1's premise changed with D83: 64 task
positions per epoch is now consensus (`PAYEE_DEPTH = 6`); option (b) would become
`PAYEE_DEPTH = 7` with `MAX_EPOCH_PAYEES = 256`.

---

## 17. Implementation (`crates/kd-agg-net`) and deviations from this proposal

Normative text: 06 §6.10, decision D98; implementation details details in `docs/state-of-project.md`.
Implemented independently of the D65 epoch circuits, following the positional-payee revision
above (no proof below the task level is published, no checkpoint evidence):

| Part | Where | Notes |
|---|---|---|
| Packing v1, positions, `U(k, i)`, `k_task`, payee positions, positional lists | `packing.rs`, `position.rs`, `payee.rs` | pure, integer-only, no overlay state (ready to move into the consensus crates) |
| Manifest, `manifest_id`, `get_epoch_manifest` client | `manifest.rs` | `EpochInput` trait for the node's native data; `ManifestSource` / `JsonRpcCall` for the RPC; `SyntheticEpoch` for tests; statement prefix with `c` and `d` |
| Per-node prover/verifier API (stage 0 shape) | `proof.rs` | `NodeProver::{prove_leaf, prove_inner, prove_chain}`, `NodeVerifier::verify_artifact`, `ChainSource`, `EpochSink`; `MockProver` (hash stand-in with a positional mock digest) |
| Codec `0x01–0x04`, `0x60–0x68` | `codec.rs` | canonical, bounded, frame-size policy, property tests |
| Claims and leases | `claims.rs` | task-sized leases, renewal once, claim age per position |
| Scheduler, assembly, fetch/serve, closed mode | `engine.rs` | pure state machine driven by events and a clock |
| Transport, peers, budgets, bans, discovery | `runtime.rs`, `limits.rs`, `addrbook.rs` | `kd-p2p` transport with a configurable ALPN (`TransportConfig::alpn`) |
| Simulator | `sim.rs` | deterministic, in memory, crash and griefer actors |

Deviations and additions (each also in 06 §6.10 or `docs/state-of-project.md`):

1. **Stealing** (§4.3 step 3) waits until a task has been claimed for `STEAL_REFS · t_ref`
   (counted from the first of its continuous claims; no later claim restarts it) instead of
   stealing at once, so honest claimants are not duplicated; a rescuer re-proves the whole task.
   Ties (tasks claimed by one message) go by the participant's own random order. Both measured
   in the 6-honest / 2-griefer simulation, seeds 1–400 (build box, 2026-12): with the age restarted by
   each fresh-id re-claim and ties broken by task index, 50 of 400 seeds exceeded the §14 bound
   (worst 2.75 × honest time, 1.03 leases over); without, none (worst 1.58 ×, ≥ 1.82 leases under).
2. **Claim settle and tie-break** (new): work starts after a settle time; a concurrent claim with
   a smaller `claim_id` wins; a participant yields at most once per position.
3. **Claim table and buckets** (§8): the 4 *smallest* claim ids per position are kept (not the
   newest); 256 live claims per relaying peer (not 8); `AggClaim` 256/8 and `AggHave` 512/16 (not
   64/2, 64/4) — the simulations showed the design values dropping the bursts at epoch start and
   when tasks complete together, which caused duplicate proving.
4. **Fetching**: requests paced to the server's `AggGetNode` bucket (one in flight, one per second
   per peer); a proof is unavailable after 3 rounds; proxy fetches only with a connected `HELD`
   holder, at most 8; late replies are not penalised.
5. **Assembly claims** never block the default assembler and block others at most until
   `ASM_LEASE` after the inputs exist (a griefer re-claiming every upper position otherwise
   delayed each level by a lease).
6. **Status sync**: on seeing an epoch in a peer's `AggStatus` for the first time, a participant
   sends it its held proofs and the live claims it knows (late starters drop earlier messages).
7. **Closed mode** uses two new messages `AggAssign`/`AggAssignReq`; helpers never assemble.
8. **Discovery via the attached node's peers** (`--overlay-discover-via-node`, §7.2) is not
   implemented; `Peers` replies may carry the replier's own address.
9. **Store** is in memory in `kd-agg-net`; since S5 the real backend of `kd-aggregator` (`backend.rs`) keeps every node it proves on disk under the epoch's `manifest_id` and returns a stored proof (after verification) instead of proving it again, so overlay participants resume after a restart (D121).
10. **Tor**: outbound through SOCKS5 only; inbound onion services and I2P for the overlay are not
    wired yet (stage 4). *(Superseded: inbound onion services of the overlay are implemented by
    D138 (`--overlay-onion-bind`, `--overlay-onion-peer`, `--overlay-onion-address`); I2P was
    removed by D139. Still open: an overlay run over Tor on a devnet, the stage-4 exit
    criterion.)*
11. **Claim sizing** is a configured `max_tasks` (not yet measured throughput × `T_TARGET`).
12. **Known limitation — `HELD` withholding with fake task proofs.** A griefer that announces fake
    task proofs as held (and claims with crafted small ids) blocks those tasks until an
    assembler tries to fetch them; in the 6-honest / 2-griefer simulation an epoch takes ≈ 4× the
    honest time (no stall: the griefers are banned for unserved `HELD`s and their fakes given
    up). Doing better needs eager verification of announcements or priced/authenticated claims
    (Q3 (b)/(c)).

**S5 integration (2026-10-22, D120–D124).** `crates/kd-aggregator` implements `NodeProver`,
`NodeVerifier`, `ChainSource` and `EpochSink` over the real D65/D76 relations of `kd-epoch`
(`backend.rs`; `kd-epoch` does not depend on `kd-agg-net`). The manifest is computed by the
aggregator itself from its own native replay of the epoch (`EpochWork`: the `EpochInput` of
`kd-agg-net` over `kd_epoch::native::model`), checked against the circuits' packing; the node RPC
`get_pending_epoch_proof` exists (`kd-node`); `get_epoch_manifest` followed in S8b (below). A
fresh `pd` per epoch comes from wallet RPC `create_address` (D124); the CLI wires
`kd_agg_net::spawn` (`--overlay open|coordinator|helper`, `--overlay-listen`, `--overlay-peer`,
`--overlay-closed`, `--follow-assignments-from`, `--overlay-proxy`). Real-proof tests:
`crates/kd-aggregator/tests/real_overlay.rs` (three open participants over TLS, a coordinator
with two helpers; each paid its units on chain).

**Node manifest (S8b, 2026-10-22).** The node implements `get_epoch_manifest(E)` (06 §6.10.2;
`kd_node::node::manifest`): the epoch replayed natively on the state at `last(E − 1)` from the
node's boundary record (genesis for `E = 0`), with the header records recomputed from the main
chain, packed by `kd-agg-net`; `null` until `MANIFEST_DEPTH`, an error once the start boundary
is no longer kept, cached per epoch and branch. The function that turns an epoch's native data
into its manifest (`manifest_of`) is the one `EpochWork` uses, so node and aggregator share one
implementation. Overlay participants start an epoch only on the node's manifest, read through
`RpcManifestSource` (`JsonRpcCall` = `kd_aggregator::NodeCall`; the blocks are re-packed and
`manifest_id` recomputed) and equal to their own replay's; solo provers keep their
`prove_depth`. Tests: `kd-node/tests/manifest_rpc.rs`, the manifest phase of
`kd-node/tests/v1_e2e.rs`, `real_overlay.rs` (now with `last(0)` `MANIFEST_DEPTH` deep).

**QA hardening (D142, 2026-11-13).** Inventory bounds per announcing peer for `HELD` (2 unverified
alternatives per peer and position) instead of §8's 4 per position first come; unverified
alternatives are tried not-failed first, `HELD` before `HINT`, then first seen; the claimant
preference of §5.2 holds for an alternative until its fetch fails and for a position until one
claimant's alternative failed (claim ids are public); a failed proof no longer voids the claim
it names and only verified proofs extend claims (§4.2 evidence); proofs the store refuses or the
local verifier cannot check are unusable without a penalty. `AggRelease` stays unauthenticated
(§4.1, Q3 (a)); options in `docs/qa-network.md` N16.

**Claim secrets (D144, 2026-11-13).** The owner chose option (b) of N16: a claim id is the hash
of a random secret of its claimant (`SHA3-256("krado/v1/agg-claim" ‖ secret)[..16]`), and
`AggRelease` carries secrets, so only the claimant releases a claim; in closed mode `AggAssign`
carries the secret (the helper releases, the coordinator floods the id). Same message sizes;
overlay protocol version 2. Claims themselves stay the free hints of Q3 (a): only their release
is authenticated.
