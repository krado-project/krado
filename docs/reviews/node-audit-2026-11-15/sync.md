# kradod audit — chain synchronization (header sync, block download, snapshot sync, HISTORY replay, tail proofs)

Internal technical review, not an external audit. Cited external sources retain their own attribution.

Scope: `main` at historical-commit-022 (read-only worktree). Files read in full or in the relevant parts:
`crates/kd-node/src/net/sync.rs`, `net/manager.rs` (header/block download, submit handling, tick),
`net/manager/snapsync.rs`, `net/manager/tailproofs.rs`, `net/peer.rs` (serving side of
`GetBlockData`/`GetWitness`), `node.rs`, `node/headersync.rs`, `node/boundary.rs`, `node/history.rs`,
`node/tailproofs.rs`, `node/snapdl.rs`, `chain.rs`, `kd-consensus/src/state/snapshot.rs`,
`kd-consensus/src/state.rs` (validation modes, late epoch-proof statements), `kd-consensus/src/asert.rs`,
`kd-consensus/src/params.rs`, `kd-crypto/src/merkle.rs`, `kd-storage` (`log_next`, boundaries, snap chunks),
`kd-p2p/src/snapshot.rs` (ChunkWindow, manifest decoder bounds). Spec: 05 §5.10, 06 §6.8, §6.9, D63, D72,
D90–D93, D115–D117, D132.

Counts: **critical 1, high 3, medium 3, low 9, quality 3.**

---

## CRITICAL

### C-1 The decision "snapshot sync needed?" is taken once, from whichever peers are ready first, and never re-evaluated: a node then stalls forever on pruned witnesses

- **Where:** `net/manager.rs:592-594` (`snap_start(false)` only at manager start), `net/manager/snapsync.rs:497-523`
  (`snap_maybe_decide`: decides as soon as *every currently ready peer* is done), `snapsync.rs:361-363` (an empty
  `Headers` reply marks the peer done), `snapsync.rs:1246-1264` (`snap_tick`: a new snapshot sync starts only on
  `needs_resync` or `snap_retry_at`), `net/manager.rs:2565-2580` (`snap_retry_at` is set only by
  `EpochProofsRequired`), `net/sync.rs:580-589` + `net/manager.rs:2271` (an empty witness page just re-queues).
- **Scenario A (fresh node, single peer):** the node starts, `snap_start(false)` runs before any peer is connected.
  The first peer to become ready is honest but itself new/behind (common at testnet launch, or any freshly
  started node), or malicious: it answers `GetHeaders` with nothing (or with a short chain). On the next tick
  `ready = [that peer]`, all done → `snapshot_candidates()` sees no deep claim → "headers synced; no snapshot
  needed" → `snap_finish`. Peers that connect a second later are irrelevant: the decision is final. The normal
  header-first sync then downloads blocks from genesis *with witnesses*. Honest default nodes pruned the
  witnesses of every epoch claimed `PRUNE_DEPTH` deep (05 §5.10), so the first block with a transaction gets an
  empty `Witness` page from every peer → `WitnessOutcome::Unavailable` → `fail()` → all sources excluded →
  `excluded.clear()` → requested again at once (no backoff, M-1) … forever. `EpochProofsRequired` (the only other
  trigger of a new snapshot attempt) can never fire, because it is raised in `submit_block_with`, which needs the
  parent connected, and the claim block lies after the stuck block (and outside the 128-block window).
  Unless an `ARCHIVE` peer happens to be a source, the node never progresses until an operator restarts it
  (and the restart is subject to the same race).
- **Scenario B (running node falls behind):** a synced node that loses connectivity for more than about
  `PRUNE_DEPTH` + one epoch (≈ 3 days on mainnet parameters, also a long-running snapshot download, see L-8) and
  is *not restarted* reconnects, does normal header sync and hits the same pruned-witness wall; nothing ever
  re-runs `snapshot_candidates`.
- **Spec:** 05 §5.10 step 2 / D91: a node with state must sync from a snapshot "when some block above its tip may
  have pruned witnesses on honest nodes, i.e. a claim of the epoch of that block is at least PRUNE_DEPTH deep on
  the best header chain". The implementation evaluates this predicate once, on a header chain that may be
  arbitrarily incomplete, and never on the best header chain the normal sync learns later.
- **Confidence:** confirmed by reading the code paths (decision, trigger sites, witness-unavailable path).
- **Fix direction:** re-evaluate the D91 predicate whenever the normal sync learns headers (or periodically and
  whenever every source of the lowest queued block returned an empty witness page); do not decide before a
  minimum number of peers (or a minimum wait) unless they all report the same tip; treat "every source returned
  an empty witness page for a block of a claimed epoch" as a trigger for `snap_start`.

---

## HIGH

### H-1 Low-work header spam fills the global header-sync cap; every honest peer that sends headers afterwards is banned as "invalid"

- **Where:** `node/headersync.rs:150-161` (cap `2·elapsed/120 + 100 000` for *all* branches together),
  `headersync.rs:252-256` (over the cap → `BadHeader("header chain longer than the schedule")`),
  `net/manager/snapsync.rs:466-468` (`BadHeader(_)` → `misbehave(INVALID_BLOCK = 100)` → 24 h ban).
- **Scenario:** a fresh node's header sync is rooted at genesis. On mainnet `pow_limit = MAX_TARGET` and
  `asert_half_life = 17 280 s` (`params.rs:202-206`). The attacker mines one header at the initial difficulty
  (2^20 hashes) on genesis with timestamp ≈ now (allowed: > MTP, ≤ now + FTL). Every later header on that branch
  is far behind the 120 s schedule, so `target_after` is `MAX_TARGET` (≥ 51 days after genesis; strongly reduced
  before) — one RandomX hash each. Branching repeatedly, the attacker sends `elapsed/120 + 100 000` such headers
  (econ rules are only applied to the most-work branch, so these are kept; there is no per-peer bound in the
  header sync). From then on every `Headers` batch from an honest peer exceeds the cap and the honest peer gets
  100 points → banned for 24 h. The node ends up with only attacker peers (or none), cannot complete the header
  sync, and repeated attempts re-ban newly found honest peers. (Victim cost: ~`elapsed/120` RandomX verifications.)
- **Spec:** 06 §6.8 "nothing a peer sends may make memory or CPU use grow without bound"; misbehaviour scores are
  for *provably invalid* data — exceeding a local, global capacity is not the sending peer's fault. 06 §6.8 also
  bounds low-work chains per peer (`undo_horizon + 2·2000`), a bound the snapshot header sync does not apply.
- **Confidence:** confirmed (code path); the cheapness of the headers follows from `asert.rs:39-41` and the
  mainnet `pow_limit` (testnet's `pow_limit = N/16` makes it costlier there).
- **Fix direction:** never penalize for a full local cap; account headers per peer/branch and drop the lowest-work
  branches first (like the normal path's `presync_max`), or keep only the most-work chain plus bounded forks.

### H-2 The block download can be blocked permanently by a branch whose blocks are withheld (BlockNotFound is free, Ready blocks below the frontier are never evicted, the queue never drops lower-work branches)

- **Where:** `net/sync.rs:555-620` (`schedule_except`: with no free slot, only a *Ready block above* the candidate
  can be evicted, `r.last().is_none_or(|(h,_)| h <= height)` → break), `sync.rs:476-478` (queue full → new headers
  refused, no eviction), `sync.rs:720-742` + `net/manager.rs:2331-2354` (`BlockNotFound` re-queues without
  penalty, retried every 30 s), `sync.rs:1135-1159` (`peer_gone` removes only *Queued* orphans; Ready blocks with
  no source and no parent stay), `net/manager.rs:2427-2499` (Ready blocks are submitted only once their parent is
  stored). The `branch_works` multiset is maintained but used only in tests: downloads are not restricted to, or
  prioritised by, the most-work header chain.
- **Scenario:** a node syncing old blocks (archive nodes always; default nodes under C-1; any node far behind).
  The attacker mines one block `A1` on top of a block `X` above the victim's tip (cost: one block at the
  historical difficulty of height `X` — 2^20 hashes near genesis on mainnet), then cheap descendants `A2…An` (same
  ASERT effect as H-1; coinbase-only bodies that only need to match their own `tx_root`, they are never
  validated). The branch has more work than the victim's tip, so it is queued. The attacker answers every
  `GetBlockData(A1)` with `BlockNotFound` (no penalty, D116) but delivers `A2…A128` → they become Ready and
  can never be submitted. Because `schedule` serves the lowest heights first, every A-block below the honest
  frontier gets a slot before any honest block above it; once the honest tip passes those heights the Ready
  A-blocks are *below* every block that needs a slot and are never evicted. With ~127 such blocks the 128-block
  window is gone and the download stops for good. A variant fills the 50 000-entry queue with the A-branch
  (its entries are never removed), so honest headers are refused ("queue full → pause") and never resumed.
  The A-branch losing on work (honest tip passing it) changes nothing: queued entries are only removed on
  submission, invalidity or orphaning.
- **Spec:** 06 §6.8 ("bodies and witnesses are downloaded only for a branch whose cumulative work exceeds the best
  chain's" — true only at queue time; the spec bounds do not say what happens to branches that fall behind or whose
  bodies are withheld), D116.
- **Confidence:** confirmed by reading the scheduling and removal paths; the cost estimate is plausible (depends on
  the historical difficulty at `X`; for the tail after a snapshot it is a few blocks at current difficulty).
- **Fix direction:** download only (or first) the most-work header chain; drop queued blocks of branches whose
  `branch_work` is no longer above the best chain; evict Ready blocks whose parent is not queued/stored; limit how
  many `BlockNotFound` answers keep a block queued when the only sources are the announcing peers.

### H-3 No minimum-chain-work guard: a fresh node can be put on a cheap low-work chain that the honest chain can never displace (undo-horizon refusal), after which honest peers are banned

- **Where:** `net/manager.rs:2134` (any header chain with more work than the *current tip* is downloaded and
  connected), `node.rs:1796-1801` (`reorg_to_best`: a reorg deeper than `undo_horizon` is refused and the first
  block of the more-work branch is `mark_invalid`), `node.rs:1309-1311` / `net/manager.rs:2081-2083` (headers on top
  of it → `InvalidParent` → 20 points per batch), `net/manager.rs:2705-2712` (compact blocks on top of it →
  `Chain(_)` → 100 points), `node/headersync.rs:243-245` + `snapsync.rs:469-471` (after a restart the snapshot header
  sync roots at `tip − horizon` on the fake chain; honest headers do not connect → 20 points).
- **Scenario:** the attacker is the first ready peer of a fresh node (or the only one for a minute or two). It
  serves its own chain from genesis: block 1 at the initial difficulty (2^20 hashes), then ≥ 1 441 coinbase-only,
  fully valid blocks at `MAX_TARGET` (timestamps far behind schedule, see H-1). The header sync sees no claims →
  "no snapshot needed" (C-1) → the normal sync connects the fake chain (seconds to a minute). When honest peers'
  blocks arrive and out-work it, the reorg is 1 441+ blocks deep → `DeepReorg`, the honest branch is marked invalid
  in memory, and every honest peer that announces a block is banned (100 for a compact block, 20 per header batch).
  After a restart the stored main chain is still the fake one and the honest chain still needs a > horizon reorg:
  the split is permanent until the datadir is wiped. The same happens when honest blocks are stuck (C-1) while the
  fake chain downloads freely.
- **Spec:** 05 §5.10 / D63 (the undo horizon refuses deeper reorgs) combined with 06 §6.8 (download for any branch
  with more work than the best chain): together they make the *first-connected* chain sticky. Bitcoin avoids this
  with header-first selection over all peers plus `nMinimumChainWork`; here deep-reorg refusal turns a transient
  eclipse into a permanent split. Banning honest peers for building on a block refused only by local policy is not
  "provably invalid data" (06 §6.8).
- **Confidence:** plausible — every step is confirmed in code; success needs the attacker to be the only ready peer
  long enough (start-up eclipse, which another auditor covers) or C-1's stall.
- **Fix direction:** a compiled-in minimum chain work (and/or not connecting blocks before the header sync over
  several peers finished); do not `mark_invalid` on a policy refusal (keep a separate "refused deep reorg" flag and do
  not penalize peers for it); log/alert loudly.

---

## MEDIUM

### M-1 No backoff when every source fails for reasons other than BlockNotFound: tight re-download loop

- **Where:** `net/sync.rs:580-589` (all live sources excluded and `not_found` unset → `excluded.clear()` and
  re-request immediately), `net/manager.rs:2271` (empty witness page), `net/manager.rs:2565-2580`
  (`EpochProofsRequired` → `add` + `requeue` → immediately re-scheduled), `net/manager.rs:1076`
  (`schedule_downloads` runs every tick, also while a snapshot sync is active).
- **Scenario:** a block whose witnesses all peers pruned (C-1) is re-downloaded (body + empty `GetWitness`) once per
  round trip, forever. A claiming block whose proofs all peers pruned (`EpochProofsRequired`) is re-downloaded
  *with all its witnesses* (up to tens of MB) once per round trip — for 60 s on default nodes, forever on
  `--archive` nodes (`snapshot_sync = false`, `net/mod.rs:801-804`) that have no `ARCHIVE` peer — and the loop keeps
  running during the snapshot sync it triggered.
- **Spec:** 06 §6.8 (bounded resource use); D116 gives `BlockNotFound` a 30 s retry but nothing equivalent exists for
  `n_ep = 0` / empty witness pages.
- **Confidence:** confirmed.

### M-2 After the base is disconnected, a failed snapshot attempt restarts a from-genesis header sync on every tick

- **Where:** `net/manager/snapsync.rs:1253-1259` (`needs_resync()` → `snap_retry_at = None; snap_start(true)` without
  waiting), `snapsync.rs:527-533` (no candidate → `snap_retry_at` set, then ignored), `node.rs:1804-1806` /
  `node.rs:1825-1827` (`resync` stays true until a snapshot installs; `headersync.rs:741`).
- **Scenario:** once `resync` is set (a more-work branch forks below the base), if no peer serves a usable chain
  proof/manifest, or `snapshot_candidates` is empty, every tick starts a new header sync from genesis: the whole
  header chain is downloaded and every header's RandomX PoW re-verified, again and again; the normal header sync is
  paused the whole time (`send_get_headers` returns while `snap.active()`). `resync` is never cleared if the
  offending branch later loses.
- **Spec:** 05 §5.10 "Reorganisations" (re-sync from an older boundary); 06 §6.8 bounded CPU.
- **Confidence:** confirmed for the loop; the trigger (reorg across the base) needs real work, so the scenario is rare.

### M-3 Fixed 30 s deadlines on pipelined 4 MiB chunks penalize and eventually ban honest slow (Tor) SNAPSHOT peers

- **Where:** `net/manager/snapsync.rs:140` (`CHUNKS_PER_PEER = 8`), `snapsync.rs:948-956` (reservation time = send
  time), `snapsync.rs:1320-1331` (+10 per peer per tick with an expired chunk; the chunk is dropped and requested
  elsewhere), `snapsync.rs:973-981` (late chunks discarded).
- **Scenario:** each peer gets up to 8 × 4 MiB (32 MiB) requested at once, all with a 30 s deadline from the request.
  A peer delivering < ≈ 1.1 MB/s (normal over Tor; Tor-only nodes are a supported configuration) completes the first
  few chunks and times out on the rest every round: the late chunks are thrown away, re-fetched elsewhere, and the
  peer collects +10 per tick in which one of its chunks expires (decay 1/min) → banned within minutes. A Tor-only
  node may never finish a large snapshot. Same pattern for 16 pipelined bodies per peer (`MAX_PER_PEER`,
  `HISTORY_PER_PEER`) if blocks are large.
- **Spec:** 06 §6.8: "an unanswered request … 10, once per peer and timeout"; slowness is not misbehaviour.
- **Confidence:** plausible (depends on link speed); the code path is confirmed.

---

## LOW

- **L-1 Headers phase can be held open forever by a sole peer** (`snapsync.rs:475-493`, `497-506`): a peer that
  answers every snapshot `GetHeaders` with a full batch of already-known headers is never marked done
  (`last = None`, re-requested), adds nothing, and the stall timeout only decides if some *other* peer is done; with
  that peer alone the snapshot sync (and the paused normal sync) never proceeds. Confirmed; needs an eclipse.
- **L-2 Stale proof-check results ban honest peers** (`snapsync.rs:620-628`): if a stall moves to the next candidate
  while a chain proof is being verified, the late `SnapEvent::Proof` of the old epoch hits `proof.epoch !=
  self.snap.epoch` and costs its (honest) sender 100. Similarly a late chunk check of the old candidate is inserted
  into the new candidate's chunk map (`snapsync.rs:1042-1061`; harmless only because install re-verifies).
  Plausible, rare.
- **L-3 A refused install is not retried** (`snapsync.rs:1235-1243`): `install_snapshot` errors (storage error, or a
  check failing) end in `snap_finish` without `snap_retry_at`, leading straight into C-1's stall. Confirmed.
- **L-4 Crash window skips the D93 tail check forever** (`node/history.rs:246-276`): `META_DONE` and the leaf counts are
  committed before `history_check_tail` runs; a crash in between leaves the tail claims above the base never checked
  against `n(E)` (the restart sees `done`, and blocks below the restart point are not replayed). Only matters for a
  dishonest-majority chain. Confirmed.
- **L-5 HISTORY replay progress is not persisted** (`history.rs:59-69`, `189-205`): every restart replays from genesis,
  256 blocks per tick under the node lock; `is_verified` is false for every block ≤ base until the replay passes it
  again (wallets stop at the first unverified block). Confirmed; cost only.
- **L-6 A late HISTORY reply clears another peer's in-flight entry** (`snapsync.rs:1449-1451`): `inflight.remove(&id)`
  ignores the peer, so the reassigned peer's on-time reply is then "unsolicited block data" (5 points). Confirmed.
- **L-7 `mark_invalid` picks a new best tip by iterating a `HashMap`** (`chain.rs:159-168` (loop at 161)): equal-work tips are chosen
  non-deterministically instead of first-seen (`chain.rs:130`). Confirmed; cosmetic for consensus.
- **L-8 Long snapshot downloads lose their boundary** (06 §6.9 serving rule, `node.rs:1751-1765`): serving nodes keep a
  claimed boundary only while it is within `undo_horizon + EPOCH_LEN` or the highest claimed; a download slower than
  ~3 days loses all sources, moves through older candidates (also gone) and restarts on a new boundary, discarding
  the kept chunks (D117 keys them by boundary). Plausible for very large nullifier sets over Tor.
- **L-9 Step-4 exception is taken on one peer's `n_ep = 0`** (`net/sync.rs:685-689`, `node.rs:1508-1519`): the spec
  accepts a covered claim without proofs "if no peer has it"; the node accepts on the first peer that omits them and
  relies on the background fetch (D115). A block whose `epoch_root` matches no proof list at all (e.g. the empty
  root with `k > 0`) can then never be invalidated by the fetch. Design-acknowledged gap; only relevant on a
  more-work attacker branch.

## QUALITY

- **Q-1** Header-sync memory: the snapshot header sync holds every header since its root (plus a tree node and an
  `EconUndo` per best-chain header) in memory; for a fresh node after some years this is GBs, doubled by H-1.
- **Q-2** `commit_snapshot` does not remove the epoch-proof index entries of old main-chain blocks above the base
  (from-genesis resync); harmless today because every reader checks the claim block, but brittle.
- **Q-3** The progress-log fixes H1/M1/M2/L1/L2 (2026-10-21) concern the D61/D62/D66 witnessless-sync machinery, which
  was deleted by S6/D72; the surviving parts are in place (no reorg refused for pruning state; invalid status written in
  the batch that removes a block from the main chain; `is_verified`/`get_blocks.verified`; archival nodes keep and fetch
  everything). No remnant of witnessless acceptance outside 05 §5.10 step 4 was found.

---

## Checked and found correct

- **Snapshot binding:** manifest `σ` → header `state_root(b)`, frontier → `note_root`, queue → `cbq_root`,
  `n_chunks = ceil(nf_count/2^16)`, all pages from one peer with equal `n_chunks`, decoder bound `start + n ≤ n_chunks`,
  chunk roots → `nf_root`, each chunk's length and root on arrival; `install_snapshot` re-verifies everything from
  scratch (chain proof against the synced headers' statement with the proof's own `n`/`Y`, chunk roots, leaf count,
  single sorted list, frontier, queue, `σ` against the econ epoch commitment in `from_boundary`, `StateFields`
  against their headers, window consecutive and ending at `σ_b`).
- **Resume (D117):** kept chunks keyed by `(epoch, boundary id)`, discarded for any other boundary, re-verified
  against the new manifest's roots before use, cleared in the install batch. A crash cannot make unverified data
  trusted.
- **Atomicity:** install (base, boundary record, `σ` window, main chain, state mirror, `META_DONE` reset, chunk
  clear), `rebuild_to`, `history_failed`, `move_base`, every connect/disconnect are single storage batches; restart
  rebuilds from a boundary ≥ base; boundary retention covers the restart point and reorgs within the horizon;
  `log_next` keeps the first change after a boundary.
- **HISTORY replay:** bodies bound by `tx_root` (length-prefixed, domain-separated SHA3 Merkle tree — no
  duplicate-leaf mutation) and canonical re-encoding, `epoch_root` when proofs are present; `Validation::History`
  checks every body rule except witnesses/proofs and every `state_root`; a peer cannot make a valid block fail.
- **Tail proofs (D115):** list rebuilt at startup, fetched proofs bound to the stored body via `epoch_root`, skipped
  rules re-checked (`late_epoch_proof_statements`, leaf counts, payee binding), invalid → block invalid with rebuild;
  `n_ep = 0` and `BlockNotFound` move on without penalty.
- **Step-4 scope:** `proofs_optional` ⇔ every claimed epoch ≤ E*; `FullProofsOptional` checks witnesses and, when proofs
  are present, everything except unknown `n(E)`; no path connects a never-validated block without witnesses.
- **Reorgs:** crossing the base → `BaseDisconnected`/resync; deeper than the undo horizon refused independent of
  pruning state (H1); `PRUNE_DEPTH ≥ undo_horizon` keeps pruned data out of reach.
- **Off-by-ones:** boundary test `(h+1) % len == 0`, `last_of`, `σ` window `b−k … b−1` with `k = min(ANCHOR_WINDOW, b)`,
  fresh packer and epoch-leaf counter at `b+1`, `proofs_optional` bound `epochs_proven ≤ E*+1`, candidate filter
  `b > tip`, witness/proof pruning ranges.
- **Normal header sync:** linkage, heights, MTP/FTL, ASERT target, PoW off-lock, econ rules on every header of the
  branch; low-work forks below the horizon ignored and per-peer presync bounded; late replies not penalized.
