# v1 end to end with real proofs (S8 of D65)

The heavy test `crates/kd-node/tests/v1_e2e.rs` (`docs/testing.md`, "v1 end to end with real
proofs") runs v1 as a whole on the build server: up to seven `kradod` processes on 127.0.0.1 over
PQ TLS 1.3 (`X25519MLKEM768`), devnet parameters (`epoch_len` 20, `EPOCH_MIN_DEPTH` 3,
`PRUNE_DEPTH` 100, minimum difficulty ≈ 512 hashes per block), real RandomX (light mode), real
transaction proofs (wallets) and real epoch proofs (V1 relations, verified by every daemon with
the pinned keys of `EpochVerifier::v1`). Nothing is mocked.

## Run of 2026-12-06 at the parameters of D389: phases 1–5 pass, phases 6–8 not run

**Scope (read first).** Only phases 1–5 ran (`KD_E2E_STOP_AFTER_PHASE=5`): payments, claims,
pruning, fresh nodes 4/5, restore of B. Phases **6 (stall), 7 (reorganisation across an epoch
boundary and below a snapshot base) and 8 (final agreement of seven nodes, manifests) did not
run**; the full eight-phase test has not run on these parameters (estimate below). The run
predates D390–D396 (transaction AIR without the signature slot, re-pinned epoch keys and `VK_C`):
it is a record of the D389 tree, not of the current one; the run of the current tree follows.

Parameters: the protocol state of D389 (BHT hashes, 13-element digests, transaction proofs
rate 1/16 / 133 queries, node proofs `log_blowup` 3 / 162 queries, `MAX_EPOCH_PROOF_BYTES`
3 951 412, `EPOCH_PROOF_WEIGHT` 1 200 000, D367 payouts). Machine: a 32-vCPU x86-64 box with
256 GB, shared (load 16–33; another job held 66 GB beside the run). Release, generic x86-64,
debug info off; `RAYON_NUM_THREADS=24` for every process, `krado-aggregator` with `--jobs 2` and
`--payout-wallet-rpc`, `KD_E2E_DELAY_MS=20000` (miners pause 20 s after each own block so the
aggregator, ≈ 400 s per one-leaf epoch, keeps up with 20-block epochs), key generation in the run.
**Result: pass (exit 0), wall 3 h 02 min (10 937 s).** The figures below come from the run's
`report.json` and logs; the raw output is not kept in the tree.

| phase | time | result |
|---|---|---|
| 1 payments (first 80 blocks at the 20 s pause: 1 239 s) | 1 774 s | first contact, contact channel, second subaddress, deposit address, 8→2 mined at 84, 88, 92, 96, 100; balances exact |
| 2 epochs 0…3 claimed | 5 427 s | key generation of the aggregator 5 214 s (shared box); claimed at 394, 424, 449, 464; payee outputs exact |
| 3 pruning | 3 655 s | epoch 4 (6 leaves, claimed at 598) pruned on nodes 1, 2, kept on the archival node 3 |
| 4 fresh nodes 4, 5 | 49 s | base epoch 7 (h 159), chain proof verified with the pinned keys; snapshot after 15 / 47 s, tip after 47 / 48 s; node 4's `HISTORY` replay complete, node 5 holds no old bodies |
| 5 restore of B | 33 s | balance and transfers exact; payment proofs verify |

Epochs 0–7 proved, submitted (`Accepted`) and claimed, every claim checked in the coinbase
(leaf count, `P(n)` positions, `split(AGG − min(AGG, F_min · EPOCH_PROOF_WEIGHT), n)`); epoch 8/9
work was running at the stop. One natural two-miner reorganisation (fork at 462, rewound to 459)
was followed by the aggregator without loss.

Epoch proofs (38 node proofs): submitted chain proofs 3 566 756 – 3 586 048 B (`MAX_EPOCH_PROOF_BYTES`
3 951 412); node proofs 3 416 468 – 3 592 912 B. Per node proof, two jobs sharing 24 threads on
the shared box: leaf 79–284 s (median 153 s, 16 proofs), inner level 2 253–425 s (median 382 s,
11), levels 3–4 366–435 s (3), chain step 273–471 s (median 423 s, 8) — ≈ 2.3–2.7× the quiet-box
single-job times of `epoch-q128.md` §6.4 (leaf 65 s, inner 162 s, chain 158 s). Start of an
epoch's work to its submission once caught up: ≈ 400–440 s for one leaf, 1 093 s of leaves +
2 185 s of inner nodes for epoch 4 (6 leaves). Peak RSS (VmHWM, sampled every 10 s):
`krado-aggregator` with two jobs **120.9 GB**; each `kradod` ≤ 0.79 GB; `kd-wallet-cli` 0.37 GB.
The cgroup reached 249 of 256 GB with the other job (no OOM kill). Bandwidth (`get_net_stats` at
height 705, framed bytes, in / out): node 1 100.3 / 83.1 MB, node 2 114.6 / 64.0 MB, node 3
(archival, aggregator's node) 92.2 / 140.3 MB, nodes 4 and 5 33.6 / 43.5 MB each. Data
directories at the end 48–85 MB.

**Estimate for the full eight phases on these parameters (not run).** Run I proved 177 leaves,
191 inner nodes and 36 chain steps over ≈ 713 blocks; at the quiet-box single-job costs that is
177 × 65 + 191 × 162 + 36 × 158 s ≈ 48 100 s ≈ 13.4 h of proving, and the 36 chain steps alone
are sequential. The stall/catch-up of phase 6 and the re-claims of phase 7 also need the miners
slowed (as here) so the aggregator can catch up. With one job (RAM: ≈ 58 GB per prover, 121 GB
seen with two) ≈ 10–14 h; with two jobs on a less loaded box ≈ 7–9 h. Run it with
`KD_E2E_DELAY_MS=20000` and `KD_E2E_AGG_JOBS` sized to free RAM.

## Run of 2026-12-06 at the parameters of D396: phases 1–5 pass, phases 6–8 not run

**Scope (read first).** This is the run of the current tree. Only phases 1–5 ran
(`KD_E2E_STOP_AFTER_PHASE=5`): payments, claims, pruning, fresh nodes 4/5, restore of B. Phases
**6 (stall), 7 (reorganisation across an epoch boundary and below a snapshot base) and 8 (final
agreement of seven nodes, manifests) did not run**; `report.json` marks the run partial and lists
them as not run. The full eight-phase test has not run on any Q128 parameters (estimate in
the section above).

Parameters: the protocol state of D396 — owner type 1 and the transaction proof's signature slot
removed (D390–D392), epoch relations, keys and constants re-derived (D393–D396;
`MAX_EPOCH_PROOF_BYTES` 3 955 917, `EPOCH_PROOF_WEIGHT` 1 200 000). Machine: a 32-vCPU x86-64 box
with AVX-512 and 256 GB, shared: the run went beside the full `scripts/check.sh` gate of the same
tree, load average 28–40 throughout, so **every time below was measured on a loaded shared box and
is pessimistic**. Release build; 24 prover threads, `KD_E2E_AGG_JOBS=2` (`krado-aggregator`
`--jobs 2`), `KD_E2E_DELAY_MS=20000`. **Result: pass (exit 0), wall 3 h 07 min (11 220 s).** The
figures come from the run's `report.json` and `e2e.log`; the raw output is not kept in the tree.

| phase | time | result |
|---|---|---|
| 1 payments (first 80 blocks at the 20 s pause: 1 167 s) | 1 628 s | first contact, contact channel, second subaddress, deposit address, 8→2 mined at 85, 89, 92, 96, 101; B's balance exact (110 000 000 000 000) |
| 2 epochs 0…3 claimed | 5 905 s | claimed at 414, 444, 469, 487; payee outputs exact |
| 3 pruning | 3 597 s | epochs 4–8 claimed at 614, 637, 653, 686, 709; epoch 4 (6 leaves) pruned on nodes 1, 2, kept on the archival node 3 |
| 4 fresh nodes 4, 5 | 52 s | base epoch 8 (h 179), chain proof verified with the pinned keys (`ChainProof` message 3 569 266 B framed); snapshot after 16 / 51 s, tip after 51 / 51 s; node 4's `HISTORY` replay complete, node 5 holds no old bodies |
| 5 restore of B | 35 s | balance and transfers exact on node 4; two payment proofs (3 and 4 · 10¹² units) verify |

Epochs 0–8 proved, submitted (`Accepted`) and claimed: nine claims checked in the coinbase (leaf
count, `P(n)` positions, `split(AGG − min(AGG, F_min · EPOCH_PROOF_WEIGHT), n)`), payouts exact.
`report.json` holds no natural reorganisation record for this run.

Epoch proofs (38 node proofs, 15 of them leaves): submitted chain proofs 3 562 336 – 3 582 564 B
(`MAX_EPOCH_PROOF_BYTES` 3 955 917). Proving time per epoch from the aggregator's records, two jobs
sharing 24 threads on the loaded box: one-leaf epochs (0–3, 6–8) leaf 53–249 s (median 203 s),
inner node 227–445 s (median 377 s), chain step 209–447 s (median 334 s), 668–1 069 s in all;
epoch 4 (6 leaves, 13 node proofs) 937 s of leaves + 2 075 s of inner nodes + 259 s of chain
step; epoch 5 (2 leaves, 4 node proofs) 320 + 391 + 361 s. Start of an epoch's work to its
submission 808–3 123 s, including the wait for a free job once epochs queued. Peak RSS (VmHWM):
`krado-aggregator` with two jobs **115.8 GB** (115 762 160 kB); each `kradod` ≤ 0.75 GB;
`kd-wallet-rpc` 17 MB. Bandwidth (`get_net_stats` at height 720, framed bytes, in / out): node 1
117.5 / 75.4 MB, node 2 106.8 / 86.0 MB, node 3 (archival, aggregator's node) 96.3 / 146.7 MB,
nodes 4 and 5 37.1 / 54.1 and 37.1 / 32.5 MB. Data directories at the end: nodes 1 and 2 59.2 MB,
node 3 102.8 MB, nodes 4 and 5 71.6 MB. The aggregator's key generation time is not in the report.

## Latest validation attempt (2026-11-23, `historical-commit-067`)

A frozen clean checkout of `historical-commit-067` completed phases
1–6 with real V1 transaction/epoch proofs, RandomX and PQ TLS, then **failed phase 7**
after 4,827 s. A private branch started with `peers=[]` immediately reconnected through its
persisted address book; the branch-isolation assertion found the same claim id on both sides.
This result does not demonstrate a production consensus failure or a successful reorg run.
The harness now uses a held loopback dummy listener with exclusive peers and checks that no
Ready connection occurred during isolation. The repair and optional lagged-reorg mode still
require an actual rerun. The failed pipeline never reached its three bandwidth runs.

Configuration: release, `-C target-cpu=native -C link-arg=-fuse-ld=mold`, release debug=0,
`RAYON_NUM_THREADS=32`, one aggregator job, six build jobs, test threads=1; the shared
36-vCPU / 23-GB VM described below. One proof job was chosen to bound concurrent RAM.
Raw driver log (private execution transcript omitted; commands and result limitations retained here) and
test output (private execution transcript omitted; commands and result limitations retained here) retain the failure.
T3 remains open for a complete run on the final release candidate.

## 0. Runs of 2026-11-20 (`main` historical-commit-019, T3)

Seven daemons, the eight phases of `v1_e2e.rs` (payments, claims, pruning, fresh nodes,
restore, stall, reorganisation below a snapshot base, final agreement and manifests); the
registry steps of the 2026-10-22 runs no longer exist (D132). Machine: the build server as it
is now, **a 36-vCPU x86-64 VM, 23 GB RAM**, shared with other concurrent jobs (load
18–28 at times); the 2026-10-22 runs had a 54-core, 189 GB host. Release build with
`RUSTFLAGS="-C target-cpu=native"` (target directory of its own), `RAYON_NUM_THREADS=32` for
every process, `krado-aggregator` binary with `--jobs 2` and `--payout-wallet-rpc`, key
generation in the run (387–388 s). Poseidon1 node proofs (D191–D193), the signature slot
(D153), every change since 2026-10-22.

| run | test code | result | wall time | raw data (`docs/benchmarks/raw/v1-e2e/`) |
|---|---|---|---|---|
| G | `historical-commit-019` | phases 1–6 pass; **phase 7 failed**: node 7 did not re-sync within 3 600 s (test assumption, fixed in historical-commit-060; two node findings below) | 116 min | `2026-11-20-phase7-fail/` |
| H | historical-commit-060 | phases 1–7 pass; **phase 8 failed**: the manifest of epoch 32 was not yet in the aggregator's log (test assumption, fixed in historical-commit-033) | 60 min | — |
| **I** | historical-commit-033 (test file identical; committed after the run) | **pass** | 63 min (3 762 s) | `2026-11-20/` |

**Run I** (every phase passed):

| phase | time | result |
|---|---|---|
| 1 payments (incl. key generation 388 s and the first 80 blocks) | 750 s | first contact, contact channel, second subaddress, deposit address, 8→2 mined at 88–106; balances exact |
| 2 epochs 0…3 claimed | 1 s | claimed at 72, 77, 78, 106 |
| 3 pruning | 730 s | epoch 4 (claimed at 116) pruned on nodes 1, 2, kept on the archival node 3 |
| 4 fresh nodes 4, 5 | 14 s | base epoch 9 (h 199); snapshot after 7 / 10 s, tip after 10 / 11 s; node 4's `HISTORY` replay complete after 11.1 s |
| 5 restore of B | 18 s | balance and transfers exact; payment proofs verify |
| 6 stall | 1 165 s | stall 221 → 356 (proof lag 6, epochs 10…16 kept with witnesses 107 blocks deep); node 6 from the snapshot of epoch 9 (139 below the tip) plus a 139-block tail in 34 s; epochs 10…16 claimed at 424–544 within 365 s; pruning resumed (epoch 11); the aggregator caught up with the tip in 554 s (new wait, below) |
| 7 reorg | 696 s | node 2 isolated at 619; public claims of 29 (624) … 31 (647); node 7 synced from the snapshot of epoch 31 (base 639 above the fork); private tip 703 won, every node switched in 125 s; node 7 noticed its disconnected base and re-synced from epoch 28 (base 579) in 155 s; epoch 29 re-claimed at 711 |
| 8 final | 387 s | seven nodes on height 713 with one state, 31 epochs claimed; manifests of epochs 0, 30–34 re-pack, ids equal on every node keeping the start state and to the aggregator's |

Epoch proofs (run I, 37 submitted): chain proofs 1 552 672 – 1 585 072 B (`MAX_EPOCH_PROOF_BYTES`
= 2 000 000); node proofs: leaves 1 464 640 – 1 489 936 B, inner 1 554 736 – 1 586 128 B. Per
node proof, two jobs sharing 32 threads on the loaded VM: leaf median 3.8 s (p10–p90 2.9–6.5 s,
177 proofs), inner node 12.6 s (9.0–16.3 s, 191), chain step 12.2 s (8.6–15.3 s, 36). Start of an
epoch's work to its submission: 47 s (1 leaf) to 204 s (17 leaves), up to 583 s while the
aggregator caught up after the reorganisation. Against run D (2026-10-22, harness, one job,
54-core host, Poseidon2: leaf 1.2–1.6 s, inner 3.4–4.4 s, chain 3.4–3.8 s) the per-node times
are ≈ 2.5–3.5× higher: ≈ 1.5× from Poseidon1 (`epoch-params.md`), the rest from two concurrent
jobs and the smaller, shared machine. `epoch-params.md` §"Epochs with P2Pool blocks" has
single-job times on the same day (leaf 2.8 s, inner 8.7–9.7 s at 32 threads).

Bandwidth (`get_net_stats` read at height 220, after the restore; framed bytes): node 1 43.9 MB
in / 34.6 MB out, node 2 42.3 / 38.8 MB, node 3 (archival, aggregator's node) 35.5 / 53.4 MB
(`EpochProof` out 31.4 MB), fresh node 4 9.7 / 4.7 MB, state-only node 5 4.9 / 4.7 MB. As in
§5, epoch proofs dominate a devnet with 20-block epochs. Data directories at the end: 57–76 MB,
the archival node 152 MB. No `WARN` or `ERROR` line in any node log except node 7's expected
"the best chain forks below the snapshot base" (5 lines, phase 7).

**Why runs G and H failed (stale test assumptions, fixed).** The aggregator is ≈ 3× slower per
node proof than on 2026-10-22, so it no longer keeps up with miners at 6 threads. In run G it
was still 13 epochs behind when phase 6 ended: node 2 was isolated at 601 with epochs 17–29
unclaimed, the public branch claimed 17–30 above the fork, and after the reorganisation the
newest claimed boundary of the winning chain was that of epoch 16 (339, 262 blocks below the
fork), whose snapshot no node keeps any more (06 §6.9 keeps boundaries within
`undo_horizon + EPOCH_LEN`, from the highest claimed one on, and one epoch of grace): node 7
had no snapshot to re-sync from (`no usable chain proof and snapshot`, every 60 s for an hour,
candidates `[16, 15, 14, 13]`). The test now waits, after the miners are back at one thread,
until at most one eligible epoch is unclaimed (historical-commit-060; 554 s in run I). In run H the final
manifest check expected the aggregator to have prepared every epoch up to the tip; it was
still five epochs behind (it had prepared up to 31 of 32): the check now waits up to 30 min for
the aggregator's manifest of each epoch (nothing is mined in phase 8).

**Findings in run G (open, `docs/state-of-project.md` N14, N15).**
- **N14: epoch proofs returned to the pending pool by a reorganisation are not announced.**
  After the switch to node 2's branch, the claims of epochs 17–29 were disconnected and their
  proofs went back to the pending pools of nodes 1 and 3–6 (`NodeCore::return_epoch_proof`,
  `crates/kd-node/src/node.rs`), but nothing announces them: pending proofs are announced only
  on arrival (`on_epoch_checked`), on local submission (`Command::EpochProof`) and to a peer
  that becomes ready (`InvEpochProof` of the pending pool in the peer-ready handler of
  `net/manager.rs`). Node 2, the only miner, had connected before the reorganisation (when its
  peers' pools were empty, the proofs being in their chain) and never received them; the
  aggregator saw them pending at its node and left them ("epoch 17: a proof is pending at the
  node; left to its prover", `aggregator.log` 03:20:56). Result: no claim on the winning branch
  for the remaining hour (heights 713 → 1016), although five nodes held all 13 proofs. A
  later connection or a node holding the pool that mines would recover it; the fix (no protocol
  change) is to announce returned proofs to the ready peers after a reorganisation.
- **N15: no snapshot of the winning chain's newest claimed boundary after a deep claim
  rollback.** When a reorganisation disconnects claims made during a stall catch-up, the
  newest claimed boundary of the winning chain can be older than every snapshot the nodes
  still keep (06 §6.9); 05 §5.10 says a node whose base is disconnected "re-syncs from an older
  claimed boundary, whose snapshot `SNAPSHOT` nodes keep for this window", which does not hold
  then. Such a node (and any new node) waits until the claims on the winning branch reach a
  boundary that is kept; with N14 that did not happen in run G.

**Historical record (runs of 2026-10-22).** These runs predate the removal
of short addresses and the registry (D132, 2026-10-23): the registration, short-address,
registry-snapshot and registry-bucket steps described in §1, §2 and §7 are no longer in
`v1_e2e.rs`, and `kd-wallet/tests/registry.rs` no longer exists. They also predate the
signature slot (D153), D145, Poseidon1 (D191, node proofs since its second step), D192 and D193,
so the proof sizes and proving times below are those of the Poseidon2 circuits: transaction
proofs are now ≈ 275 / 305 KB (`circuit-params.md` §4) and every node proof takes 1.5–1.6× as
long to prove (`epoch-params.md` §"Poseidon1 node proofs"). The later runs are in §0.

Machine: build server (x86-64, 54 cores, 189 GB), release build, `RAYON_NUM_THREADS=32`
for every process (prover and daemons). The server is shared: the load average from other jobs
was 4–18 during the runs (recorded per epoch in the harness run of §4).

Runs C–E repeat the same steps (C, D: per-epoch timing; E: final commit, reorg of 15 blocks,
fork 225, claim at 230, re-claimed at 263, 12 epochs claimed, sync in 8.3 / 10.5 s).

| run | commit | aggregator | result | wall time | raw data (`docs/benchmarks/raw/v1-e2e/`) |
|---|---|---|---|---|---|
| A | `historical-commit-008` | in-process harness (`KD_E2E_AGGREGATOR=harness`) | **pass** | 34 min | `harness/` |
| B | `historical-commit-044` | `krado-aggregator` (S5) with `--jobs 2`, `--payout-wallet-rpc` | **pass** | 35 min | `binary/` |
| C | `historical-commit-045` | harness, low load (timing run, §4) | **pass** | 32 min | `harness-lowload/` |
| D | `historical-commit-023` | harness, `-C target-cpu=native` (timing run, §4) | **pass** | 32 min | `harness-native/` |
| E | `historical-commit-001` (final) | `krado-aggregator`, `--jobs 2`, `--payout-wallet-rpc` | **pass** | 32 min | `binary-final/` (+ `check-sh.log`: full `scripts/check.sh` at `historical-commit-057`, pass) |
| F | `historical-commit-038` (S8b) | `krado-aggregator`, `--jobs 2`, `--payout-wallet-rpc`, `-C target-cpu=native`; with the stall, reorg-below-base, bucket and manifest phases (§7) | **pass** | 45 min | `stall-reorg/` |
| F2 | `historical-commit-040` | as F (concurrently with `scripts/check.sh`) | phases 1–7 pass, **phase 8 failed**: the tip block carried a claim the 5-s claim checker had not polled yet (test race; fixed in `historical-commit-052`: the final step waits for the checker) | 40 min | — |
| F3 | `historical-commit-052` | as F | **pass** (fork 561, node 7 base 579 → 499) | 53 min | `stall-reorg-r3/` (report, e2e log) |
| F4 | `historical-commit-064` (S8b merged with main `historical-commit-036`, D126: one claim per block on the devnet) | as F | **pass** (stall 9 epochs caught up at 406–444, one claim per block; fork 531, node 7 base 539 → 479); full `scripts/check.sh` at `historical-commit-064` pass (`stall-reorg/check-sh.log`) | 39 min | `stall-reorg-merged/` |

Each directory holds `test-output.log` (the cargo test output with every step), `e2e.log` (the
test's own lines), `report.json` (timings, per-epoch records, every claim, `get_net_stats` of
all five nodes, data-directory sizes), `aggregator.log` and the five node logs.

## 1. What was exercised (both runs)

| step | run A | run B |
|---|---|---|
| 3 nodes over PQ TLS, 2 miners; consensus | converged at 77 / 80 | same |
| payments: first contact (2→2, KEM), contact channel (2→2), registration of a subaddress, payment to its short address (resolved through the registry, `--no-delay`), deposit address, 8→2 (100 coins from ≥ 3 notes); B's balance and transfers exact | all mined at 85–110 | 92–117 |
| epochs 0…3 claimed in order with real proofs | claimed at 48, 51, 66, 88 | 59, 63 (one block claimed 0 and 1), 68, 97 |
| every claim checked in the coinbase (leaf count, `P(n)` positions, values = `split(AGG − incl, n)`) | 12 claims, all exact | 11 claims, all exact, one fresh `pd` per epoch (07 §7.8), wallet G holds every payout |
| pruning (claim of the first payment's epoch `PRUNE_DEPTH` deep): witnesses and epoch proofs gone on nodes 1, 2; kept on the archival node 3 | epoch 4, claim at 119 | epoch 4, claim at 108 |
| fresh default node: chain proof of the latest claimed epoch, manifest, nullifier chunk, registry roots + chunk, `StateFields`, tail with witnesses, `HISTORY` replay; same σ and registry record | base epoch 9 (h 199) | base epoch 9 (h 199) |
| fresh `--state-only` node: the same without history; no bodies below the base | base epoch 9 | base epoch 8 (a claim of 9 arrived during its header sync) |
| wallet B restored from its seed against the fresh node: balance, 5 incoming transfers; payment proofs (full address, short address resolved via the fresh node) verify | ok | ok |
| reorganisation across an epoch boundary after a claim: node 2 isolated, the public branch claims the next epoch and crosses the boundary, the private branch wins; every node switches, the claim returns to the pool and is claimed again | fork 232, public claim at 234, boundary 240, 8 blocks disconnected, re-claimed at 277 | fork 221, claim at 227, boundary 240, 19 blocks disconnected, re-claimed at 289 |
| final: all five nodes on one tip with the same `G`, note count, target, `epochs_proven`; balances of A (coinbase − payments − fees), B, restored B, G | height 279, 12 epochs claimed | height 291, 11 epochs claimed |

Short addresses were resolved through the wallets' own scan of the registration (`via: scan`)
in both runs, also by a fresh wallet against the fresh node: the wallet scans from its
birthday, which covers the whole devnet chain. The bucket path (completeness proof against the
registry tree of a claimed boundary) was covered by `kd-wallet/tests/registry.rs` (removed with
the registry, D132).

## 2. Sync of a fresh node

| | run A node 4 | run A node 5 (state-only) | run B node 4 | run B node 5 |
|---|---|---|---|---|
| snapshot installed after start | 8.8 s | 11.2 s | 8.3 s | 10.3 s |
| at the common tip | 11.2 s | 11.3 s | 10.3 s | 12.7 s |
| `HISTORY` replay complete | 12.5 s | — | 12.7 s | — |

Node 4's log (run A): header sync 6.8 s (candidates `[9, 8, 7, 6]`: the latest claimed epoch
first), chain proof of epoch 9 verified in ≈ 0.2 s, manifest, 1 nullifier chunk, registry roots
and 1 registry chunk verified within 25 ms, snapshot installed at height 199, replay of the 199
bodies below the base in ≈ 3.9 s.
Bytes received by node 4 (run A): 12.8 MB, of which `BlockData` 11.0 MB (221 bodies: the tail
and the history replay), `ChainProof` 1.56 MB, `Headers` 148 kB, `StateFields` 21.6 kB,
`SnapshotManifest` 5.4 kB, `SnapshotChunk` 1.2 kB, `RegistryChunk` 1.3 kB, `RegistryRoots` 81 B;
node 5 (state-only) 3.3 MB (no history).

## 3. Epoch proofs

Every chain proof was 1 554 880 – 1 573 360 bytes (`MAX_EPOCH_PROOF_BYTES` = 1 600 000); every
node proof ≤ 1 576 384 bytes. Key generation of the 29 V1 relations: 359–361 s (harness),
355 s (binary, then cached in its work directory).

Devnet epochs are small: `n(E)` = 1 leaf for an epoch without transactions and coinbase
maturity events, 3–9 leaves otherwise (transactions, `Matured` and coinbase items).

Run A (harness, one job of 32 threads; times are proving time of the per-node API including
witness generation):

| epoch | n | d | nodes | prove_epoch | Σ leaves | Σ inner | chain step |
|---|---|---|---|---|---|---|---|
| 0 | 1 | 2 | 3 | 29.3 s | 4.5 s | 14.1 s | 10.6 s |
| 1 | 1 | 2 | 3 | 24.2 s | 2.6 s | 6.9 s | 14.6 s |
| 2 | 5 | 4 | 12 | 79.2 s | 14.7 s | 57.4 s | 7.1 s |
| 3 | 3 | 3 | 7 | 36.7 s | 8.3 s | 21.4 s | 7.1 s |
| 4 (3 txs: 2→2 ×2, registration) | 6 | 4 | 13 | 69.4 s | 18.8 s | 43.2 s | 7.4 s |
| 5 (3 txs: 2→2 ×2, 8→2) | 9 | 5 | 21 | 118.2 s | 26.3 s | 84.5 s | 7.3 s |
| 6 | 3 | 3 | 7 | 36.5 s | 8.0 s | 21.1 s | 7.4 s |
| 7 | 7 | 4 | 15 | 74.0 s | 18.0 s | 49.0 s | 6.9 s |
| 8 | 5 | 4 | 12 | 62.3 s | 12.9 s | 42.4 s | 7.0 s |
| 9 | 3 | 3 | 7 | 36.1 s | 7.9 s | 21.1 s | 7.0 s |
| 10 | 7 | 4 | 15 | 73.8 s | 17.7 s | 49.1 s | 7.0 s |
| 11 | 3 | 3 | 7 | 35.9 s | 7.8 s | 21.1 s | 6.9 s |

The first proof of each relation includes building and preparing it (epoch 0: `B`, the first
leaf and `I_2`; epoch 1: `C`): ≈ 3–7 s each. Steady state (relations cached: `I_2 … I_5`
fit the default inner cache of 4): leaf ≈ 2.6–2.9 s, inner node ≈ 7.0–7.7 s, chain step
≈ 7.0 s (32 threads).

Run B (binary, `--jobs 2`: two node proofs at once on one pool of 32 threads, so the per-node
times are about twice those of run A and the epochs overlap): start of an epoch's work to its
submission 34–105 s per epoch (`aggregator.log`); epochs were claimed with a lag of 0–1 epochs
throughout.

## 4. Per-epoch cost at low load

Run C repeats run A (harness, one job, 32 threads) while the server's other load is low: the
1-minute load average before each epoch proof was 3.9–16.5 (the 32-thread prover itself drives
it to 14–24 during a proof; `aggregator.log` records both values per epoch):

| epoch | n | nodes | prove_epoch | Σ leaves (per leaf) | Σ inner (per node) | chain step | load before |
|---|---|---|---|---|---|---|---|
| 2 | 3 | 7 | 45.0 s | 9.4 s (3.1) | 28.6 s (9.5) | 7.0 s | 9.0 |
| 3 | 5 | 12 | 70.8 s | 13.3 s (2.7) | 50.2 s (8.4) | 7.2 s | 3.9 |
| 4 | 9 | 21 | 119.6 s | 26.7 s (3.0) | 85.7 s (7.8) | 7.1 s | 4.1 |
| 5 | 9 | 21 | 111.3 s | 26.4 s (2.9) | 77.5 s (7.0) | 7.3 s | 12.7 |
| 6 | 5 | 12 | 64.5 s | 13.2 s (2.6) | 43.8 s (7.3) | 7.6 s | 14.1 |
| 7 | 7 | 15 | 74.2 s | 17.6 s (2.5) | 49.5 s (7.1) | 7.0 s | 11.7 |
| 8 | 5 | 12 | 61.9 s | 13.1 s (2.6) | 41.7 s (7.0) | 7.0 s | 7.0 |
| 9 | 3 | 7 | 36.3 s | 8.0 s (2.7) | 21.2 s (7.1) | 7.1 s | 6.7 |
| 10 | 7 | 15 | 75.2 s | 18.5 s (2.6) | 49.5 s (7.1) | 7.1 s | 4.7 |
| 11 | 3 | 7 | 36.0 s | 7.9 s (2.6) | 21.0 s (7.0) | 7.1 s | 8.7 |

(Epochs 0 and 1 include building `B`, `C`, a leaf and `I_2`; epoch 2 and 3 the first `I_3`,
`I_4`.) The per-node times do not depend on the load in this range: leaf 2.5–3.0 s, inner node
7.0–7.3 s in the steady state, chain step 7.0–7.6 s. The marginal cost of a leaf (one leaf and
one inner node of the tree) is therefore ≈ 9.8 s at 32 threads: ≈ 4.9 s per 2→2 transaction
(two per `L2` leaf) and ≈ 9.8 s per 8→2 transaction (one `L8` leaf), plus ≈ 7 s per epoch for
the chain step.

**Compared with S4** (`epoch-aggregation.md` §11: leaf 1.3–2.3 s, inner 3.5–4.7 s at 32
threads): the inner nodes take ≈ 1.7× as long here, the leaves ≈ 1.3×. The S4 numbers were
measured with `-C target-cpu=native`; the workspace has no `.cargo/config.toml`, so the
e2e builds (and the S5 benchmark, if built the same way) use the generic x86-64 target. Run D
below repeats run C with `RUSTFLAGS="-C target-cpu=native"` to separate the two effects.

Run D (harness, `RUSTFLAGS="-C target-cpu=native"`, separate target directory; load before
each proof 2.5–4.4 except right after key generation):

| epoch | n | nodes | prove_epoch | Σ leaves (per leaf) | Σ inner (per node) | chain step | load before |
|---|---|---|---|---|---|---|---|
| 2 | 3 | 7 | 18.3 s | 3.8 s (1.27) | 10.8 s (3.6) | 3.6 s | 2.7 |
| 3 | 3 | 7 | 18.2 s | 3.7 s (1.23) | 10.8 s (3.6) | 3.7 s | 3.0 |
| 4 | 8 | 16 | 47.0 s | 12.5 s (1.56) | 30.7 s (4.4) | 3.7 s | 2.9 |
| 5 | 9 | 21 | 61.6 s | 13.5 s (1.50) | 44.5 s (4.0) | 3.6 s | 3.0 |
| 6 | 5 | 12 | 31.3 s | 6.2 s (1.24) | 21.4 s (3.6) | 3.6 s | 2.7 |
| 7 | 5 | 12 | 30.6 s | 6.1 s (1.22) | 20.9 s (3.5) | 3.5 s | 2.9 |
| 8 | 5 | 12 | 31.0 s | 6.3 s (1.26) | 20.9 s (3.5) | 3.8 s | 2.5 |
| 9 | 3 | 7 | 17.8 s | 3.8 s (1.27) | 10.4 s (3.5) | 3.6 s | 2.9 |
| 10 | 5 | 12 | 30.6 s | 6.0 s (1.20) | 20.9 s (3.5) | 3.6 s | 3.7 |
| 11 | 3 | 7 | 17.4 s | 3.7 s (1.23) | 10.2 s (3.4) | 3.4 s | 4.4 |
| 12 | 3 | 7 | 17.8 s | 3.7 s (1.23) | 10.4 s (3.5) | 3.7 s | 8.9 |

Key generation 246 s (357 s generic). With `target-cpu=native` every relation proves ≈ 2× as
fast: leaf 1.2–1.6 s (the transaction leaves of epochs 4 and 5 at the top), inner node
3.4–4.4 s, chain step 3.4–3.8 s — the S4 per-node numbers. **The ≈ 2× gap to S4 is the build
target, not the server load.** Marginal cost per leaf ≈ 1.3 + 3.6 ≈ 4.9 s at 32 threads:
≈ 2.5 s per 2→2 transaction, ≈ 5 s per 8→2 transaction, plus ≈ 3.6 s per epoch for the chain
step. Aggregator operators should build with `-C target-cpu=native` (`docs/testnet.md` could
say so; release binaries for distribution need a portable target or runtime dispatch).

## 5. Bandwidth

`get_net_stats` (framed bytes, TLS and TCP overhead excluded; see `bandwidth.md`) of every
node, read after the restore step (run A: height 223, ≈ 28 min of mining; 6 transactions,
12 epoch proofs):

| node | role | in | out | of which epoch proofs (in / out) |
|---|---|---|---|---|
| 1 | miner (wallet A) | 32.8 MB | 48.6 MB | `EpochProof` 18.8 / 11.0 MB, claims in `CompactBlock` |
| 2 | miner (burn) | 54.7 MB | 28.2 MB | `EpochProof` 26.6 / 3.1 MB |
| 3 | archival, aggregator's node | 37.6 MB | 54.9 MB | `EpochProof` 0 / 31.3 MB |
| 4 | fresh (snapshot sync) | 12.8 MB | 4.7 MB | — |
| 5 | fresh, state-only | 3.3 MB | 4.7 MB | — |

Epoch proofs dominate the traffic of a devnet with 20-block epochs: each 1.56 MB proof is
relayed as a pending proof (`InvEpochProof` / `GetEpochProof` / `EpochProof`) and then again
inside the claiming block's `CompactBlock`, which carries its epoch proofs in full (06 §6.4,
the message table of 06 §6.7). On node 2 the 12 claims account for ≈ 18.7 MB of its 25.1 MB of
`CompactBlock` bytes on top of 26.6 MB of `EpochProof` messages (17 of them: the node was
restarted three times during the reorganisation step and lost its pending pool each time).
On mainnet (720-block epochs) this is ≈ 2 × 1.6 MB per epoch per peer link, ≈ 6.4 MB a day.
A reference-by-id alternative for compact blocks was considered, like transaction short ids;
the owner retained the full proof on both routes on 2026-10-22. No protocol change is pending.
*Decided 2026-10-22 (owner review): kept as is, no reference by id (`docs/state-of-project.md`, "Review of 2026-10-22").*

## 6. Findings

- **Fixed:** every daemon logged `WARN stored state mirror (0 nullifier leaves) does not match the
  rebuilt state (1); rewriting it` at its first start: a fresh store received the genesis
  block but not the state mirror of the genesis state (nullifier sentinel). `NodeCore::open`
  now writes it silently for a fresh store; regression test
  `kd-node/tests/node.rs::fresh_store_gets_the_genesis_state_mirror_without_a_warning` (fails
  before the fix).
- **RPC:** `get_epoch_info.agg` is `AGG[E]` only while `E` is unclaimed (the consensus keeps the
  unclaimed epochs' rewards) and `"0"` once it is claimed; the test reads it before the claim.
  A claimed epoch's reward is recoverable from the claiming coinbase (Σ payee outputs + `incl`).
- **Bandwidth:** epoch proofs travel twice per link (pending relay and compact block), §5
  (kept by owner decision 2026-10-22).
- No other warning or error in any node log of runs A and B apart from the expected
  reorganisation lines.

## 7. Stall, reorganisation below a snapshot base, bucket resolution, manifests (S8b)

Run F extends the test with the scenarios that the earlier runs left to the mock-proof tests
(design `state-proofs.md` §11, S8 row; aggregation, fresh-node sync and reorg coverage): phases 6 (stall) and 7 (reorg
below a base) are new, phase 8 adds the overlay manifests; phases 1–5 as before. Seven
daemons, nothing mocked; `RUSTFLAGS="-C target-cpu=native"`, `RAYON_NUM_THREADS=32`, key
generation 248 s. Every phase passed:

| phase | time | result |
|---|---|---|
| 1 payments (incl. key generation and the first 80 blocks) | 974 s | pass |
| 2 epochs 0…3 claimed | 1 s | pass |
| 3 pruning | 663 s | pass |
| 4 fresh nodes 4, 5 | 11 s | pass (base epoch 9, h 199; HISTORY replay 10.6 s) |
| 5 restore of B | 24 s | pass |
| 6 stall | 542 s | pass |
| 7 reorg (across a boundary after a claim, and below node 7's base) | 368 s | pass |
| 8 final agreement, manifests, balances | 103 s | pass |

**Stall (05 §5.10, D71).** The aggregator was stopped (`SIGSTOP`) at height 214 once nothing
was pending: epochs ≥ 10 unproven, the last claim (epoch 9) at 206. The two miners then ran
6 threads each (≈ 1 s per block) up to height 399; at the check (tip 376) `proof_lag` was 8
with `proof_lag_warning`, `epochs_proven` stayed 10 on every node; nodes 1 and 2 had pruned
epoch 9 (its claim ≥ `PRUNE_DEPTH` deep) and kept the witnesses of every block of epochs
10…18, including the funding of wallet D at height 274, 102 blocks deep. A fresh default node
(6) started at tip 384 synced from the snapshot of epoch 9 (boundary 199: 185 blocks below
the tip, outside the regular `undo_horizon + EPOCH_LEN` = 120 window, kept because it is the
highest claimed boundary) and a tail of 185 blocks with witnesses in 30 s, with the same `σ`.
Released at height 399, the aggregator claimed epochs 10…18 within 129 s at heights 419,
431, 433, 444, 458, 461, 464, 466, 469 — in epoch order, every claim's payee outputs exact
(claim checker); its per-epoch start-to-submit times were 16–82 s with up to four epochs
proven at once. Pruning resumed: once the claim of epoch 13 (at 444) was `PRUNE_DEPTH` deep,
nodes 1, 2 and 6 deleted its witnesses (D's funding block), the archival node 3 kept them.

**Short address through the registry bucket (then 06 §6.6, 07 §7.9 step 4; removed by D132).** During the stall a
payer wallet D was created (after B's registration at height 99), funded by A with 5 coins
(height 274), and resolved B's short address with three `--registry-node`s: `via: bucket`,
epoch 14, 1.2 s — the registration was 190 blocks deep, beyond the 128 blocks of registry
records a wallet keeps from its own scan, so only the bucket page with its completeness proof
against `σ_β` could resolve it. D then paid 2 coins to the short address (first contact with
a KEM ciphertext, height 289); B's and D's balances at the end were exact (B 111.99… coins,
D 3 coins − fee).

**Reorganisation below a snapshot base (05 §5.10, 06 §6.9).** Node 2 was isolated at height
547; the public branch claimed epoch 24 at 549, crossed the boundary 560 and claimed epochs
25–27 at 567 — epoch 27 ends at 559, above the fork. Node 1 then stopped mining and a fresh
node 7 synced from the snapshot of epoch 27 (base 559) in 19 s. The private branch (3
threads, tip 605) won on reconnection: the five old nodes switched within 87 s (20
public blocks disconnected); node 7 logged "the best chain forks below the snapshot base:
syncing again", ran a header sync from genesis (19 s, RandomX of every header), found the
candidates `[23, 22, 21, 20]` on the winning branch and installed the snapshot of epoch 23
(boundary 479, below the fork) 20 s after it noticed the fork, then fetched the tail with
witnesses and ended on the common tip. The disconnected claims of epochs 24–27 returned to
the pool and were claimed again on the winning branch (24–25 at 619, 26–27 at 620, 28–29 at
621). Final: height 621, 30 epochs claimed, identical tip and state on all seven nodes.

**Manifests (06 §6.10.2).** At the end `get_epoch_manifest` was read for epoch 0 and the
epochs 26–29 (those whose start boundary is kept, `undo_horizon + EPOCH_LEN` below the tip):
node 3's answers re-pack to their leaves, their ids recompute, the leaf counts (1, 13, 5, 3, 3)
equal the consensus `n(E)`; every other node that keeps the start state answered the same id
(epoch 0: all but the state-only node 5, which holds no genesis body), and each id is the one
the aggregator binary logged when it proved that epoch (for epochs 26 and 27 on the winning
branch, after its rewind).

**Finding (fixed).** While node 7 was syncing again, blocks of the winning branch kept
arriving and each failed with "the best chain forks below the snapshot base" (≈ 50 `WARN`
lines in 5 s). The warning is now logged only before the snapshot sync restarts (debug
afterwards; `kd-node` `net/manager.rs`). Nothing else: no other warning or error apart from
the expected reorganisation lines.
