# Node bandwidth on the devnet (real-process network measurement)

Measured with the heavy test `crates/kd-node/tests/devnet_processes.rs` (`docs/testing.md`):
three `kradod` processes on 127.0.0.1 of the build server (Xeon E5-2695 v4, release
build, `-C target-cpu=native`), devnet parameters, real `StarkVerifier`, real RandomX
(light-mode mining and verification), PQ TLS 1.3 (`X25519MLKEM768`) between the nodes.
Topology: node 2 → node 1, node 3 → nodes 1 and 2 (every node has two peers). Nodes 1 and 2
mine with the built-in miner; in the sets up to v1 with `--mining-delay-ms 1000` (a random
pause of 0–2 s after each own block, because the devnet target was trivial), in the current
set without a pause (the devnet minimum difficulty of D118 paces the miners). Four
transactions with real proofs: 3×2→2 (first contact, contact channel, and the wallet-rpc
payment back, itself a first contact) and 1×8→2. The wallet CLI uses node 3 (three
transactions originate there), `kd-wallet-rpc` node 2 (one).

## Latest rerun (2026-11-23 UTC, frozen `historical-commit-009`)

Three new `devnet_processes` runs passed with real transaction proofs, RandomX light mode
and hybrid PQ TLS on localhost. Rust/consensus inputs match the subsequently integrated
`historical-commit-017`; the exact measured source commit remains `historical-commit-009`. Each run offered four
transactions (three 2→2, one 8→2). Reports and independent accounting review
retain exact source/data semantics; this does not cover real Tor transport.

| Run | Blocks at statistics | Mining s | Framed in+out B, nodes 1 / 2 / 3 | Received carrier messages, nodes 1 / 2 / 3 | TCP sent overhead over framed out |
|---|---:|---:|---|---|---:|
| 1 | 119 | 831 | 2,332,547 / 2,057,361 / 2,074,252 | 4 / 3 / 4 | 0.893511% |
| 2 | 125 | 763 | 2,375,006 / 2,085,425 / 2,102,977 | 4 / 3 / 4 | 0.912148% |
| 3 | 127 | 730 | 2,358,175 / 2,076,973 / 2,093,438 | 4 / 3 / 4 | 0.897775% |

Node 1's four incoming individual StemTx messages normalize to **281.096 / 284.240 /
283.292 decimal kB per offered fixture transaction** in runs 1/2/3. This is one incoming
direction and the specified 3:1 shape mix, not in+out, pure proof size or a capacity claim.
Framed totals exclude TLS/TCP overhead; the kernel TCP payload excess is approximately
0.891–0.912% across directions, excluding IP/link headers.

The carrier vector is consistent with the documented originator behavior. Run 1 includes
a 275,205-B BlockTxs delivery to node 3; run 2 a 278,851-B Witness delivery; these are not
automatically redundant. **The process test does not assert a redundancy budget and the
aggregate report has no per-message txid ledger. These data do not certify zero redundant
bytes per transaction.** The correct observation is that no node exceeds four incoming
carrier messages; payments, shapes, balances and final consensus passed.

T3 remains open for full E2E and final release-candidate validation. The older tables below
retain their historical “current” label for the 2026-11-20 measurement set.

## Historical measurement sets

Four historical measurements:

| set | commit | what changed before it | raw data (`docs/benchmarks/raw/`) |
|---|---|---|---|
| **before** | `historical-commit-055` | — | `bandwidth/` |
| **after** | `historical-commit-065` | redundant-download fixes D55/D56 | `bandwidth-after/` |
| **v1** | `historical-commit-014` (`main`, 2026-10-22) | single quotient/randomizer commitment (D44: proofs −13 %), D65 headers and snapshot sync (S6; the witnessless sync of D61/D62/D66 removed), positional payees, native registry (σ 216 B, `REGISTRY_MULT`, address checksum, registry P2P messages) | `bandwidth-v1/` |
| **2026-11-20 reference** | `historical-commit-019` (`main`, 2026-11-20) | registry removed (D132; σ 160 B, no registry messages), devnet minimum difficulty (D118), the signature slot (D153) and Poseidon1 (D191–D193: proofs +23 % / +12 % for 2→2 / 8→2), the node and P2P changes of D174–D186, RPC TLS, P2Pool | `bandwidth-v2/` |

**Current set (2026-11-20).** Built and run on the build server as it is now: a 36-vCPU VM
(Xeon E5-2695 v4), 23 GB RAM, shared with other jobs; the earlier sets ran on a 54-core,
189 GB host. The byte counts do not depend on the machine; the block rate and the times do.
The test needed no change: it passes on all three runs (≈ 950–970 s each, of which 480–650 s
mining the first 80 blocks at the D118 devnet difficulty).

Each set has three runs: `devnet-N.log` (test output) and `report-N.json` (`get_net_stats` of
every node with per-message-type counters, `ss` TCP counters, chain span). The v1 set has three
more runs (4–6) with `RUST_LOG=info,kd_node::net=debug` and `KD_DEVNET_KEEP=1`, made to catch
the residual redundant download described below; their numbers agree with runs 1–3 and are
included in the ranges; the v1 test passed on all six runs. Reproduce on the server:

```sh
cargo build --release -p kd-node -p kd-wallet-cli -p kd-wallet-rpc -p kd-pow --bins
KD_DEVNET_REPORT=report.json cargo test --release -p kd-node --test devnet_processes -- --ignored --nocapture
```

## What is counted

`get_net_stats` counts bytes at the framing/TLS boundary: every frame (4-byte length prefix +
payload), including the `Hello` handshake, per peer and in total; and per message type
(count and bytes, frame header included). TLS record overhead, the TLS handshake and TCP/IP
headers are not in these counters. To bound them the test also reads the kernel's TCP
counters (`ss -ti`, `bytes_sent`) of the same connections: TCP payload = counted frames
**+0.87 / +0.90 / +0.85 %** in the current runs 1–3 (≈ 29–31 KB for 3 connections); +0.93 / +1.05 / +0.97 % in v1 runs 1–3 (+1.02 / +1.06 / +1.04 % in runs 4–6; after:
+0.89 / +0.96 / +0.92 %; before: +0.73 / +0.81 / +0.82 %) — the same absolute overhead of
≈ 30–34 KB for 3 connections (≈ 11 KB per connection over ≈ 100 s: the TLS handshake with the
hybrid PQ key shares and certificates, and 22 bytes per TLS record) over fewer counted bytes.
TCP/IP headers (not measured) add roughly 52 bytes per segment on top.

## Results

### Totals per run

| | before (historical-commit-055), runs 1 / 2 / 3 | after (historical-commit-065), runs 1 / 2 / 3 | v1 (historical-commit-014), runs 1 / 2 / 3 | **current (historical-commit-019), runs 1 / 2 / 3** |
|---|---|---|---|---|
| blocks, mining time | 146, 100 s / 143, 95 s / 149, 94 s | 140, 92 s / 148, 104 s / 159, 105 s | 143, 95 s / 153, 102 s / 143, 97 s | 130, 939 s / 120, 925 s / 129, 924 s |
| bytes in+out, node 1 | 3.41 / 2.91 / 2.83 MB | 2.31 / 2.33 / 2.33 MB | 2.27 / 2.04 / 2.25 MB | 2.36 / 2.35 / 2.37 MB |
| bytes in+out, node 2 | 3.15 / 2.90 / 2.56 MB | 2.32 / 2.33 / 2.32 MB | 2.26 / 2.04 / 2.25 MB | 2.36 / 2.07 / 2.37 MB |
| bytes in+out, node 3 | 2.57 / 2.32 / 2.57 MB | 2.31 / 2.32 / 2.32 MB | 2.03 / 2.04 / 2.03 MB | 2.37 / 2.08 / 2.38 MB |
| witness-carrying messages received per node (`StemTx`+`Tx`+`BlockTxs`+`Witness`; 4 transactions) | 4, 7, 5 / 4, 6, 4 / 4, 5, 5 | 4, 4, 4 / 4, 4, 4 / 4, 4, 4 | 5, 4, 4 / 4, 4, 4 / 4, 5, 4 | 4, 4, 4 / 4, 3, 4 / 4, 4, 4 |
| redundant `Witness` + `BlockTxs` bytes received, all nodes | 1.09 / 0.57 / 0.51 MB | 0 / 0 / 0 | 0.227 / 0 / 0.225 MB | 0 / 0 / 0 |

Current run 2: node 3 received two of its own transactions back as `BlockTxs` (2 messages,
549 002 B) instead of `Tx` — a block containing them reached it from node 2, which did not know
that node 3 held them in its stem pool — and node 2 did not receive its own wallet-rpc payment
back; both are the originator's by-design download (below), not a redundant one: every node
received each witness it did not originate exactly once and its own at most once.

v1 runs 4 / 5 / 6: 144, 100 s / 151, 111 s / 149, 101 s; every node 2.03–2.06 MB in+out; four
witness-carrying messages per node and no redundant bytes in all three.

Sum over the nine node-runs: **current 20.7 MB**; before 25.2 MB, after 20.9 MB, v1 19.2 MB (−8 % against after;
without the two redundant downloads 18.7 MB, −11 %); runs 4–6 sum to 18.4 MB. A node that
received no redundant witness moved 2.03–2.06 MB in v1 against 2.31–2.33 MB after the fixes
(−12 %): the transactions shrank by 13.6 %, the block relay grew slightly (below). A node of
the current set that received each witness once moved 2.36–2.38 MB: +16 % against v1, because
the transactions grew by ≈ 20 % (signature slot and Poseidon1) while the block relay per block
fell (fewer competing branches at the lower devnet block rate).

### Current against v1 and after: per message group, per node

| group (message types) | after (historical-commit-065) | v1 (historical-commit-014) | **current (historical-commit-019)** |
|---|---|---|---|
| **transaction relay** (`InvTx`, `GetTx`, `Tx`, `StemTx`) | 1.089 – 1.095 MB in and the same out; **≈ 272–274 KB in + 272–274 KB out per transaction** | 0.942 – 0.947 MB in and the same out; **≈ 235.6–236.8 KB in + the same out per transaction** (−13.6 %) | 1.132 – 1.139 MB in and the same out (every node of runs 1, 3, node 1 of run 2); **≈ 283.0–284.7 KB in + the same out per transaction** (+20 % against v1) |
| **block relay** (`CompactBlock`, `Headers`, `GetHeaders`, `BlockData`, `GetBlockData`) | 123 k – 156 k per node per run, **≈ 810 – 1 055 B per block per node** (in+out, 2 peers) | 128 k – 161 k per node per run, **≈ 930 – 1 066 B per block per node** | 82 k – 108 k per node per run, **≈ 677 – 827 B per block per node** (0–2 `BlockData` per node per run: fewer competing branches at ≈ 500 blocks/h) |
| compact block of an empty or one-transaction block | 249 B | 270–271 B (D65/D67 header: 48-byte `state_root` instead of the 40-byte `note_root`, plus `weight`, `fees`, `generated`, `epochs_proven`) | **≈ 270 B** (unchanged) |
| witnesses of blocks fetched in full (`Witness`, `GetWitness`) | 0 | 0 | 0 |
| missing compact-block transactions (`GetBlockTxs`, `BlockTxs`) | 0 | one 2→2 transaction (≈ 225 KB) in runs 1 and 3 of six, 0 otherwise | two of node 3's own transactions (549 002 B) in run 2, in place of their `Tx` download (above); 0 otherwise |
| control (`Ping`, `Pong`, `GetPeers`, `Peers`, `PublicNodes`) | ≈ 60 B per node per direction | the same | ≈ 690–730 B per node per direction in ≈ 930 s (≈ 2.7 KB/h) |
| snapshot and registry messages (`0x40`/`0x41`, `0x50`–`0x5B`) | — | none sent (nodes in sync, no claimed epochs) | none sent (no registry messages exist since D132; no claimed epochs) |

Per transaction type on the wire (`Tx`/`StemTx` messages), current set: **2→2 ≈ 274–281 KB**
(single messages of the wallet-rpc's first-contact payment: 276 996, 281 124, 278 532 B in
runs 1–3), **8→2 302 532 B** (run 2, the one `Tx` that carried the 8→2 back to its
originator); the three wallet-CLI transactions 851 468 – 859 772 B together, so the two CLI 2→2
≈ 274–279 KB each. The proof is ≥ 99 % of it (`circuit-params.md` §4: 275 437 / 304 513 B mean
proofs, ±2 % per proof). v1 (`historical-commit-014`): 2→2 ≈ 225–227 KB, 8→2 ≈ 265–270 KB; before the single
commitment: 2→2 ≈ 258–260 KB, 8→2 ≈ 316–318 KB.

**The residual redundant download (v1 runs 1 and 3; diagnosed and fixed 2026-10-22, D56
amended).** In both, the wallet-rpc's payment was fetched a second time with
`GetBlockTxs`/`BlockTxs` between nodes 1 and 2 after a compact block announced it, although the
receiving node already held it. Cause: at the devnet's branch rate the receiving node had mined
(or connected) its own block containing the transaction, so the transaction had left its
mempool; the compact block of the competing branch (on a stored side-branch parent) repeated
it, and compact blocks were matched against the pools only, so the transaction was requested
again (full downloads already reused main-chain blocks above the fork point, D56). Fix: compact
blocks are also completed from the transactions of the node's last 16 connected blocks
(≤ 64 MiB of witnesses, in memory; 06 §6.7). Deterministic reproducer:
`crates/kd-node/tests/net.rs` `compact_block_of_a_competing_branch_reuses_own_block_transactions`
(it fails without the fix). Six `devnet_processes` runs with the fix (`historical-commit-030`, before the
devnet `POW_LIMIT` of D118; `raw/bandwidth-v1-fix/`): 141–163 blocks, every node 2.01–2.05 MB
in+out, four witness-carrying messages per node and **0 redundant bytes in all six**.

Residual, by design (unchanged): the originator of a transaction downloads it once from the
network as well (node 3 receives its own three transactions back as `Tx`): when a peer that did
not get the transaction from us announces it after the fluff, the node must request it as if
unknown, or that peer — typically the one that just fluffed it — learns that we held it in the
stem phase (06 §6.3). This is one extra download per transaction network-wide, at the originator.

Per hour **at the observed devnet rate** (current set: ≈ 470–500 blocks/h, 4 transactions in
≈ 930 s): ≈ 0.32 – 0.42 MB/h of block relay per node and ≈ 7.9 – 9.1 MB/h in total per node,
almost all of it the four transactions (v1, at ≈ 5 300 blocks/h and 4 transactions in ≈ 100 s:
4.2 – 5.8 MB/h of block relay and 66 – 86 MB/h in total; after: 80 – 91 MB/h; before:
85 – 125 MB/h). Neither rate is realistic; the per-block and per-transaction figures above are
the measurement.

Per hour **at the target block time** (120 s, 30 blocks/h) with **no transactions**: ≈ 26–30 KB/h
per node (block relay ≈ 20–25 KB, `Ping`/`Pong` ≈ 5.4 KB with two peers), plus ≈ 10 KB per new
connection (v1: ≈ 30–35 KB/h, block relay ≈ 28–32 KB at its higher branch rate).

### Before and after the redundant-download fixes (D55, D56; `historical-commit-055` → `historical-commit-065`)

After the fixes every node received every transaction's witness exactly once (36 of 36
node-transaction pairs; before: 44 downloads for 36); the sum over nine node-runs fell from
25.2 MB to 20.9 MB (−17 %), the busiest node from 3.41 MB to 2.33 MB (−32 %). The removed traffic
was:

- (a) compact blocks arriving while the transaction was still in the node's Dandelion++ stem
  pool (`GetBlockTxs`/`BlockTxs`). Now completed from the stem pool when the announcing peer
  already knows the node holds the transaction (it sent it to us on the stem, or we sent it to
  it) — D55; towards other peers a stem transaction still looks unknown (a miner that is a stem
  relay could otherwise find the upstream stem path by watching who does not request an
  unfluffed transaction).
- (b) blocks of competing branches fetched in full by header-first sync (`GetWitness`/`Witness`,
  1–3 witnesses per run before): their witnesses are now taken from the mempool, from the stem
  pool (as in (a)) and from the node's own main-chain blocks — the losing branch usually holds
  the same transactions — and only the missing ones are requested (`GetWitness` for a suffix,
  `GetBlockTxs` by index for gaps), checked against `witness_root` — D56.

### Notes

- The devnet's branch rate up to the v1 set (both miners at ~1.5 blocks/s, 11–38 `BlockData`
  per node per run) was an artefact of the trivial devnet target; with the D118 minimum
  difficulty (current set, ≈ 0.14 blocks/s) it fell to 0–2 `BlockData` per node per run, and at
  120 s blocks competing branches are rare.
  (a) happens whenever a block is found while a transaction is in the stem phase (30–60 s
  embargo), which is not rare at any block rate.
- Other redundant transfers checked: announcements are not sent to the peer a transaction
  or block came from (`known_txs`/`known_blocks`), nothing is re-announced on reconnect, and
  a reorganisation back to a stored branch downloads nothing. An `InvTx` for a transaction that
  is already mined, or that the node is still verifying (fluff phase), is not answered with
  `GetTx`.
- The test does not exercise snapshot sync or epoch proofs: it runs no aggregator, so no epoch
  is claimed and every node syncs with witnesses (in the v1 set no epoch proof could be accepted
  yet). Snapshot traffic is bounded in 06 §6.8 and sized in `docs/benchmarks.md` §4; the
  epoch-proof and snapshot traffic of a devnet with an aggregator is in `v1-e2e.md` §5.

## Extrapolation to a Monero-like load (EXTRAPOLATION, not measured)

*Redone 2026-11-20 with the transaction sizes measured on the wire in the current set (above);
the v1 extrapolation (≈ 225 KB 2→2, `historical-commit-014`) is kept in the last column.*

Assumptions: 25 000 transactions per day (≈ 1 040 per hour, ≈ 35 per 120-s block; the order of
Monero's recent daily volume), the mix of `docs/benchmarks.md` §4 (85 % 2→2 at ≈ 277.5 KB,
15 % 8→2 at ≈ 302.5 KB: **≈ 281 KB per transaction**), each node downloading every transaction
once and uploading it once on average (as measured), 8 peers.

| | per hour | per day | all 2→2 (per day) | v1, all 2→2 at ≈ 225 KB (per day) |
|---|---|---|---|---|
| transactions, download | ≈ 293 MB | ≈ 7.0 GB | 6.9 GB | 5.6 GB |
| transactions, upload (average node) | ≈ 293 MB | ≈ 7.0 GB | 6.9 GB | 5.6 GB |
| announcements (`InvTx` 70 B × 8 peers × 1 040) | ≈ 0.6 MB | ≈ 14 MB | 14 MB | 14 MB |
| blocks (compact blocks with ≈ 35 short ids, 8 peers) | ≈ 0.1 MB | ≈ 3 MB | 3 MB | 3 MB |
| **total, average node** | **≈ 586 MB (≈ 1.3 Mbit/s)** | **≈ 14.1 GB** | 13.9 GB | 11.3 GB (11.6 GB with the mix) |

That is roughly 100× Monero's per-transaction relay cost (Monero transactions are ≈ 1.5–3 KB): the
STARK proof dominates everything. A node that only downloads (no upload, e.g. behind a slow
link with few inbound peers) needs ≈ 0.65 Mbit/s. Witnesses are pruned after their epoch is
aggregated, so this is relay bandwidth, not long-term storage (an archival node keeps them:
≈ 7.0 GB/day at this load, `docs/benchmarks.md` §4); a node that syncs from a snapshot
downloads witnesses only of the blocks after the last claimed boundary (≈ one epoch, ≈ 7 GB at
this load).

Raw run logs and local evidence files referenced in the original measurement notes are not distributed with this public source summary.
