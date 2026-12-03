# Real V1 process validation — historical-commit-009, standard scenario

Date: 2026-11-24 UTC. Source commit: `historical-commit-009`,
tree `historical-tree-070`. This is the standard
`v1_end_to_end_with_real_proofs` process test, using the actual aggregator binary,
production V1 proofs and RandomX on a private loopback devnet. The separate
lagged-reorg scenario is not part of these results.

## Result and evidence

The test command, post-test committed-source guard and combined stage all exited 0.
Total scenario time was **5,206.921 seconds**. All 20 copied raw files were independently
SHA256-matched against the completed server stage. The manifest
records their hashes; fixture data directories and wallet/key files were not copied.
The raw report is out/report.json, and
an independent read-only analysis is independent-review.md.

| Phase | Seconds |
|---|---:|
| Payments | 804.819 |
| Claims | 1.251 |
| Pruning | 822.476 |
| Fresh HISTORY/state-only nodes | 14.123 |
| Seed restoration | 25.812 |
| Aggregator stall and recovery | 2,833.145 |
| Reorg | 355.933 |
| Final convergence and balances | 349.348 |

Payments cover first contact, the contact channel, a second subaddress, a deposit,
2→2 and 8→2 shapes, change and a later cross-wallet payment. The test asserts mined
transactions, wallet balances, claim accounting and positional payouts; it checks
pruning on ordinary nodes while the archive retains witnesses. Fresh HISTORY and
state-only consumers synchronize, and the restored wallet recovers its funds.

The controlled aggregator stall retained unproven witnesses. After resuming, proofs
were included and pruning resumed; the subsequent catch-up wait took 2,205 seconds.
The report contains 50 binary-service epoch records: 49 `Accepted` responses and one
epoch 44 duplicate rejected as already claimed. These are service records, not a
claim that 50 distinct proofs were accepted or permanently included.

## Binary timeline reporting correction

The original test helper reads only the time of day when computing the binary service's
`start_to_submit_ms`. The run crossed UTC midnight: raw report records for epochs 19–22
therefore incorrectly contain 0 ms. The offline analyzer
first reconstructs all 50 original records exactly, then subtracts full UTC timestamps with
integer arithmetic. Its derived JSON
preserves the raw report and provides the corrected first-work-to-submission values:

| Epoch | Original ms | Full-UTC ms |
|---|---:|---:|
| 19 | 0 | 142260 |
| 20 | 0 | 141238 |
| 21 | 0 | 137680 |
| 22 | 0 | 160927 |

These are wall times from the first work announcement of an epoch, including waits,
resubmissions and reorgs. Node counts and leaf/inner/chain sums accumulate across work
attempts and manifests; epoch 46 even retains the first `n=5` description after later `n=3`
work. They must not be grouped by that first leaf count as isolated per-attempt costs.
The phase/total timings above use monotonic `Instant` measurements and are unaffected.
The Rust reporting helper repair is being prepared separately; no source or raw log was
changed to derive these corrections. A9 desktop/hardware aggregation evidence remains open.

## Reorg and isolation

Node 2 was isolated at fork height 918 with exclusive peers and a held dummy listener;
the report asserts zero ready peers while isolated. This closes the old harness
failure where a persisted peer book reconnected a supposedly private branch.
The public tip was 942, the private tip 972, and adoption took 30.144 seconds. The public
claim at 930 was lost and re-claimed at 975. The accepted fork disconnected 24 blocks.
Fresh node 7, whose snapshot base was on the losing branch, re-synchronized.

This standard scenario has no explicit fork transaction-mempool case. Its final
cross-node comparison covers height, tip, generated supply, note count, target and
proven-epoch count; earlier synchronization phases explicitly compare sigma/state
fields. An empty in-process `aggregator_rewinds` report array is not evidence that
the binary service did not rewind: its actual rewind is present in the service log.

## Scope and remaining checks

The 24-block rollback is below the devnet's inherited coinbase maturity 60 and anchor
window 100. The separate normal wallet test
`reorg_deeper_than_coinbase_maturity_and_anchor_window` covers 71 blocks with test-local
anchor window 20 and horizon 80; it checks state, transaction-mempool restoration,
wallet rollback/balances and subsequent spending, using mock proofs and PoW with real
Poseidon/state/wallet logic. It is included in the normal full gate. These are distinct
forms of coverage; this standard process run alone does not demonstrate an all-real
rollback deeper than both thresholds.

This standard scenario does not demonstrate D200 recovery after an expired snapshot
boundary; the separate lagged scenario targets that path. The future streaming-prefix
N12 refactor is not in this source commit. Main historical-commit-017 has identical Rust inputs, but
no final release-candidate or N12 validation is inferred from this run.

The report captures framed P2P traffic for nodes 1–5 at height 228, through seed restoration.
It excludes later stall/reorg recovery and nodes 6–7, and does not include TLS/TCP overhead.
These counters are not a transaction-throughput or per-transaction duplicate-download
measurement. The separate three-run bandwidth report keeps its own accounting qualifications.
The cache-bearing native build has a documented cache-only dirty metadata qualification;
this is not a hermetic release or independent rebuild. Phone hardware, physical builders,
real release authority and external cryptographic audits remain separate evidence.

Raw run logs and local evidence files referenced in the original measurement notes are not distributed with this public source summary.
