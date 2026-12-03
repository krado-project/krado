# N15: reconstruction of a missing claimed snapshot

Internal technical review, not an external audit. Cited external sources retain their own attribution.

Owner decision: HISTORY nodes reconstruct missing claimed boundary snapshots after a deep rollback of catch-up claims (2026-11-20). Specification: D200, 05 §5.10, 06 §6.9. No consensus rule, encoding, key or consensus parameter changes.

## Review scope and results

Two independent read-only reviews examined specification conformance and adversarial behavior. The implementation replays the permanent bodies with `Validation::History`, including each body commitment, non-witness rule and state root. Snapshot parts and chunks come from the immutable reconstructed state, including historical nullifier `next` fields. The live state and regular retention records are unchanged.

The single target is the newest locally claimed boundary whose regular snapshot is missing. Only nodes with completed HISTORY replay can reconstruct. Peer requests never initiate replay. Background work has a local limit of 64 blocks and 25 ms checked between blocks; a block is indivisible. Target and replay-tip block identifiers bind partial and completed work to the main chain, and serving rechecks eligibility before the next background tick.

One verified resource issue was fixed: enabling state-only mode now drops partial or completed reconstruction immediately. Successful snapshot installation also drops it. The pruning-enabled regression then exposed a related availability gap: after rollback, a previously pruned proof can become the latest claimed proof again, but the D115 index did not request common-prefix claims on nodes without a snapshot base. A bounded lookup now queues that newest claim after rollback and on startup, using the existing verification and fetch path. Storing recovered proofs atomically invalidates the old pruning prefix optimization and removes the restored height from its in-memory set, permitting normal later pruning. Startup safely skips a claim body that HISTORY has not downloaded yet; stale same-height branch identifiers are replaced. Recovery is limited to claims above the own snapshot base (or nodes without a base): routing pre-base claims into D115 could mark an old block invalid and then fail to roll back below the base. The restart regression supplies a pruned pre-base claim body and verifies that no such D115 request is queued. No remaining correctness or security finding was identified.

## Regression coverage

`crates/kd-node/tests/snapshot_sync.rs` adds:

- `history_reconstructs_a_snapshot_after_deep_claim_rollback`: a losing branch claims through epoch 12 after a stall, ages out the former snapshot, then loses to a branch still claiming only through epoch 2. Reconstruction matches the winning node's manifest and chunk exactly. A fresh node and a node whose snapshot base was disconnected install it and catch up to the winning state. The source enables pruning and must reacquire its old latest proof through D115 before it alone serves proof, snapshot and tail to both clients. A bad proof-root reply leaves the pruning mark unchanged; advancing the latest claim prunes the recovered proof again. Requests cannot initiate reconstruction; a newer claim invalidates the cache.
- `snapshot_reconstruction_restarts_and_state_only_nodes_do_not_rebuild`: explicit block bounds, restart from genesis, state-only cancellation/refusal, proof reacquisition after restart, and correct later pruning after another restart.
- `snapshot_reconstruction_rejects_corrupt_local_history_without_repeated_work`: a modified stored body fails reconstruction, no partial snapshot is served, and the failed target is not repeatedly replayed.

The existing fresh-sync regression also restarts immediately after installing a snapshot, before downloading any tail or HISTORY bodies; missing pre-base bodies must not prevent reopening and incomplete HISTORY cannot start reconstruction.

## Limits

Reconstruction starts from genesis, uses memory for one additional state, and restarts after process restart. Only the newest claimed missing boundary is reconstructed; a newer claim can force a downloader to retry. Corrupt local history disables that target until restart or a target change. Normal chain-proof retention and all receiver verification rules remain unchanged.

## Verification

The server gate covers `scripts/check-fast.sh`, the full `scripts/check.sh`, separate `scripts/check-gui.sh`, locked metadata for all three Cargo workspaces and `vendor/verify.sh`. The focused `kd-node --test snapshot_sync` suite exercises recovery. Raw results are kept under `private benchmark working directory (path omitted)`; full gates must pass before advancing main.
