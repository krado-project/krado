# Expired-boundary process case — historical-commit-009, assisted failure

Source: historical-commit-009, tree
historical-tree-070. Date: 2026-11-24 UTC.
This is a diagnostic result, **ASSISTED FAIL 101**, not a passing complete LAGGED run.

## Completed evidence before assistance

The real binary-aggregator/RandomX/V1-STARK test completed phases 1–7. The critical
phase 7 log at 5,822.6s states that HISTORY node 1 reconstructed old boundary 939; node 7
was restricted to node 1, recovered before mining in 64s, and returned proof 47 was
re-claimed at 1217. The common claim was 976 and the fork 1079, with public base target
epoch 54 (boundary 1099). The source asserts old-boundary expiry, verified manifest/
sigma/nullifier/chunk data, frozen mining until recovery, pending real proof before
mining and the first winner connection. Those checks completed before any operator
action. The private winner retained its old snapshot; sole-source routing excluded it
as node 7's snapshot source. This case does not independently force loss of the latest
common proof and therefore adds no separate D115-proof-absence claim.

See the exact raw-stage manifest,
the test log and
node 7 history.
Twenty copied stage/log files were independently SHA256-matched against the completed
server stage. No fixture wallet/key/data directories were copied.

## Late topology starvation and recorded assistance

After the critical checks, the old fixture left node 7 exclusive to node 1. Parent
phase 8 restarts disconnected it. Actual RPC showed node 1 with exactly four inbound
127.0.0.1 peers, the unchanged per-IP limit; node 7 had 130 transport connections
counted and no ready peer. Nodes 1–6 were at 1224 while node 7 remained at 1218.
This was fixture competition for loopback slots.

The coordinator recorded ASSISTED-RUN.json before signals and used a separately
reviewed bounded diagnostic: exact owned nodes 3/4 were verified by PID/start/UID,
runtime ancestry, executable hash and pidfd; both were paused to release slots and
then resumed through the same held handles. Node7 reconnected and reached 1224;
all seven nodes subsequently agreed. The controller interval from validated targets
to completion was 105.091s. Its progress events were buffered during the pause and
timestamped on flush, so those per-event timestamps are not exact pause timings.

The qualification
and exact controller/events preserve this intervention. Production peer limits,
source files, verification, retention and host services were unchanged. This
assistance cannot count as an unassisted complete-test PASS.

## Actual final failure

After final agreement, both miners were stopped at height 1224 with epochs_proven 53.
Read-only RPC showed pending proofs 53–56, while 57–60 were not pending. The unchanged
aggregator window 4 retained those active pending proofs until inclusion; the final
manifest oracle nevertheless required epochs [0,56,57,58,59,60]. It waited for 57 although
no new block could retire the pending window.

The test naturally failed at the manifest 57 assertion after 9,041.72s. Command and
stage exited 101, the post-test source guard exited 0, and the overall runtime batch
exited 1 (standard scenario and all three bandwidth runs had exited 0).
No final report JSON was produced on panic. Raw bytes remain unchanged.

The reviewed test-only follow-up restores node 7's normal six-peer topology after all
critical sole-source assertions, saves an explicitly incomplete checkpoint after
phase 7, and drains actual pending claims with bounded ordinary mining before freezing
the final tip. It keeps one warm miner until the claim is observed on both source and
observer, preserving production window 4 and all manifest/proof assertions.
Its full Rust gates and a fresh, entirely unassisted real LAGGED rerun remain required.

Raw run logs and local evidence files referenced in the original measurement notes are not distributed with this public source summary.
