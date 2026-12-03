# Complete real-proof unassisted LAGGED E2E on tree 631

On 2026-11-24 the complete real-proof LAGGED E2E scenario passed on logical tree
`historical-tree-073`: all 18 job stages exited zero, and the exact real
test reported **1 passed, 0 failed, 0 ignored** (5 filtered out). All eight scenario phases
and the bounded post-recovery drain completed, ending at height 1143 with 56 proven epochs.
Root and coordinator attest that no external fixture assistance occurred; that is supplied
operator testimony, not an independent whole-lifetime proof from the logs.

The old `historical-commit-009` standard pass and separate assisted LAGGED failure remain distinct evidence.
This result does not close the release-candidate T3 requirement or attest any later code tree.

## Exact source, runner and evidence

The physical QA2 checkout retained HEAD `historical-commit-021` with the
unchanged three-file final E2E patch. Its staged tree 631 is the code content committed as
`historical-commit-035`; the remote checkout did not need HEAD94e.
Parameters bind runner SHA256
`76789461c292516faf346e7650da706a31906a27008d6064ffa8d56344a7dd8e`, successful QA2
prerequisites, the same physical source/target and private offline Cargo home, Rust/Cargo
1.96.1, native CPU release flags, the real binary aggregator, one aggregator job and 32 Rayon
threads. Twelve raw source checks retained the expected tree with the established generated
refimpl-cache path exception. This is not a pristine post-test or reproducible release input.

The compiled-test receipt identifies
`v1_e2e-0f067f49b4207dbe`, SHA256
`71efc414d0712ea92fb6b86d01af70da09cff501cb825c991b4112b179affe6e`.
Binary receipts and successful
before/after checks retain the four release executable identities. These are authenticated
recorded inputs, not independent downloaded-binary verification or a new release build.
The earlier normal QA2 gates passed focused 4, fast 545/11 ignored and full 1,208/38 ignored
(root 1,151/38; wallet 57/0). Their counts overlap; the normal gates did not execute this real
ignored scenario. Separate QA2 source/gate provenance is retained in the capsule.

The final report is 128,515 bytes, SHA256
`c1a009f8ff20237c77069ede51c002d567e62938066d47df6d481344c6cb6c40`.
Validated result binds it and the
post-drain partial. Report elapsed is 6,323.663115607 s; test-harness elapsed is 6,325.61 s.
Those boundaries differ and include scenario/proving/control work, not an isolated benchmark.

## Assertions that passed

The scenario exercises payment shapes 2→2 and 8→2, contact channels and subaddresses, real
claims and payout splits, pruning, fresh/history-off synchronization, seed restoration and
stall catch-up, then the expired-boundary reorganization, drain and final checks. The exact
fixture is [v1_e2e.rs](../../crates/kd-node/tests/v1_e2e.rs) with
[lagged_reorg.rs](../../crates/kd-node/tests/e2e/lagged_reorg.rs); source hashes and receipts
are bound in CAPSULE.json.

Phase 8 waits for all seven nodes to agree on **height, tip, generated, note_count, target and
epochs_proven**. The recorded final height/P is 1143/56, tip
`503c07ec31288f7b2de52f7c2d047ad22cb80c3a94eae66389f9d483d766477a`.
This is the six-field oracle, not a separate final σ comparison or an assertion that all
mempool/history/synchronized fields match; the representative `synchronized` flag is false.

Node3 reconstructs each selected canonical manifest and checks its leaf count; peer replies
must match its manifest ID. Node1/Node4 availability is mandatory. The real aggregator log
must contain the matching 16-hex manifest-ID prefix. Actual available-node sets are:

| Epoch | Leaves | Matching nodes besides reference Node3 |
|---|---:|---|
| 0 | 1 | Node1, Node2, Node4, Node6, Node7 |
| 52 | 1 | Node1, Node2, Node4, Node5, Node6, Node7 |
| 53 | 1 | Node1, Node2, Node4, Node5, Node6, Node7 |
| 54 | 1 | Node1, Node2, Node4, Node5, Node6, Node7 |
| 55 | 3 | Node1, Node2, Node4, Node5, Node6, Node7 |

Thus recent epochs match all seven; epoch 0 does not claim Node5 availability. These are five
selected manifest comparisons, not every epoch on every node or full-hash log evidence.

All 56 canonical final-chain claims (epochs 0–55) reached the claim checker without failures.
Source assertions check positional payees/splits, AGG minus inclusion, fresh payout subaddress
per epoch, aggregate coinbase outputs, every scenario payment's winning-chain membership and
wallet totals. These claim records are not a count of unique generation jobs or proof retries.

| Wallet | Atomic-unit total |
|---|---:|
| A | 19937412792868206 |
| B | 112000000000000 |
| D | 2991240055664 |
| G | 381397530046804 |

A is checked against final-chain coinbase less payments/fees; its total includes immature
coinbase. B equals 112 COIN, D equals 3 COIN minus its fee, and restored B2 matches B. The
56 reported payout amounts sum exactly to G, 381397530046804. The reviewers checked retained
receipts/arithmetic and source assertions, not a separate full raw-block forensic audit.

## N15 recovery and bounded drain

The old common boundary was 839 (epoch 41), claimed at 873; fork 975 separated public tip 998
from frozen private winner 1117. Node1's current snapshot was available while the old boundary
was explicitly unavailable before rollback. Its production log then records HISTORY
reconstruction at 839. The winner retained the old snapshot as a positive control, but Node7
could recover only through Node1. Node7's public base 979/epoch 48 changed to 839/epoch 41.
The fixture checks recovered manifest σ/header ID/nullifier roots/first chunk and Node1/Node7
σ values at 1117. These are separate from the phase 8 six-field oracle.

Both miners and the aggregator were frozen through the critical recovery/proof-return checks.
The saved winner epoch 42 record was pending and its commitment complete; `complete=true`
means commitment present, not another proof-verification event. The actual returned epoch 42
was re-claimed at 1119. Recovery elapsed 124.860594776 s covers winner-chain adoption, Node7
recovery and additional manifest/state/pending/topology checks, not isolated network latency.

Node7 had one CURRENT outbound peer to 127.0.0.1:38889, id 2, with cumulative connections_total=2.
The separate winner first-ready snapshot had connections_total=1 / peer id1 and one new Ready event.
Neither means Node7 had one lifetime connection. Normal six-peer, nonexclusive Node7 topology
was restored only after critical saved assertions and reclaim.

The stale-boundary gap 159 exceeds snapshot 120/undo 100. Public rollback 998−975 is 23, below
maturity 60/anchor 100: this is not real deep-DoD7 coverage. No protocol retention/parameter
change was used.

Drain completed ten claims/steps, epochs 45–54, in 526.143492101 s within a 7,200 s budget.
Both ordinary miners paused for proof waits; the aggregator stayed active. Each controlled
warm-miner step had 30 s pacing, target=from+1, ceiling=from+4 and actual claimed advancement
on BOTH Node1/Node3 before pausing. P45/tip1124 reached paused P55/tip1141, eligible 56, then
ordinary options were restored. The unchanged `eligible <= epochs_proven + 1` criterion allows
one remaining eligible epoch; drain completion does not mean zero unproven epochs. Phase 8
then established its final tip. This was prescribed fixture control, not external mining
around a fixed final oracle.

## Qualification, cleanup and capsule

Pre-drain and post-drain checkpoint pointers/pins are retained separately; their seven-phase
reorg evidence matches the final report. The post-drain partial remains `partial=true`,
`final=false` and is byte-identical to final `out/partial-report.json`. No historical partial
was rewritten into a pass.

Operator qualification
records Root/coordinator's no-external-assistance testimony. The separate
cleanup receipt
records the original job absent, all 31 observed fixture identities gone and no exact-target
orphan candidates. Observation is bounded; it is not proof that every possible historical
process was seen. The testimony is hash-bound session provenance, not signed/independent
authority. Only read-only observation, separate tool-package staging and a light read-only
v4 input check accompanied the run; no external fixture pause/resume/reconfiguration or
manual mining is attested. Fixture-internal holds/restarts remain prescribed test operations.

The original inventory, SHA256
`a75c43b2b8854a21a71dead4693b0b1cd91bdc96484e77d17f16bea0399b05af`,
binds all 149 original public raw files, 1,676,642 bytes. All were copied byte-for-byte,
including whitespace, empty files and stdout. Supplemental final DATA reviews, checkpoint,
operator/cleanup and QA2 provenance are labeled separately;
CAPSULE.json explains their scope and
SHA256SUMS inventories every capsule member.
Collection used explicit regular paths, never recursive real fixture wallet/config/TLS/key
or secret directories. Original artifacts/manifests/reviews are unchanged.

This is a native-host real-proof devnet scenario on exact tree 631. It supplies no final
release-candidate-any-tree, future N12-production-code, Tor/P2Pool, hardware/capacity,
independent rebuild, runtime isolation/image, cryptographic-audit, real-key or zero-overhead
claim. No per-proof cost follows from cumulative frame or retry counters. Documentation
preparation reran no server/Rust/test/runtime/model job, changed no shared board/progress/spec
or code, and closes no project item. A later matching-code documentation gate is still required.

Raw run logs and local evidence files referenced in the original measurement notes are not distributed with this public source summary.
