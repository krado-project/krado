# Real-proof rollback past maturity and anchor windows

On 2026-11-28, `v1_reorg_past_maturity_and_anchor_window` passed on source tree
`historical-tree-077` (`historical-commit-059`). The two in-process
nodes used RandomX and the v1 verifiers, real wallet transaction proofs and a
recursive epoch proof. They independently checked the same winning blocks; the
fixture relayed blocks directly and wallets used the local HTTP RPC with chain
tracking. It did not exercise peer-to-peer sync or snapshot installation.

A test-only Devnet profile sets epoch length 51 and prune depth 102. The stock
anchor window is 100 and coinbase maturity is 60; the test profile keeps undo
for 102 blocks so that a strictly deeper rollback is possible. No network
profile or consensus parameter in a shipped binary was changed.

## Observed result

| Observation | Result |
|---|---:|
| Losing tip height | 154 |
| Actual common ancestor height | 53 |
| Disconnected blocks, as reported by the node | 101 |
| Winning tip height upon switch | 155 |
| Height of the replacement spend and resumed epoch 0 claim | 156 |
| Explicit test runtime | 2,994.16 s |
| Epoch key generation and common epoch 0 proving | 1,839.36 s |

Both node states agreed after the switch and after the new block. Both wallets
rolled back 101 blocks without a full rescan. The losing payment and nullifiers
were absent. The winning coinbase notes matched the canonical outputs by source
height and output index, destination, value and commitment, and were unspent
before the replacement payment. The recursive proof returned to the pending
pool and was used to re-claim epoch 0. The root and Lite full gates on the same
tree passed separately: 1,271 passed, 39 ignored, zero failed. The deep test is
among the default ignores and was explicitly run once on the corrected tree.

The original run reached the 101-block rollback but failed a fixture assertion:
it incorrectly expected winning coinbase outputs to have different `rho` values.
Coinbase `rho` is derived from height and output index, so competing blocks can
reuse it. The repeat checks canonical commitments and the spent state rather
than using `rho` as an output-identity oracle. The original failure is retained
and not counted as a pass.

The corrected raw test log SHA-256 is
`9713340cafed238626ed6c5930522e8125ad2e3e67bdbed3cc014f741f13490e`.
This covers the deep-rollback case, distinct from the 23-block
[expired-snapshot-boundary process run](v1-e2e-unassisted-631.md). Repeating the
standard real-proof process E2E and bandwidth checks on the exact release
candidate is still required by T3.
