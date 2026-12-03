# P2Pool staggered worker startup: sustained non-convergence

Both 30-minute devnet arms reached the smoke criteria (XMRig KATs, accepted Stratum work
and received peer shares), but **neither had a single equal share-tip observation**. The
loopback arm kept a ready peer at both pools for every sample. The failure to converge
therefore does not require a Tor pool link or a sampled loss of ready-peer status.

## Controlled change

Compared with the [matched hourly pair](pp5-transport-comparison-20261126.md), the two
attached full nodes, one-direction pool dial topology, Rust binaries, pinned XMRig,
mining flags, sampling cadence, and main-chain initial difficulty were held fixed. The
new harness (`historical-commit-004`, tree `historical-tree-074`) starts both
pools and waits for ready peers/templates. It waits for at least 75 own shares at pool 1
before launching worker 2; pool 2 is already connected and does not mine yet. Sampling
starts after both KATs. The arm order was loopback then onion, with independently
created devnets; the results are not randomized, identical-seed or cross-host repeats.
Fourteen harness tests and fast/full root+wallet gates passed; full reported 1,265 passed,
38 ignored, zero failed. Both runtime receipts returned 0 for the smoke checks.

## Observations

| Observation | Loopback pool link | Onion pool link |
|---|---:|---:|
| Own shares at pool 1 before worker 2 | 78 | 75 |
| Shares received at pool 2 before worker 2 | 23 | 22 |
| Side heights before worker 2 (pool 1 / 2) | 9 / 2 | 9 / 3 |
| Last sampled Stratum accepted (pool 1 / 2) | 136 / 124 | 129 / 88 |
| Equal tips / comparable samples | **0 / 5,127** | **0 / 5,157** |
| Final ancestry lengths (pool 1 / 2) | 68 / 103 | 60 / 92 |
| Shared fork point, side height | 5 | 6 |
| Samples with no ready peer (pool 1 / 2) | 0 / 0 | 2,417 / 2,413 |
| Attached main-chain tips at finish | Equal | Equal |

## Final ancestry and fork-choice check

From the decoded stores, walk each final sampled side tip to height zero. Sum each
share's difficulty and those of the uncles it includes, using the union of the two
stores as an offline view. This computes candidate checked work *if the receiving pool
has all those records*. It does not assert what the pool had at an earlier instant or
predict what it should do with a claimed `cum_difficulty` whose ancestry is missing.

| Arm | Full branch work (pool 1 / 2) | Pool 2 held of pool 1 ancestry | Pool 1 held of pool 2 ancestry |
|---|---:|---:|---:|
| Loopback | 449,491 / 376,146 | 52 / 68 | 103 / 103 |
| Onion | 463,580 / 351,184 | 23 / 60 | 72 / 92 |

At both final sampled states pool 2's alternative-chain timestamp check, evaluated
**as if the complete pool 1 branch were present**, allows the higher-work alternative.
The alternative branch above the common fork spans 1,834 s against 1,505 s on the
current branch (loopback), and 1,725 s against 1,642 s (onion); both satisfy
`3 × alternative_span >= 2 × current_span`. This is not evidence that the timestamp
check was irrelevant at every earlier observation. In loopback the lower-work pool 2
branch was available in full (including its uncles) at pool 1, so pool 1 did not need to
switch to it to reach agreement.

The retained results localize the next investigation: determine which announcements
for the missing higher-work ancestry were seen, which `GetShareChain`/`GetShares`
requests were made or deferred, and what happened to delivered but unstored shares.
Actual request/accept traces are still needed to distinguish relay, sync bookkeeping
and temporary validation state. Do not change the fork-choice rule, privacy zones or
30-second target on the basis of this experiment alone. **PP5 stays open.**

## Diagnostic loopback run

A separate 20-minute traced run at `historical-commit-015` reached a common tip (2,968 / 3,415
comparable samples, longest sampled disagreement about 151.5 s). The logs recorded
8 / 74 live `Share` drops by the receivers' budgets, but neither pool sent a
`PoolTip` in that run. The sender remembered a queued push as known to the peer
and suppressed the independent announcement on the tip change. Sending the
already specified, zone-scoped `PoolTip` independently of the share push corrects
this suppression without altering budgets, validation, or fork choice. The trace
is evidence of this defect, not proof that it explains every prior long divergence.

The diagnostic report SHA-256 is `e2bbbb37f49cf0cadfa411408e2bf448365529f9b75029bb37918f4370cd75c9`;
pool trace log hashes are `1c8a1329e16ae0fda297cfaacb1808160858e7f4b3d6c374684fa319a0b05779`
and `3bfb50887ae459b6cecccb6d8945ec977d2ece3881216238a89646f6e1e90036`.

## Private evidence identifiers

| Retained file | SHA-256 |
|---|---|
| Completion receipt | `843064f0fe250a5aa5dd4bd8357737209d0c40d9cf6662e2a0be8f842e0b2b8e` |
| Loopback report | `4416a8c67152b57dc0f0ab74418782078b9721212f607033e7f13fc6012b5c86` |
| Loopback samples | `9da768f0d65a403a43378362a137141642c6006cf513d545b0cd26012295558b` |
| Loopback decoded stores (1 / 2) | `8c3437e4deb7608ef866b58b2a783e0118e51211a028e9345e54e8420f526aa4` / `effbff4ec3d41883fdd6fb440fe0d18921f9d9526df5fad8694ab2dd35a8d20d` |
| Onion report | `3e8f0ae5ffc0e092053d213fb93ff20d47f6fff649d3b818176a9c13bd0b0c93` |
| Onion samples | `609179e87bc3a596dbf1c0c8f4e0d1da879e70d9f3e7ebd3b81cfef75303cd21` |
| Onion decoded stores (1 / 2) | `8d8d630a324abed73b5561171eccaadb83eebb88a460db6b382c5b0623a092d8` / `434e4b85a582a7e501603afe6fb1905c43cfa6dd14ce066de93583d9d5415129` |

No runtime state, keys or raw fixture directories accompany this report.
