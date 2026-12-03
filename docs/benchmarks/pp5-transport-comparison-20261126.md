# P2Pool transport comparison: two one-hour devnet runs

Both one-hour runs on 2026-11-26 completed with exit 0, finished at a common share tip,
and measured a mean share interval close to 30 seconds in the trimmed sample. This is
positive private-devnet evidence; it does not explain the persistent disagreement in
[the first hour](tor-356-pool-20261126.md) or establish a production orphan-rate bound.

## Setup and controls

Source `historical-commit-037`, tree `historical-tree-078`, passed 13 harness tests
and the normal fast and full root+wallet gates (1,265 passed, 38 ignored, no failures).
The two arms used the same three Rust executables and the pinned XMRig 6.26.0 binary with
`rx/xkd`. Only the pool-peer link was selected as onion or direct loopback. The attached
full-node peer link used Tor in both arms. Pool 2 dialed pool 1; both used closed mode and
one worker thread per miner. The test opens no public IP listener. Each arm used fresh
state and an independently generated devnet genesis, with initial main difficulty 262144.

The pool runs started at 18:18:01 UTC (onion) and 19:19:58 UTC (loopback), sequentially
on the same host under the heavy-job lock. Both miners were launched about 2 ms apart in
each arm, before the joint KAT wait. Observed KAT completion skew was 0.753 s and 2.255 s,
respectively. Both pools had zero accepted work and zero stored shares at the first sample.
This is a matched configuration, not identical mining randomness, Tor circuits or admission
conditions. There is one long observed trajectory per transport, not independent repeats.

## Observations

| Metric | Onion pool link | Loopback pool link |
|---|---:|---:|
| Workload sample span | 3,599.949 s | 3,599.813 s |
| Last sampled Stratum acceptance (pool 1 / 2) | 148 / 161 | 174 / 176 |
| Last sampled peer shares received (pool 1 / 2) | 90 / 83 | 96 / 91 |
| Main-chain blocks accepted counters (pool 1 / 2) | 1 / 6 | 4 / 4 |
| Equal share tips / samples with two nonempty tips | 9,785 / 10,107 (96.8%) | 10,063 / 10,120 (99.4%) |
| Share tips equal at finish; final side height | Yes; 136 | Yes; 137 |
| Sampled mismatch episodes; longest until next equal observation | 112; 48.08 s | 16; 14.69 s |
| Same record observed in both stores | 173 / 207 unique records | 187 / 217 unique records |
| Difference between first store observations, median / p90 / max | 351 / 703 / 48,066 ms | 0.158 / 2,094 / 13,228 ms |
| Trimmed share interval, mean / median / p90 | 28.49 / 23 / 56 s (n=106) | 29.59 / 19 / 64 s (n=101) |
| Included uncles / stored shares in trimmed sample | 1 / 108 | 1 / 103 |
| Unreferenced stored shares in trimmed sample | 0 / 108 | 0 / 103 |
| Peak pending-orphan queue (pool 1 / 2) | 0 / 3 | 7 / 8 |
| First-job latency, median lower / upper bounds | 22.8 / 644.4 ms (n=14) | 20.7 / 652.8 ms (n=16) |

The store metric includes fetching, verification, scheduling and poll quantization. A
sub-millisecond paired observation is possible when both appends are read in one poll;
it is not a sub-millisecond transport measurement. Samples and episodes are correlated.
The trimmed share counts discard the first five minutes and the last nine side heights
relative to the final reference tip. They exclude unobserved shares and do not give an
upper bound on network orphan loss. The first-job metric uses only the first eligible job
per observed new main tip, not later jobs on the same parent; see [the harness
method](tor-validation.md#what-each-counter-means).

## Relation to earlier runs and next discriminating check

The initial one-hour run had 0/10,213 matching share-tip samples after asymmetrical
startup (75 own shares at pool 1 versus zero at pool 2 at the first observation). The
three-minute paired pilots on the new tree also showed that disagreement is possible
with a direct pool link: loopback ended on different tips; onion ended on one tip. In
this later hourly pair both arms converged and had little trimmed unreferenced work.
The earlier and later hourly runs differ in binaries, miner startup and pool dial
topology, so the comparison does not identify which change mattered. Tor is neither a
necessary cause of every disagreement nor proven to avoid it.

The follow-up should isolate staggered startup on the same binaries and topology: let
one pool build a lead, start the second miner, and check whether both sides recover a
common tip and fetch the selected ancestry without manual intervention. Until recovery
is understood, PP5 stays open. These results support retaining 30 s provisionally, not
changing the consensus parameter. Broader PP8 adversarial and multi-pool cases remain
open as well.

## Evidence identifiers

| Input or retained record | SHA-256 |
|---|---|
| Executable hash manifest | `1e99e0a3964f30a3a639a09a9bd8c5c5549b3a05fccb19ff9520c6960ae4cc40` |
| Comparison completion receipt | `13a86eca488b82847d623c918db1baa15c1e1660d54978b6c941c2b7e7c827a1` |
| Onion report | `f55804eb7f2c24cd7e549541e42430a8c06cb7f7fc8f9842f8debdeb88fe11ee` |
| Onion pool samples | `67327ed8997ca49f328e35ab523605444d1fdd076ae85215b0dca727fafea714` |
| Onion Stratum jobs | `59b39cf3bf0fd82eb4b18b550708772b9639f6efc2b18103ae2ca01cf2f63a58` |
| Onion share arrivals | `c1f1755247fb1c96cdb25436940a326c51b0d7956498c17d924ff1fae6447e07` |
| Loopback report | `dd027ecc10c94a5208a10a86bfed0d26d42f0e187e88d22ab414db217227091e` |
| Loopback pool samples | `4d2d2f0cb62ec160955f3b57f0949969b8c9e2570980c3d4f5f3b0f1e3bc7203` |
| Loopback Stratum jobs | `e65e595ccd6026604f97dafa1d501f4cbecd749c4d5ddcde9f1039a47aa5dd34` |
| Loopback share arrivals | `cffc69fafb2ed3a23909aa3adf35f0c3490ab39b5210fc89e1fb9811fa2f1015` |

The raw observations remain in the private build workspace. No runtime keys, service
configuration, operator credentials or raw fixture directories accompany this report.
