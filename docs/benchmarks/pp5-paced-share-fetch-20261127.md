# PP5: recovery after staggered worker startup with paced fetches

Candidate tree `historical-tree-072`, committed as `historical-commit-042`,
converged over both loopback and real Tor after deliberately giving one worker a lead.
It corrects two observations from the [staggered startup investigation](pp5-staggered-start-20261127.md):
a separately announced tip must not be suppressed by a pushed share, and requests for
orphan dependencies must not bypass the pacing of ordinary ancestry fetches.

## Setup

The two pools and two daemons were isolated. The full-node link used Tor in both arms;
only the pool link changed. The daemon and pinned `rx/xkd` XMRig binary were reused from
the traced control, and the pool code was rebuilt from the fixed tree. Both arms waited
for at least 75 own shares at pool 1 before starting worker 2. At that point, pool 1 had
77 own shares in each arm, and pool 2 had received 27 / 25. The share tips differed before
worker 2 started.

The focused scheduler and network-zone suites passed. The normal full root and Lite gate
on the exact candidate passed: 1,271 tests passed, 38 ignored, zero failed.

## Outcome

| Metric | Loopback pool link | Real Tor pool link |
|---|---:|---:|
| Sample span | 1,199.846 s | 3,599.675 s |
| Last sampled Stratum accepted (pool 1 / 2) | 174 / 51 | 209 / 138 |
| Equal tips / comparable paired samples | 3,421 / 3,428 (99.8%) | 9,833 / 10,191 (96.5%) |
| End share height; equal share tips | 80; yes | 148; yes |
| Paced full-share batches (pool 1 / 2) | 19 / 105 | 0 / 56 |
| Recorded `GetShares` budget drops (both pools) | 0 | 0 |
| Recorded live `Share` budget drops (pool 1 / 2) | 0 / 93 | 0 / 58 |
| Peak pending orphans (pool 1 / 2) | 0 / 0 | 0 / 0 |
| Trimmed share interval, mean / median / p90 | 16.36 / 11.5 / 31 s (n=42) | 28.42 / 21 / 59 s (n=109) |
| Trimmed included uncles / observed records | 0 / 43 | 3 / 113 |
| Trimmed unreferenced records | 0 / 43 | 0 / 113 |
| Store observation difference, median / p90 | 0.59 / 0.96 ms (n=133) | 0.61 / 353.48 ms (n=196) |
| Median first-job upper bound | 700 ms (n=8) | 430 ms (n=16) |

Both attached chains also agreed at the end. Each arm recorded one `PoolTip` budget drop.
Live shares can still be rate limited: the fix lets a peer recover the requested ancestry
rather than requiring unsolicited pushes to arrive intact. Store-observation differences
include verification and polling; they are not Tor transit time. Trimmed counts omit the
warmup and unsettled right tail, and are not a population orphan-rate bound. The shorter
loopback control is evidence for recovery, not for a mean 30-second interval. The real Tor
hour supports retaining the provisional `T_S = 30 s`; no parameter was changed.

This is the bounded pre-testnet PP5 check. It does not establish multi-region reliability,
independent tail statistics or PP8 coverage; calibration with public testnet observations
remains PP12.

## Evidence identifiers

| Retained data | SHA-256 |
|---|---|
| Binary manifest | `73dc5f774c9db658cf9098e484a528a54f08d993cd104105358679a8e8b87f1d` |
| Loopback report | `cebe697843108a7ed589eb363e90101c65020ba3c5957d8bf43c6955e7ede824` |
| Loopback samples | `81b5218340cab406f5c8e0001ceed476b43868120ae9386397f401192e90160d` |
| Onion report | `7019b9ecbe00007953d5940f46b3f1f21776e0ca177cd5e95323aa2263666278` |
| Onion samples | `c6f7a30674474f772bab69c812bbd782cb7399205c16e0fbdb9fbed16a6d9ba8` |

The raw traces remain private. They contain no release-signing evidence and are not
included with this report.
