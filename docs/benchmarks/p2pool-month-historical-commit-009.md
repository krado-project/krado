# Completed P2Pool stationary monthly matrix (2026-11-24 UTC)

Both difficulty scales completed on the confirmed build host under the shared heavy-job
lock: **96 cases × 8 seeds × 30 simulated days per scale**, 1,536 recorded trials in total.
Each scale has separate hashes, extraction tables and an independent recorded-data review.
This completes PP6's monthly model campaign and numerical interpretation; PP5's actual Tor
measurement, PP12's testnet calibration and release/hardware evidence remain separate.
No protocol parameter or accepted payout-rotation policy changes follow from these results.

## Source, completion and retained bytes

The frozen input is commit `historical-commit-009`, tree
`historical-tree-070`, Python **3.13.5**. Four guarded source snapshots
(before, after pilots, between full scales and after both scales) agree on the commit/tree,
all seven source/spec/reference hashes and empty bytecode state. The final batch status is
`exit_code=0`, `stage=complete`, finished **2026-11-24T04:51:31Z**. Both model measurements
record exit0, no interruption and no launch error. The batch ran 03:18:42–04:51:31 UTC;
its 5,569 seconds include pilots, self-checks, extraction and source guards.

The raw evidence capsule retains original batch/source
records, measurements, network/output CSVs, extraction manifests, original runner/extractor
and independent review/analysis bytes. Its artifact manifest
binds those files and lists the nine complete raw files retained privately per scale.
`grid.json`, `grid.trials.jsonl` and `tables/miners.csv` remain in durable private artifacts;
their exact byte sizes/SHA256 are retained in each original extraction/copy manifest.
No original raw log or trial data was normalized. Full inputs can be privately copied from
those recorded paths or regenerated with the commands in [the model contract](p2pool-simulation.md).

## Measured resources and the earlier heuristic

| Scale, main difficulty | Actual model wall, seconds | Maximum reported process/child RSS, KiB | Concurrent-worker peak RSS |
| --- | ---: | ---: | --- |
| Reference, 120,000,000,000 | 3707.054103 | 344784 | unmeasured (`null`) |
| Placeholder, 4,194,304 | 1787.977565 | 349880 | unmeasured (`null`) |

The RSS values are Linux `RUSAGE_CHILDREN` maxima for a reported individual process/child,
**not a simultaneous sum of the four workers**, a whole-job peak or host capacity evidence.
They equal 336.703125 MiB and 341.679688 MiB, respectively. The sum of the two measured model
wall durations is **5495.031668 seconds**, excluding other batch stages. The 36-vCPU host had
MemTotal 24,528,504 KiB (about 23.4 GiB); other services were left running and unchanged.

The pilot-derived runtime estimates were **3424.435203s reference** and **1741.321357s
placeholder**; **5165.756560s was their sum**, not either scale's estimate. Actual scale
walls were 8.253% and 2.679% above their respective estimates. The memory plan's conservative
four-worker budget and those runtime estimates were explicitly heuristic. Neither an estimate
nor an individual measured RSS establishes aggregate memory use or a resource bound.

## Coverage and independent arithmetic checks

Each scale tests targets 10/20/30/60 seconds, common effective delays 0.5/1/2/5 seconds,
pool fractions 1%/5%/50%, and equal100/whale50 profiles. Seeds 0–7 each cover a full 30-day
measurement, with warmup before and converged cooldown after the measurement. Only target 30 s is the accepted setting; the other targets
are hypothetical sensitivity cases, not proposals to change it.

Independent recorded-data validators check, **per scale**, all 96 Cartesian cases and 768
trials, 2,304 policy/trial reward-and-note conservation cases, 58,656 seed-moment vectors and
288 pooled output histograms. Raw, summary and CSV sizes/hashes agree. The validators do not
import/run the model or its extractor. They check recorded coverage, conservation and exact
rational moment recomputation; they do not independently reimplement every simulator rule.

The independent uncertainty units are the **eight complete seed trials for each fixed
case/miner**. Sample variance uses denominator 7 and mean SE is `sqrt(sample_variance/8)`.
Cases share random draws, policies share a mining trace and miners within a seed share pool
luck; the 1,536 trials cannot be pooled as independent observations of one operating regime.
Overlapping per-block windows give descriptive pooled variance, with no iid-block SE. Eight
seeds do not establish tail quantiles, confidence-interval coverage or production fairness.

## Minimum-difficulty clamp changes the placeholder interpretation

The model keeps `MIN_SHARE_DIFFICULTY=100000` (the mainnet/testnet value; devnet uses 16).
It uses exact integer/rational
`Dshare=max(100000,floor(Dmain*f*T/120))` and effective mean interval
`120*Dshare/(f*Dmain)`. It does not simulate retarget/ASERT dynamics.

The floor binds **0/96 reference cases** and **56/96 placeholder cases**. At placeholder
Dmain, all four target intervals in the 1% pool become exactly `1171875/4096` seconds
(about 286.102295 s). In the 5% pool, targets 10/20/30 become `234375/4096` seconds
(about 57.220459 s); target 60 is `7864275/131072` (about 59.999657 s). The 50% pool has no
minimum clamp in this grid, with small integer-floor corrections to the target interval.
These are model-input consequences, not measured network rates or launch difficulty advice.

The controlled tables below fix a **5% pool, 100 equal miners and common delay 5 s**. Values
are eight-seed means; output columns count outputs/day **across the pool**, not per miner.
Fixed/window/share policies change synthetic payout labels within the stated model. Included
uncles are credited and must not be added to permanently uncredited shares as unpaid loss.

Reference scale:

| Target, seconds | Effective interval, seconds | Uncredited share fraction, % | Fixed outputs/day | Window outputs/day | Share outputs/day |
| --- | ---: | ---: | ---: | ---: | ---: |
| 10 | 10.000000 | 0.465050 | 3554.73 | 5690.52 | 9175.47 |
| 20 | 20.000000 | 0.107416 | 3348.05 | 4575.41 | 8830.18 |
| 30 | 30.000000 | 0.046764 | 2845.82 | 3578.76 | 5696.59 |
| 60 | 60.000000 | 0.008406 | 2027.39 | 2296.73 | 2935.36 |

Placeholder scale:

| Target, seconds | Effective interval, seconds | Uncredited share fraction, % | Fixed outputs/day | Window outputs/day | Share outputs/day |
| --- | ---: | ---: | ---: | ---: | ---: |
| 10 | 57.220459 | 0.014914 | 2066.33 | 2352.30 | 3043.37 |
| 20 | 57.220459 | 0.011068 | 2062.31 | 2346.46 | 3036.73 |
| 30 | 57.220459 | 0.010772 | 2056.62 | 2343.78 | 3028.32 |
| 60 | 59.999657 | 0.008406 | 2039.53 | 2314.60 | 2962.24 |

In particular the placeholder 10/20/30 rows all use the same effective 57.220459 s interval.
Their small finite-seed differences do not show networks achieving three different target
rates. The reference table illustrates sensitivity to delay relative to interval; neither
table calibrates Tor or authorizes selecting a target from output counts alone.

## Monthly miner variance within the recorded seeds

For target 30 s, common delay 1 s, equal100 and the window policy, miner 0 has:

| Scale | Pool fraction | Mean monthly payout, XKD | SE of seed mean, XKD | Payout CV |
| --- | ---: | ---: | ---: | ---: |
| reference | 1% | 1.307832982 | 0.020622059 | 0.044599 |
| placeholder | 1% | 1.211607143 | 0.069237406 | 0.161631 |
| reference | 5% | 6.516470206 | 0.132550118 | 0.057532 |
| placeholder | 5% | 6.670961134 | 0.103930020 | 0.044065 |

At 1% pool the placeholder's effective share interval is 286.102295 s versus 30 s reference;
both have 216 expected pool main blocks/month under the model. Its larger observed miner CV
in this example accompanies fewer shares/window contributions. At 5% the ordering reverses.
These eight-seed examples establish no universal variance, fairness or privacy advantage
for either scale. CV is sample SD divided by sample mean; these SE values do not quantify
uncertainty in the estimated variance or supply rare-event quantiles.

## D203 counterexample and actual hard cap

Window-policy maximum live labels per miner are 3 in **24/96 reference cases** and
**18/96 placeholder cases**; all other cases have maximum 2. No value above 3 was observed;
this finite grid does not establish a universal bound. The existing hard output cap remains
`Q=256` per block. The largest recorded output histograms reach 256 reference and 85 placeholder;
these observations do not make 85 a new cap. All placeholder splits were exact, so that
scale does not exercise Q-cap sampling. The separate reference data include 124,918 sampled
share-policy block observations; these overlapping block observations are not additional
independent seed trials. Nominal daily output estimates remain distinct
from deterministic per-block limits and finite-month observations.

An explicit raw-confirmed reference example has target 10 s, delay 0.5 s, 50% pool, whale50,
seed 0 and paid share height 51304. Miner 0 contributes at indices 1106/1107/1108 in a
48-parent-share contribution window, with rotation template heights 51211/51257/51304 and
rotation spans 44/46/47. This is a three-live-label counterexample to the removed universal
two-destination promise. It counts credited synthetic labels, not automatically coinbase
outputs paid to that miner under sampled splits, actual wallet keys or a privacy measurement.

D203 already preserves production current-span rotation, fresh indices and next-index
persistence, while correcting that false guarantee. The separately compiled production
`Payout::current`/window API fixture produced indices `[10,10,11,11,11,12]`, parent span 13,
candidate span 14 and three destinations (recorded actual test).
The monthly synthetic example and that real-API fixture are different evidence; neither is
a fully mined, retarget-validated live network trace. No rotation/privacy/weight trade-off is
silently selected by these measurements.

## Scope limits

The stationary model fixes main/share difficulties, hashrates, reward 0.6 XKD, Poisson share
discoveries, homogeneous deterministic delivery delay, instantaneous main-block propagation
and honest fully reachable miners. It omits heterogeneous links, loss/retransmission, latency
tails, RPC/Stratum refresh delays, main-chain orphaning/reorgs, withholding, invalid shares,
unknown-parent queues, variable fees/reward and retarget dynamics. Modeled uncredited shares
are a final share-chain classification, not a transient unknown-parent orphan queue.

These data establish a reproducible finite model campaign under its stated assumptions.
They provide no Tor calibration, new launch/share-interval recommendation, cryptographic
proving benchmark, live testnet, hardware qualification, independent physical rebuild or
real release/signing authority. PP5, PP8, PP12, T4 and R7 retain their own required evidence.

Raw run logs and local evidence files referenced in the original measurement notes are not distributed with this public source summary.
