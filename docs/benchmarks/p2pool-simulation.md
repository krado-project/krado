# P2Pool stationary simulation (PP6)

Status: both full server scales completed on 2026-11-24 UTC: 96 cases × 8 seeds ×
30 simulated days each, with independent recorded-data coverage/arithmetic review.
[Measured results and hash-bound evidence](p2pool-month-historical-commit-009.md) distinguish the
reference and minimum-clamped placeholder scale. Actual Tor measurement and testnet
parameter calibration remain PP5/PP12; no parameter recommendation follows.

`scripts/sim/p2pool.py` implements the event-driven model requested by
`docs/design/p2pool.md` §12.2. It uses only the Python standard library and the project's
independently written `refimpl/independent/p2pool_ref.py` for the exact integer payout split.
The direct window walk and accelerated window-span queries are checked against that
reference. No Rust or protocol parameter is changed.

## Model contract

One simulated miner is an independently paid P2Pool node/hashrate group, not a remote
Stratum worker: every worker of one actual node mines for that node's destination (07 §7.12).

- Share discoveries are a Poisson process of the **effective** interval described below;
  `T_S` remains the configured target. Owners are sampled from
  constant integer hashrate weights. `equal100` has 100 equal miners; `whale50` has a 50%
  miner and 100 miners of 0.5% each.
- A miner sees its own share immediately. Every other miner sees it after the configured
  homogeneous **effective end-to-end propagation delay**. This is a lumped arrival model,
  not a claim that production peers form a complete graph or that Tor has constant latency.
- Main and share difficulties are constant. With the assumed main interval 120 s,
  `H = D_main / 120` and
  `D_share = max(MIN_SHARE_DIFFICULTY, floor(D_main · f · T_S / 120))`.
  The nominal product, division and minimum clamp use exact integers/rationals. Discovery
  then has effective mean `D_share / (f · H)`, also kept rational until exponential
  sampling. The default `D_main = 120 000 000 000` is an arbitrary **nonbinding-floor
  reference scale**, not a measured hash rate. Retarget transients, variable difficulties,
  upper-u128 saturation, changing hashrates and timestamp manipulation are excluded.
- Main blocks propagate instantaneously and every found pool main block is accepted. A
  share is marked as a main block independently with probability `D_share / D_main`.
  Non-pool blocks need not be generated under these assumptions. **Main-chain orphaning is
  not estimated.**
  Inputs with `D_share > D_main` are rejected: in that regime a main block need not be a
  share, so thinning the share process cannot represent every pool block. Production
  `pool.rs` handles it separately: `build_template` uses the larger/easier of the two
  targets, and `found_hash` submits a main block before independently checking whether to
  store/relay a share. The simulator does not silently replace a probability above one.
- Share fork choice uses checked cumulative work and retains the share received first on
  equal work. The alternative-branch timestamp-span check uses integer seconds and the
  2/3 rule. Eligible uncles satisfy the parent/depth/prior-inclusion rules, are ordered by
  simulated identifier and capped at four. Credits use the exact 10% penalty rounding.
- Windows use 06 §6.12.5, including full crossing shares, uncle overshoot skipping, the
  `W_MAX` age test and the cap on main-chain shares. The accelerated span query skips only
  prefixes whose full work is strictly below the remaining limit and whose uncles cannot
  cross the age boundary. Payouts still use a direct window walk.
- The three destination policies share the same mining/delivery trace. Fixed destinations
  aggregate each miner's work; per-share destinations are unique; per-window destinations
  rotate when the next template height minus the previous rotation height reaches the
  current parent's window-span count, as in `Payout::current`. Indices never decrease.
  Nodes start together and run continuously; independent join/restart times and different
  initial rotation phases are not modelled. Per-window cross-miner correlations therefore
  describe that stated initialization, not every deployed pool.
- Ordering labels and split seeds are deterministic PRNG/hash outputs for research. They
  are not keys, actual `pd` derivations, block hashes or proofs of work. Sampling assumes
  unbiased honest hashes and no grinding, withholding or eclipse.
- Reward is a fixed `600 000 000 000` atoms (0.6 XKD), with no fees or emission schedule.
  `Q_eff = Q = 256`; the reference split preserves every atom. Amount variance scales with
  the square of a different fixed reward; variable rewards require another model.
- The warmup advances beyond two maximum possible windows plus uncle depth. At constant
  difficulty each main-chain share adds at least `D_share`, so this span is bounded by
  `min(W_MAX, ceil(K · D_main / D_share))`. Measurement then covers a fixed duration. A
  cooldown advances beyond every measured share's uncle eligibility and waits for all
  simulated views to converge before classifying shares.

RPC/Stratum job refresh delays, loss/retransmission, heterogeneous routes and latency tails,
main-chain reorgs, invalid shares, unknown-parent queues, pruning/sync-base attacks, variable
fees and difficulty adjustment are outside this model. PP5/PP8 remain the checks of those
network effects. A latency sweep alone cannot validate or change the accepted `T_S = 30 s`.

## Reproduction of the completed matrix

Run the cheap self-check first:

```sh
python3 -I scripts/sim/p2pool.py --self-test
```

The full 96-case sensitivity grid is the two distributions, four effective delays,
three pool fractions and four share intervals. Only 30 s is the current reference setting;
10/20/60 s are independent hypothetical chains for sensitivity analysis.

```sh
python3 -I scripts/sim/p2pool.py \
  --days 30 --replicates 8 --seed 0 --workers 4 \
  --main-difficulty 120000000000 \
  --share-seconds 10 20 30 60 \
  --latency-seconds 0.5 1 2 5 \
  --pool-fractions 0.01 0.05 0.5 \
  --distributions equal100 whale50 \
  --output docs/benchmarks/raw/p2pool-simulation-2026-11-23/grid.json
```

Run a separate, otherwise identical scenario set with
`--main-difficulty 4194304` and a fresh `placeholder-n.json` output path. This is the
existing `2^22` placeholder, **not** a measured or recommended launch difficulty. At the
current 100 000 minimum and `T_S = 30 s` it gives:

| pool fraction | nominal integer difficulty | actual difficulty | effective mean share interval | maximum parent-share count |
|---|---|---|---|---|
| 1% | 10 485 | 100 000 | 286.1023 s | 84 |
| 5% | 52 428 | 100 000 | 57.22046 s | 84 |
| 50% | 524 288 | 524 288 | 30 s | 16 |

These are exact model-input consequences (intervals rounded for display), not measured
network rates. They show why the nonbinding `8/f` share-count estimate cannot be applied
blindly to a small network. Every output records both the target/effective intervals and
nominal/actual difficulties, as well as the assumed main difficulty. A later measured
launch value can be supplied without modifying this script or any protocol parameter.

For better resolution of monthly miner-to-miner variance on the current configuration,
run the same command with `--share-seconds 30 --replicates 32` and a different output path.
Small miners' monthly distributions can be skewed; eight seeds give a coarse variance
estimate, not a reliable tail quantile. More seeds are preferable to printing more digits.

All month-long runs belong on the confirmed build server under the shared heavy-job lock,
after the real E2E/bandwidth job. Use a fresh output path: the tool refuses to overwrite
either the summary or its companion `.trials.jsonl`. Four independent processes are one
queued simulation job; their results are written in deterministic case/seed order.

The output records source SHA-256 hashes (model, independent reference, network and wallet
specifications), Python version, exact rational inputs and seed. PRNG streams for discovery,
owner, block qualification, identifiers and split offsets are separate. Matching intervals
and distributions reuse traffic streams across latency/fraction cases as common random
numbers. Minimum binding can rescale event times, so this means common random draws, not
identical timed traces in every case; the cases are not independent of each other. Seeds within a case are
independent replicates. Reproduction is expected within the recorded Python/libm environment;
nanosecond-rounded exponential event times are not a consensus algorithm.

## Outputs and interpretation

The JSON summary includes, per case:

- observed pool blocks, found shares, canonical shares, included uncles and permanently
  uncredited shares;
- the fractions of shares off the eventual canonical parent chain, recovered as uncles,
  and left uncredited after the cooldown;
- main-chain window spans and contribution counts;
- per-policy outputs per pool block and per day, exact/sampled split counts and every
  miner's monthly amount, sample variance, coefficient of variation and notes per day;
- the number of replicates and standard error of each between-trial **mean**, with `null` sample
  variance when there is only one observation;
- examples if the literal per-window rotation keeps more than two destinations live.

Monthly variance is measured **between independent month-long seeds for the same miner**.
It is not the variance of that miner's individual block payouts. Per-block output variance
is pooled over simulated pool blocks and is labelled separately. Consecutive windows
overlap, so no iid-block standard error is reported for that pooled mean. Standard errors do not
claim confidence-interval coverage, and uncertainty of a sample variance is not its mean's
standard error. The companion JSONL keeps each seed's exact integer totals for reanalysis.

The model's `uncredited_share_fraction` is a final share-chain classification, not the
status API's transient queue of shares whose parent is unknown. Constant common delays
deliver parents and uncles before their descendants, so that queue does not occur here.

## Bounds that the simulation must not overstate

The design's `min(K · 86 400 / T_S, 720 · f · (Q + 1))` is a **nominal steady-rate estimate**,
not a deterministic daily/monthly output cap. Pool blocks are Poisson, and a full crossing
share together with its uncles can take the window beyond `K · D_main`. The normative hard
limit is `Q = 256` miner outputs **per block** (06 §6.12.5); `Q + 1 = 257` in older design
budget tables is conservative, not a distinct split rule.

For this constant-difficulty model only, each accepted uncle and its includer's bonus add
exactly one `D_share` in total. Just before the crossing includer the window is below `L`;
that includer adds at most `1 + MAX_UNCLES` work units. Therefore:

```
contributions <= ceil(K · D_main / D_share) + MAX_UNCLES
miner outputs per block <= min(Q, ceil(K · D_main / D_share) + MAX_UNCLES)
E[miner outputs per day] <= that per-block bound · E[pool blocks per day]
```

The last line is an expectation, not a finite-run assertion. The script reports the nominal
target-interval estimate, its effective-interval counterpart and this model-specific upper
expectation beside the observations. These formulas
must not be applied unchanged to arbitrary retarget histories or inferred actual Tor rates.

An explicit self-check sets `L = 16D`: a 16-parent-share window includes an uncle in the
crossing oldest share, for **17 contributions / 17D / 17 exact outputs**. The uncle eligibility
and window are independently checked by `p2pool_ref.py`. This is allowed by the current
rules and disproves interpreting `L/D` as a strict contribution-count cap.

## D203: accepted per-window destination erratum

The owner chose on 2026-11-23 to preserve the implemented current-span rotation and correct
the false normative/design guarantee of at most two live destinations in every window
(D203, erratum to D167 and 07 §7.12). The rule, saved-next-index persistence and 256 miner
outputs per block remain unchanged. Window span can change with uncles, an uncle can be
older than the oldest parent-chain share walked, and fresh indices after restarts can
overlap earlier ones. More than two destinations can therefore remain live; the protocol
still applies its existing sampled split if the full destination set needs sampling.

`--self-test` reproduces a short synthetic trace with the current parameters, four miners
of relative weights `3:1:1:1`, 5 s effective delay, `f = 50%` and seed 1. At a paid share of
height 161, a 14-parent-share window credits miner 1 at:

| destination index | rotation template height | span at rotation | credited share heights |
|---|---|---|---|
| 10 | 133 | 15 | 147 |
| 11 | 148 | 15 | 150, 157 |
| 12 | 161 | 13 | 161 |

Both later rotations satisfy the current rule (`148−133 >= 15`, `161−148 >= 13`), yet three
destinations contribute. The final window is cross-checked by the independent reference.
This is an algorithmic counterexample to deriving a universal two-destination bound from
that rotation rule alone, not a month-long measurement, a fully validated mining trace
or a proposed policy change. D203 corrects the documentation while keeping production
payout behaviour. No rotation, amount, index-reuse, privacy or weight behaviour is changed
by that accepted erratum.

### Production job-window timing and an executable API trace

`Pool::build_template` (`crates/kd-p2pool/src/pool.rs`) obtains `window_shares(d_main)` of the
**stored parent tip**, passes that span and tip height to `Payout::current`, then creates
`next_side(pd, salt)` and a **virtual candidate** whose window feeds `split_entries`.
Thus the rotation decision can use parent span 13 while the candidate's actual payout
window contains 14 parent-chain shares and older uncles. `Payout::current` uses template
height `tip_height + 1`, compares `h.saturating_sub(since) >= current_span`, and saves `since=h`
when it takes a fresh index. `on_own_share` only triggers rotation for the per-share policy.

The small fixture `scripts/sim/fixtures/window_rotation_three_destinations.json` is generated
with:

```sh
python3 -I scripts/sim/p2pool.py --write-rotation-fixture /path/to/fresh-fixture.json
```

It records the needed graph, parent/candidate spans, source hashes and minimal job inputs.
Its canonical small-limb `pd` values are abstract identities for an API test, not derived
wallet keys. The model IDs are likewise not proof-of-work certificates. All windows and
uncle links used here can be checked by the independent reference.

[production API integration test](../../crates/kd-p2pool/tests/payout_current_span_trace.rs)
is a ready-to-copy integration test of the **actual production** `Payout`, window-span,
window and uncle functions. To run it, copy it to
`crates/kd-p2pool/tests/payout_current_span_trace.rs` and execute the corresponding Cargo
test target on the build server. It asserts the actual API indices
`10,10,11,11,11,12`, parent span 13, candidate span 14 and three credited destinations.
The coordinator compiled and executed this target on 2026-11-23: **1 passed** in 0.01 s,
with indices `[10,10,11,11,11,12]`, candidate span 14 and live destinations `{10,11,12}`
(server output (private execution transcript omitted; commands and result limitations retained here)).
The tested source tree was `historical-tree-076`, based on `historical-commit-067`. Neither
the JSON graph nor this API trace claims a fully mined, retarget-validated network run.

## Validation so far

Lightweight local checks passed: independent-reference window/uncle comparisons, accelerated
span versus direct walks including a capped window, zero-latency/no-fork behavior, amount and
note conservation, deterministic replay, and the two explicit bound counterexamples. A
0.05-day smoke run and a two-worker smoke run also completed in less than one second each.
Exact minimum-floor and unsupported-regime checks pass, and a placeholder-`2^22` smoke run
also completed. These are model mechanics checks, not launch-miner measurements.
These light checks validate mechanics only. The separate completed monthly campaign,
measured resources, numerical tables, independent recorded-data checks and remaining limits
are recorded in [p2pool-month-historical-commit-009.md](p2pool-month-historical-commit-009.md). No measured Tor claim
or parameter recommendation is inferred from either the smoke checks or that model campaign.
