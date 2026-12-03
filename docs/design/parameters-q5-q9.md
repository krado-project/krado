# Consensus and economic parameters: simulations for Q5, Q6, Q7 and Q9

Status: **accepted** (owner decision 2026-11-13: all recommendations, "if it solves the
problem"); entered as decisions **D146–D150** of `spec/README.md` (§6; proposed here first as
D155–D160). Closes or narrows the open questions Q5, Q6, Q7 and Q9 of `spec/08-security.md` §8.6.
The owner's plan: simulate now, fix the **testnet** values from the simulations, and tune the
**mainnet** values on the testnet. §1–§5 are the analysis as it was made, with the values then
in force (`FEE_NUM/FEE_DEN = 4/1000`, cap 50) as the baseline; §3.9 checks the adopted cap with
the adopted values.

## Summary

| parameter | before | testnet value (adopted) | keep / change | reason (section) |
|---|---|---|---|---|
| `ASERT_HALF_LIFE` | 17 280 s (144 blocks) | 17 280 s | **keep** (fix it, D150) | best balance of noise (±4.6 %), recovery (×10 drop: 26 h) and on-off advantage (≈ 1 %) (§2) |
| `FTL` | 900 s | 900 s | **keep** (fix it, D150) | a future timestamp eases the next target by at most 3.7 %, nothing accumulates (§2.5) |
| `T_A` (testnet) | placeholder `MAX_TARGET >> 20` (2^20 hashes, 8.7 kH/s) | `⌊MAX_TARGET / N⌋`, `N = 120 s ×` the measured launch hash rate; default `N = 2^22` (35 kH/s) | **change** (D146) | expected launch rate ≈ 20–55 kH/s; a 2× error either way costs only hours (§2.6) |
| `POW_LIMIT` (testnet) | `MAX_TARGET` (no floor) | `⌊MAX_TARGET / ⌊N/16⌋⌋` (minimum difficulty `N/16`) | **change** (D147) | after a 3-day outage the testnet would mine ≈ 1 350 blocks in 10 min (≈ 900 per minute at the peak); with the floor ≈ 70 (§2.4) |
| D129 initial difficulty | devnet only | the same form for the testnet constant, no override | **keep** | right approach; only the value and the floor are new (§2.7) |
| `Z` | 4 000 000 | 4 000 000 | **keep** | 60 plain 2→2 per block, 43 000 per day, ≈ 1.9 Mbit/s per node when full (§3) |
| `PERM_MULT` / `WITNESS_DISCOUNT` | 16 / 4 | 16 / 4 | **keep** | witness ≈ 96 % of a plain 2→2's weight; first contact +27 % (§3) |
| `WITNESS_MAX(shape)` | 252 314 / 306 381 B | same | **keep** | measured maximum + 10 % (D48) |
| `FEE_NUM / FEE_DEN` | 4 / 1000 | **10 / 1000** | **change** (D148) | lets the second tier (×5) grow blocks past the median (needs ×5.4 today); 2.5× the cost of cheap spam; fees stay small (§3.4) |
| `FEE_TIERS` | 1, 5, 25, 1000 | same | **keep** | |
| short-term cap `M_S ≤ 50 · M_L` | 50 | **10** | **change** (D149) | at 50 a spammer can push blocks to 100·Z (≈ 6 000 tx, 1.35 GB of proofs per block, ≈ 0.9 TB per node per day) and the proof chain cannot follow; 10 bounds it to ≈ 0.1–0.2 TB/day and still carries ×100-per-year organic growth (§3.5–3.6) |
| `MIN_COINBASE_OUTPUT` | 10^6 atomic | same | **keep** | a dust bound; the real bound on coinbase outputs is weight and `MAX_COINBASE_OUTPUTS` (§3.7) |
| `AGG_EMISSION_SHARE` / `AGG_FEE_SHARE` | 1 % / 25 % (D18, fixed) | same | **keep for the testnet** | profitable at any plausible price until the tail; at the tail and at high load it depends on the XKD price (§4); a mainnet question (§7) |
| RandomX v2 configuration | upstream defaults + salt (D39, D133) | same | **keep** (D150) | light-mode verification 26 ms/header and 256 MiB; nothing to change; three checks before the testnet (§5) |

## 1. Method

Python 3 standard library only, exact integer consensus arithmetic from the reference
(`refimpl/consensus_math.py`: `asert_core`, `base_full`, `penalty`, `f_min`, the medians), fixed
random seeds. Measured inputs come from `docs/benchmarks.md` and `docs/benchmarks/*.md`
(proof sizes, verification and proving times, hash rates, bandwidth). Scripts and their outputs:

| script | question | output | run time |
|---|---|---|---|
| `docs/sims/asert_sim.py` | Q5 | `docs/sims/out/asert_sim.txt` | ≈ 1 min (`--quick` ≈ 20 s) |
| `docs/sims/fee_weight_sim.py` | Q6 | `docs/sims/out/fee_weight_sim.txt` | ≈ 40 s (`--quick` ≈ 12 s) |
| `docs/sims/short_term_cap_check.py` | D149 check with the adopted values (§3.9) | `docs/sims/out/short_term_cap_check.txt` | ≈ 15 s (`--quick` ≈ 1 s) |
| `docs/sims/aggregator_econ.py` | Q7 | `docs/sims/out/aggregator_econ.txt` | < 1 s |
| `docs/sims/simlib.py` | shared inputs | | |

Reproduce: `python3 -I docs/sims/<script>.py > docs/sims/out/<script>.txt`; the outputs are
byte-identical on every run (checked with Python 3.14).

Units: `R` = the block reward `base_full` (35.18 XKD at launch after slow start, 13.0 after two
years, 4.8 after four, the 0.6 XKD tail from year ≈ 8); `Z` = 4 000 000 weight units;
"core" = one hardware thread.

## 2. Q5: ASERT half-life, FTL and launch difficulty

### 2.1 Model

Each block needs `Exp(1) / p` hashes, `p = (target + 1) / 2^256`; the hash rate is piecewise
constant (it may change inside a block interval, the target only per block); targets come from
the exact `aserti3-2d` of 05 §5.6, optionally capped by `POW_LIMIT` (D118). Honest timestamps
are `max(MTP + 1, real time)`; manipulated ones `max(MTP + 1, real time + FTL)`, the latest an
honest node accepts. Reference hash rate `H = 2^21 / 120 s ≈ 17.5 kH/s` (the dynamics are
scale-free). Half-lives tested: 36, 72, **144** (current), 288 and 576 blocks. 150 runs per cell
for steps, 50 for launch and outage scenarios (medians and 90th percentiles), 6 runs of 12 000
blocks for on-off mining, 4 runs of 10 000 blocks for timestamp manipulation (means).

### 2.2 Steady state and hash-rate shocks

| half-life (blocks) | difficulty noise (sd) | ×10 up: recovery | ×10 down: recovery (p90) / longest gap | −50 %: recovery / longest gap | ×2 up |
|---|---|---|---|---|---|
| 36 (1.2 h) | ±10.3 % | 2.9 h | 6.3 h (7.4) / 37 min | 2.7 h / 18 min | 1.8 h |
| 72 (2.4 h) | ±7.0 % | 5.7 h | 12.8 h (14.3) / 45 min | 5.4 h / 19 min | 3.7 h |
| **144 (4.8 h)** | **±4.6 %** | **11.6 h** | **25.7 h (28.2) / 54 min** | **10.8 h / 20 min** | **7.4 h** |
| 288 (9.6 h) | ±2.9 % | 23.5 h | 52.1 h (55.6) / 65 min | 22.0 h / 22 min | 15.1 h |
| 576 (19.2 h) | ±1.7 % | 45.6 h | > 96 h / 77 min | 43.9 h / 23 min | 30.4 h |

Recovery = time until the difficulty is within ±20 % of the new equilibrium. The block-interval
distribution in the steady state is that of an exponential process for every half-life (mean
120.0 s, p99 ≈ 550 s); the difficulty noise is the standard deviation of the target around its
equilibrium. Recovery scales linearly with the half-life (≈ `log2(factor)` half-lives plus the
first slow blocks); ASERT targets an absolute schedule, so after a drop the chain stays
`log2(factor) · half-life` behind it for good (≈ 478 blocks after a ×10 drop at 144).

### 2.3 On-off mining

A greedy miner with `G × H` joins whenever the difficulty is below the midpoint between the
loyal-only and the all-in equilibria (±5 % hysteresis) and leaves above it:

| G | half-life | greedy blocks per hash ÷ loyal | intervals > 20 min | p99 interval |
|---|---|---|---|---|
| 2 | 36 / 72 / **144** / 288 | 1.032 / 1.011 / **1.010** / 0.996 | 0.16–0.18 % | 760–800 s |
| 10 | 36 / 72 / **144** / 288 / 576 | 1.070 / 1.039 / **1.012** / 1.018 / 1.037 | 1.5–1.7 % | 1 490–1 610 s |

Because the target changes every block, an on-off miner gains almost nothing at 144 blocks
(≈ 1 %); shorter half-lives give it 4–7 %. The cost to loyal miners is a slow block when the
greedy hash rate leaves (≈ 1.6 % of intervals over 20 min at `G = 10`), almost independent of
the half-life.

### 2.4 Outage: no hash rate for 72 hours, then the same hash rate again

72 h are 2 160 blocks of schedule. ASERT eases the target by `2^(72 h / half-life)` (2^15 at 144)
and then releases all 2 160 blocks as fast as the eased target allows:

| half-life | `POW_LIMIT` | blocks 10 min / 1 h / 6 h / 24 h after the restart | peak blocks per minute | lag < 1 h after |
|---|---|---|---|---|
| 36 | none | 2 035 / 2 147 / 2 338 / 2 881 | 1 924 | 1.5 h |
| 72 | none | 1 831 / 2 045 / 2 320 / 2 880 | 1 611 | 4.8 h |
| **144** | **none** | **1 358 / 1 768 / 2 227 / 2 874** | **911** | **14.2 h** |
| 288 | none | 434 / 1 101 / 1 914 / 2 799 | 88 | 35.1 h |
| 576 | none | 57 / 325 / 1 199 / 2 470 | 14 | > 48 h |
| 144 | `T_A · 2^2` | 18 / 119 / 717 / 2 746 | 9 | 32.0 h |
| **144** | **`T_A · 2^4`** | **68 / 465 / 2 114 / 2 871** | **19** | **16.9 h** |
| 144 | `T_A · 2^6` | 273 / 1 589 / 2 211 / 2 873 | 49 | 14.4 h |
| 144 | `T_A · 2^8` | 1 086 / 1 745 / 2 225 / 2 874 | 152 | 14.2 h |

Without a floor the testnet would mine ≈ 1 350 blocks in the first ten minutes after such an
outage (up to ≈ 15 per second). That is harmless for consensus but bad for everything around
it: block relay and orphan races, light wallets verifying ≈ 15 headers per second (26 ms each on
a server core), transactions in the mempool whose anchors fall out of the 100-block
`ANCHOR_WINDOW` within a minute (they must be re-proven), and three epochs to prove at once. A
floor at 1/16 of the launch difficulty limits the burst to ≈ 20 blocks per minute and delays
the end of the catch-up by ≈ 3 h; it never binds while the hash rate stays above 1/16 of the
launch estimate. A longer half-life also tames the burst but slows every recovery of §2.2 by
the same factor.

On mainnet a floor fixed at launch would be useless after the hash rate has grown (the burst
would run at `hash rate / floor` again) and harmful if the hash rate collapsed below it, so
`POW_LIMIT = MAX_TARGET` stays there.

### 2.5 Timestamp manipulation within FTL and MTP

A miner with share `s` stamps every block at `real time + FTL` (the most easing; backdating to
`MTP + 1` only makes the next target harder):

| FTL | attacker share | mean interval (all half-lives) | attacker's block share | chain timestamps ahead of real time |
|---|---|---|---|---|
| 300 s | 30 % / 60 % | 120.0–120.1 s | 30.2 % / 60.2 % | 90 / 180 s |
| **900 s** | 30 % / 60 % | 120.0–120.1 s | 30.2 % / 60.2 % | **274 / 567 s** |
| 7 200 s | 30 % / 60 % | 119.9–120.1 s | 30.2 % / 60.2 % | 3 860 / 6 690 s |

With an absolute schedule the manipulation is a one-time shift (≈ `lead / 120 s` blocks, < 5 at
FTL 900), not a drift: the mean interval stays 120 s and the manipulator gains no share. The
easing of a single future-dated block is `2^(FTL / half-life) − 1`: **3.7 %** at 900 s and 144
blocks (7.5 % at 72, 33.5 % at FTL 7 200 s). FTL 900 s tolerates ordinary NTP-synchronised
clocks (nodes warn at FTL/3 = 5 min); 300 s would make Tor and phone clocks a source of
rejections for 2.5 % less exposure. MTP over 11 blocks stays fixed.

### 2.6 Launch difficulty `T_A`

`T_A` set for `H`, actual rate `r × H` from `GENESIS_TIME` (half-life 144; the schedule is 30
blocks in 1 h, 180 in 6 h, 720 in 24 h):

| r | first block (median) | blocks 1 h / 6 h / 24 h | difficulty within ±20 % after |
|---|---|---|---|
| 1/16 | 14 min | 2 / 16 / 224 | 29.8 h |
| 1/4 | 3.6 min | 8 / 61 / 449 | 18.3 h |
| 1/2 | 1.8 min | 15 / 108 / 580 | 11.2 h |
| 1 | 0.9 min | 31 / 180 / 717 | — |
| 2 | 27 s | 57 / 274 / 859 | 7.2 h |
| 4 | 14 s | 98 / 388 / 1 004 | 9.7 h |
| 16 | 3 s | 261 / 651 / 1 287 | 11.5 h |

A 2× error either way costs a few hours of faster or slower blocks; slow start (05 §5.7) makes
the reward of those blocks negligible (block `h` pays `h / 10 080` of `R`). Being too hard
by 16× is the worse error (≈ 2 blocks in the first hour, a day to adjust), so the estimate
should be honest rather than padded.

**Late start.** Block 1 always has `T_A`, but block 2's target is eased by however long the
miners waited after `GENESIS_TIME`. With the right `T_A` and mining starting 1 h / 6 h / 24 h late:
34 / 65 / 368 blocks in the first hour of mining (peak 5 / 5 / 21 per minute), back on schedule
after 0 / 9 h / 14 h. **The project's own miner should run from `GENESIS_TIME` on.**

**Expected testnet hash rate** (RandomX v2, `rx/xkd`): the 36-thread build server measured
2.2–2.4 kH/s on 8 threads in its VM (16 MiB of L3 visible, `benchmarks/mining.md`); with all
cores and enough L3 a 36-thread Broadwell gives ≈ 5–10 kH/s. A modern desktop CPU gives
≈ 5–15 kH/s (Monero `rx/0` figures; v2 is 0–12 % slower on Intel, measured −11.8 %). A few
desktops plus the server: **≈ 20–55 kH/s**, i.e. 2.4–6.6 M hashes per block, `2^21.2–2^22.7`.
Recommended: `N = 2^22` (35 kH/s) unless measured; better, just before the release, `N = 120 s ×
Σ (xmrig --bench=1M --algo=rx/xkd of every miner committed to run at GENESIS_TIME)`, not
rounded (D129 allows any `N`).

### 2.7 Is D129's approach right for the testnet?

Yes. Expressing `T_A` as an initial difficulty `N` (expected hashes per block, `T_A = ⌊MAX_TARGET /
N⌋`) is what miners measure and what `xmrig`/Stratum report, and the testnet preset should
compute its constant the same way (`target_for_difficulty(N)`). The testnet must not take an
override (it does not: D128/D129 refuse it), because `T_A` is not part of the genesis id or the
network id (D134): a node with another `T_A` would connect and reject every block. For the
compiled-in testnet constant that cannot happen. The only additions are the value (§2.6) and the
floor (§2.4).

### 2.8 Recommendation

- `ASERT_HALF_LIFE` = 17 280 s: **keep** and mark fixed. 72 blocks would halve recovery times
  but double the noise and give on-off miners ≈ 4 %; 288 would halve the noise but double every
  recovery (52 h after a ×10 drop, with ≈ 65-minute gaps).
- `FTL` = 900 s: **keep** and mark fixed.
- Testnet `T_A = ⌊MAX_TARGET / N⌋`, `N` from the measurement, default `2^22`: **change** the
  placeholder.
- Testnet `POW_LIMIT = ⌊MAX_TARGET / ⌊N / 16⌋⌋` (≈ `T_A · 16`): **change** (owner decision);
  mainnet keeps `MAX_TARGET`. At `N = 2^22` the floor is 262 144 hashes: 131 s per block for a
  lone 2 kH/s laptop, 26 s for a lone 10 kH/s server.

## 3. Q6: fees, weight, capacity and the medians

### 3.1 Weights and capacity

| kind | permanent bytes | nominal weight | witness share | per block at `Z` | per day at `Z` | per block at 2·Z |
|---|---|---|---|---|---|---|
| 2→2, channel outputs | 179 | 65 943 | 96 % | 60 | 43 200 | 121 |
| 2→2, 1 first contact | 1 299 | 83 863 | 75 % | 47 | 33 840 | 95 |
| 2→2, 2 first contacts | 2 419 | 101 783 | 62 % | 39 | 28 080 | 78 |
| 8→2, channel outputs | 371 | 82 532 | 93 % | 48 | 34 560 | 96 |
| 8→2, 1 first contact | 1 491 | 100 452 | 76 % | 39 | 28 080 | 79 |
| mix (68 % 2→2, 17 % 2→2 + first contact, 15 % 8→2) | 398 | 71 478 | | 56 | 40 250 | 112 |

`WITNESS_MAX` is the measured maximum + 10 % (2→2: 229 116 B → 252 314; 8→2: 276 428 B →
306 381) and every proof is charged at it: **keep**. `PERM_MULT = 16` against `WITNESS_DISCOUNT
= 4` prices a permanent byte 64× a witness byte; a first-contact output (1 120 B forever, plus
every wallet's trial decapsulation) costs +27 %: **keep**. An 8→2 weighs 1.25× a 2→2 but costs
2× to aggregate (own `L8` leaf) and 4× in nullifiers; cheap consolidation is useful (D131), and
the payee split already pays aggregators by work units, so **keep** and revisit with the
testnet's shape statistics (Q7 note).

### 3.2 Fees in XKD (`M_L = Z`)

`F_min = FEE · base_full · Z / M_L²` per weight unit, `FEE = FEE_NUM / FEE_DEN`. A full block of
tier-1 transactions pays `FEE · R`.

| year | R | 2→2 tier 1 / 2 / 3 at **FEE 4/1000** | at **10/1000** | 2→2 + first contact, tier 1 (4 / 10) |
|---|---|---|---|---|
| 0 | 35.18 | 0.00232 / 0.0116 / 0.0580 | 0.00580 / 0.0290 / 0.145 | 0.00295 / 0.00738 |
| 2 | 13.04 | 0.00086 / 0.0043 / 0.0215 | 0.00215 / 0.0107 / 0.0537 | 0.00109 / 0.00273 |
| 4 | 4.78 | 0.00032 / 0.0016 / 0.0079 | 0.00079 / 0.0039 / 0.0197 | 0.00040 / 0.00100 |
| ≥ 9 (tail) | 0.60 | 0.000040 / 0.00020 / 0.00099 | 0.000099 / 0.00049 / 0.0025 | 0.000050 / 0.000126 |

Fees fall with the emission (×1/58 from launch to the tail) and, with adoption, as `1/M_L²`
(§4.3). At the integer floor `F_min ≥ 1` atomic unit per weight unit (reached at the tail when
`M_L ≈ 24 Z` at FEE 4/1000, ≈ 39 Z at 10/1000) the decline stops.

### 3.3 Node load by transaction rate

Mix of §3.1; every node downloads each transaction with its proof once and uploads it once on
average (+1 % TLS); witnesses are kept ≈ 3.1 days (until the epoch's claim is `PRUNE_DEPTH`
deep, assuming 0.5 day of proving delay); 15.3 / 19.1 ms per proof verification; aggregation at
the design estimate of 31 core-s per transaction.

| tx/day | tx/block | weight (× Z) | bandwidth in + out | per day | witness store | `HISTORY` growth per year | snapshot growth per year | verify CPU per day | aggregation cores 24/7 |
|---|---|---|---|---|---|---|---|---|---|
| 1 000 | 1.4 | 0.03 | 0.04 Mbit/s | 0.47 GB | 0.7 GB | 0.24 GB | 0.07 GB | 16 s | 0.4 |
| 5 000 | 6.9 | 0.13 | 0.22 Mbit/s | 2.3 GB | 3.6 GB | 0.8 GB | 0.3 GB | 79 s | 1.8 |
| 25 000 | 34.7 | 0.62 | 1.1 Mbit/s | 11.7 GB | 17.9 GB | 3.7 GB | 1.7 GB | 6.6 min | 9 |
| 43 000 | 59.7 | 1.07 | 1.9 Mbit/s | 20.1 GB | 30.8 GB | 6.3 GB | 2.9 GB | 11 min | 15 |
| 100 000 | 139 | 2.48 | 4.3 Mbit/s | 46.8 GB | 71.7 GB | 14.6 GB | 6.8 GB | 26 min | 36 |
| 250 000 | 347 | 6.21 | 10.8 Mbit/s | 117 GB | 179 GB | 36.4 GB | 16.9 GB | 66 min | 90 |
| 1 000 000 | 1 389 | 24.8 | 43 Mbit/s | 468 GB | 717 GB | 145 GB | 68 GB | 4.4 h | 359 |

Headers and `σ_h` add 98 MB per year at every load. An archival node also keeps 84 GB of
witnesses per year per 1 000 tx/day and 0.57 GB of epoch proofs per year. Pruning makes
permanent storage modest; the bandwidth (≈ 225 KB per transaction) and the aggregation CPU are
the real limits, and both scale with the transaction rate, not with the history.

*Note (2026-11-19, D191–D193): the inputs of this table predate the Poseidon1 switch. A
transaction proof now verifies in 46–47 / 52 ms single-threaded on the build server
(`docs/benchmarks/circuit-params.md` §4; the 15.3 / 19.1 ms above are Poseidon2 numbers), its
mean size is 275 437 / 304 513 B (same source; ≈ 225 KB above), and proving a node proof takes
×1.50 (leaves) to ×1.61 (`B`) as long (`docs/benchmarks/epoch-params.md` "Poseidon1 node
proofs", 16 threads), so the verify-CPU and aggregation columns are low by about these factors.
The table has not been recomputed (open items A9, M7).*

### 3.4 The fee level: which tier can grow a block?

A transaction of weight `w` above the median `M` costs the miner `0.99 · R · (w/M)²` (the first
one) and pays it `0.75 · t · FEE · R · w · Z / M_L²` (the miner keeps 99 % of the reward and 75 %
of the fees). At `M_S = M_L` the smallest tier multiplier that pays for one more transaction is
`t* = 1.32 · w / (FEE · Z)`, independent of the size of the chain:

| FEE | t* 2→2 | t* 2→2 + first contact | t* 8→2 | lowest tier that grows blocks |
|---|---|---|---|---|
| **4/1000** (current) | 5.44 | 6.92 | 6.81 | **tier 3 (×25)** |
| 5/1000 | 4.35 | 5.53 | 5.45 | tier 3 |
| **10/1000** | 2.18 | 2.77 | 2.72 | **tier 2 (×5)** |
| 20/1000 | 1.09 | 1.38 | 1.36 | tier 2 |
| 40/1000 | 0.54 | 0.69 | 0.68 | tier 1 |

With 4/1000 the second tier misses the threshold by ≈ 9 % for a plain 2→2 (proof-heavy
transactions are ≈ 1.6 % of `Z` each, ≈ 3× the relative size of a Monero transaction in its
minimum median, for which the Monero-derived constants were made). Growth past `Z` then depends on
wallets choosing the ×25 tier, or on `M_S` already exceeding `M_L`. With **10/1000** the ×5 tier
grows blocks, so in congestion wallets need one tier fewer, which also narrows the tier
fingerprint (the tier is public in `kind`). The organic-growth simulation (§3.6) shows the
effect: 10–32 % of the transactions at tier 2 with FEE 4/1000 versus 0–10 % with 10/1000. The
cost: users pay 2.5× (0.0058 XKD per 2→2 at launch, 0.0001 at the tail), and the "cheap" spam
of §3.5 costs 2.5× more. Tier 1 should *not* grow blocks by itself (FEE ≥ 40/1000): a growth
attack would then cost only the minimum fee.

### 3.5 Spam

**Filling every block to `Z`** needs no penalty, only the fee: `t · FEE · R` per block,
2.88 R per day at FEE 4/1000 (101 XKD/day at launch, **1.7 XKD/day at the tail**), 7.2 R per
day at 10/1000 (4.3 XKD/day at the tail). It imposes 43 000 tx/day: ≈ 20 GB/day and 31 GB of
witness storage on every node and ≈ 15 cores of proving (row 43 000 of §3.3), and pays the
aggregators 0.72 R (1.8 R at 10/1000) per day on top of their 7.2 R of emission.

**Growing blocks past `Z`** (bloat): the attacker keeps an unlimited backlog at one tier for 30
days, organic users send 5 000 tx/day (simulation of 05 §5.8 with discrete transactions and
rational miners; the largest block is `2 · M_S`):

| FEE | cap k (`M_S ≤ k·M_L`) | tier | `M_S` (× Z) on day 1 / 3 / 7 / 30 | cost per day (R) | at the tail (XKD/day) | proof bytes per node per day | aggregation cores (design) |
|---|---|---|---|---|---|---|---|
| 4/1000 | 50 | 1 or 2 | 1 / 1 / 1 / 1 | 3 / 14 | 2 / 9 | 9.9 GB | 15 |
| 4/1000 | **50** | **3** | 2 / **50** / 50 / 50 | 6 733 | 4 040 | **915 GB** | ≈ 1 450 |
| 10/1000 | **50** | 2 | 1.3 / 4 / **50** / 50 | 3 065 | 1 839 | 833 GB | ≈ 1 330 |
| 4/1000 | 10 | 3 | 2 / 10 / 10 / 10 | 945 | 567 | 128 GB | ≈ 205 |
| **10/1000** | **10** | **2** | 1.3 / 4 / 10 / 10 | **388** | **233** | **106 GB** | ≈ **170** |
| 10/1000 | 10 | 4 | 10 / 10 / 10 / 10 | 143 139 | 85 883 | 195 GB | ≈ 310 |
| 10/1000 | 5 | 2 | 1.3 / 4 / 5 / 5 | 184 | 110 | 50 GB | ≈ 80 |

Once a tier can grow blocks, `M_S` rises geometrically (the miner's threshold falls as `M_S /
M_L` rises, §3.4) and reaches the cap within days; it falls back to `Z` within 0.1–0.8 days after
the spam stops (1–2 days after a 120-day spam that also raised `M_L` to its 1.4× step). In
`R` the full bloat at `k = 50` costs ≈ 9× the whole emission per day, but in bytes it is far
beyond what the network can carry: blocks of up to 100·Z ≈ 6 000 transactions ≈ 1.35 GB of
proofs every two minutes, ≈ 85 Mbit/s each way per node, ≈ 2.8 TB of witnesses held for three
days, and ≈ 4 million transactions per epoch to aggregate (≈ 1 400 cores; the proof chain stalls,
so pruning stops and the storage grows without bound until it catches up). `MAX_EPOCH_LEAVES`
(12 M per epoch) does not stop it, and the 32 MiB P2P frame does not either (witnesses are
relayed in pieces). Monero's 50 was chosen for ≈ 2 KB transactions in a 300 KB median; in bytes
krado's `Z` (≈ 13.5 MB of proofs per block) is already about Monero's 50× burst.

### 3.6 Organic growth

Demand grows exponentially from 10 000 to 1 000 000 tx/day; wallets use tier 1 while the
backlog is under one block, tier 2 under three, tier 3 above. End of each quarter (2-year runs)
or eighth (1-year runs):

| run | M_S / M_L at 76 k tx/day | at 240 k | at 760 k | max backlog | tier 2 / 3 share at the peak |
|---|---|---|---|---|---|
| FEE 4/1000, k 50, ×10 per year | 2.29 / 1.40 | 7.24 / 3.44 | 22.9 / 8.1 | 1 block | 32 % / 0 % |
| FEE 10/1000, k 50, ×10 per year | 2.29 / 1.40 | 7.24 / 3.44 | 22.9 / 8.1 | 0.1 block | 10 % / 0 % |
| FEE 10/1000, k 50, ×100 per year | 2.29 / 1.00 | 7.24 / 1.76 | 22.9 / 2.74 | 0.2 block | 8 % / 0 % |
| **FEE 10/1000, k 10, ×100 per year** | 2.29 / 1.00 | 7.24 / 1.76 | **22.9 / 2.74** | **0.2 block** | 8 % / 0 % |
| FEE 10/1000, k 5, ×100 per year | 2.29 / 1.00 | 7.24 / 1.76 | **13.7 / 2.74 (capped)** | **7 300 blocks** | 0 % / 100 % |

All demand is mined in every run except `k = 5` at ×100 per year: `M_L` (100 000 blocks, `LTW ≤
1.4 · M_L`) trails a fast-growing demand by a factor of up to ≈ 8, so a cap of 5 throttles it,
while 10 still carries a hundredfold growth within a year (at the end `M_S / M_L` = 8.4, near
the cap). Mean penalties stay ≈ 0: miners grow
blocks only where fees pay for it.

### 3.7 `MIN_COINBASE_OUTPUT`

10^6 atomic units (10^-6 XKD) forbids dust miner outputs; it does not bound their number, which
`MAX_COINBASE_OUTPUTS = 1024` and the weight do (an output weighs ≈ 37 · 16 ≈ 600 units, the
whole coinbase ≤ 15 % of `Z`), and each output costs the aggregators a `C` unit (64 per `CL`
leaf). **Keep**; the aggregation cost of many coinbase outputs (P2Pool) is covered by a separate
document.

### 3.8 Recommendation

- `Z`, `PERM_MULT`, `WITNESS_DISCOUNT`, `WITNESS_MAX`, `FEE_TIERS`, `MIN_COINBASE_OUTPUT`: **keep**.
- `FEE_NUM / FEE_DEN` = **10 / 1000** (D148): the ×5 tier grows blocks; cheap spam 2.5× dearer;
  aggregators' fee share 2.5×; user fees remain ≤ 0.006 XKD at launch and ≈ 0.0001 XKD at the
  tail.
- Short-term cap `M_S ≤ 10 · M_L` (D149): bounds a bloat attack to ≈ 0.1 TB per node per day and
  ≈ 170–310 cores of proving, still carries ×100-per-year organic growth. The windows (100 /
  100 000 blocks) and the 1.4 `LTW` step stay.
- For the mainnet, measure on the testnet: real fee-tier choices of wallets, shape mix (8→2,
  first contacts), actual proof sizes, node bandwidth and the aggregators' speed (§7).

### 3.9 Check of the adopted cap (D149) with the adopted values

The owner accepted the cap 10 "if it solves the problem". `docs/sims/short_term_cap_check.py`
reruns the bloat attack of §3.5 with the reference constants as adopted (`FEE_NUM/FEE_DEN =
10/1000`, `SHORT_TERM_CAP = 10`), over a whole year instead of 30 days, so that the long-term
median can move too; cap 50 for comparison. Organic load 5 000 tx/day at tier 1; costs in block
rewards `R` (the daily emission is 720 R).

**Largest block** at the floor median `M_L = Z` (it scales with `M_L`):

| cap | largest block | 2→2 per block | proof bytes (measured mean / `WITNESS_MAX`) | verify one block, 1 / 8 cores | relay at 100 Mbit/s |
|---|---|---|---|---|---|
| 50 (before) | 100 Z | 6 065 | 1.36 GB / 1.53 GB | 93 s / 12 s | 109 s |
| **10** | **20 Z** | **1 213** | **272 MB / 306 MB** | **19 s / 2 s** | **22 s** |

**Sustained attack, `M_L = Z`** (the first 69 days; per day once `M_S` is at the cap, from day ≈ 4):

| cap, attacker's tier | blocks up to | tx/day | proofs per day | node in + out | witness store (3.1 days) | aggregation cores (design / loaded) | largest epoch (of `MAX_EPOCH_LEAVES`) | attacker per day |
|---|---|---|---|---|---|---|---|---|
| 50, ×5 | 97 Z | 4 250 000 | 954 GB | 178 Mbit/s | 3.0 TB | 1 525 / 6 053 | 4.25 M (35 %) | 3 505 R |
| **10, ×5** (cheapest that grows) | **11.9 Z** | **519 000** | **116 GB** | **22 Mbit/s** | **361 GB** | **186 / 739** | **0.52 M (4.3 %)** | **428 R** (59 % of the emission; 257 XKD at the tail) |
| **10, ×1000** (every block at `2 · M_S`) | **20 Z** | **873 000** | **196 GB** | **37 Mbit/s** | **607 GB** | **313 / 1 243** | **0.87 M (7.3 %)** | 144 000 R (200 × the emission) |

**Longer attacks.** The cap is relative to `M_L`, and a spam that fills more than half of the
long window raises `M_L` by the `LTW` step: ×1.4 per 50 000 blocks (≈ 69 days), whatever the cap.
Continuous ×5 spam with cap 10 gives `M_L` = 1.46 Z after 139 days, 2.94 Z after 278 and 5.38 Z
after 365; by the end of the year blocks reach 56 Z (≈ 760 MB of proofs), 2.4 M tx/day, 545 GB
per day (102 Mbit/s), 870 / 3 460 cores, epochs of 2.4 M transactions (20 % of
`MAX_EPOCH_LEAVES`), for a total of 80 800 R (31 % of the year's emission; 48 000 XKD at the tail
reward, ≈ 2.8 M XKD at the launch reward). The cost per day falls as `1/M_L` (`F_min ∝ 1/M_L²`):
428 R per day in the first 69 days, 69 R per day at the end. The ×1000 attacker reaches 108 Z
blocks (1.45 GB) after a year for 29 million R. With cap 50 the same ×5 attack reaches 316 Z
blocks and 13.8 M tx/day (beyond `MAX_EPOCH_LEAVES`).

**Verdict: the cap of 10 solves the problem of §3.5.** At any long-term median the largest block
is `20 · M_L` instead of `100 · M_L`, the cheapest bloat costs nodes 116 GB per day instead of
954 GB, and an epoch holds ≤ 0.9 M transactions (≤ 7.3 % of `MAX_EPOCH_LEAVES`), so a spammed
epoch is provable by a few hundred cores in a day instead of ≈ 1 500, and pruning keeps the
witness store under ≈ 0.6 TB. A sustained attack still makes the proof chain lag (≈ 190 design
cores, more than one aggregator runs), which is safe (05 §5.10) but grows the witness store by
≈ 116 GB per day of lag. What remains is the growth of `M_L` itself: an attacker who pays ≈ a third
of the emission for a year reaches the k = 50 burst level of day 3 again (56 Z), because the
long-term median cannot tell sustained spam from organic growth (Monero's rule, kept by D150:
100 000-block window, `LTW` step 1.4). No value of the cap removes that (cap 5 halves every
figure, and throttles organic growth, §3.6); it is listed as an open mainnet item (§7).

## 4. Q7: aggregator economics

### 4.1 Cost and revenue

Cost profiles: **design** — single-threaded jobs (leaf ≈ 15 core-s, inner ≈ 35 core-s;
`state-proofs.md` §5.2, §13.7): ≈ 31 core-s per transaction of the mix, an empty epoch
(23 `BL` leaves + 22 inner nodes) ≈ 19 core-min, the chain step ≈ 35 core-s; **loaded** — the S5
aggregator runs on the shared server under load 23–80 (`epoch-aggregation.md` §12): ≈ 123
thread-s per transaction, ≈ 157 thread-min for an empty epoch (an upper bound). Core-hour prices:
home desktop electricity ≈ 0.002 USD, cloud spot ≈ 0.01, on-demand ≈ 0.04 (an inner node needs
≈ 4.5 GB, so memory-rich instances).

Revenue `AGG[E] − incl`: 1 % of 720 blocks' reward (7.2 R per epoch: 253 XKD at launch, 94 in
year 2, 34 in year 4, **4.3 at the tail**) plus 25 % of the fees; the fee part at tier 1 is small
(at 43 000 tx/day: ≈ 0.7 R per epoch at 4/1000, ≈ 1.7 R at 10/1000; it *falls* above `Z`, §4.3).
The inclusion fee `F_min · EPOCH_PROOF_WEIGHT` is 0.002 R (0.005 R at 10/1000): negligible.

| tx/day | core-hours per epoch (design / loaded) | cores to keep up 24/7 | USD per epoch at home / spot / on-demand (design) |
|---|---|---|---|
| 0 (empty) | 0.33 / 2.7 | 0.01 / 0.1 | 0.001 / 0.003 / 0.013 |
| 1 000 | 8.6 / 34 | 0.4 / 1.4 | 0.02 / 0.09 / 0.35 |
| 10 000 | 86 / 342 | 3.6 / 14 | 0.17 / 0.86 / 3.4 |
| 43 000 | 370 / 1 469 | 15 / 61 | 0.74 / 3.7 / 14.8 |
| 100 000 | 861 / 3 417 | 36 / 142 | 1.7 / 8.6 / 34 |
| 1 000 000 | 8 611 / 34 167 | 359 / 1 424 | 17 / 86 / 344 |

*Note (2026-11-19, D191–D193): the design and loaded profiles above were measured with Poseidon2
node proofs. Since D191 step 2 a leaf takes ×1.50 and an inner node ×1.54–1.61 as long to prove
(`docs/benchmarks/epoch-params.md` "Poseidon1 node proofs", 16 threads; no single-thread or
per-epoch re-measurement), so the costs of §4.1 and the break-even prices of §4.2 are low by
about ×1.5–1.6. They have not been recomputed (open items A9, M5).*

### 4.2 Break-even XKD price

The price in USD below which proving an epoch does not pay (FEE 4/1000; 10/1000 lowers the
values by ≈ 11 % at full blocks and less otherwise, since emission dominates):

| year (R) | tx/day | design, spot | design, on-demand | loaded, spot | loaded, on-demand |
|---|---|---|---|---|---|
| 0 (35.2) | 43 000 | 0.013 | 0.053 | 0.053 | 0.21 |
| 0 | 1 000 000 | 0.34 | 1.35 | 1.34 | 5.4 |
| 2 (13.0) | 43 000 | 0.036 | 0.14 | 0.14 | 0.57 |
| 4 (4.8) | 10 000 | 0.024 | 0.098 | 0.097 | 0.39 |
| 4 | 43 000 | 0.098 | 0.39 | 0.39 | 1.56 |
| 4 | 1 000 000 | 2.5 | 10.0 | 9.9 | 39.5 |
| tail (0.6) | 0 | 0.0008 | 0.003 | 0.006 | 0.025 |
| tail | 1 000 | 0.020 | 0.080 | 0.079 | 0.32 |
| tail | 10 000 | 0.19 | 0.78 | 0.77 | 3.1 |
| tail | 43 000 | 0.78 | 3.1 | 3.1 | 12.4 |
| tail | 100 000 | 1.9 | 7.7 | 7.6 | 30.4 |
| tail | 1 000 000 | 19.9 | 79.4 | 78.8 | 315 |

Home provers (≈ 0.002 USD per core-hour) need a fifth of the spot values. Empty and light epochs
are profitable at any plausible price; a full chain at `Z` needs ≈ 0.8–3 USD/XKD at the tail;
growth to a million transactions per day needs ≈ 20–80 USD/XKD at the tail.

### 4.3 Structural finding: revenue does not scale with transactions

Per transaction the aggregators get 25 % of its fee; the fee per weight unit falls as `1/M_L²`
(Monero's rule), so once blocks grow, the total fees per full block fall as `1/M_L` while the
proving cost grows with the number of transactions. At 1 M tx/day (`M_L ≈ 25 Z`) the fee share
is 1/600 of what it is at `Z` and the 1 % of emission is essentially the whole revenue. The
marginal transaction pays for its own proof (≈ 25 core-s for a 2→2) only above these prices
(spot / home): **FEE 4/1000**: 0.12 / 0.024 USD at launch, 0.88 / 0.18 in year 4, **7.0 / 1.4
at the tail**; **10/1000**: 0.048 / 0.010, 0.35 / 0.07, **2.8 / 0.56**; tier 2 divides by 5.

This is not a testnet issue (XKD has no price there, and the project runs an aggregator) but a
mainnet one: with low prices and high load, proving relies on subsidy by price growth. Options
are listed in §7 (mainnet).

### 4.4 Risk that no one proves (proof lag)

Claims are in epoch order (D71), so an unprofitable heavy epoch blocks the rewards of all later
epochs; their pending rewards grow by one epoch per day until proving the backlog pays. At the
tail, a heavy epoch (43 000 tx, full at `Z`) followed by quiet ones (1 000 tx/day), design
profile at spot prices: profitable at once from ≈ 1 USD/XKD; the stall lasts 1 / 3 / 10 / 27
days at 0.5 / 0.25 / 0.1 / 0.05 USD/XKD. A stall is safe (05 §5.10: witnesses kept, sync from
the last claimed boundary) but costs every node witness storage at the daily rate of §3.3.
**The bloat cap of D149 matters more here than the price**: at `k = 50` a single spammed epoch can
hold ≈ 4 million transactions (≈ 1 400 cores for a day), at `k = 10` ≈ 0.4–0.8 million.

During slow start the emission share ramps up: epoch 0 pays 9 XKD, epoch 7 136 XKD, epoch 14
the full 253 XKD (testnet: the project's aggregator proves regardless).

### 4.5 Recommendation

- **Keep** 1 % + 25 % (D18) for the testnet; no value there to tune.
- With D148 (FEE 10/1000) the aggregators' fee share rises 2.5×; with D149 the worst epoch is
  bounded.
- On the testnet, measure the proving cost per transaction and per empty epoch on desktop
  hardware (8–16 cores, 32–64 GB) and on cloud instances, the 8→2 share and the proof lag under
  load; decide the mainnet question of §7 with those numbers.

## 5. Q9: RandomX configuration

Current (D39, D133): upstream RandomX master `a901d5b` (v2.0.1 + fixes), algorithm v2
(`RANDOMX_FLAG_V2`), proof-of-work value = the v2 commitment, salt `"kradoRX\x01"`, every other
parameter the audited default: Argon2d cache 256 MiB (3 iterations, 1 lane), dataset 2 GiB +
32 MiB, 8 cache accesses per item, programs 384 instructions (v2) × 2 048 iterations × 8,
scratchpad 2 MiB / 256 KiB / 16 KiB; seed epoch 2 048 blocks, lag 64 (Monero's).

| item | value | source |
|---|---|---|
| light-mode verification (node and wallet) | 26.2 ms per header on a server core, 256 MiB | `benchmarks/mining.md` |
| new seed (every 2 048 blocks ≈ 2.8 days) | Argon2d cache 0.64–0.72 s; fast dataset 5.1 s on 8 threads | same |
| node at 720 blocks per day | ≈ 19 s of CPU per day | 720 × 26 ms |
| header sync of one year (262 800 headers) | ≈ 1.9 h on one server core, ≈ 15 min on 8 threads; + 128 cache builds ≈ 90 s | computed; Q10 |
| a 72-hour outage burst (§2.4, no floor) | ≈ 15 headers per second at the peak ≈ 0.4 core | computed |
| fast-mode mining | 2.2–2.4 kH/s on 8 threads (VM, 16 MiB L3); needs ≈ 2.3 GB | same |
| light-mode mining (built-in miner) | ≈ 38 H/s per thread, 256 MiB | same |

**Phone mining.** Fast mode needs ≈ 2.3 GB for the dataset: possible on 6–12 GB phones, not
on small ones; the ARM64 JIT in the vendored sources has the v2 code paths
(`jit_compiler_a64.cpp`), but nothing has been measured on ARM here. Community figures for
recent phones are of the order of 0.2–1 kH/s in fast mode (unverified, and throttled by heat
and battery within minutes); light mode is ≈ 5× slower. At the testnet's ≈ 35 kH/s a phone would
find ≈ 4–20 blocks per day in fast mode (≈ 1 in light mode): a fine demonstration, irrelevant on mainnet. xmrig cannot mine
`rx/xkd` in light mode (its v2 light-mode JIT gives wrong hashes, D133), so low-memory devices
can only use the built-in light-mode miner.

**Recommendation: keep** the configuration (D150). Changing cache or dataset sizes would leave
the audited parameters for a small saving in verification memory (Q10, light wallets, is about
the number of headers, not the per-header cost). Before the testnet:

1. Run `kradod --rx-selftest` and the `kd-pow` vectors on an ARM64 machine (phone or Raspberry
   Pi class) to confirm the v2 JIT there; measure light-mode header verification on a phone
   (input to Q10).
2. Measure `rx/xkd` hash rates of the launch miners for `N` (§2.6), with huge pages documented
   in `docs/testnet.md` for miners.
3. Document in the miner guide that xmrig needs fast mode (≈ 2.3 GB free per NUMA node).

## 6. Decisions (owner decision 2026-11-13)

Entered in `spec/README.md` as D146–D150 (proposed here as D155–D160: D155 and D160 are merged
into D150) and in the spec (05 §5.1, §5.6, §5.8, §5.11; 08 §8.6).

| # | Decision | Alternatives |
|---|---|---|
| D146 | Testnet `T_A = ⌊MAX_TARGET / N⌋` with `N` = 120 s × the hash rate of the miners committed for `GENESIS_TIME`, measured with `xmrig --bench=1M --algo=rx/xkd` before the release; default `N = 2^22` (35 kH/s) until measured; the D129 form, compiled into the testnet preset, no override. The project's miner starts at `GENESIS_TIME`. | keep the `2^20` placeholder (≈ 2–6× too easy: 60–150 blocks in the first hour instead of 30); a power of two only |
| D147 | Testnet `POW_LIMIT = ⌊MAX_TARGET / ⌊N/16⌋⌋` (minimum difficulty `N/16`, inert while the hash rate is above 1/16 of the launch estimate); mainnet keeps `MAX_TARGET`. Limits the post-outage burst from ≈ 900 to ≈ 20 blocks per minute. | no floor (the testnet = mainnet rule; bursts of ≈ 1 350 blocks in ten minutes after a 3-day outage); `N/4` (burst 9/min, but blocks slow down already at a quarter of the launch hash rate); `N/64` (49/min) |
| D148 | `FEE_NUM / FEE_DEN = 10 / 1000` (was 4 / 1000): the ×5 tier pays for growing a block past the median (`t* = 2.2–2.8`, was 5.4–6.9). | keep 4/1000 (growth needs ×25 or a short-term median already above `M_L`); 5/1000 (still ×25); 20/1000 (users pay 5×); ≥ 40/1000 (tier 1 grows blocks: bloat at the minimum fee) |
| D149 | Short-term median cap `M_S ≤ 10 · M_L` (was 50): a named provisional parameter `SHORT_TERM_CAP = 10` in 05 §5.1/§5.8. Bounds the largest block to `20 · M_L` (≈ 1 200 plain 2→2), a bloat attack at `M_L = Z` to 116–196 GB per node per day and ≤ 0.9 M transactions per epoch (§3.9); ×100-per-year organic growth still fits. | keep 50 (blocks up to 1.36 GB at `M_L = Z`, proof chain stalls); 5 (≈ 50 GB/day, but throttles growth faster than ≈ ×10 per year) |
| D150 | Kept and confirmed by the simulations for the testnet: `ASERT_HALF_LIFE = 17 280 s` and `FTL = 900 s` (marked fixed for testnet and mainnet), `Z`, `PERM_MULT`, `WITNESS_DISCOUNT`, `WITNESS_MAX(shape)`, `FEE_TIERS`, `MIN_COINBASE_OUTPUT`, the median windows and the `LTW` step, the 8→2 weight (≈ 1.25× a 2→2), `AGG_EMISSION_SHARE` / `AGG_FEE_SHARE` (D18), and the RandomX v2 configuration of D39/D133. Q5 and Q9 closed (the mainnet `T_A` is set at launch from the testnet's hash rate; before the testnet release an ARM64 self-test, a phone light-mode measurement for Q10 and the launch miners' `rx/xkd` hash rates); Q6 closed for the testnet; Q7 open for the mainnet (aggregator revenue at scale, §4.3), and the growth of `M_L` under sustained paid spam (§3.9) open for the mainnet. | half-life 8 640 s (2× faster recovery, ±7 % noise, 4 % on-off advantage) or 34 560 s (±2.9 % noise, 52 h recovery after a ×10 drop); FTL 300 s; a smaller cache/dataset (unaudited parameters for no gain in the cost that matters) |

## 7. Owner decisions (2026-11-13) and open items

The owner accepted every recommendation ("if it solves the problem"; for the cap, §3.9):

1. Testnet `T_A` (D146): the default `N = 2^22` and the measure-before-release rule; the project's
   miner runs from `GENESIS_TIME` on.
2. Testnet minimum difficulty (D147): a floor at `N/16` on the testnet only (the testnet differs
   from the mainnet in this one value besides its genesis and `T_A`).
3. Minimum fee (D148): 10/1000.
4. Short-term cap (D149): 10.
5. 8→2 weight: kept at ≈ 1.25× a 2→2, revisited with testnet shape statistics (D150).
6. The "keep" items are fixed for the testnet (D150).

Open for the mainnet, not now:

- **Aggregator revenue at scale (§4.3):** the 1 % + 25 % (D18, fixed) pays the provers easily
  for years, but at the tail with ≳ 40 000 tx/day it needs ≈ 1–3 USD/XKD, and with adoption
  beyond `Z` the fee share shrinks as `1/M_L` while the proving work grows. Options to evaluate
  with testnet costs: (a) keep and rely on the price; (b) make the minimum fee per transaction
  stop falling with `M_L` above some size (e.g. `F_min ∝ 1/M_L` instead of `1/M_L²`, or a floor
  in units of `R` per transaction); (c) a larger aggregator share of fees (D18 change); (d) a
  larger emission share at the tail.
- **Long-term median under sustained paid spam (§3.9):** ×1.4 per ≈ 69 days whatever the cap;
  after a year of ×5 spam (≈ 31 % of the emission) blocks of ≈ 56 Z. Option (b) above would also
  stop the attack getting cheaper as `M_L` grows; a smaller `LTW` step or a longer window would
  slow organic growth too.

## 8. Limitations

- ASERT: miners react instantly; no network latency, orphans or selfish mining; on-off miners
  follow a fixed threshold, not a price process.
- Medians: one transaction kind (plain 2→2) in the dynamics, perfectly rational miners, users
  without fee escalation after submission; the absolute load figures use the mix of §3.1.
- Costs: the "design" profile is the single-threaded estimate on the build server's Broadwell
  cores; desktop and cloud figures are not measured; the "loaded" profile is an upper bound from
  a shared server. Prices of XKD are unknown: the results are break-even prices, not forecasts.
- Phone and ARM figures in §5 are unmeasured.
