# Aggregator economics of Q128 epoch proofs

State: the parameters after D390–D396 — transaction AIR without owner type 1 and the signature
slot (D390, D391), weights and `WITNESS_MAX` of D392, leaf profile `[16, 11, 18, 17, 12]` and keys of
D393–D394, node proofs `log_blowup` 3, 162 queries (D386), `MAX_EPOCH_PROOF_BYTES` 3 955 917 and
`EPOCH_PROOF_WEIGHT` 1 200 000 (D395). This note computes the aggregators' income and proving cost
per epoch and lists levers that cut the cost, with numbers, **no decision and no protocol change**.
Labels: **M** = measured (where), **C** = computed (from what), **A** = assumed. Every C number below
is printed by `python3 -I docs/sims/aggregator_econ.py` (deterministic, a few seconds).

**What changed against the D389 version of this note** (522 box-hours at 23 tx per `Z`, in the git
history): a plain 2→2 weighs 138 544 instead of 167 831, so a full block at `Z` carries 28
transactions instead of 23; the leaf proves in 42.0 s instead of 65 s. The cost of a full epoch goes
**up** (593.8 against 522.5 box-hours, 25 against 22 boxes), because every extra transaction adds
half an inner node, the dominant cost; the cost per transaction goes **down** (106 against 114
box-seconds). The payout of a full block at `Z` stays ≈ 539 XKD (more transactions at a lower fee
each), so the break-even price of a full chain rises by ≈ 14 % (§4); at 41 tx per block it falls
by ≈ 8 %, as 41 transactions now need a smaller median. The levers keep their order, but a third
leaf slot no longer fits the leaf profile (§5 (a)).

## 1. The rule (D367, D388, D392, D395)

- **Accrual.** Every block `h ≥ 1` adds `agg(h) = ⌊3 · base'(h) / 100⌋ + ⌊fees(h) / 2⌋` to the pool
  `AGG[E]` of its epoch (`kd_consensus::reward::agg_accrual`, constants
  `AGG_EMISSION_SHARE_PERCENT` 3 and `AGG_FEE_SHARE_DIVISOR` 2 in `params.rs`; spec 05 §5.1, §5.7).
  `base'` is the base reward after slow start and penalty; both parts come out of the miner's cap
  (`miner = base' + fees − agg + incl`, `reward_split`), so the emission is unchanged.
- **Inclusion fee.** The block that claims `E` pays its miner `incl = min(AGG[E], F_min ·
  EPOCH_PROOF_WEIGHT)` and the provers `payout = AGG[E] − incl` (`econ.rs`, header rule 4).
  With `F_min = ⌈FEE_NUM · base_full · Z / (FEE_DEN · M_L²)⌉` per weight unit (`weight.rs::f_min`;
  `FEE_NUM / FEE_DEN` = 10 / 1000, `Z` = 4 000 000) and `M_L = Z`, `F_min = R / (100 · Z)` and
  `incl = 0.003 · R` (C; `R` = `base_full`): 0.0645 XKD at year 1, ≈ 0.01 % of the payout.
- **Fees.** A plain 2→2 weighs 138 544 (D392), 28 per `Z`; at the floor (tier 1) and `M_L = Z` it
  pays `138 544 · R / (100 · Z) = 0.000346 · R` (C), half of it to the aggregators. Above `Z`
  the floor falls as `1 / M_L²`.
- **No rollover** (D71): every epoch pays its own `AGG[E]`, empty or not. The payout is split over
  the payee positions by the fixed work units of 04 §4.5.7 (redistribution only, not analysed).

## 2. Income per epoch at year 1 (C)

Epoch 365 (the first of year 2 after genesis; 05 §5.7 iterated block by block from `G = 0`, every
block claimed, no penalty): emission of the epoch 15 483 XKD, `R` = 21.49 XKD per block at its end.
Loads are blocks of plain 2→2 transactions at tier 1; 41 tx per block needs `M_L ≈ 41 · 138 544
≈ 1.42 Z` (C; D385: 1.72 Z), reached only after the long-term median has grown (05 §5.8).

| load | `M_L` / `Z` | 3 % of `base'` | 50 % of fees | `incl` | **payout** (XKD) |
|---|---|---|---|---|---|
| empty chain | 1.00 | 464.50 | 0 | 0.0645 | **464.4** |
| 28 tx / block (full at `Z`) | 1.00 | 464.50 | 75.08 | 0.0645 | **539.5** |
| 41 tx / block (Monero-like) | 1.42 | 464.50 | 54.43 | 0.0319 | **518.9** |

The fee part is 14 % of the payout at 28 tx per block and 10 % at 41: the emission part dominates,
and at 41 tx per block the larger median lowers the floor more than the extra transactions add.
Against D389 the full-block fee part is unchanged within 0.5 % (28 lighter transactions instead of
23); at 41 tx it is higher (54.43 against 44.94 XKD), because the median needed is smaller.

## 3. Cost per epoch (C from M unit costs)

**Unit costs** (M, docs/benchmarks/epoch-q128.md §7.4: `epoch-tool bench --set v1 --levels 2`,
24 threads, a 32-vCPU x86-64 box with AVX-512, 256 GB, shared, load 7.7 rising to 22–25, default
target): leaf `L2` 42.0 s, inner `I_2` 170.0 s, chain step 169.3 s (the means §7.7 uses); one proof
at a time per box (a node proof used ≈ 22 of 32 vCPUs at D389, §6.4; process peak 29.2–29.7 GB for
the leaf, 56.0–57.2 GB for a node proof, §7.4).

**Counts** (C, packing v1 of 04 §4.5.3 run over 720 blocks of plain 2→2 transactions; A: every
coinbase has ≤ 2 outputs and ≤ 2 maturing commitments, so no `CL` leaves, and no 8→2). `L2`
carries two transactions and the block boundaries between them; an empty epoch packs its 721
boundaries into `BL` leaves. Inner positions are `Σ_{k=2}^{d} ⌈n / 2^(k−1)⌉`, padded positions
(one child) included — a few more than `n − 1`.

| load | leaves `n` | inner nodes | root level `d` | **box-hours** | boxes for 24 h |
|---|---|---|---|---|---|
| empty chain | 23 (`BL`) | 24 | 6 | **1.4** | 1 (6 % busy) |
| 28 tx / block | 10 080 (`L2`) | 10 083 | 15 | **593.8** | 25 |
| 41 tx / block | 14 760 (`L2`) | 14 764 | 15 | **869.4** | 37 |

These agree with epoch-q128.md §7.7 (593.6 h / 25, 869.2 h / 37; it counts `n − 1` inner nodes).
Inner nodes are 80 % of the cost at both loads (C: 10 083 · 170 s of 593.8 h; 71 % at D389, when
the leaf took 65 s). Per transaction ≈ 0.5 leaf + 0.5 inner node ≈ 106 box-seconds (C; 114 at
D389). The critical path after the last leaf is 14 inner levels · 170 s ≈ 0.66 h: the 24-h epoch is
a throughput problem, not a latency one. The inner time of §7.4 carries the load of a shared box;
the quiet D396 run of epoch-q128.md §7.8 measures 166.1 s with the default build, which gives
584.0 h / 25 boxes and 855.1 h / 36 (§5 (c)).

## 4. Break-even coin price at year 1 (C; box-hour prices A)

Break-even USD per XKD = box-hours (§3) · price per box-hour / payout (§2). The box-hour prices
are **assumptions** for a 32-vCPU / ≥ 64 GB machine (a node proof peaks at 56–57 GB, §7.4 of
epoch-q128.md; 64 GB is not tested); no price was measured.

| load | $0.50 / box-h | $1.00 / box-h | $2.00 / box-h | $4.00 / box-h |
|---|---|---|---|---|
| empty chain | 0.0016 | 0.0031 | 0.0062 | 0.012 |
| 28 tx / block | 0.55 | 1.10 | 2.20 | 4.40 |
| 41 tx / block | 0.84 | 1.68 | 3.35 | 6.70 |

D389 (23 / 41 tx per block at $1 / box-hour): 0.97 / 1.83. The full chain at `Z` now needs a ≈ 14 %
higher price (more proving for the same payout); the 41-tx chain ≈ 8 % less (less proving per
transaction and a higher fee part).

Scaling: the price scales with `1 / R` (C: the payout is ≈ 3 % of `720 · R` plus a fee part also
∝ `R`), so year 4 (`R` ≈ 4.78) costs ×4.5 and the tail (`R` = 0.6) ×36 of these numbers. Per
transaction the floor fee pays its own proof only above `106 s · price / (3600 · 0.5 · 0.000346 ·
R)`: $7.9 per XKD at $1 / box-hour and year 1 (C; $7.0 at D389), i.e. any load is carried by the
emission share.

## 5. Levers that cut the proving cost

Inputs (M, `epoch-tool shapes` and `epoch-tool keygen`, epoch-q128.md §7.1–§7.3, D393): `L2` has
1 022 437 ALU operations = 226 084 of 2^18 ALU rows (86 %) and 66 727 of 2^17 permutation rows
(51 %) in the leaf profile `[16, 11, 18, 17, 12]` (`LEAF_V1`, `crates/kd-epoch/src/system.rs`;
D386: `[17, 12, 19, 17, 12]`); `I_3` 4 198 015 ALU operations = 933 512 of 2^20 ALU rows (89 %)
and 418 902 of 2^19 permutation rows (80 %) in the inner profile `[12, 9, 20, 19, 14]`. Profiles
are strict (`profile.rs`: every relation of a family is padded to the same heights), so a node's
prove time depends on its profile, not on how full the tables are; it changes only when a table
must grow a height step. Box-hours per epoch below: `docs/sims/aggregator_econ.py`, "Levers" table
(C), with the stated prove times (A). All of (a) and (b) change relations, keys, `VK_C` and
packing v1: consensus changes, listed here only for their cost.

**(a) More transaction proofs per leaf.** Almost all of a leaf is its in-circuit verifiers of the
two transaction proofs (04 §4.5.5), so ALU and permutation rows grow ≈ linearly with the number
`k` of transaction slots (A). The leaf profile of D393 is the smallest that fits two slots, so a
third slot no longer fits it: 339 126 ALU rows need 2^19 (C), the height of the D386 leaf, which
proved in 65 s (M, epoch-q128.md §6.4). Leaf times below: 65 s at ALU 2^19, ×2 per further height
step (A).

| leaf | ALU / permutation rows (C, linear A) | heights ALU / perm. | leaf time (A) | box-hours 28 / 41 tx per block (C) |
|---|---|---|---|---|
| `k` = 2 (D393) | 226 084 / 66 727 | 2^18 / 2^17 | 42.0 s (M) | 593.8 / 869.4 |
| `k` = 3 | 339 126 / 100 090 | 2^19 / 2^17 | 65 s | 438.9 / 642.6 (−26 %) |
| `k` = 4 | 452 168 / 133 454 | 2^19 / 2^18 | 130 s (×2) | 420.2 / 615.2 (−29 %) |
| `k` = 8 | 904 336 / 266 908 | 2^20 / 2^19 | 260 s (×4) | 301.2 / 441.0 (−49 %) |

The gain comes from the inner nodes (one per leaf), not from the leaves: inner nodes fall as
`1 / k` while the leaf time grows. At D389 the third slot fitted the leaf profile (−33 %); now it
costs one ALU height step and gives −26 % if the leaf then proves like the D386 leaf.

**(b) Inner nodes of arity 4.** An inner node is dominated by its two child verifiers (`I_3`:
89 % of a 2^20 ALU table), so four children need ≈ 2 × 933 512 rows: ALU 2^21 at 89 %,
permutation 2^20 at 80 % (C, linear A). Inner nodes fall from 10 083 to 3 362 (28 tx per block, C)
while each costs ×1.6–×2 (A: ×2 for a doubled trace; ×1.6 if it scales like the measured LDE
doubling lb3 → lb4 of `I_2`, 237 → 364 s, epoch-q128.md §6.3, D386). Box-hours 435.2 / 637.1 (×2)
or 371.7 / 544.1 (×1.6), i.e. −27 % to −37 % (C). Prover RAM roughly doubles (≈ 115 GB per
process, A). With `k` = 3: 333.1 / 487.7 (×2) or 290.8 / 425.7 box-hours (×1.6), −44 % to −51 % (C).

**(c) A `-C target-cpu=native` build of the prover.** This is the build an operator makes on their
own machine; the published builds are the default-target and x86-64-v3 flavours. For transaction
proofs the native build proves ×3.8 (2→2) to ×4.3 (8→2) faster than the default x86-64 target at
12 threads and ×5.9 / ×6.2 on one thread (M, q128.md §10, a quiet 32-vCPU box with AVX-512, D396);
the sizes do not depend on the build. The node benches of §3 use the default target. **Measured
for the epoch prover at D396** (M, epoch-q128.md §7.8, the same quiet box, default → native →
default at 24 threads): the native build proves ×5.51–×5.57 faster for the leaf, ×6.01–×6.17 for
`I_2` and ×6.02–×6.08 for a chain step than the default build in the same conditions; keys and
`VK_C` are identical and all proofs verify. Today's epoch with it (C):
- the native times themselves (7.66 / 27.28 / 27.20 s): **97.9 box-hours / 5 boxes** at 28 tx per
  block, **143.3 / 6** at 41, ÷6.07 against §3; break-even at $1 / box-hour $0.18 / $0.28 per XKD;
- the same-run factors applied to the unit times of §3: 98.3–100.6 box-hours (5 boxes) at 28 tx,
  143.9–147.3 (6–7) at 41, ÷5.9–÷6.0; $0.18–$0.19 / $0.28 per XKD.

The quiet default times of the same run (42.4 / 166.1 / 164.2 s) give 584.0 / 855.1 box-hours
(25 / 36 boxes), 1.7 % below §3: the unit times of §3 stay the base of this note.

No protocol change: the keys and proofs do not depend on the build.

**(d) Other levers the code makes cheap.**
- *Fill the box.* A node proof used 22 of 32 vCPUs on average (M at D389, epoch-q128.md §6.4) and a
  prover process peaks at 56–57 GB of 256 GB (§7.4): two provers with 16 threads each per box could
  gain up to 32 / 22 = ×1.45 in throughput (C upper bound; not measured). Software only.
- *Work units.* `U_LEAF` / `U_INNER` = 2 / 5 (0.40) against a measured 42.0 / 170.0 s (0.25; 0.40
  at D389): redistribution, no cost change.

**Summary (C, 28 tx per block, 593.8 box-hours with the default build).** (c) native build: ÷6.07
→ 97.9 box-hours with the native times measured at D396, ÷5.9–÷6.0 with the same-run factors, no
protocol change; (d) two provers per box: up to ÷1.45, software only; (a)
`k` = 3: −26 % (was −33 %: the third slot now costs a height step); (b) arity 4: −27 % to −37 %;
(a)+(b): −44 % to −51 %. The software levers multiply with the protocol ones.

## 6. The experiment that measures the best lever

The native build (c) is the largest lever without a consensus change; its factor is measured on
the current keys (epoch-q128.md §7.8: `epoch-tool bench --set v1 --levels 2`, default → native →
default on one quiet box), on one machine with AVX-512 and one run per build. The best
protocol lever by the estimates of §5 is then (b) with ×1.6, or (a)+(b): build an `L3` stand-in
leaf (three 2→2 verifier slots) with the `leaf_counts` harness, read its ALU and permutation counts
against 2^19 · 4 and 2^17, and prove it beside `L2` in `epoch-tool bench` (prove time, peak RSS):
the −26 % of (a) holds if `L3` proves in ≈ 65 s.
