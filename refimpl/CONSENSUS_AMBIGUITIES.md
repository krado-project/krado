# Ambiguities in spec 05 §5.6–§5.8 (and the §5.1 parameters they use)

Found while writing `refimpl/consensus_math.py` from the spec alone. Each entry
says what two careful independent implementations could do differently, and
proposes wording. Severity:

- **High**: reachable on a normal chain, so implementations would split.
- **Medium**: reachable only at the edges (genesis, empty epochs, error paths).
- **Low**: integer width or behaviour that is unreachable in practice but undefined.

Nothing below contradicts the vectors in `crates/kd-consensus/tests/vectors/math.json`.
All 1513 entries pass against this reference implementation.

---

## §5.6 Difficulty and time

### A1 (High): which median the MTP rule uses when the count is even
`timestamp > median(timestamps of the last min(h, MTP_WINDOW) blocks)`. For
`h = 2, 4, 6, 8, 10` the list has an even length. The only `median` the spec
defines is in §5.8 under "Medians", where even length means `floor((a+b)/2)`,
and that paragraph is about weight windows. Implementations could reasonably use:
- the §5.8 rule (floor of the mean of the two middle values),
- the lower middle `s[n/2 − 1]`,
- the upper middle `s[n/2]` (what Bitcoin's `GetMedianTimePast` does).

Example: with prior timestamps `[100, 103]`, a block at `t = 101` is valid
under the lower-middle rule, invalid under the §5.8 rule (101 is not > 101) and
invalid under Bitcoin's rule (not > 103). Blocks 2–10 are mined right after
launch, so this would actually happen.
**Fix:** say explicitly which median applies to timestamps, for example "using
the `median` of §5.8", or "`sorted[n/2]`".

### A2 (Medium): the MTP rule at h = 0 and what "the last min(h, ·) blocks" refers to
For `h = 0` the list is empty and its median is undefined. Presumably genesis
is exempt (§5.11), but §5.6 does not say so. The text also does not say outright
that `h` is the height of the block being validated (so the list is blocks
`h−min(h,11) … h−1`). That reading is the only consistent one, but it should be
stated.

### A3 (Medium): "nothing can be mined before GENESIS_TIME" reads like a rule but is not one
The sentence describes a consequence, not a check. `target(1)` depends only on
the genesis timestamp, so it equals `T_A` whatever block 1's own time is. And
block 1 only needs `timestamp > t_0` and `≤ local_time + FTL`. So block 1 can
be mined at full difficulty `T_A` up to `FTL` before `GENESIS_TIME` if
`t_0 = GENESIS_TIME`, or earlier if the genesis timestamp is earlier. One
implementer may add a rule `timestamp ≥ GENESIS_TIME` (or `> GENESIS_TIME`) and
another may not.
**Fix:** either add an explicit rule or reword the sentence as informative. Also
state how the genesis header timestamp relates to `GENESIS_TIME`. The ASERT
anchor uses the constant `GENESIS_TIME − BLOCK_TIME`, not the genesis header's
timestamp. These agree only if §5.11 fixes `t_0 = GENESIS_TIME`.

### A4 (Low): what happens if the signed 64-bit exponent overflows
The spec computes `((t_h − t_A − BLOCK_TIME·(h+1)) · 65536) / ASERT_HALF_LIFE`
in signed 64-bit. The product overflows once `|t_h − t_A − 120(h+1)| ≥ 2^47`
seconds (about 4.5 million years), and `BLOCK_TIME·(h+1)` overflows once
`h ≥ 2^63/120`. The spec does not say whether the result wraps, saturates, or
makes the block invalid. With FTL/MTP-bounded timestamps none of this is
reachable. The spec also does not say what integer type the header timestamp
has, or how it is converted to i64. The reference implementation raises
`SpecOverflow` in this case. An implementation using arbitrary precision would
silently compute the "right" answer, and one using wrapping arithmetic a
different one.
**Fix:** state the timestamp type, and say that the expression is computed
exactly (it always fits i64 for valid timestamps), or that the block is
invalid on overflow.

### A5 (Low, not an ambiguity): checks that pass
- **u64 factor.** "u64 arithmetic as in the reference" does not change the
  result. An exhaustive check over `frac ∈ [0, 65535]` shows the polynomial's
  largest intermediate is 18 446 563 080 438 344 768 < 2^64, so exact and u64
  arithmetic agree.
- **The `shifts ≥ 256` and `shifts ≤ −256` branches** agree with the exact
  formula plus the clamp. `T_A ≥ 1` and `factor ≥ 65536` force overflow above
  `MAX_TARGET`. `num < 2^273` forces `next ≤ 1`, which clamps to 1. The
  branches are shortcuts, not a different rule.
- **Truncating vs floor division.** These differ for negative exponents, and
  the spec correctly says "truncating". 308 of the 1344 project vectors and
  10 481 of the 14 000 BCH vectors would fail with floor division, so the
  vectors pin this down.
- **Equivalence with BCH.** The spec writes `(num << s) >> 16`, or
  `(num >> −s) >> 16` for negative `s`. BCH writes `num >> (16 − s)` or
  `num << (s − 16)`. These are equal for every `s`, because a floor of a floor
  is a floor.

## §5.7 Emission and coinbase

### B1 (Medium): which transactions count for "epoch E contained no transaction"
"At the first block of epoch E+1, if epoch E contained no transaction,
`AGG[E+1] += AGG[E]`." Questions:
- Does a coinbase count? It probably does not, because otherwise every epoch
  would contain a transaction.
- Do epoch proofs count?
- Do only note-creating transactions count, which is what actually makes an
  epoch provable?
- What happens to an epoch that has transactions but is never proven? Its AGG
  stays stranded forever. That may be intended, but the spec should say so.
- Ordering is unspecified relative to the block's own `AGG[E_i] ← 0` and
  `AGG[epoch(h)] += agg(h)`. The two updates commute, and `EPOCH_MIN_DEPTH`
  stops the first block of E+1 from proving E, so this is harmless. Still,
  stating the order makes implementations easier to compare.
**Fix:** define "transaction" here, for example as a non-coinbase transaction
in any block of the epoch, and fix the order of the state updates.

### B2 (Low): order of operations in `base(h)`
`base_full(h) · min(h, SLOW_START) / SLOW_START` must be multiply-then-floor-divide.
Dividing first (`base_full / SLOW_START · min(h, ·)`) gives different results.
For example, at `h = 5039` with `G = 0` the correct value is
`17 588 695 531 311`, while dividing first gives `17 588 695 531 056`. The
vectors pin this down. Saying "`floor(base_full · min(h,S) / S)`" removes all
doubt.

### B3 (Low): "G never becomes negative": a validity rule or an invariant?
`G(h+1) = G(h) + Σv − fees + agg − Σ AGG_before` uses a signed delta. By value
conservation `G` cannot go negative on a valid chain, but the spec does not say
whether an implementation should reject a block whose delta would make `G`
negative, or treat that as an internal error. Implementations that assert (and
crash) or saturate at 0 behave differently on an adversarial or buggy input.
**Fix:** say "a block for which `G(h+1) < 0` is invalid", or say that it cannot
happen and why.

### B4 (Low): `F_min(h)` in `incl_i`, and `G`/`M_L` at the anchor height
`incl_i` uses `F_min(h)` of the including block, while implied fees use
`F_min(anchor_height)`. `F_min(anchor_height)` needs `G(anchor_height)` (the
value *before* the anchor block) and `M_L(anchor_height)`. The definitions do
determine these values, but this is a likely off-by-one: an implementation
might use the state *after* the anchor block. One sentence would remove the
risk.

## §5.8 Weight, penalty and fees

### C1 (Low): integer width for `F_min`
§5.7 says "all values u128". `FEE_DEN · M_L²` exceeds 2^128 once
`M_L > ~5.8·10^17`. `M_L` has no explicit upper bound (it can grow 1.4× per
half-window), and the project vectors include `M_L = 2^64 − 1` (expected
`F_min = 1`). A u128 implementation would overflow or panic where a U256 one
returns 1. The weight type (u64?) is also not stated.
**Fix:** state that weights are u64 and that `F_min` is computed exactly (≥ 139
bits needed), or bound `M_L`.

### C2 (Low): `penalty` outside its domain
For `W > 2M`, `2MW − W²` is negative. With unsigned arithmetic this
underflows; with signed arithmetic the floor of a negative number gives a
negative reward. The block is invalid anyway (`block_weight ≤ 2·M_S`), but the
spec does not say that this validity check happens before the reward is
computed. With `M = 0`, which cannot happen since `M_S ≥ Z`, the result
divides by zero. The reference implementation raises in both cases. All
penalty vectors stay within `W ≤ 2M`.

### C3 (Low): genesis inside the windows
"Positions before genesis are filled with Z" makes the window
`[h−N, h−1]` clear, and genesis (height 0) contributes its real `block_weight`
and `LTW`. It should be stated that genesis is a real block for this purpose.
Some may read §5.11's "no PoW" as "no weight" and fill its position with `Z`.
Usually the two readings give the same medians: the genesis weight is far
below `Z`, and `M_S`/`M_L` take `max(Z, ·)`. They differ when the genesis value
is one of the two middle elements while the other middle element `x` is large.
Then one reading gives `floor((w_0 + x)/2)` and the other `floor((Z + x)/2)`,
and both can exceed `Z`. This needs many blocks lighter than genesis and many
much heavier than `Z` in the same window. So the split is reachable, though it
is an unlikely edge case.

### C4 (Not an ambiguity; note on the vectors)
`padded_median` vectors supply `recent` oldest-first and expect the *last*
`window` values to be used, with Z prepended. This matches the spec. The JSON
ordering convention is a harness detail, not a consensus rule.

---

## Summary of proposed edits
1. §5.6: state the median rule for MTP (A1), the h = 0 exemption (A2),
   whether `timestamp ≥ GENESIS_TIME` is a rule, and that the genesis timestamp
   equals `GENESIS_TIME` (A3), the timestamp type and overflow behaviour (A4).
2. §5.7: define "contained no transaction" and the order of AGG updates (B1);
   write `floor(·)` explicitly in `base` (B2); say whether `G < 0` makes a block
   invalid (B3); say "G before the anchor block" for `F_min(anchor_height)` (B4).
3. §5.8: give the integer widths for weights and for `F_min` (C1); order
   the `W ≤ 2·M_S` check before the reward computation (C2); state that
   genesis's real weight is used in the windows (C3).
