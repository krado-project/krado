"""Q6: fees, weight, capacity, node load and the median/penalty dynamics (spec 05 §5.8).

Static tables (fees in XKD, capacity, bandwidth and storage, spam cost) from the consensus
formulas of the Python reference, plus a block-by-block simulation of the medians M_S / M_L with
rational miners under a spam attack and under organic growth.

Miner model: the miner keeps 99 % of the post-penalty base reward (1 % goes to the aggregator)
and 75 % of the fees (25 % to the aggregator), so it includes a transaction above the median
only while 0.75 · fee ≥ 0.99 · (increase of the penalty). Transactions are discrete
(2→2 with channel outputs, 65 943 weight units each), included highest tier first, FIFO within
a tier. The reward cancels out of the decision (fee and penalty are both proportional to it), so
the dynamics hold at every emission level; costs are reported in block rewards R and in XKD.

Deterministic (fixed seeds). Run:  python3 -I docs/sims/fee_weight_sim.py [--quick]
Output: Markdown on stdout (kept in docs/sims/out/fee_weight_sim.txt).
"""
import bisect
import math
import os
import random
import sys

sys.dont_write_bytecode = True   # no __pycache__ next to the scripts
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import simlib as sl  # noqa: E402
from simlib import cm  # noqa: E402

QUICK = "--quick" in sys.argv
Z = cm.Z
TIERS = cm.FEE_TIERS
W_TX = sl.nominal_weight(2, 0)               # 65 943
W_BASE = 16 * (213 + 60)                     # header + a small coinbase at PERM_MULT


# ----------------------------------------------------------------------------------------------
# Static tables
# ----------------------------------------------------------------------------------------------
def table_kinds():
    print("## 1. Transaction weights and block capacity\n")
    print("| kind | permanent bytes | nominal weight | witness share of weight | per block at Z "
          "| per day at Z | per block at 2·Z (max at M_S = Z) |")
    print("|---|---|---|---|---|---|---|")
    for name, n_in, fc, _ in sl.KINDS:
        size = sl.tx_size(n_in, fc)
        w = sl.nominal_weight(n_in, fc)
        wit = math.ceil(sl.WITNESS_MAX[0 if n_in == 2 else 1] / cm.WITNESS_DISCOUNT)
        print("| %s | %d | %d | %.0f %% | %d | %d | %d |"
              % (name, size, w, 100 * wit / w, (Z - W_BASE) // w, (Z - W_BASE) // w * 720,
                 (2 * Z - W_BASE) // w))
    print("| mix (68 %% 2→2, 17 %% 2→2 + first contact, 15 %% 8→2) | %.0f | %.0f | | %.0f | %.0f "
          "| %.0f |" % (sl.PERM_BYTES_PER_TX, sl.WEIGHT_PER_TX, (Z - W_BASE) / sl.WEIGHT_PER_TX,
                        (Z - W_BASE) / sl.WEIGHT_PER_TX * 720,
                        (2 * Z - W_BASE) / sl.WEIGHT_PER_TX))
    print("\nWITNESS_MAX vs measured proofs: 2→2 max 229 116 B (WITNESS_MAX 252 314, +10.1 %%), "
          "8→2 max 276 428 B (306 381, +10.8 %%); a proof is charged WITNESS_MAX/%d whatever its "
          "size.\n" % cm.WITNESS_DISCOUNT)


def table_fees(starts, means, fee_nums=(4, 10, 20)):
    print("## 2. Fees in XKD (M_L = Z)\n")
    print("`F_min = FEE_NUM/FEE_DEN · base_full · Z / M_L²` per weight unit. Year y = the "
          "reward at the start of year y (year 0 after slow start: ≈ 35.2 XKD).\n")
    for fn in fee_nums:
        print("**FEE_NUM/FEE_DEN = %d/1000%s**\n" % (fn, " (baseline of the analysis)" if fn == sl.FEE_NUM_V0 else (" (adopted, D148)" if fn == cm.FEE_NUM else "")))
        print("| year | base reward | F_min (atomic/unit) | 2→2 tier 1 / 2 / 3 / 4 | "
              "2→2 + first contact, tier 1 | 8→2, tier 1 | fee to fill Z, % of R |")
        print("|---|---|---|---|---|---|---|")
        for y in (0, 1, 2, 4, 6, 9):
            bf = starts[y][0]
            f = sl.f_min_coins(bf, fee_num=fn)
            w22 = sl.nominal_weight(2, 0)
            print("| %d | %.2f | %.0f | %s | %.6f | %.6f | %.1f %% |"
                  % (y, bf, f * sl.COIN,
                     " / ".join("%.6f" % (t * f * w22) for t in TIERS),
                     f * sl.nominal_weight(2, 1), f * sl.nominal_weight(8, 0),
                     100 * fn / 1000))
        print()


def table_load():
    print("## 3. Node load by transaction rate (mix of §1)\n")
    print("Each node downloads every transaction (proof included) once and uploads it once on "
          "average (+1 % TLS/TCP, `benchmarks/bandwidth.md`); blocks are compact (≈ 1 KB). "
          "Witnesses are kept until the claim of their epoch is PRUNE_DEPTH deep: on average "
          "≈ 360 + 60 + 1 440 blocks plus the proving delay (assumed 0.5 day) ≈ 3.1 days. "
          "Verification: 15.3 / 19.1 ms per 2→2 / 8→2 proof on one server core. "
          "Aggregation: ≈ 31 core-s per transaction (design estimate, `state-proofs.md` §5.2).\n")
    print("| tx/day | tx/block | weight needed (× Z) | bandwidth in+out | per day in+out | "
          "witness store (pruned) | HISTORY growth per year | snapshot growth per year | "
          "verify core-s/day | aggregation cores (24/7) |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for tpd in (1_000, 5_000, 25_000, 43_000, 100_000, 250_000, 1_000_000):
        per_block = tpd / 720
        wneed = (per_block * sl.WEIGHT_PER_TX + W_BASE) / Z
        wire = sl.WITNESS_BYTES_PER_TX + sl.PERM_BYTES_PER_TX
        day_io = 2 * 1.01 * tpd * wire + 2 * 720 * 1100
        mbit = day_io * 8 / 86400 / 1e6
        wstore = tpd * sl.WITNESS_BYTES_PER_TX * 3.1
        hist = 365 * (tpd * sl.PERM_BYTES_PER_TX + 720 * (sl.HEADER_BYTES + sl.SIGMA_BYTES))
        snap = 365 * tpd * sl.NULLIFIERS_PER_TX * sl.SNAPSHOT_BYTES_PER_NF
        ver = tpd * sl.VERIFY_S_PER_TX
        agg = tpd * 31 / 86400
        print("| %s | %.1f | %.2f | %.2f Mbit/s | %s | %s | %s | %s | %.0f | %.1f |"
              % (format(tpd, ","), per_block, wneed, mbit, sl.human_bytes(day_io),
                 sl.human_bytes(wstore), sl.human_bytes(hist), sl.human_bytes(snap), ver, agg))
    print("\nAn archival node additionally keeps every witness: %s per 1 000 tx/day per year, "
          "plus %s of epoch proofs per year.\n"
          % (sl.human_bytes(365 * 1000 * sl.WITNESS_BYTES_PER_TX),
             sl.human_bytes(365 * sl.EPOCH_PROOF_BYTES)))


def table_spam(starts, fee_nums=(4, 10, 20)):
    print("## 4. Cost of keeping every block full at Z (no growth)\n")
    print("Filling to Z needs no penalty, only the fee: `t · F_min · Z = t · FEE · R` per block "
          "(`FEE = FEE_NUM/FEE_DEN`, at M_L = Z). Load imposed: ≈ 60 tx/block = 43 000 tx/day "
          "(row 43 000 of §3).\n")
    print("| FEE | tier multiplier | cost per day (R) | per day, year 0 | year 4 | tail (year ≥ 9) | "
          "of which to aggregators (25 %) |")
    print("|---|---|---|---|---|---|---|")
    for fn in fee_nums:
        for t in (1, 5):
            r_per_day = 720 * t * fn / 1000
            print("| %d/1000 | ×%d | %.2f R | %.0f XKD | %.1f XKD | %.2f XKD | %.2f R |"
                  % (fn, t, r_per_day, r_per_day * starts[0][0], r_per_day * starts[4][0],
                     r_per_day * 0.6, r_per_day / 4))
    print()


# ----------------------------------------------------------------------------------------------
# Median / penalty dynamics
# ----------------------------------------------------------------------------------------------
class Medians:
    """M_S and M_L of 05 §5.8 maintained incrementally (sorted windows)."""

    def __init__(self, k=sl.SHORT_TERM_CAP_V0, long_window=cm.LONG_WINDOW, short_window=cm.SHORT_WINDOW):
        self.k = k                            # M_S <= k · M_L (spec: 10 since D149, was 50)
        self.nl, self.ns = long_window, short_window
        self.ltw = [Z] * long_window          # FIFO (as a ring) of LTW values
        self.ltw_sorted = [Z] * long_window
        self.sw = [Z] * short_window
        self.sw_sorted = [Z] * short_window
        self.i_l = 0
        self.i_s = 0

    @staticmethod
    def _median(s):
        n = len(s)
        return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) // 2

    def m_l(self):
        return max(Z, self._median(self.ltw_sorted))

    def m_s(self):
        return min(max(Z, self._median(self.sw_sorted)), self.k * self.m_l())

    def push(self, weight):
        ml = self.m_l()
        ltw = min(weight, 14 * ml // 10)
        old = self.ltw[self.i_l]
        del self.ltw_sorted[bisect.bisect_left(self.ltw_sorted, old)]
        bisect.insort(self.ltw_sorted, ltw)
        self.ltw[self.i_l] = ltw
        self.i_l = (self.i_l + 1) % self.nl
        old = self.sw[self.i_s]
        del self.sw_sorted[bisect.bisect_left(self.sw_sorted, old)]
        bisect.insort(self.sw_sorted, weight)
        self.sw[self.i_s] = weight
        self.i_s = (self.i_s + 1) % self.ns


def w_end(fee_per_tx_r, m):
    """Largest end weight of the last included transaction such that its penalty increase is
    covered: 0.99 · R · (max(0, W−M)² − max(0, W−w−M)²) / M² ≤ 0.75 · fee (R = 1)."""
    phi = 0.75 * fee_per_tx_r / 0.99
    a = m * math.sqrt(phi)                 # case: the transaction straddles M
    if a <= W_TX:
        return m + a
    return m + (phi * m * m + W_TX * W_TX) / (2 * W_TX)


def build_block(queues, m_s, m_l, fee):
    """Fill one block from the per-tier queues (lists of counts by tier). Returns (weight,
    fees in R, txs per tier)."""
    f_min_r = fee * Z / (m_l * m_l)           # F_min / R per weight unit
    w = W_BASE
    fees = 0.0
    taken = [0, 0, 0, 0]
    for t in (3, 2, 1, 0):
        if queues[t] <= 0:
            continue
        phi = TIERS[t] * f_min_r * W_TX
        end = min(w_end(phi, m_s), 2 * m_s)
        if end < m_s:
            end = m_s
        k = int((end - w) // W_TX)
        if k <= 0:
            continue
        k = min(k, queues[t])
        queues[t] -= k
        taken[t] += k
        w += k * W_TX
        fees += k * phi
    pen = 0.0
    if w > m_s:
        pen = ((w - m_s) / m_s) ** 2
    return w, fees, pen, taken


def spam_run(fee, tier, days, after_days=3, organic_tpd=5000, k=50):
    """An attacker keeps an unlimited backlog at `tier` for `days`; organic users submit
    `organic_tpd` tier-1 transactions per day throughout."""
    med = Medians(k)
    queues = [0, 0, 0, 0]
    rng = random.Random(7)
    fees_att = 0.0
    total_w = 0
    snaps = {}
    max_ms = Z
    n_blocks = int((days + after_days) * 720)
    back_to_z = None
    for b in range(n_blocks):
        spam_on = b < days * 720
        if spam_on:
            queues[tier] = 10 ** 9
        elif b == days * 720:
            queues[tier] = 0
        lam = organic_tpd / 720
        queues[0] += int(lam) + (1 if rng.random() < lam - int(lam) else 0)
        m_s, m_l = med.m_s(), med.m_l()
        w, fees, pen, taken = build_block(queues, m_s, m_l, fee)
        if spam_on:
            f_min_r = fee * Z / (m_l * m_l)
            fees_att += taken[tier] * TIERS[tier] * f_min_r * W_TX
            total_w += w
        med.push(int(w))
        max_ms = max(max_ms, m_s)
        day = (b + 1) / 720
        for d in (1, 3, 7, 14, 30, 60, 90, 180):
            if b + 1 == d * 720:
                snaps[d] = (m_s, m_l, w)
        if not spam_on and back_to_z is None and med.m_s() <= 1.05 * Z:
            back_to_z = day - days
    return {"fees": fees_att, "snaps": snaps, "max_ms": max_ms, "total_w": total_w,
            "back": back_to_z, "m_l_end": med.m_l()}


def organic_run(fee, start_tpd=10_000, end_tpd=1_000_000, years=2.0, policy="backlog", k=50):
    """Demand grows exponentially from start_tpd to end_tpd over `years`. Wallets pick the tier
    from the backlog: tier 1 below one block of capacity (M_S), tier 2 below three, else tier 3."""
    med = Medians(k)
    queues = [0, 0, 0, 0]
    rng = random.Random(11)
    n = int(years * sl.BLOCKS_PER_YEAR)
    growth = math.log(end_tpd / start_tpd) / n
    rows = []
    acc = {"tx": 0, "fees": 0.0, "pen": 0.0, "arr": 0, "tiers": [0, 0, 0, 0]}
    for b in range(n):
        tpd = start_tpd * math.exp(growth * b)
        lam = tpd / 720
        k = int(lam) + (1 if rng.random() < lam - int(lam) else 0)
        m_s, m_l = med.m_s(), med.m_l()
        cap = max(1, (m_s - W_BASE) // W_TX)
        backlog = sum(queues)
        if policy == "backlog":
            t = 0 if backlog < cap else (1 if backlog < 3 * cap else 2)
        else:
            t = policy
        queues[t] += k
        acc["arr"] += k
        w, fees, pen, taken = build_block(queues, m_s, m_l, fee)
        acc["tx"] += sum(taken)
        acc["fees"] += fees
        acc["pen"] += pen
        for i in range(4):
            acc["tiers"][i] += taken[i]
        med.push(int(w))
        nb = int(n // 8)
        if (b + 1) % nb == 0:
            rows.append((b + 1, acc["arr"] / nb * 720, acc["tx"] / nb * 720, m_s / Z, m_l / Z,
                         sum(queues) / max(1, cap), acc["fees"] / max(1, acc["tx"]),
                         acc["pen"] / nb, [x / max(1, acc["tx"]) for x in acc["tiers"]]))
            acc = {"tx": 0, "fees": 0.0, "pen": 0.0, "arr": 0, "tiers": [0, 0, 0, 0]}
    return rows


def growth_threshold_table():
    print("## 5. Which tier can grow a block past the median?\n")
    print("A transaction of weight w above the median M costs the miner "
          "0.99 · R · (w/M)² (first one) and pays it 0.75 · t · FEE · R · w · Z / M_L². "
          "At M_S = M_L = M the smallest tier multiplier that pays for one more transaction is "
          "`t* = 1.32 · w / (FEE · Z)`, independent of M:\n")
    print("| FEE | t* for 2→2 (w = 65 943) | 2→2 + first contact (83 863) | 8→2 (82 532) | "
          "lowest tier that grows blocks |")
    print("|---|---|---|---|---|")
    for fn in (4, 5, 10, 20, 40):
        fee = fn / 1000
        ts = [1.32 * w / (fee * Z) for w in (W_TX, sl.nominal_weight(2, 1),
                                               sl.nominal_weight(8, 0))]
        low = next((i + 1 for i, m in enumerate(TIERS) if m >= max(ts)), None)
        print("| %d/1000 | %.2f | %.2f | %.2f | tier %s (×%d) |"
              % (fn, ts[0], ts[1], ts[2], low, TIERS[low - 1]))
    print()


def main():
    starts, means = sl.yearly_rewards(10)
    print("# Fees, weight and medians (Q6)\n")
    print("Emission (all rewards claimed): base_full at the start of year y: " + ", ".join(
        "y%d %.2f" % (y, starts[y][0]) for y in sorted(starts)) + " XKD.\n")
    table_kinds()
    table_fees(starts, means)
    table_load()
    table_spam(starts)
    growth_threshold_table()

    print("## 6. Spam attack: unlimited backlog at one tier (organic 5 000 tx/day at tier 1)\n")
    print("k = the cap M_S ≤ k · M_L (50 before D149, 10 since). M_S, M_L in units of Z at the end of day d; "
          "the largest block is 2 · M_S. cost = the attacker's fees (R = block rewards; "
          "XKD at the tail reward of 0.6).\n")
    print("| FEE | k | tier | days | M_S day 1 / 3 / 7 / 30 | max M_S | M_L at end | "
          "attacker cost (R) | per day (R) | at tail (XKD/day) | witness bytes per node per day | "
          "M_S ≤ 1.05 Z again after |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|")
    cases = [(4, 50, 1, 30), (4, 50, 2, 30), (4, 50, 3, 30), (4, 50, 4, 30),
             (10, 50, 1, 30), (10, 50, 2, 30), (20, 50, 2, 30),
             (4, 10, 3, 30), (10, 10, 2, 30), (10, 10, 4, 30), (4, 5, 3, 30), (10, 5, 2, 30)]
    if not QUICK:
        cases += [(4, 50, 3, 120), (10, 10, 2, 120), (10, 5, 2, 120)]
    for fn, k, tier_no, days in cases:
        r = spam_run(fn / 1000, tier_no - 1, days, k=k)
        s = r["snaps"]
        ms = " / ".join("%.1f" % (s[d][0] / Z) if d in s else "–" for d in (1, 3, 7, 30))
        wit = r["total_w"] / W_TX * 224_100 / days
        print("| %d/1000 | %d | %d | %d | %s | %.1f | %.2f | %.0f | %.0f | %.0f | %s | %s |"
              % (fn, k, tier_no, days, ms, r["max_ms"] / Z, r["m_l_end"] / Z, r["fees"],
                 r["fees"] / days, r["fees"] * 0.6 / days, sl.human_bytes(wit),
                 ("%.2f days" % r["back"]) if r["back"] is not None else "–"))
    print()

    print("## 7. Organic growth\n")
    print("Wallets: tier 1 while the backlog is under one block, tier 2 under three, else "
          "tier 3. Per eighth of the period: offered and mined tx/day, medians (× Z), backlog "
          "(blocks), mean fee per tx (in R) and tier mix of mined transactions.\n")
    runs = [(4, 50, 2.0), (10, 50, 2.0), (10, 50, 1.0), (10, 10, 1.0), (10, 5, 1.0)]
    for fn, k, years in (runs if not QUICK else runs[:1]):
        print("**FEE = %d/1000, k = %d: 10 000 → 1 000 000 tx/day over %g year(s)**\n"
              % (fn, k, years))
        print("| block | offered tx/day | mined tx/day | M_S | M_L | backlog (blocks) | "
              "fee per tx (R) | mean penalty (R) | tiers 1/2/3 |")
        print("|---|---|---|---|---|---|---|---|---|")
        for row in organic_run(fn / 1000, k=k, years=years):
            b, tpd, mined, ms, ml, bl, fpt, pen, tiers = row
            print("| %d | %.0f | %.0f | %.2f | %.2f | %.1f | %.2e | %.4f | %.0f/%.0f/%.0f %% |"
                  % (b, tpd, mined, ms, ml, bl, fpt, pen, 100 * tiers[0], 100 * tiers[1],
                     100 * tiers[2]))
        print()

if __name__ == "__main__":
    main()
