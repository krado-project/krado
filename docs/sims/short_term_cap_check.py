"""Verification of D149 (short-term cap M_S ≤ SHORT_TERM_CAP · M_L) with the adopted values.

Uses the median/penalty dynamics of `fee_weight_sim.py` (rational miners, discrete 2→2
transactions, the attacker's backlog at one fee tier, organic 5 000 tx/day at tier 1) with the
reference constants as adopted (`refimpl/consensus_math.py`: FEE_NUM/FEE_DEN = 10/1000,
SHORT_TERM_CAP = 10), and the pre-decision cap 50 for comparison. Unlike §6 of
`fee_weight_sim.py` the attacks run for a whole year, long enough for the long-term median
M_L itself to be raised (by at most the LTW step ×1.4 per half window, 50 000 blocks).

Reported per period: the medians, the largest block, the transactions and witness bytes a node
must take per day, the bandwidth (each transaction downloaded and uploaded once, +1 %), the
witness store (≈ 3.1 days of witnesses, as in `fee_weight_sim.py` §3), proof verification
(15.3 ms per 2→2 on one core), aggregation (31 core-s per transaction, design estimate;
123 thread-s loaded), leaf slots per epoch against MAX_EPOCH_LEAVES and the attacker's fees.

Deterministic. Run:  python3 -I docs/sims/short_term_cap_check.py [--quick]
Output: Markdown on stdout (kept in docs/sims/out/short_term_cap_check.txt).
"""
import os
import random
import sys

sys.dont_write_bytecode = True   # no __pycache__ next to the scripts
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import simlib as sl  # noqa: E402
from simlib import cm  # noqa: E402
import fee_weight_sim as fw  # noqa: E402

QUICK = "--quick" in sys.argv
Z = cm.Z
FEE = cm.FEE_NUM / cm.FEE_DEN
CAP = cm.SHORT_TERM_CAP
W_TX = fw.W_TX                              # 2→2, channel outputs
WIT_TX = 224_100                            # measured mean 2→2 proof (benchmarks.md §1)
WIRE_TX = WIT_TX + sl.tx_size(2, 0)
MAX_EPOCH_LEAVES = 12_000_000
TAIL_R_XKD = 0.6


def static_bound():
    print("## 1. Largest block\n")
    print("`weight ≤ 2 · M_S ≤ 2 · k · M_L`. At the floor median `M_L = Z` (any M_L scales "
          "linearly). Proof bytes: measured mean 224 100 B per 2→2 (WITNESS_MAX 252 314 B); "
          "verification 15.3 ms per proof on one server core.\n")
    print("| k | largest block (× Z) | 2→2 per block | 8→2 per block | proof bytes per block "
          "(mean / WITNESS_MAX) | verify one block, 1 core / 8 cores | relay at 100 Mbit/s |")
    print("|---|---|---|---|---|---|---|")
    for k in (sl.SHORT_TERM_CAP_V0, CAP):
        w = 2 * k * Z
        n2 = (w - fw.W_BASE) // W_TX
        n8 = (w - fw.W_BASE) // sl.nominal_weight(8, 0)
        b = n2 * WIRE_TX
        bmax = n2 * (sl.WITNESS_MAX[0] + sl.tx_size(2, 0))
        v = n2 * sl.VERIFY_S[2]
        print("| %d%s | %d | %d | %d | %s / %s | %.0f s / %.0f s | %.0f s |"
              % (k, " (adopted)" if k == CAP else " (before D149)", 2 * k, n2, n8,
                 sl.human_bytes(b), sl.human_bytes(bmax), v, v / 8, b * 8 / 100e6))
    print()


def long_spam(k, tier, days, organic_tpd=5000):
    """Year-long spam at `tier` (0-based) with cap k and the adopted fee. Returns per-period rows
    and totals."""
    med = fw.Medians(k)
    queues = [0, 0, 0, 0]
    rng = random.Random(7)
    lam = organic_tpd / 720
    periods = [1, 3, 7, 30, 69, 70, 139, 140, 208, 209, 278, 279, 347, 348, 365]
    periods = [d for d in periods if d <= days]
    rows = []
    acc = {"tx": 0, "fees": 0.0, "max_w": 0, "blocks": 0}
    epoch_tx, max_epoch_tx = 0, 0
    total_fees = 0.0
    start = 0
    for b in range(days * 720):
        queues[tier] = 10 ** 9
        queues[0] += int(lam) + (1 if rng.random() < lam - int(lam) else 0)
        m_s, m_l = med.m_s(), med.m_l()
        w, _, _, taken = fw.build_block(queues, m_s, m_l, FEE)
        f_min_r = FEE * Z / (m_l * m_l)
        fees = taken[tier] * cm.FEE_TIERS[tier] * f_min_r * W_TX
        total_fees += fees
        acc["tx"] += sum(taken)
        acc["fees"] += fees
        acc["max_w"] = max(acc["max_w"], int(w))
        acc["blocks"] += 1
        epoch_tx += sum(taken)
        if (b + 1) % 720 == 0:
            max_epoch_tx = max(max_epoch_tx, epoch_tx)
            epoch_tx = 0
        med.push(int(w))
        day = (b + 1) // 720
        if (b + 1) % 720 == 0 and day in periods:
            n_days = acc["blocks"] / 720
            rows.append((start, day, med.m_s() / Z, med.m_l() / Z, acc["max_w"] / Z,
                         acc["tx"] / n_days, acc["fees"] / n_days, total_fees))
            start = day
            acc = {"tx": 0, "fees": 0.0, "max_w": 0, "blocks": 0}
    return rows, max_epoch_tx, total_fees


def print_long(k, tier, days):
    print("**k = %d, attacker at tier %d (×%d), FEE %d/%d, %d days**\n"
          % (k, tier, cm.FEE_TIERS[tier - 1], cm.FEE_NUM, cm.FEE_DEN, days))
    print("| days | M_S / M_L at end (× Z) | largest block (× Z) | tx/day | proof bytes per day "
          "| in + out | witness store | verify cores | aggregation cores design / loaded | "
          "attacker per day (R) | at the tail (XKD/day) | cumulative (R) |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|")
    rows, max_epoch_tx, total = long_spam(k, tier - 1, days)
    for a, d, ms, ml, mw, tpd, fpd, cum in rows:
        day_bytes = tpd * WIRE_TX
        mbit = 2 * 1.01 * day_bytes * 8 / 86400 / 1e6
        print("| %d–%d | %.1f / %.2f | %.1f | %s | %s | %.0f Mbit/s | %s | %.1f | %.0f / %.0f | "
              "%.0f | %.0f | %.0f |"
              % (a, d, ms, ml, mw, format(int(tpd), ","), sl.human_bytes(day_bytes), mbit,
                 sl.human_bytes(day_bytes * 3.1), tpd * sl.VERIFY_S[2] / 86400,
                 tpd * 31 / 86400, tpd * 123 / 86400, fpd, fpd * TAIL_R_XKD, cum))
    print("\nLargest epoch: %s transactions = %.1f %% of MAX_EPOCH_LEAVES; attacker total "
          "%.0f R (%.0f XKD at the tail reward, %.1f %% of the %d days' emission).\n"
          % (format(max_epoch_tx, ","), 100 * max_epoch_tx / MAX_EPOCH_LEAVES, total,
             total * TAIL_R_XKD, 100 * total / (720 * days), days))


def main():
    print("# Verification of the short-term cap (D149) with the adopted values\n")
    print("Adopted: FEE_NUM/FEE_DEN = %d/%d (D148), SHORT_TERM_CAP = %d (D149); comparison: "
          "the cap before D149, %d. Organic load 5 000 tx/day at tier 1 throughout.\n"
          % (cm.FEE_NUM, cm.FEE_DEN, CAP, sl.SHORT_TERM_CAP_V0))
    static_bound()
    print("## 2. Sustained spam with the long-term median\n")
    days = 30 if QUICK else 365
    cases = [(CAP, 2), (CAP, 4), (sl.SHORT_TERM_CAP_V0, 2)]
    for k, tier in cases:
        print_long(k, tier, days)


if __name__ == "__main__":
    main()
