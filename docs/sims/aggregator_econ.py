"""Q7: aggregator economics (spec 05 §5.7, §5.10; D18, D65, D71).

Revenue of an epoch: AGG[E] = Σ floor(base'(h)/100) + floor(fees(h)/4) over its 720 blocks,
minus the inclusion fee incl = min(AGG, F_min · EPOCH_PROOF_WEIGHT) paid to the miner.
Cost: CPU time of the transition proof T_E and the chain step C_E.

Cost profiles (core = one hardware thread):
* design  — `docs/design/state-proofs.md` §5.2 / §13.7, single-threaded jobs on the server
  (leaf ≈ 15 core-s, inner ≈ 35 core-s): ≈ 31 core-s per transaction of the mix, an empty epoch
  (23 BL leaves + 22 inner nodes) ≈ 19 core-min, chain step ≈ 35 core-s;
* loaded  — S5 through the aggregator on the shared, loaded server
  (`docs/benchmarks/epoch-aggregation.md` §12): 4 × 8 threads, 3.85 s per transaction
  ≈ 123 thread-s; empty epoch 564 s + 26 s on 16 threads ≈ 157 thread-min. An upper bound.

Prices of a core-hour (USD): home desktop electricity ≈ 0.002 (16 threads at +120 W,
0.25 USD/kWh), cloud spot ≈ 0.01, cloud on-demand ≈ 0.04 (memory-rich instances: an inner node
needs ≈ 4.5 GB).

Run:  python3 -I docs/sims/aggregator_econ.py   (deterministic, < 5 s)
"""
import os
import sys

sys.dont_write_bytecode = True   # no __pycache__ next to the scripts
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import simlib as sl  # noqa: E402
from simlib import cm  # noqa: E402

Z = cm.Z
PROFILES = {
    "design": {"tx": 31.0, "empty": 19 * 60.0, "chain": 35.0},
    "loaded": {"tx": 123.0, "empty": 157 * 60.0, "chain": 26 * 16.0},
}
CORE_HOUR_USD = {"home": 0.002, "spot": 0.01, "on-demand": 0.04}
LOADS = (0, 1_000, 10_000, 43_000, 100_000, 1_000_000)


def m_l_for(tpd):
    """Steady-state long-term median for a sustained load (blocks just carrying it)."""
    need = tpd / 720 * sl.WEIGHT_PER_TX + 16 * 273
    return max(Z, need)


def epoch_cost_core_s(m, prof):
    p = PROFILES[prof]
    return max(p["empty"], m * p["tx"]) + p["chain"]


def epoch_revenue_coins(m, reward, fee_num=sl.FEE_NUM_V0, tier=1):
    """AGG[E] − incl for an epoch of m transactions of the mix at fee tier multiplier `tier`."""
    m_l = m_l_for(m)
    f_min = sl.f_min_coins(reward, m_l=m_l, fee_num=fee_num)
    fees = m * tier * f_min * sl.WEIGHT_PER_TX
    agg = 720 * reward / 100 + fees / 4
    incl = min(agg, f_min * sl.EPOCH_PROOF_WEIGHT)
    return agg - incl, 720 * reward / 100, fees / 4


def main():
    starts, means = sl.yearly_rewards(10)
    print("# Aggregator economics (Q7)\n")
    print("Reward R = base_full at the start of the year (all coins claimed, no penalty); "
          "fees at tier 1 (×1) for the mix of `simlib.MIX` (mean nominal weight %.0f); "
          "M_L = Z up to ≈ 43 000 tx/day, above it the weight the load needs.\n"
          % sl.WEIGHT_PER_TX)

    print("## 1. Revenue per epoch (XKD) and its parts\n")
    print("| year | R | tx/day | M_L (× Z) | 1 % of emission | 25 % of fees (FEE 4/1000) | "
          "(FEE 10/1000) | fee share per tx (FEE 4) |")
    print("|---|---|---|---|---|---|---|---|")
    for y in (0, 2, 4, 9):
        r = starts[y][0]
        for m in LOADS:
            tot4, em, fe4 = epoch_revenue_coins(m, r, 4)
            _, _, fe10 = epoch_revenue_coins(m, r, 10)
            print("| %d | %.2f | %s | %.2f | %.3f | %.4f | %.4f | %s |"
                  % (y, r, format(m, ","), m_l_for(m) / Z, em, fe4, fe10,
                     ("%.2e" % (fe4 / m)) if m else "–"))
    print()

    print("## 2. Cost per epoch\n")
    print("| tx/day | core-hours (design) | core-hours (loaded) | cores to keep up 24/7 "
          "(design / loaded) | USD at home / spot / on-demand (design) |")
    print("|---|---|---|---|---|")
    for m in LOADS:
        d = epoch_cost_core_s(m, "design") / 3600
        lo = epoch_cost_core_s(m, "loaded") / 3600
        print("| %s | %.2f | %.1f | %.1f / %.1f | %s |"
              % (format(m, ","), d, lo, d / 24, lo / 24,
                 " / ".join("%.3f" % (d * c) for c in CORE_HOUR_USD.values())))
    print()

    print("## 3. Break-even XKD price (USD) for proving at tier-1 fees\n")
    print("Price at which AGG[E] − incl pays the epoch's CPU. Rows: year (reward) and load; "
          "columns: cost profile × core-hour price. Below this price a rational aggregator "
          "does not prove.\n")
    for fn in (4, 10):
        print("**FEE = %d/1000**\n" % fn)
        hdr = ["year", "tx/day"] + ["%s %s" % (p, c) for p in PROFILES for c in CORE_HOUR_USD]
        print("| " + " | ".join(hdr) + " |")
        print("|" + "---|" * len(hdr))
        for y in (0, 2, 4, 9):
            r = starts[y][0]
            for m in LOADS:
                rev, _, _ = epoch_revenue_coins(m, r, fn)
                cells = []
                for p in PROFILES:
                    cost_h = epoch_cost_core_s(m, p) / 3600
                    for c in CORE_HOUR_USD.values():
                        cells.append("%.4g" % (cost_h * c / rev))
                print("| %d | %s | %s |" % (y, format(m, ","), " | ".join(cells)))
        print()

    print("## 4. Marginal transaction: does its own fee share pay for its proof?\n")
    print("Fee share to aggregators of one 2→2 transaction (tier 1, M_L = Z) vs ≈ 25 core-s "
          "(2→2) of design-profile proving; break-even XKD price at a spot core-hour "
          "(0.01 USD) and at home (0.002 USD).\n")
    print("| FEE | tier | year | fee share (XKD) | break-even spot | break-even home |")
    print("|---|---|---|---|---|---|")
    w = sl.nominal_weight(2, 0)
    for fn in (4, 10, 20):
        for t in (1, 5):
            for y in (0, 4, 9):
                share = t * sl.f_min_coins(starts[y][0], fee_num=fn) * w / 4
                print("| %d/1000 | ×%d | %d | %.2e | %.3g | %.3g |"
                      % (fn, t, y, share, 25 / 3600 * 0.01 / share, 25 / 3600 * 0.002 / share))
    print()

    print("## 5. Stall: an unprofitable heavy epoch followed by ordinary ones\n")
    print("Claims are in epoch order, so a heavy epoch E blocks the rewards of every later "
          "epoch until someone proves it; the pending rewards of the later epochs grow by "
          "one epoch per day. Days until the pending rewards of E and the epochs after it cover "
          "the cost of proving all of them (design profile, spot price), at the tail "
          "(R = 0.6), heavy epoch = 43 000 tx (full at Z), later epochs 1 000 tx/day.\n")
    print("| XKD price (USD) | FEE 4/1000 | FEE 10/1000 |")
    print("|---|---|---|")
    for price in (0.05, 0.1, 0.25, 0.5, 1.0, 2.0):
        cells = []
        for fn in (4, 10):
            r = 0.6
            heavy_cost = epoch_cost_core_s(43_000, "design") / 3600 * 0.01
            heavy_rev = epoch_revenue_coins(43_000, r, fn)[0] * price
            light_cost = epoch_cost_core_s(1_000, "design") / 3600 * 0.01
            light_rev = epoch_revenue_coins(1_000, r, fn)[0] * price
            cost, rev, d = heavy_cost, heavy_rev, 0
            while rev < cost and d < 10_000:
                d += 1
                cost += light_cost
                rev += light_rev
            cells.append("0 (profitable)" if d == 0 else (">10 000" if d >= 10_000
                                                         else "%d" % d))
        print("| %.2f | %s |" % (price, " | ".join(cells)))
    print()

    print("## 6. Slow start: aggregator revenue of the first epochs (R = 35.18)\n")
    r = starts[0][0]
    print("| epoch | 1 % of emission (XKD) |")
    print("|---|---|")
    for e in (0, 1, 3, 7, 13, 14):
        tot = sum(r * min(h, cm.SLOW_START) / cm.SLOW_START / 100
                  for h in range(max(1, e * 720), (e + 1) * 720))
        print("| %d | %.2f |" % (e, tot))
    print()


if __name__ == "__main__":
    main()
