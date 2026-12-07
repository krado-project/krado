"""Aggregator economics of Q128 epoch proofs (spec 05 §5.1, §5.7, §5.8, §5.10; 04 §4.5.3).

State: D390–D396 (transaction AIR without the signature slot, leaf profile [16, 11, 18, 17, 12],
EPOCH_PROOF_WEIGHT 1 200 000). Prints every number docs/design/pq128-aggregator-economics.md quotes.

Income of an epoch E: AGG[E] = Σ agg(h) over its 720 blocks, agg(h) = ⌊3 · base'(h) / 100⌋ +
⌊fees(h) / 2⌋ (D367; `kd_consensus::reward::agg_accrual`), minus the inclusion fee
incl = min(AGG[E], F_min · EPOCH_PROOF_WEIGHT) paid to the claiming miner (econ.rs, header
rule 4; EPOCH_PROOF_WEIGHT 1 200 000, D388, D395). Fees at F_min (tier 1) of plain 2→2
transactions of nominal weight 138 544 (D392), F_min = ⌈FEE_NUM · base_full · Z / (FEE_DEN · M_L²)⌉
(weight.rs). Blocks at their median carry no penalty, so base' = base.

Cost: leaves of packing v1 (04 §4.5.3; every coinbase ≤ 2 outputs and ≤ 2 maturing
commitments, so no CL leaves — assumed), the canonical tree's inner positions
Σ_{k=2..d} ⌈n / 2^(k−1)⌉ (padded ones included) and one chain step, at the measured unit
times of docs/benchmarks/epoch-q128.md §7.4 (32-vCPU box, 24 threads, shared), as §7.7 uses
them: leaf 42.0 s, inner 170.0 s, chain 169.3 s.

Run:  python3 -I docs/sims/aggregator_econ.py   (deterministic, a few seconds)
"""
import math

# kd-consensus params.rs (mainnet), reward.rs, weight.rs; kd-agg-net consts.rs
MONEY_SUPPLY = 2**64 - 1
EMISSION_SPEED_FACTOR = 19
TAIL_REWARD = 600_000_000_000
SLOW_START = 10_080
COIN = 10**12
EPOCH_LEN = 720
Z = 4_000_000
FEE_NUM, FEE_DEN = 10, 1000
EPOCH_PROOF_WEIGHT = 1_200_000
AGG_EMISSION_SHARE_PERCENT = 3
AGG_FEE_SHARE_DIVISOR = 2
W_2TO2 = 138_544                 # nominal weight of a plain 2→2 (D392; weight.rs tests)
HEADER_WEIGHT = 16 * 300         # PERM_MULT · (≈ header + framing), only moves M_L slightly
U_LEAF, U_INNER = 2, 5           # work units (D78)

# measured unit costs (s), epoch-q128.md §7.4 / §7.7 (D396)
T_LEAF, T_INNER, T_CHAIN = 42.0, 170.0, 169.3
LOADS = {"empty chain": 0, "28 tx/block (full at Z)": 28, "41 tx/block (Monero-like)": 41}
BOX_HOUR_USD = (0.5, 1.0, 2.0, 4.0)   # assumed prices of a 32-vCPU / 256 GB box-hour
YEAR1_EPOCH = 365                     # the epoch one year after genesis (05 §5.7)
# epoch-q128.md §7.8 (M, D396, quiet box, 24 threads): native build against the default build of
# the runs before and after it, (min, max) per relation
NATIVE = {"leaf": (5.51, 5.57), "inner": (6.01, 6.17), "chain": (6.02, 6.08)}
# epoch-q128.md §7.1 / §7.2 (M, D393): natural rows and profile heights (log2)
L2_ALU, L2_PERM, LEAF_ALU_LOG, LEAF_PERM_LOG = 226_084, 66_727, 18, 17
I3_ALU, I3_PERM, INNER_ALU_LOG, INNER_PERM_LOG = 933_512, 418_902, 20, 19
T_LEAF_D386 = 65.0                    # §6.4 (M, D389): leaf of profile [17, 12, 19, 17, 12], quiet
T_NATIVE = (7.66, 27.28, 27.20)       # §7.8 (M, D396, quiet, 24 threads): leaf, I_2, chain, native
T_QUIET_DEFAULT = (42.4, 166.1, 164.2)  # §7.8 (M, D396, quiet): the same, default build, mean of A1 / A2
VCPU_USED, VCPU = 22, 32              # epoch-q128.md §6.4 (M, D389): mean vCPUs of a node proof


def base_full(g):
    return max(TAIL_REWARD, (MONEY_SUPPLY - min(g, MONEY_SUPPLY)) >> EMISSION_SPEED_FACTOR)


def base(h, g):
    f = base_full(g)
    return f if h >= SLOW_START else f * h // SLOW_START


def f_min(g, m_l):
    return max(1, -(-FEE_NUM * base_full(g) * Z // (FEE_DEN * m_l * m_l)))


def m_l_for(tx_per_block):
    """Long-term median of blocks that just carry the load (not below Z)."""
    return max(Z, tx_per_block * W_2TO2 + HEADER_WEIGHT)


def packing_v1(tx_per_block, blocks=EPOCH_LEN, k=2):
    """Leaf templates of packing v1 (04 §4.5.3) for blocks of plain 2→2 transactions only;
    k > 2 replaces L2 by a hypothetical leaf (B, B, T2, B, …, T2, B) of k transaction slots."""
    units = ["B"]
    for _ in range(blocks):
        units += ["T2"] * tx_per_block + ["B"]
    tmpl = {"L2": ("B",) + ("B", "T2") * k + ("B",), "L8": ("B", "B", "T8", "B", "B"),
            "BL": ("B",) * 32}
    leaves, i = {"L2": 0, "L8": 0, "BL": 0}, 0
    while i < len(units):
        r = 0
        while i + r < len(units) and units[i + r] == "B":
            r += 1
        v = units[i + r] if i + r < len(units) else None
        t = "BL" if r >= 3 else "L2" if v == "T2" else "L8" if v == "T8" else "BL"
        for kind in tmpl[t]:
            if i < len(units) and units[i] == kind:
                i += 1
        leaves[t] += 1
    return leaves


def tree(n, arity=2):
    """Inner positions of the canonical tree of n leaves (padded ones included) and root level."""
    inner, w, d = 0, n, 1
    while w > 1 or d < 2:
        w = -(-w // arity)
        inner += w
        d += 1
    return inner, d


def epoch_cost_s(n_leaves, arity=2, t_leaf=T_LEAF, t_inner=T_INNER, t_chain=T_CHAIN):
    inner, _ = tree(n_leaves, arity)
    return n_leaves * t_leaf + inner * t_inner + t_chain


def epoch_income(epoch, tx_per_block, w=None):
    """(emission part, fee part, incl, payout) in atomic units for `epoch`, every block claimed."""
    g, em, fe = 0, 0, 0
    w = W_2TO2 if w is None else w
    m_l = max(Z, tx_per_block * w + HEADER_WEIGHT)
    for h in range(0, EPOCH_LEN * (epoch + 1) + 1):
        b = base(h, g)
        fees = tx_per_block * f_min(g, m_l) * w if h >= 1 else 0
        if h >= 1 and (h - 1) // EPOCH_LEN == epoch:
            em += b * AGG_EMISSION_SHARE_PERCENT // 100
            fe += fees // AGG_FEE_SHARE_DIVISOR
        g += b
    agg = em + fe
    incl = min(agg, f_min(g, m_l) * EPOCH_PROOF_WEIGHT)
    return em, fe, incl, agg - incl, base_full(g)


def fmt_usd(x):
    return "%.2f" % x if x >= 0.1 else "%.2g" % x


def epoch_emission(epoch):
    """Sum of base(h) over the blocks of `epoch` (h ≥ 1), every block claimed, no penalty."""
    g, em = 0, 0
    for h in range(0, EPOCH_LEN * (epoch + 1) + 1):
        b = base(h, g)
        if h >= 1 and (h - 1) // EPOCH_LEN == epoch:
            em += b
        g += b
    return em


def levers(cost_h, pay):
    print("## Levers: box-hours per epoch (C; prove times of changed profiles A)\n")
    print("Leaf of k tx slots (rows ∝ k, A; leaf time 65 s at ALU 2^19 as the D386 leaf, x2 per further "
          "height step, A); k = 2 is L2 (M, %d ALU / %d perm rows):"
          % (L2_ALU, L2_PERM))
    for k in (2, 3, 4, 8):
        a, q = L2_ALU * k / 2, L2_PERM * k / 2
        la = max(LEAF_ALU_LOG, math.ceil(math.log2(a)))
        lq = max(LEAF_PERM_LOG, math.ceil(math.log2(q)))
        print("  k = %d: ALU %.0f rows = %.0f %% of 2^%d, perm %.0f rows = %.0f %% of 2^%d"
              % (k, a, 100 * a / 2**la, la, q, 100 * q / 2**lq, lq))
    print("Inner node of arity 4 (rows x2, A): ALU %.0f %% of 2^%d, perm %.0f %% of 2^%d.\n" % (
        100 * 2 * I3_ALU / 2**(INNER_ALU_LOG + 1), INNER_ALU_LOG + 1,
        100 * 2 * I3_PERM / 2**(INNER_PERM_LOG + 1), INNER_PERM_LOG + 1))
    cases = (("today (k 2, arity 2)", 2, 2, T_LEAF, 1), ("k 3, arity 2 (leaf 65 s)", 3, 2, T_LEAF_D386, 1),
             ("k 4, arity 2 (leaf 130 s)", 4, 2, 2 * T_LEAF_D386, 1),
             ("k 8, arity 2 (leaf 260 s)", 8, 2, 4 * T_LEAF_D386, 1),
             ("k 2, arity 4, inner x2", 2, 4, T_LEAF, 2), ("k 2, arity 4, inner x1.6", 2, 4, T_LEAF, 1.6),
             ("k 3, arity 4, inner x2", 3, 4, T_LEAF_D386, 2),
             ("k 3, arity 4, inner x1.6", 3, 4, T_LEAF_D386, 1.6))
    print("| case | " + " | ".join(n for n, t in LOADS.items() if t) + " |")
    print("|---|---|---|")
    for label, k, ar, tl, fi in cases:
        cells = []
        for name, tpb in LOADS.items():
            if not tpb:
                continue
            n = sum(packing_v1(tpb, k=k).values())
            inner, _ = tree(n, ar)
            c = epoch_cost_s(n, ar, t_leaf=tl, t_inner=fi * T_INNER) / 3600
            cells.append("%d leaves, %d inner, %.1f h (%+.0f %%)"
                         % (n, inner, c, 100 * (c / cost_h[name] - 1)))
        print("| %s | %s |" % (label, " | ".join(cells)))
    print("\nNative build (M at D396, epoch-q128.md §7.8, quiet box; factors applied to §7.4):")
    for name, tpb in LOADS.items():
        if not tpb:
            continue
        n = sum(packing_v1(tpb).values())
        hi = epoch_cost_s(n, t_leaf=T_LEAF / NATIVE["leaf"][0], t_inner=T_INNER / NATIVE["inner"][0],
                          t_chain=T_CHAIN / NATIVE["chain"][0]) / 3600
        lo = epoch_cost_s(n, t_leaf=T_LEAF / NATIVE["leaf"][1], t_inner=T_INNER / NATIVE["inner"][1],
                          t_chain=T_CHAIN / NATIVE["chain"][1]) / 3600
        print("  %s: %.1f-%.1f box-hours (÷%.1f-÷%.1f), %d-%d boxes for 24 h; break-even at "
              "$1 / box-hour %.2f-%.2f USD per XKD" % (
                  name, lo, hi, cost_h[name] / hi, cost_h[name] / lo, math.ceil(lo / 24),
                  math.ceil(hi / 24), lo / pay[name], hi / pay[name]))
        cons = epoch_cost_s(n, t_leaf=T_NATIVE[0], t_inner=T_NATIVE[1], t_chain=T_NATIVE[2]) / 3600
        print("    at the measured native times %.2f / %.2f / %.2f s: %.1f box-hours (÷%.2f), %d boxes "
              "for 24 h; break-even at $1 / box-hour %.2f USD per XKD"
              % (T_NATIVE + (cons, cost_h[name] / cons, math.ceil(cons / 24), cons / pay[name])))
        qd = epoch_cost_s(n, t_leaf=T_QUIET_DEFAULT[0], t_inner=T_QUIET_DEFAULT[1],
                          t_chain=T_QUIET_DEFAULT[2]) / 3600
        print("    default build, quiet times %.1f / %.1f / %.1f s: %.1f box-hours (%+.1f %% against §7.4), "
              "%d boxes; native ÷%.2f against it" % (T_QUIET_DEFAULT + (
                  qd, 100 * (qd / cost_h[name] - 1), math.ceil(qd / 24), qd / cons)))
    print("Two provers per box: up to x%.2f (C upper bound, %d of %d vCPUs used, M at D389)." % (
        VCPU / VCPU_USED, VCPU_USED, VCPU))
    print("Work units U_LEAF / U_INNER = %d / %d = %.2f against measured %.1f / %.1f s = %.2f."
          % (U_LEAF, U_INNER, U_LEAF / U_INNER, T_LEAF, T_INNER, T_LEAF / T_INNER))


def d389(cost_h, pay):
    """The same quantities at the D389 inputs (W 167 831, 23 tx per Z, leaf 65 s, inner 162 s,
    chain 158 s, epoch-q128.md §6.4), for the comparison the design note quotes."""
    w, t = 167_831, (65.0, 162.0, 158.0)
    print("\n## Against D389 (C; W 167 831, 23 tx per Z, unit times of §6.4)\n")
    full, mon = list(LOADS)[1], list(LOADS)[2]
    for name, tpb_new, tpb in ((full, 28, 23), (mon, 41, 41)):
        n = sum(packing_v1(tpb).values())
        inner, _ = tree(n)
        c = epoch_cost_s(n, t_leaf=t[0], t_inner=t[1], t_chain=t[2]) / 3600
        em, fe, incl, p, bf = epoch_income(YEAR1_EPOCH, tpb, w)
        be, be_new = c / (p / COIN), cost_h[name] / pay[name]
        print("%d tx/block: M_L %.2f Z, fees %.2f XKD, payout %.1f XKD, %.1f box-hours, %d boxes, "
              "inner share %.0f %%, break-even at $1 %.2f; now %d tx: %+.1f %% box-hours, "
              "%+.1f %% fee part, %+.0f %% break-even" % (
                  tpb, max(Z, tpb * w + HEADER_WEIGHT) / Z, fe / COIN, p / COIN, c,
                  math.ceil(c / 24), 100 * inner * t[1] / 3600 / c, be, tpb_new,
                  100 * (cost_h[name] / c - 1),
                  100 * (epoch_income(YEAR1_EPOCH, tpb_new)[1] / fe - 1), 100 * (be_new / be - 1)))
    per_tx = 0.5 * t[0] + 0.5 * t[1]
    print("Per transaction %.0f box-s; floor fee pays its own proof above $%.1f per XKD at $1 / box-h."
          % (per_tx, per_tx / (3600 * 0.5 * w / (100 * Z) * epoch_income(YEAR1_EPOCH, 0)[4] / COIN)))
    n3 = sum(packing_v1(23, k=3).values())
    print("k = 3 in the D386 profile at 65 s: %+.0f %%" % (100 * (
        epoch_cost_s(n3, t_leaf=t[0], t_inner=t[1], t_chain=t[2])
        / epoch_cost_s(sum(packing_v1(23).values()), t_leaf=t[0], t_inner=t[1], t_chain=t[2]) - 1)))


def main():
    print("# Aggregator economics of Q128 epoch proofs (D390-D396)\n")
    print("## Income per epoch at year 1 (epoch %d, C)\n" % YEAR1_EPOCH)
    print("| load | M_L / Z | 3 % of base' | 50 % of fees | incl | payout (XKD) | fee share |")
    print("|---|---|---|---|---|---|---|")
    pay = {}
    for name, tpb in LOADS.items():
        em, fe, incl, p, bf = epoch_income(YEAR1_EPOCH, tpb)
        pay[name] = p / COIN
        print("| %s | %.2f | %.2f | %.2f | %.4f | %.1f | %.0f %% |" % (
            name, m_l_for(tpb) / Z, em / COIN, fe / COIN, incl / COIN, p / COIN, 100 * fe / p))
    r1 = bf / COIN
    em_epoch = epoch_emission(YEAR1_EPOCH) / COIN
    fee_r = W_2TO2 / (100 * Z)
    print("\nEmission of the epoch %.0f XKD; R = base_full at its end %.2f XKD; incl at M_L = Z = "
          "%.4f R; floor fee of a plain 2→2 at M_L = Z = %.6f R; 41 tx need M_L = %.2f Z.\n"
          % (em_epoch, r1, EPOCH_PROOF_WEIGHT / (100 * Z), fee_r, 41 * W_2TO2 / Z))
    print("## Cost per epoch (C)\n")
    print("Unit costs (M, epoch-q128.md §7.4): leaf %.1f s, inner %.1f s, chain %.1f s.\n"
          % (T_LEAF, T_INNER, T_CHAIN))
    print("| load | L2 / BL leaves | n | inner | d | box-hours | boxes for 24 h | inner share |")
    print("|---|---|---|---|---|---|---|---|")
    cost_h = {}
    for name, tpb in LOADS.items():
        lv = packing_v1(tpb)
        n = sum(lv.values())
        inner, d = tree(n)
        cost_h[name] = epoch_cost_s(n) / 3600
        print("| %s | %d / %d | %d | %d | %d | %.1f | %d (%.0f %% busy) | %.0f %% |" % (
            name, lv["L2"], lv["BL"], n, inner, d, cost_h[name], math.ceil(cost_h[name] / 24),
            100 * cost_h[name] / 24 / math.ceil(cost_h[name] / 24),
            100 * inner * T_INNER / 3600 / cost_h[name]))
    per_tx = 0.5 * T_LEAF + 0.5 * T_INNER
    print("\nPer transaction ≈ 0.5 leaf + 0.5 inner = %.0f box-s; critical path 14 inner levels "
          "= %.2f h.\n" % (per_tx, 14 * T_INNER / 3600))
    print("## Break-even USD per XKD at year 1 (C; box-hour prices A)\n")
    print("| load | " + " | ".join("$%.2f/box-h" % u for u in BOX_HOUR_USD) + " |")
    print("|---|" + "---|" * len(BOX_HOUR_USD))
    for name in LOADS:
        print("| %s | " % name + " | ".join(
            fmt_usd(cost_h[name] * u / pay[name]) for u in BOX_HOUR_USD) + " |")
    print("\nScaling 1 / R: year 4 (epoch %d) x%.1f, tail (R = 0.6) x%.0f; the floor fee pays its "
          "own proof above $%.1f per XKD at $1 / box-hour, year 1; R at year 4 %.2f XKD.\n" % (
              4 * YEAR1_EPOCH, r1 / (epoch_income(4 * YEAR1_EPOCH, 0)[4] / COIN),
              r1 / (TAIL_REWARD / COIN), per_tx / (3600 * 0.5 * fee_r * r1),
              epoch_income(4 * YEAR1_EPOCH, 0)[4] / COIN))
    levers(cost_h, pay)
    d389(cost_h, pay)


if __name__ == "__main__":
    main()
