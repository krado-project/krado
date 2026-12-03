"""Q5: ASERT half-life, FTL and launch difficulty (spec 05 §5.6, 08 §8.6).

Monte-Carlo simulation of krado's difficulty adjustment under hash-rate shocks, on-off
("greedy") mining, outages, timestamp manipulation and launch-difficulty misestimates.

* Difficulty: the exact integer aserti3-2d of the Python reference
  (`refimpl/consensus_math.py`, `asert_core`), with an optional `POW_LIMIT` cap (D118).
* Blocks: a block at target T needs Exp(1) / p hashes, p = (T + 1) / 2^256; hash rate may change
  inside a block interval (piecewise-constant schedule), the target only per block.
* Timestamps: honest miners stamp max(MTP + 1, floor(real time)); MTP over 11 blocks (05 §5.6).
  Manipulating miners stamp max(MTP + 1, floor(real time) + FTL), the latest time honest nodes
  accept (it eases the next target the most).

Deterministic: every run uses `random.Random(seed)` with fixed seeds.
Run:  python3 -I docs/sims/asert_sim.py [--quick]      (≈ 1 min on one core; --quick ≈ 20 s)
Output: Markdown tables on stdout (kept in docs/sims/out/asert_sim.txt).
"""
import math
import os
import random
import statistics
import sys

sys.dont_write_bytecode = True   # no __pycache__ next to the scripts
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "refimpl"))
import consensus_math as cm  # noqa: E402

BT = cm.BLOCK_TIME                 # 120 s
TWO256 = 1 << 256
MTP_WINDOW = cm.MTP_WINDOW
HALF_LIVES_BLOCKS = (36, 72, 144, 288, 576)   # current: 144 (17 280 s)
CURRENT_HL = 144
QUICK = "--quick" in sys.argv
RUNS = 40 if QUICK else 150

# Reference hash rate: the recommended testnet T_A (2^21 hashes per block) at 120 s.
H_REF = (1 << 21) / BT             # ≈ 17.5 kH/s


def diff_of(target):
    """Expected hashes per block at `target`."""
    return TWO256 / (target + 1)


def target_for(hashes_per_block):
    return cm.MAX_TARGET // int(hashes_per_block)


class Chain:
    """A chain under a hash-rate schedule. `hashrate(t, target)` gives the rate (H/s) at real
    time t for a block of the given target; `breaks` lists times where it changes."""

    def __init__(self, half_life_s, t_anchor, ftl=900, pow_limit=cm.MAX_TARGET,
                 genesis_time=0, rng=None):
        self.hl = half_life_s
        self.ta = t_anchor
        self.ftl = ftl
        self.pow_limit = pow_limit
        self.gt = genesis_time
        self.rng = rng or random.Random(1)
        self.h = 0                      # height of the tip
        self.ts = [genesis_time]        # timestamps by height
        self.real = [genesis_time]      # real time each block was found
        self.miner = [None]
        self.targets = [None]           # target of each block (block 0 has none)
        self.t = float(genesis_time)    # real time now

    def next_target(self):
        tgt = cm.asert_core(self.ta, self.ts[self.h] - (self.gt - BT), self.h, BT, self.hl)
        return min(tgt, self.pow_limit)

    def mtp(self):
        w = sorted(self.ts[max(0, self.h + 1 - MTP_WINDOW):self.h + 1])
        return w[len(w) // 2]

    def mine(self, rate_fn, breaks, who_fn=None, ts_fn=None, t_stop=None):
        """Mine one block. rate_fn(t, target) -> H/s (piecewise constant between `breaks`).
        Returns False if t_stop is reached first."""
        target = self.next_target()
        p = (target + 1) / TWO256
        need = self.rng.expovariate(1.0) / p      # hashes
        t = self.t
        while True:
            r = rate_fn(t, target)
            nb = next((b for b in breaks if b > t), math.inf)
            if t_stop is not None:
                nb = min(nb, t_stop)
            if r > 0 and t + need / r <= nb:
                t += need / r
                break
            if nb == math.inf:
                raise RuntimeError("no hash rate and no break")
            need -= r * (nb - t)
            t = nb
            if t_stop is not None and t >= t_stop:
                self.t = t
                return False
        self.t = t
        who = who_fn(t, target) if who_fn else "h"
        floor_mtp = self.mtp() + 1
        stamp = int(t) + (ts_fn(who) if ts_fn else 0)
        stamp = max(floor_mtp, stamp)
        # Honest nodes refuse a timestamp beyond their clock + FTL: wait until it is acceptable.
        if stamp > int(t) + self.ftl:
            self.t = stamp - self.ftl
        self.h += 1
        self.ts.append(stamp)
        self.real.append(self.t)
        self.miner.append(who)
        self.targets.append(target)
        return True


def pct(xs, q):
    s = sorted(xs)
    if not s:
        return float("nan")
    k = min(len(s) - 1, max(0, int(round(q * (len(s) - 1)))))
    return s[k]


def fmt_h(sec):
    return "%.1f h" % (sec / 3600.0)


# ----------------------------------------------------------------------------------------------
# 1. Steady state
# ----------------------------------------------------------------------------------------------
def steady(hl_blocks, n=20000, seed=11):
    rng = random.Random(seed)
    ta = target_for(H_REF * BT)
    c = Chain(hl_blocks * BT, ta, rng=rng)
    rate = lambda t, tg: H_REF  # noqa: E731
    for _ in range(n):
        c.mine(rate, [])
    iv = [c.real[i] - c.real[i - 1] for i in range(1001, n + 1)]
    ld = [math.log2(diff_of(c.targets[i]) / (H_REF * BT)) for i in range(1001, n + 1)]
    return {
        "mean": statistics.fmean(iv), "sd": statistics.pstdev(iv),
        "p99": pct(iv, 0.99), "gt20": sum(1 for x in iv if x > 1200) / len(iv),
        "dsd": statistics.pstdev(ld),
    }


# ----------------------------------------------------------------------------------------------
# 2. Hash-rate steps, outage
# ----------------------------------------------------------------------------------------------
def step_run(hl_blocks, factor, seed, warm=1500, after_h=96, outage=None, pow_limit=None):
    """Hash rate H_REF until t0 (after `warm` blocks), then H_REF*factor. With `outage` = seconds,
    the hash rate is 0 on [t0, t0 + outage) and H_REF*factor afterwards."""
    rng = random.Random(seed)
    ta = target_for(H_REF * BT)
    pl = pow_limit if pow_limit is not None else cm.MAX_TARGET
    c = Chain(hl_blocks * BT, ta, pow_limit=pl, rng=rng)
    flat = lambda t, tg: H_REF  # noqa: E731
    for _ in range(warm):
        c.mine(flat, [])
    t0 = c.t
    h0 = c.h
    t_on = t0 + (outage or 0)
    h1 = H_REF * factor

    def rate(t, tg):
        return 0.0 if t < t_on else h1
    breaks = [t_on] if outage else []
    t_end = t_on + after_h * 3600
    while c.mine(rate, breaks, t_stop=t_end):
        pass
    d_eq = h1 * BT
    rec = None
    for i in range(h0 + 1, c.h + 1):
        if c.real[i] < t_on:
            continue
        if abs(math.log2(diff_of(c.targets[i]) / d_eq)) < math.log2(1.2):
            rec = c.real[i] - t_on
            break
    blocks_after = [i for i in range(h0 + 1, c.h + 1)]
    iv = [c.real[i] - c.real[i - 1] for i in blocks_after if c.real[i - 1] >= t_on]
    out = {
        "recovery": rec if rec is not None else math.inf,
        "max_gap": max(iv) if iv else math.inf,
        "first_gap": c.real[h0 + 1] - t_on if c.h > h0 else math.inf,
        "blocks_after": sum(1 for i in blocks_after if c.real[i] >= t_on),
    }
    if outage:
        tr = [c.real[i] - t_on for i in blocks_after if c.real[i] >= t_on]
        out["b10m"] = sum(1 for x in tr if x <= 600)
        out["b1h"] = sum(1 for x in tr if x <= 3600)
        out["b6h"] = sum(1 for x in tr if x <= 6 * 3600)
        out["b24h"] = sum(1 for x in tr if x <= 24 * 3600)
        # burst end: first time the schedule lag is back under 1 hour
        sched_lag_end = None
        for i in blocks_after:
            if c.real[i] < t_on:
                continue
            lag = (c.ts[i] - (c.gt - BT)) - BT * (i + 1)
            if lag < 3600:
                sched_lag_end = c.real[i] - t_on
                break
        out["burst_end"] = sched_lag_end if sched_lag_end is not None else math.inf
        peak = 0
        j = 0
        for k in range(len(tr)):
            while tr[k] - tr[j] > 60:
                j += 1
            peak = max(peak, k - j + 1)
        out["peak_per_min"] = peak
    return out


def summarize(runs, key):
    vals = [r[key] for r in runs]
    return statistics.median(vals), pct(vals, 0.9)


# ----------------------------------------------------------------------------------------------
# 3. On-off (greedy) mining
# ----------------------------------------------------------------------------------------------
def greedy_run(hl_blocks, g_mult, seed, n=12000, hyst=0.05):
    """Loyal hash rate H_REF all the time; greedy hash rate g_mult*H_REF mines a block iff the
    difficulty at its start is below D_thr*(1-hyst) (switch on) and stops above D_thr*(1+hyst);
    D_thr = the difficulty at which the greedy miner's alternative is equally profitable, here
    the midpoint between the loyal-only and the all-in equilibria."""
    rng = random.Random(seed)
    ta = target_for(H_REF * BT)
    c = Chain(hl_blocks * BT, ta, rng=rng)
    d_thr = H_REF * BT * (1 + g_mult / 2)
    state = {"on": False}

    def rate(t, tg):
        d = diff_of(tg)
        if state["on"] and d > d_thr * (1 + hyst):
            state["on"] = False
        elif not state["on"] and d < d_thr * (1 - hyst):
            state["on"] = True
        return H_REF * (1 + (g_mult if state["on"] else 0))

    def who(t, tg):
        if state["on"] and rng.random() < g_mult / (1 + g_mult):
            return "g"
        return "l"
    flags = []
    for _ in range(n):
        c.mine(rate, [], who_fn=who)
        flags.append(state["on"])
    lo = 1000
    iv = [c.real[i] - c.real[i - 1] for i in range(lo + 1, n + 1)]
    span = c.real[n] - c.real[lo]
    g_blocks = sum(1 for i in range(lo + 1, n + 1) if c.miner[i] == "g")
    l_blocks = (n - lo) - g_blocks
    on_time = sum(c.real[i] - c.real[i - 1] for i in range(lo + 1, n + 1) if flags[i - 1])
    g_hashes = g_mult * H_REF * on_time
    l_hashes = H_REF * span
    adv = (g_blocks / g_hashes) / (l_blocks / l_hashes) if g_hashes > 0 else float("nan")
    return {
        "mean": statistics.fmean(iv), "p95": pct(iv, 0.95), "p99": pct(iv, 0.99),
        "gt20": sum(1 for x in iv if x > 1200) / len(iv),
        "on": on_time / span, "adv": adv,
    }


# ----------------------------------------------------------------------------------------------
# 4. Timestamp manipulation within FTL / MTP
# ----------------------------------------------------------------------------------------------
def ts_attack_run(hl_blocks, ftl, share, seed, n=10000):
    """A miner with `share` of the hash rate stamps every block at real time + FTL."""
    rng = random.Random(seed)
    ta = target_for(H_REF * BT)
    c = Chain(hl_blocks * BT, ta, ftl=ftl, rng=rng)
    rate = lambda t, tg: H_REF  # noqa: E731
    who = lambda t, tg: "a" if rng.random() < share else "h"  # noqa: E731
    ts_fn = lambda w: ftl if w == "a" else 0  # noqa: E731
    for _ in range(n):
        c.mine(rate, [], who_fn=who, ts_fn=ts_fn)
    lo = 1000
    span = c.real[n] - c.real[lo]
    mean_iv = span / (n - lo)
    a_blocks = sum(1 for i in range(lo + 1, n + 1) if c.miner[i] == "a")
    lead = statistics.fmean(c.ts[i] - c.real[i] for i in range(lo, n + 1))
    return {"mean": mean_iv, "a_share": a_blocks / (n - lo), "ts_lead": lead}


# ----------------------------------------------------------------------------------------------
# 5. Launch: misestimated T_A, late start
# ----------------------------------------------------------------------------------------------
def launch_run(hl_blocks, ratio, seed, late_s=0, hours=48, pow_limit=None):
    """T_A for H_REF; the actual hash rate is ratio*H_REF from GENESIS_TIME + late_s on."""
    rng = random.Random(seed)
    ta = target_for(H_REF * BT)
    pl = pow_limit if pow_limit is not None else cm.MAX_TARGET
    c = Chain(hl_blocks * BT, ta, pow_limit=pl, rng=rng)
    h1 = H_REF * ratio
    rate = lambda t, tg: 0.0 if t < late_s else h1  # noqa: E731
    breaks = [late_s] if late_s else []
    t_end = hours * 3600
    while c.mine(rate, breaks, t_stop=t_end):
        pass
    tr = [x - late_s for x in c.real[1:]]       # times after the miners started
    d_eq = h1 * BT
    rec = None
    for i in range(2, c.h + 1):                 # block 1 always has T_A
        if abs(math.log2(diff_of(c.targets[i]) / d_eq)) < math.log2(1.2):
            rec = c.real[i] - late_s
            break
    lag_end = None
    for i in range(1, c.h + 1):
        if (c.ts[i] - (c.gt - BT)) - BT * (i + 1) < 3600:
            lag_end = c.real[i] - late_s
            break
    peak = 0
    j = 0
    for k in range(len(tr)):
        while tr[k] - tr[j] > 60:
            j += 1
        peak = max(peak, k - j + 1)
    return {
        "first": tr[0] if tr else math.inf,
        "b10m": sum(1 for x in tr if x <= 600),
        "b1h": sum(1 for x in tr if x <= 3600),
        "b6h": sum(1 for x in tr if x <= 6 * 3600),
        "b24h": sum(1 for x in tr if x <= 24 * 3600),
        "b48h": len(tr),
        "rec": rec if rec is not None else math.inf,
        "lag_end": lag_end if lag_end is not None else math.inf,
        "peak": peak,
    }


def main():
    print("# ASERT simulation (Q5)\n")
    print("Reference hash rate H = 2^21 / 120 s ≈ %.1f kH/s; %d runs per cell (median, p90)."
          % (H_REF / 1000, RUNS))
    print("Half-lives in blocks (× 120 s); the current value is 144 (17 280 s).\n")

    print("## 1. Steady state (20 000 blocks, constant hash rate)\n")
    print("| half-life | mean interval | sd | p99 | > 20 min | sd of log2(difficulty) |")
    print("|---|---|---|---|---|---|")
    for hl in HALF_LIVES_BLOCKS:
        s = steady(hl)
        print("| %d (%.1f h) | %.1f s | %.1f s | %.0f s | %.3f %% | %.3f (±%.1f %%) |"
              % (hl, hl * BT / 3600, s["mean"], s["sd"], s["p99"], 100 * s["gt20"], s["dsd"],
                 100 * (2 ** s["dsd"] - 1)))
    print("\nA pure exponential process has sd = 120 s, p99 = 553 s, > 20 min = 0.005 %.\n")

    print("## 2. Hash-rate steps (at t0, after 1 500 blocks at H)\n")
    print("recovery = time from t0 until the difficulty is within ±20 % of the new equilibrium; "
          "max gap = longest block interval after t0 (96 h window).\n")
    print("| scenario | half-life | recovery median / p90 | first block after t0 | "
          "max gap median / p90 |")
    print("|---|---|---|---|---|")
    scen = [("×10 up", 10.0), ("×10 down (90 % leaves)", 0.1), ("big miner leaves (−50 %)", 0.5),
            ("×2 up", 2.0)]
    for name, f in scen:
        for hl in HALF_LIVES_BLOCKS:
            runs = [step_run(hl, f, 1000 + s) for s in range(RUNS)]
            r50, r90 = summarize(runs, "recovery")
            f50, _ = summarize(runs, "first_gap")
            g50, g90 = summarize(runs, "max_gap")
            print("| %s | %d | %s / %s | %.0f s | %.0f / %.0f min |"
                  % (name, hl, fmt_h(r50), fmt_h(r90), f50, g50 / 60, g90 / 60))

    print("\n## 3. Outage: no hash rate for 72 h, then the same hash rate again\n")
    print("| half-life | POW_LIMIT | blocks in first 10 min / 1 h / 6 h / 24 h after restart | "
          "peak blocks per minute | lag < 1 h after |")
    print("|---|---|---|---|---|")
    for hl in HALF_LIVES_BLOCKS:
        runs = [step_run(hl, 1.0, 2000 + s, outage=72 * 3600, after_h=48)
                for s in range(max(10, RUNS // 3))]
        m = {k: statistics.median([r[k] for r in runs])
             for k in ("b10m", "b1h", "b6h", "b24h", "peak_per_min", "burst_end")}
        print("| %d | none | %d / %d / %d / %d | %d | %s |"
              % (hl, m["b10m"], m["b1h"], m["b6h"], m["b24h"], m["peak_per_min"],
                 fmt_h(m["burst_end"])))
    for shift in (2, 4, 6, 8):
        pl = target_for(H_REF * BT) << shift
        runs = [step_run(CURRENT_HL, 1.0, 2000 + s, outage=72 * 3600, after_h=48, pow_limit=pl)
                for s in range(max(10, RUNS // 3))]
        m = {k: statistics.median([r[k] for r in runs])
             for k in ("b10m", "b1h", "b6h", "b24h", "peak_per_min", "burst_end")}
        print("| %d | T_A · 2^%d | %d / %d / %d / %d | %d | %s |"
              % (CURRENT_HL, shift, m["b10m"], m["b1h"], m["b6h"], m["b24h"],
                 m["peak_per_min"], fmt_h(m["burst_end"])))
    print("\n72 h at 120 s = 2 160 blocks behind schedule.\n")

    print("## 4. On-off mining (greedy hash rate G × H joins below the threshold difficulty)\n")
    print("adv = greedy blocks per hash / loyal blocks per hash (1.00 = no advantage).\n")
    print("| G | half-life | greedy on | mean interval | p95 | p99 | > 20 min | adv |")
    print("|---|---|---|---|---|---|---|---|")
    for g in (2.0, 10.0):
        for hl in HALF_LIVES_BLOCKS:
            runs = [greedy_run(hl, g, 3000 + s) for s in range(max(4, RUNS // 25))]
            m = {k: statistics.fmean([r[k] for r in runs])
                 for k in ("on", "mean", "p95", "p99", "gt20", "adv")}
            print("| %.0f | %d | %.0f %% | %.0f s | %.0f s | %.0f s | %.2f %% | %.3f |"
                  % (g, hl, 100 * m["on"], m["mean"], m["p95"], m["p99"], 100 * m["gt20"],
                     m["adv"]))

    print("\n## 5. Timestamp manipulation: a miner stamps real time + FTL\n")
    print("| FTL | half-life | attacker share | mean interval | attacker block share | "
          "timestamps ahead of real time |")
    print("|---|---|---|---|---|---|")
    for ftl in (300, 900, 7200):
        for hl in (72, 144, 288):
            for share in (0.3, 0.6):
                runs = [ts_attack_run(hl, ftl, share, 4000 + s) for s in range(4)]
                m = {k: statistics.fmean([r[k] for r in runs])
                     for k in ("mean", "a_share", "ts_lead")}
                print("| %d s | %d | %.0f %% | %.1f s | %.1f %% | %.0f s |"
                      % (ftl, hl, 100 * share, m["mean"], 100 * m["a_share"], m["ts_lead"]))
    print("\nEasing of the next target by a timestamp FTL ahead: 2^(FTL / half-life):")
    for ftl in (300, 900, 1800, 7200):
        print("- FTL %d s: " % ftl + ", ".join(
            "hl %d → %.1f %%" % (hl, 100 * (2 ** (ftl / (hl * BT)) - 1))
            for hl in HALF_LIVES_BLOCKS))

    print("\n## 6. Launch: T_A set for H, actual hash rate r × H\n")
    print("Schedule: 30 blocks in 1 h, 180 in 6 h, 720 in 24 h, 1 440 in 48 h.\n")
    print("| r | half-life | first block | blocks 1 h / 6 h / 24 h / 48 h | "
          "difficulty within ±20 % after |")
    print("|---|---|---|---|---|")
    for ratio in (1 / 16, 1 / 4, 1 / 2, 1.0, 2.0, 4.0, 16.0):
        for hl in (72, 144, 288):
            runs = [launch_run(hl, ratio, 5000 + s) for s in range(max(10, RUNS // 3))]
            m = {k: statistics.median([r[k] for r in runs])
                 for k in ("first", "b1h", "b6h", "b24h", "b48h", "rec")}
            print("| %s | %d | %.0f s | %d / %d / %d / %d | %s |"
                  % (("1/%d" % round(1 / ratio)) if ratio < 1 else "%g" % ratio, hl,
                     m["first"], m["b1h"], m["b6h"], m["b24h"], m["b48h"], fmt_h(m["rec"])))

    print("\n## 7. Launch: correct T_A, miners start late\n")
    print("Counted from the start of mining; block 1 has T_A, block 2 the target eased by the "
          "delay. lag < 1 h = first block at most 1 h behind the 120 s schedule.\n")
    print("| start after GENESIS_TIME | half-life | POW_LIMIT | blocks 10 min / 1 h / 6 h / 24 h "
          "| peak per minute | lag < 1 h after |")
    print("|---|---|---|---|---|---|")
    for late in (3600, 6 * 3600, 24 * 3600):
        for hl, shift in ((72, None), (144, None), (288, None), (144, 4)):
            pl = (target_for(H_REF * BT) << shift) if shift else None
            runs = [launch_run(hl, 1.0, 6000 + s, late_s=late, hours=30 + late / 3600,
                               pow_limit=pl)
                    for s in range(max(10, RUNS // 3))]
            m = {k: statistics.median([r[k] for r in runs])
                 for k in ("b10m", "b1h", "b6h", "b24h", "peak", "lag_end")}
            print("| %s | %d | %s | %d / %d / %d / %d | %d | %s |"
                  % (fmt_h(late), hl, ("T_A · 2^%d" % shift) if shift else "none", m["b10m"],
                     m["b1h"], m["b6h"], m["b24h"], m["peak"], fmt_h(m["lag_end"])))


if __name__ == "__main__":
    main()
