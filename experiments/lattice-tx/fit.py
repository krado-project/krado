#!/usr/bin/env python3
"""Fit of the LaZer measurements of k chained Poseidon1 permutations and extrapolation to the
8->2 relation (docs/benchmarks/lattice-tx.md §6). Stdlib only.

    python3 -I experiments/lattice-tx/fit.py RESULTS.jsonl [--tx-polys N] [--min-k 8]

RESULTS.jsonl: the RESULT lines of relation/lazer_prove.py (one JSON object per run), as written
into <outdir>/results.jsonl by run.sh or relation/run_*.sh (not kept in the repository).
Model: time = a + b * k (least squares over the per-k MEANS, k >= --min-k), RSS likewise;
proof size = LaZer's own parameter-generation result (not fitted: a params-only run at the
target size replaces any size formula). Extrapolated numbers are printed with [E].
"""
import collections
import json
import statistics
import sys

PERM_POLYS_LAZY = 1290  # witness polys per permutation, lazy mode (relation/p2f.py)


def linfit(xs, ys):
    n = len(xs)
    mx, my = sum(xs) / n, sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    b = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sxx
    a = my - b * mx
    ss_res = sum((y - a - b * x) ** 2 for x, y in zip(xs, ys))
    ss_tot = sum((y - my) ** 2 for y in ys)
    return a, b, 1 - ss_res / ss_tot if ss_tot else 1.0


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    opts = dict(a.split("=", 1) for a in sys.argv[1:] if a.startswith("--") and "=" in a)
    min_k = int(opts.get("--min-k", 8))
    tx_polys = int(opts.get("--tx-polys", 790806))  # p2f.py --tx, lazy mode: 602 perms + glue
    rows = []
    for path in args:
        for line in open(path):
            line = line.strip()
            if line.startswith("RESULT "):
                line = line[7:]
            if line.startswith("{"):
                x = json.loads(line)
                x = x.get("run", x)
                if not x.get("params_only") and x.get("verify_ok") and not x.get("tx"):
                    rows.append(x)
    groups = collections.defaultdict(list)
    for x in rows:
        groups[(x["LAZER_DIR"].rstrip("/").split("/")[-1], x["zk"], x["k"])].append(x)
    k_tx = tx_polys / PERM_POLYS_LAZY
    print(f"target: 8->2 = {tx_polys} witness polys = {k_tx:.1f} permutation-equivalents (lazy)")
    for build, zk in sorted({(b, z) for b, z, _ in groups}):
        ks = sorted(k for b, z, k in groups if (b, z) == (build, zk))
        print(f"\n== {build} zk={zk}: per-k means (runs) [O]")
        pts = []
        for k in ks:
            xs = groups[(build, zk, k)]
            pr = statistics.mean(x["prove_s"] for x in xs)
            vf = statistics.mean(x["verify_s"] for x in xs)
            kb = sorted({x["proof_kb_est"] for x in xs})
            print(f"  k={k:4d} n={len(xs):2d} prove {pr:8.3f} s  verify {vf:8.3f} s  size {kb} KiB")
            pts.append((k, pr, vf))
        fit_pts = [p for p in pts if p[0] >= min_k]
        if len(fit_pts) < 3:
            print("  (fewer than 3 points with k >= min-k: no fit)")
            continue
        for name, idx in (("prove", 1), ("verify", 2)):
            a, b, r2 = linfit([p[0] for p in fit_pts], [p[idx] for p in fit_pts])
            worst = max(abs(p[idx] - a - b * p[0]) / p[idx] for p in fit_pts)
            print(f"  fit {name}: {a:.3f} + {b:.4f}*k s (k >= {min_k}, R^2 {r2:.5f}, max rel. residual "
                  f"{100 * worst:.1f} %) -> k=602: {a + b * 602:.1f} s [E], 8->2: {a + b * k_tx:.1f} s [E]")


if __name__ == "__main__":
    main()
