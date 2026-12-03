#!/usr/bin/env python3
"""Proof-size sweep of the transaction circuit under proven (unique-decoding) parameters.

For every (shape, log_blowup, FRI arity, final-polynomial length, cap) the minimal query count
reaching 128 proven bits is taken from the project calculator (refimpl/soundness), then a real
proof is produced with the `circuit` example and its size recorded.

    python3 -I crates/kd-circuit/scripts/size_sweep.py [--bin target/release/examples/circuit]
"""

import argparse
import itertools
import json
import os
import re
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
CALC = os.path.join(ROOT, "refimpl", "soundness", "fri_soundness.py")

SHAPES = {2: (10, 693), 8: (12, 741)}  # n_in: (log2 committed height 2N, constraints)
COLUMNS = 78  # 73 main + 5 hiding random columns
BATCHED = 246  # 2*78 + 8*(5+5) + 2*5


def min_queries(n_in, lb, arity, final, grinding):
    trace_log, constraints = SHAPES[n_in]
    cmd = [sys.executable, "-I", CALC, "--p", "koalabear", "--ext-degree", "5",
           "--columns", str(COLUMNS), "--constraints", str(constraints),
           "--constraint-degree", "5", "--quotient-chunks", "8",
           "--batched-polys", str(BATCHED), "--fold-arity", str(1 << arity),
           "--final-degree", str((1 << final) - 1), "--trace-log", str(trace_log),
           "--log-blowup", str(lb), "--grinding", str(grinding), "--regime", "unique",
           "--min-queries", "--json"]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    return json.loads(out)["queries"]


def run(binary, n_in, lb, q, arity, final, cap, grinding, iters):
    cmd = [binary, "bench", "--n-in", str(n_in), "--log-blowup", str(lb), "--queries", str(q),
           "--arity", str(arity), "--final-poly", str(final), "--cap", str(cap),
           "--pow", str(grinding), "--prove-iters", str(iters), "--verify-iters", "5"]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    size = int(re.search(r"proof size\s+min \d+ max (\d+)", out).group(1))
    prove = float(re.search(r"prove median\s+([\d.]+)", out).group(1))
    verify = float(re.search(r"verify median\s+([\d.]+)", out).group(1))
    return size, prove, verify


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default=os.path.join(ROOT, "target", "release", "examples", "circuit"))
    ap.add_argument("--shapes", default="2,8")
    ap.add_argument("--blowups", default="2,3,4")
    ap.add_argument("--arities", default="1,2,3,4")
    ap.add_argument("--finals", default="0,2,3,4,5,6,7")
    ap.add_argument("--caps", default="0")
    ap.add_argument("--grinding", type=int, default=20)
    ap.add_argument("--iters", type=int, default=2)
    a = ap.parse_args()
    ints = lambda s: [int(x) for x in s.split(",")]
    print("n_in lb arity final cap queries bytes KiB prove_ms verify_ms", flush=True)
    for n_in, lb, arity, final, cap in itertools.product(
            ints(a.shapes), ints(a.blowups), ints(a.arities), ints(a.finals), ints(a.caps)):
        if final >= SHAPES[n_in][0]:
            continue  # Plonky3 needs at least one folding round
        try:
            q = min_queries(n_in, lb, arity, final, a.grinding)
        except subprocess.CalledProcessError:
            print(f"{n_in} {lb} {arity} {final} {cap} - calculator: 128 bits not reachable", flush=True)
            continue
        if q is None:
            print(f"{n_in} {lb} {arity} {final} {cap} - calculator: 128 bits not reachable", flush=True)
            continue
        try:
            size, prove, verify = run(a.bin, n_in, lb, q, arity, final, cap, a.grinding, a.iters)
        except subprocess.CalledProcessError as e:
            print(f"{n_in} {lb} {arity} {final} {cap} {q} error {e.returncode}", flush=True)
            continue
        print(f"{n_in} {lb} {arity} {final} {cap} {q} {size} {size / 1024:.1f} {prove:.1f} {verify:.2f}",
              flush=True)


if __name__ == "__main__":
    main()
