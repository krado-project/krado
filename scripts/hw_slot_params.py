#!/usr/bin/env python3
"""Apply measured transaction-proof sizes to the consensus constants (D48 procedure, D154).

Usage: python3 -I scripts/hw_slot_params.py MEASUREMENT_LOG

Reads the two "proof size ... max N ..." lines (2->2 first, then 8->2) of a circuit benchmark
log over 1 000 proofs per shape, computes
    WITNESS_MAX = ceil(1.1 * roundup_4KiB(max + 5))      (5 bytes of witness framing)
and rewrites every place that pins WITNESS_MAX or the derived nominal weights:
kd-consensus params and weight tests, and the Python references. Prints the new values.
"""
import re
import sys

PERM_MULT, DISCOUNT = 16, 4


def witness_max(m):
    framed = m + 5
    rounded = -(-framed // 4096) * 4096
    return -(-rounded * 11 // 10)


def nominal(tx_bytes, wmax):
    return PERM_MULT * tx_bytes + -(-wmax // DISCOUNT)


def main():
    log = open(sys.argv[1]).read()
    maxes = [int(x) for x in re.findall(r"proof size\s+min \d+ max (\d+)", log)]
    if len(maxes) < 2:
        sys.exit("no proof-size lines")
    m2, m8 = maxes[-2], maxes[-1]
    w2, w8 = witness_max(m2), witness_max(m8)
    old = {"w2": 252_314, "w8": 306_381, "n179": 65_943, "n1299": 83_863, "n371": 82_532}
    new = {"w2": w2, "w8": w8, "n179": nominal(179, w2), "n1299": nominal(1299, w2),
           "n371": nominal(371, w8)}
    fmt = lambda v: f"{v:_}"
    edits = {
        "crates/kd-consensus/src/params.rs": [("witness_max: [252_314, 306_381]",
                                               f"witness_max: [{fmt(w2)}, {fmt(w8)}]")],
        "crates/kd-consensus/src/weight.rs": [("65_943)", fmt(new["n179"]) + ")"),
                                              ("83_863)", fmt(new["n1299"]) + ")"),
                                              ("82_532)", fmt(new["n371"]) + ")")],
        "refimpl/kd_ref/chain.py": [("WITNESS_MAX = (252_314, 306_381)",
                                     f"WITNESS_MAX = ({fmt(w2)}, {fmt(w8)})")],
        "refimpl/independent/d65_ref.py": [('"witness_max": [252_314, 306_381]',
                                            f'"witness_max": [{fmt(w2)}, {fmt(w8)}]')],
        "refimpl/tests/test_m9.py": [("252_314", fmt(w2)), ("306_381", fmt(w8)),
                                     ("65_943", fmt(new["n179"]))],
    }
    for path, reps in edits.items():
        s = open(path).read()
        for a, b in reps:
            if a not in s:
                sys.exit(f"{path}: {a!r} not found")
            s = s.replace(a, b)
        open(path, "w").write(s)
    print(f"max proof 2->2 {m2} 8->2 {m8}")
    print(f"WITNESS_MAX {w2} {w8}")
    print(f"nominal 179B {new['n179']} 1299B {new['n1299']} 371B {new['n371']}")


if __name__ == "__main__":
    main()
