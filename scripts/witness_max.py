#!/usr/bin/env python3
"""WITNESS_MAX, nominal weights and transactions per `Z` from the D48 sample (spec 05 §5.1, §5.8).

`crates/kd-circuit/scripts/witness_max.sh` measures the sample and prints
`LARGEST_SAMPLED_PROOF`; this script turns the two maxima into the constants that follow from
them, by the rules of `kd_consensus::params::{witness_bytes, witness_max_d48}` and
`kd_consensus::weight::nominal_weight`:

    witness      = proof + 2 + varint_len(proof)        (one-proof witness, 03 §3.5)
    WITNESS_MAX  = ceil(roundup_4KiB(witness) * 11 / 10)
    nominal(tx)  = PERM_MULT * tx_bytes + ceil(WITNESS_MAX(shape) / WITNESS_DISCOUNT)
    per Z        = floor(Z / nominal)

for the reference transactions of `weight.rs` `nominal_weights_of_the_spec` (211- and 1 331-byte
2->2, 427-byte 8->2).

Usage: python3 -I scripts/witness_max.py LARGEST_2TO2 LARGEST_8TO2
       python3 -I scripts/witness_max.py --self-test
"""
import sys

PERM_MULT, WITNESS_DISCOUNT, Z = 16, 4, 4_000_000
# (transaction bytes, shape index: 0 = 2->2, 1 = 8->2)
REFERENCE_TXS = [(211, 0), (1331, 0), (427, 1)]


def varint_len(v):
    n = 1
    while v >= 128:
        v >>= 7
        n += 1
    return n


def witness_bytes(proof):
    return 2 + varint_len(proof) + proof


def witness_max_d48(largest):
    return -(-(-(-largest // 4096) * 4096 * 11) // 10)


def nominal_weight(tx_bytes, wmax):
    return PERM_MULT * tx_bytes + -(-wmax // WITNESS_DISCOUNT)


def derive(m2, m8):
    wmax = [witness_max_d48(witness_bytes(m)) for m in (m2, m8)]
    rows = []
    for tx, shape in REFERENCE_TXS:
        w = nominal_weight(tx, wmax[shape])
        rows.append((tx, shape, w, Z // w))
    return wmax, rows


def self_test():
    # D385 (docs/benchmarks/q128.md §8): 596 782 / 651 635 -> 657 818 / 720 896,
    # 167 831 / 185 751 / 187 056, 23 / 21 / 21 per Z.
    wmax, rows = derive(596_782, 651_635)
    assert wmax == [657_818, 720_896], wmax
    assert [r[2] for r in rows] == [167_831, 185_751, 187_056], rows
    assert [r[3] for r in rows] == [23, 21, 21], rows
    # D374 (285 queries): 1 069 598 / 1 176 006 -> 1 180 468 / 1 297 613.
    assert derive(1_069_598, 1_176_006)[0] == [1_180_468, 1_297_613]
    # D154 (V1) and params.rs pins.
    assert witness_max_d48(witness_bytes(282_839)) == 315_392
    assert witness_max_d48(witness_bytes(309_927)) == 342_426
    print("self-test ok")


def main(argv):
    if argv == ["--self-test"]:
        self_test()
        return
    if len(argv) != 2:
        sys.exit(__doc__)
    m2, m8 = (int(a.replace("_", "")) for a in argv)
    wmax, rows = derive(m2, m8)
    print(f"LARGEST_SAMPLED_PROOF = [{m2:_}, {m8:_}]")
    print(f"WITNESS_MAX = [{wmax[0]:_}, {wmax[1]:_}]  (MAX_PROOF_BYTES 1 MiB: "
          f"{100 * (1 << 20) / wmax[1] - 100:.0f} % above the 8->2 value)")
    for tx, shape, w, per_z in rows:
        print(f"nominal {tx}-byte {'2->2' if shape == 0 else '8->2'}: {w:_}, {per_z} per Z")


if __name__ == "__main__":
    main(sys.argv[1:])
