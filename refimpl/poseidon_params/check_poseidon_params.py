#!/usr/bin/env python3
"""Checks of the port of the Poseidon authors' parameter script (D191; run by scripts/check.sh).

1. The port reproduces two parameter sets the authors published in their reference repository
   (https://extgit.iaik.tugraz.at/krypto/hadeshash, commit
   208b5a164c6a252b137997694d90931b2bb851c5): the round constants and Cauchy matrix of
   `code/poseidonperm_x5_254_3.sage` (BN254 scalar field, t = 3, alpha = 5, R_F = 8, R_P = 57)
   and of `code/poseidonperm_x3_64_24_optimized.sage` (p = 2^64 - 2^8 - 1, t = 24, alpha = 3,
   R_F = 8, R_P = 42), compared through the SHA-256 of their printed lists, and the textbook
   permutation reproduces the BN254 test vector of `code/test_vectors.txt`. (Those files were made
   by the script's earlier version, whose generator is identical; their round numbers are given
   explicitly, because the round-number rule has since changed.)
2. The port's run for krado's instance (`1 0 31 24 3 128 0x7f000001`) equals the committed
   parameter file `poseidon_params_n31_t24_alpha3_M128.txt` byte for byte, and that file equals
   the normative constants file crates/kd-crypto/tests/vectors/poseidon1_koalabear_w24_constants.json
   (round constants, x, y, matrix rows, round numbers, test vectors).

Stdlib only; python3 -I. Exit status 0 iff every check passes.
"""

import ast
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
import generate_params_poseidon as g  # noqa: E402

PARAM_FILE = os.path.join(HERE, "poseidon_params_n31_t24_alpha3_M128.txt")
CONSTS = os.path.join(ROOT, "crates/kd-crypto/tests/vectors/poseidon1_koalabear_w24_constants.json")

# (label, field_size, t, alpha, prime, R_F, R_P, sha256(str(round constant list)),
#  sha256(str(matrix)), hex width) of the authors' published sets.
PUBLISHED = [
    ("poseidonperm_x5_254_3", 254, 3, 5,
     0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001, 8, 57,
     "04cb50d9f7cdc486a1068b20d144762b13c5b8d306e76c4bb1c2dfcdfcf11297",
     "0b57ef1551f2e4d4a8e38d3cd6d08e06ea16a75a997f7c0b8d8fc1623edb0908"),
    ("poseidonperm_x3_64_24_optimized", 64, 24, 3, 2**64 - 2**8 - 1, 8, 42,
     "a5048ae5a1058454cae6c220e188049b77b585b0b1ab80a97b908d9b5a497097",
     "bc7730cbc7c7330db9b2209a5c20debecfded728ad0c6e4d59b72ff852186341"),
]
# code/test_vectors.txt, "# poseidonperm_x5_254_3": input [0, 1, 2].
BN254_OUTPUT = [
    0x115cc0f5e7d690413df64c6b9662e9cf2a3617f2743245519e19607a4417189a,
    0x0fca49b798923ab0239de1c9e7a4a9a2210312b6a2f616d18b5a87f9b628ae29,
    0x0e7ae82e40091e63cbd4f16a6d16310b3729d4b6e138fcf54110e2867045a30c,
]

FAILS = []


def check(name, ok, detail=""):
    print("%s %s%s" % ("PASS" if ok else "FAIL", name, (": " + detail) if detail and not ok else ""))
    if not ok:
        FAILS.append(name)


def hexlist(values, n):
    w = (n + 3) // 4 + 2
    return ["{0:#0{1}x}".format(v, w) for v in values]


def main():
    for label, n, t, alpha, p, r_f, r_p, h_rc, h_m in PUBLISHED:
        prm = g.Params(1, 0, n, t, alpha, 128, p, fixed_rounds=(r_f, r_p))
        prm.run()
        rc_s = str(hexlist(prm.round_constants, n))
        m_s = str([hexlist(row, n) for row in prm.mds])
        check(label + ": round constants", hashlib.sha256(rc_s.encode()).hexdigest() == h_rc)
        check(label + ": Cauchy matrix", hashlib.sha256(m_s.encode()).hexdigest() == h_m)
        check(label + ": Algorithms 1-3 accept the first matrix",
              prm.attempts == 1 and [r[0] for r in prm.results] == [True] * 3)
        if label == "poseidonperm_x5_254_3":
            out = g.permute([0, 1, 2], prm.round_constants, prm.mds, r_f, r_p, alpha, p)
            check(label + ": test vector", out == BN254_OUTPUT)

    prm = g.Params(1, 0, 31, 24, 3, 128, 0x7F000001)
    text = prm.run()
    with open(PARAM_FILE, newline="") as f:
        committed = f.read()
    check("krado instance: parameter file byte for byte", text == committed)
    check("krado instance: round numbers (8, 23) from the script's rule",
          (prm.R_F_FIXED, prm.R_P_FIXED) == (8, 23))
    with open(CONSTS) as f:
        c = json.load(f)
    rc = [prm.round_constants[i * 24:(i + 1) * 24] for i in range(31)]
    check("constants file: round constants", c["round_constants"] == rc)
    check("constants file: x, y", c["mds_matrix"]["x"] == prm.xs and c["mds_matrix"]["y"] == prm.ys)
    check("constants file: matrix rows", c["mds_matrix"]["rows"] == prm.mds)
    check("constants file: round numbers",
          (c["full_rounds"], c["partial_rounds"]) == (prm.R_F_FIXED, prm.R_P_FIXED))
    for k, tv in enumerate(c["test_vectors"]):
        out = g.permute(tv["input"], prm.round_constants, prm.mds, 8, 23, 3, 0x7F000001)
        check("constants file: test vector %d" % k, out == tv["output"])
    # The printed matrix in the file is the matrix of the JSON.
    printed = ast.literal_eval(committed.split("MDS matrix:\n", 1)[1])
    check("parameter file: printed matrix", [[int(x, 16) for x in r] for r in printed] == prm.mds)

    print("%s: %d failure(s)" % ("FAILED" if FAILS else "all checks passed", len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
