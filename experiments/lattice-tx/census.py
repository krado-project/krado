#!/usr/bin/env python3
"""Exact gadget census of the krado transaction relation (spec 04 §4.2) per shape, for the
lattice-tx experiment. Constants are parsed from the Rust sources, so the census follows the
code: crates/kd-circuit/src/layout.rs, crates/kd-crypto/src/{authsig,poseidon}.rs.

    python3 -I experiments/lattice-tx/census.py [--json]

Units (independent of any proof system):
  perm   one Poseidon1 permutation (width 24, x^3, R_F 8, R_P 23: 8*24 + 23 = 215 S-boxes)
  sel    a bit-controlled multiplexer of one field element, c = a + bit*(b - a)  (one product)
  addp   one field addition that must be reduced mod p (H2 / leaf-compression feed-forward)
  zprod  one product that must vanish (dummy gating: (1 - dummy)*(node - root) = 0, dummy*v = 0)
  bool   one boolean witness bit used as a selector or flag
  rbits  bits of a value range check (16-bit limbs, 5-bit signed carries)
  bprod  one product of two bits (slot pass-flag logic)
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]


def consts(path, names):
    src = (ROOT / path).read_text()
    out = {}
    for name in names:
        m = re.search(rf"pub const {name}: usize = ([^;]+);", src)
        if not m:
            raise SystemExit(f"{name} not found in {path}")
        out[name] = m.group(1).strip()
    return out


def evaluate(raw, env):
    expr = raw
    for k, v in env.items():
        expr = re.sub(rf"\b{k}\b", str(v), expr)
    if not re.fullmatch(r"[0-9+\-*/ ()]+", expr):
        raise SystemExit(f"cannot evaluate {raw!r} -> {expr!r}")
    return int(eval(expr.replace("/", "//")))  # noqa: S307 (digits and operators only)


def load():
    env = {}
    for path, names in [
        ("crates/kd-crypto/src/poseidon.rs", ["RATE", "DIGEST_LEN", "WIDE_LEN"]),
        ("crates/kd-crypto/src/authsig.rs",
         ["MSG_ELEMS", "BITS_PER_ELEM", "MSG_BITS", "CSUM_BITS", "N_CHAINS", "N_PAIRS", "H_MAX"]),
        ("crates/kd-circuit/src/layout.rs",
         ["MERKLE_DEPTH", "N_OUT", "PERMS_PER_INPUT", "PERMS_PER_OUTPUT"]),
    ]:
        for k, raw in consts(path, names).items():
            env[k] = evaluate(raw, env)
    return env


SBOXES_PER_PERM = 8 * 24 + 23  # spec 01 §1.2: R_F = 8 full rounds of 24, R_P = 23 partial


def census(n_in, c):
    d, w, depth, h = c["DIGEST_LEN"], c["WIDE_LEN"], c["MERKLE_DEPTH"], c["H_MAX"]
    perms = {
        "input (nk ak ok1 ok2 pd1 pd2 nf1 nf2 cm1 cm2 cm3)": n_in * (c["PERMS_PER_INPUT"] - depth),
        "input Merkle H2": n_in * depth,
        "output (rho cm1 cm2 cm3)": c["N_OUT"] * c["PERMS_PER_OUTPUT"],
        "slot mu": 1,
        "slot Winternitz chain steps F": c["N_CHAINS"],
        "slot leaf compressions": c["N_PAIRS"],
        "slot XMSS nodes N": h,
        "slot auth root A": 1,
    }
    glue = {
        # C2: X_i = t_i ? A : ak_i; C6: H2 child placement by the position bit
        "sel": n_in * (d + depth * w) + c["N_CHAINS"] * d + 2 * h * d,
        # C6: H2 feed-forward; C13: leaf compression feed-forward acc_{t+1} = out + acc_t
        "addp": n_in * depth * w + c["N_PAIRS"] * d,
        # C6: (1 - dummy)(node - root) = 0 per wide element, dummy * v = 0 per limb
        "zprod": n_in * (w + 4),
        # C2 t_i, C7 dummy_i and pos bits; C13 beta_k; C14 pass and bit per level
        "bool": n_in * (2 + depth) + c["N_CHAINS"] + 2 * h,
        # C10 limbs of v_i, v_j, fee; C11 three signed carries (5 bits); C12 mu bits (q_e 7 + r_e 24)
        "rbits": 64 * (n_in + c["N_OUT"] + 1) + 3 * 5 + c["MSG_ELEMS"] * 31,
        # C14: monotone pass flags (h - 1) and bit = 0 on pass levels (h)
        "bprod": (h - 1) + h,
    }
    total = sum(perms.values())
    return {"n_in": n_in, "perms": perms, "perm_total": total,
            "sboxes": total * SBOXES_PER_PERM, "glue": glue}


def main():
    c = load()
    rows = [census(n, c) for n in (2, 8)]
    assert rows[1]["perm_total"] == 602 and rows[0]["perm_total"] == 344, "layout changed"
    if "--json" in sys.argv:
        print(json.dumps({"constants": c, "shapes": rows}, indent=1))
        return
    print("constants:", ", ".join(f"{k}={v}" for k, v in c.items()))
    for r in rows:
        print(f"\n== {r['n_in']}->2: {r['perm_total']} permutations, {r['sboxes']} S-boxes")
        for k, v in r["perms"].items():
            print(f"  {v:5d}  {k}")
        print("  glue:", ", ".join(f"{k} {v}" for k, v in r["glue"].items()))


if __name__ == "__main__":
    main()
