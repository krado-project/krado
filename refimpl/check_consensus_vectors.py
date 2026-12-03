"""Recompute every entry of the consensus math vectors with refimpl/consensus_math.py.

Usage:  python3 -I refimpl/check_consensus_vectors.py [path/to/math.json]

Reports pass/fail per section with the first mismatches in detail, and exits
non-zero on any mismatch (or on any entry that cannot be recomputed).
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)  # -I does not put the script dir on sys.path
import consensus_math as cm  # noqa: E402

DEFAULT_PATH = os.path.join(HERE, os.pardir, "crates", "kd-consensus", "tests",
                            "vectors", "math.json")
MAX_DETAILS = 5


def num(v):
    """Vector numbers: JSON ints, decimal strings, or 0x-hex strings."""
    if isinstance(v, bool):
        raise TypeError("bool is not a number")
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        s = v.strip()
        return int(s, 16) if s.lower().startswith("0x") else int(s, 10)
    raise TypeError("unexpected numeric value %r" % (v,))


def hex256(x):
    return "0x%064x" % x


# Each checker returns (expected, got) as comparable integers.
def chk_asert(e):
    got = cm.next_target(num(e["anchor_target"]), num(e["genesis_time"]),
                         num(e["parent_height"]), num(e["parent_time"]),
                         half_life=num(e["half_life"]))
    return num(e["target"]), got


def chk_asert_capped(e):
    # 05 §5.6 (D118): target = min(ASERT target, POW_LIMIT).
    got = min(cm.next_target(num(e["anchor_target"]), num(e["genesis_time"]),
                             num(e["parent_height"]), num(e["parent_time"]),
                             half_life=num(e["half_life"])),
              num(e["pow_limit"]))
    return num(e["target"]), got


def chk_work(e):
    return num(e["work"]), cm.work(num(e["target"]))


def chk_base(e):
    ss = num(e["slow_start"])
    g = num(e["generated"])
    h = num(e["height"])
    exp = (num(e["base_full"]), num(e["base"]))
    got = (cm.base_full(g), cm.base(h, g, slow_start=ss))
    return exp, got


def chk_penalty(e):
    return num(e["result"]), cm.penalty(num(e["reward"]), num(e["weight"]), num(e["median"]))


def chk_median(e):
    return num(e["median"]), cm.median([num(v) for v in e["values"]])


def chk_padded_median(e):
    return num(e["median"]), cm.padded_median([num(v) for v in e["recent"]],
                                              num(e["window"]), num(e["fill"]))


def chk_f_min(e):
    # The file's fee factor must also be the reference's FEE_NUM / FEE_DEN (D148).
    exp = (num(e["f_min"]), num(e["fee_num"]), num(e["fee_den"]))
    got = (cm.f_min(num(e["generated"]), num(e["m_l"]), z=num(e["z"]),
                    fee_num=num(e["fee_num"]), fee_den=num(e["fee_den"])), cm.FEE_NUM, cm.FEE_DEN)
    return exp, got


def chk_short_term_median(e):
    # 05 §5.8 (D149); the file's cap must be the reference's SHORT_TERM_CAP.
    exp = (num(e["m_s"]), num(e["cap"]))
    got = (cm.short_term_median([num(v) for v in e["recent"]], num(e["m_l"]), z=num(e["z"]),
                                cap=num(e["cap"])), cm.SHORT_TERM_CAP)
    return exp, got


def chk_ltw(e):
    return num(e["ltw"]), cm.long_term_weight(num(e["block_weight"]), num(e["m_l"]))


def chk_nominal(e):
    return num(e["nominal_weight"]), cm.nominal_weight(
        num(e["tx_bytes"]), num(e["witness_max"]),
        perm_mult=num(e["perm_mult"]), witness_discount=num(e["witness_discount"]))


CHECKERS = {
    "asert": chk_asert,
    "asert_capped": chk_asert_capped,
    "work": chk_work,
    "base": chk_base,
    "penalty": chk_penalty,
    "median": chk_median,
    "padded_median": chk_padded_median,
    "f_min": chk_f_min,
    "short_term_median": chk_short_term_median,
    "long_term_weight": chk_ltw,
    "nominal_weight": chk_nominal,
}


def fmt(x):
    if isinstance(x, tuple):
        return "(" + ", ".join(fmt(v) for v in x) + ")"
    if isinstance(x, int) and x >= 2**64:
        return hex256(x)
    return repr(x)


def short(entry):
    s = json.dumps(entry)
    return s if len(s) <= 400 else s[:400] + "...(%d chars)" % len(s)


def main(argv):
    path = argv[1] if len(argv) > 1 else DEFAULT_PATH
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    total_fail = 0
    total = 0
    unknown = [k for k in data if k not in CHECKERS]
    for section in sorted(data):
        entries = data[section]
        if section not in CHECKERS:
            print("[SKIP] %-17s %d entries: no checker for this section" % (section, len(entries)))
            continue
        check = CHECKERS[section]
        fails = []
        for i, e in enumerate(entries):
            try:
                exp, got = check(e)
                ok = exp == got
                err = None
            except Exception as ex:  # noqa: BLE001 - report anything
                ok, exp, got, err = False, None, None, "%s: %s" % (type(ex).__name__, ex)
            if not ok:
                fails.append((i, e, exp, got, err))
        total += len(entries)
        total_fail += len(fails)
        status = "PASS" if not fails else "FAIL"
        print("[%s] %-17s %5d entries, %d mismatches" % (status, section, len(entries), len(fails)))
        for (i, e, exp, got, err) in fails[:MAX_DETAILS]:
            print("    entry #%d: %s" % (i, short(e)))
            if err:
                print("      error:    %s" % err)
            else:
                print("      expected: %s" % fmt(exp))
                print("      got:      %s" % fmt(got))
        if len(fails) > MAX_DETAILS:
            print("    ... %d more" % (len(fails) - MAX_DETAILS))
    missing = [k for k in CHECKERS if k not in data]
    if missing:
        print("note: sections with a checker but absent from the file: %s" % ", ".join(missing))
    print("TOTAL: %d entries, %d mismatches%s" % (
        total, total_fail, "" if not unknown else ", %d unchecked sections" % len(unknown)))
    return 1 if (total_fail or unknown) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
