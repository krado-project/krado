#!/usr/bin/env python3
"""Recompute every entry of the Rust-generated M1a vector file with kd_ref.

Usage: python3 -I refimpl/check_vectors.py [path/to/m1a.json]
Default path: crates/kd-crypto/tests/vectors/m1a.json (relative to the repo root).
Exit status: 0 all pass, 1 any mismatch, 2 file missing or unreadable.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from kd_ref.vectors import SECTIONS, check_all  # noqa: E402

DEFAULT = os.path.join(os.path.dirname(HERE), "crates", "kd-crypto", "tests", "vectors", "m1a.json")


def main(argv):
    path = argv[1] if len(argv) > 1 else DEFAULT
    if not os.path.isfile(path):
        print("vector file not found: %s" % path)
        print("(generate it with `cargo test -p kd-crypto -- --ignored generate_vectors`)")
        return 2
    try:
        with open(path, "r", encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError) as e:
        print("cannot read %s: %s" % (path, e))
        return 2
    if not isinstance(doc, dict):
        print("%s: top level must be a JSON object" % path)
        return 2

    print("checking %s" % path)
    results = check_all(doc)
    total_fail = 0
    has_main = any(k in SECTIONS for k in results)
    for section in list(SECTIONS) + sorted(k for k in results if k not in SECTIONS):
        r = results.get(section, "missing")
        if r == "missing" and not has_main:
            continue
        if r == "missing":
            print("  %-20s MISSING (no entries in file)" % section)
        elif r is None:
            print("  %-20s SKIPPED (unknown section)" % section)
        else:
            npass, nfail, fails = r
            status = "PASS" if nfail == 0 else "FAIL"
            print("  %-20s %s  %d passed, %d failed" % (section, status, npass, nfail))
            for msg in fails[:20]:
                print("      " + msg)
            if len(fails) > 20:
                print("      ... %d more" % (len(fails) - 20))
            total_fail += nfail
    if total_fail:
        print("RESULT: FAIL (%d mismatching entries)" % total_fail)
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
