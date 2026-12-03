#!/usr/bin/env python3
"""Minimal test runner (no pytest needed): python3 -I refimpl/tests/run_all.py [-k substr]"""

import importlib
import os
import sys
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _path  # noqa: E402


def main(argv):
    pattern = None
    if "-k" in argv:
        pattern = argv[argv.index("-k") + 1]
    mods = sorted(f[:-3] for f in os.listdir(_path.TESTS_DIR)
                  if f.startswith("test_") and f.endswith(".py"))
    npass = nfail = 0
    for name in mods:
        mod = importlib.import_module(name)
        for fname in sorted(n for n in dir(mod) if n.startswith("test_")):
            fn = getattr(mod, fname)
            if not callable(fn):
                continue
            tid = "%s::%s" % (name, fname)
            if pattern and pattern not in tid:
                continue
            t0 = time.time()
            try:
                fn()
            except Exception:
                nfail += 1
                print("FAIL %s" % tid)
                traceback.print_exc()
            else:
                npass += 1
                print("ok   %s (%.2fs)" % (tid, time.time() - t0))
    print("%d passed, %d failed" % (npass, nfail))
    return 1 if nfail else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
