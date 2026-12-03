"""Make `kd_ref` importable under `python3 -I` (which does not add the script dir)."""

import os
import sys

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REFIMPL_DIR = os.path.dirname(TESTS_DIR)
REPO_DIR = os.path.dirname(REFIMPL_DIR)
DATA_DIR = os.path.join(TESTS_DIR, "data")

if REFIMPL_DIR not in sys.path:
    sys.path.insert(0, REFIMPL_DIR)
if TESTS_DIR not in sys.path:
    sys.path.insert(0, TESTS_DIR)


def raises(exc, fn, *args, **kwargs):
    """Plain-assert helper: fn(*args) must raise exc."""
    try:
        fn(*args, **kwargs)
    except exc:
        return True
    raise AssertionError("%s did not raise %s" % (getattr(fn, "__name__", fn), exc.__name__))
