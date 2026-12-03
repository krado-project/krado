import json
import os
import subprocess
import sys

from _path import REFIMPL_DIR, REPO_DIR
from kd_ref.vectors import EXTRA_SECTIONS, SECTIONS, check_all

MAIN = os.path.join(REFIMPL_DIR, "vectors", "m1a_ref.json")
EXTRA = os.path.join(REFIMPL_DIR, "vectors", "m1a_ref_extra.json")
RUST = os.path.join(REPO_DIR, "crates", "kd-crypto", "tests", "vectors", "m1a.json")


def _all_pass(path, sections):
    with open(path) as f:
        doc = json.load(f)
    assert set(doc) == set(sections), path
    res = check_all(doc)
    for name, (npass, nfail, fails) in res.items():
        assert nfail == 0, (name, fails[:3])
        assert npass > 0, name


def test_ref_vectors_pass():
    _all_pass(MAIN, SECTIONS)
    _all_pass(EXTRA, EXTRA_SECTIONS)


def test_ref_vectors_up_to_date():
    r = subprocess.run([sys.executable, "-I", os.path.join(REFIMPL_DIR, "gen_vectors.py"), "--check"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_rust_vectors_if_present():
    if not os.path.isfile(RUST):
        print("    (skipped: %s not present)" % RUST)
        return
    with open(RUST) as f:
        if "addr_checksum" not in json.load(f):
            print("    (skipped: m1a.json predates the address checksum D103 (no addr_checksum))")
            return
    r = subprocess.run([sys.executable, "-I", os.path.join(REFIMPL_DIR, "check_vectors.py"), RUST],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_checker_detects_mismatch():
    with open(MAIN) as f:
        doc = json.load(f)
    doc["varint"][0]["hex"] = "01"
    doc["varint_invalid_hex"].append("00")
    res = check_all(doc)
    assert res["varint"][1] == 1 and res["varint_invalid_hex"][1] == 1
