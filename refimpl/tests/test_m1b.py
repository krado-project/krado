import copy
import json
import os
import subprocess
import sys

from _path import REFIMPL_DIR, REPO_DIR
from kd_ref import poseidon1 as p2
from kd_ref import protocol as pr

RUST = os.path.join(REPO_DIR, "crates", "kd-core", "tests", "vectors", "m1b.json")
CHECKER = os.path.join(REFIMPL_DIR, "check_m1b_vectors.py")


def test_permutation_reference_vectors():
    n, bad = p2.self_test()
    assert n >= 3 and bad == [], bad


# The authors' reference instance (D191), x[i] = i: the port of their script and textbook
# permutation in refimpl/poseidon_params.
REFERENCE_W24 = [
    549724345, 334395441, 375694846, 1639492058, 1656791915, 1720101398, 141236591, 732536942,
    1222874106, 1088727600, 1526489088, 1553717507, 1032217154, 1157317612, 1339328080, 1170432498,
    1351077069, 203960991, 1492927315, 531130714, 1241672349, 1040996844, 1004538717, 1753010798,
]


def test_permutation_matches_reference_vector():
    assert p2.permute(list(range(24))) == REFERENCE_W24


def test_cauchy_points_are_the_grain_output():
    xs, ys = p2.regenerate_cauchy_points()
    c = p2._load()
    assert (xs, ys) == (c["xs"], c["ys"])
    assert len(set(xs + ys)) == 48


def test_round_constants_are_the_grain_output():
    # The Poseidon reference Grain LFSR (D191): the constants file must equal it, and the
    # loader refuses a file that does not.
    rc = p2.regenerate_round_constants()
    assert len(rc) == 31 and all(len(r) == 24 for r in rc)
    assert rc == p2._load()["rc"]
    # Another instance gives other constants (the seed depends on t, R_F, R_P).
    assert p2.regenerate_round_constants(t=16, r_p=20)[0][:2] != rc[0][:2]
    with open(p2.CONSTANTS_PATH, encoding="utf-8") as f:
        d = json.load(f)
    d["round_constants"][5][7] = (d["round_constants"][5][7] + 1) % p2.P
    saved, saved_path = p2._C, p2.CONSTANTS_PATH
    tmp = os.path.join(os.environ.get("TMPDIR", "/tmp"), "kd_p1_bad_constants_%d.json" % os.getpid())
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f)
        p2._C, p2.CONSTANTS_PATH = None, tmp
        try:
            p2._load()
        except ValueError:
            pass
        else:
            raise AssertionError("a constants file with a changed round constant was accepted")
    finally:
        p2._C, p2.CONSTANTS_PATH = saved, saved_path
        if os.path.exists(tmp):
            os.remove(tmp)


def test_sponge_permutation_count():
    # Rate 11 (D368): [ds, len] || x has 11 elements for len(x) = 9: exactly one absorbing
    # permutation, no extra block; a 13-element output squeezes once more.
    x = list(range(9))
    st = [5, 9] + x + [0] * 13
    one = p2.permute(st)
    assert p2.sponge(5, x, 9) == one[:9]
    assert p2.sponge(5, x, 13) == one[:11] + p2.permute(one)[:2]
    # 10 elements: x[9] overwrites state[0] of the permuted state, a second permutation
    x = list(range(10))
    after = p2.permute([5, 10] + x[:9] + [0] * 13)
    two = p2.permute([x[9]] + after[1:])
    assert p2.sponge(5, x, 13) == two[:11] + p2.permute(two)[:2]
    # empty input still permutes once
    st = [3, 0] + [0] * 22
    assert p2.sponge(3, [], 9) == p2.permute(st)[:9]
    for w in (8, 10):  # the pre-D337 widths are gone
        try:
            p2.sponge(3, [], w)
        except ValueError:
            pass
        else:
            raise AssertionError("width %d accepted" % w)


def test_sponge12_overwrite_semantics():
    # empty input: no permutation
    assert p2.sponge12([]) == [0] * 12
    # one element overwrites state[0], one permutation
    st = [0] * 24
    st[0] = 5
    assert p2.sponge12([5]) == p2.permute(st)[:12]
    # exactly 12 elements: one permutation, no extra block
    x = list(range(1, 14))
    st = x[:12] + [0] * 12
    after = p2.permute(st)
    assert p2.sponge12(x[:12]) == after[:12]
    # 13 elements: the 13th replaces state[0], state[1..12] keep the permuted values
    st2 = [x[12]] + after[1:]
    assert p2.sponge12(x) == p2.permute(st2)[:12]


def test_statement_root_small_cases():
    s1 = [7] * 13
    z = [0] * 13
    node = pr.statement_node
    assert pr.statement_root([])[0] == z
    assert pr.statement_root([s1])[0] == s1
    assert pr.statement_root([s1, s1, s1])[0] == node(node(s1, s1), node(s1, z))
    assert node(s1, z) == p2.sponge(p2.DS_STMTNODE, s1 + z, 13)
    assert pr.statement_root([])[1] == p2.sponge(p2.DS_STMTROOT, z + [0], 13)


def _run(path):
    return subprocess.run([sys.executable, "-I", CHECKER, path], capture_output=True, text=True)


def _pre_d103(doc):
    """True for m1b vectors generated before the address checksum (D103): their IVK / FVK
    strings have the old lengths (113 / 215 characters on mainnet)."""
    found = []

    def walk(x):
        if isinstance(x, dict):
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)
        elif isinstance(x, str) and (x.startswith("kdv1") or x.startswith("kdx1")):
            found.append(len(x))

    walk(doc)
    return any(n in (113, 215) for n in found)


def test_rust_m1b_vectors_if_present():
    if not os.path.isfile(RUST):
        print("    (skipped: %s not present)" % RUST)
        return
    with open(RUST) as f:
        if _pre_d103(json.load(f)):
            print("    (skipped: m1b.json predates the address checksum D103; IVK/FVK strings change)")
            return
    r = _run(RUST)
    assert r.returncode == 0, r.stdout + r.stderr


def test_checker_detects_mutations(tmp=None):
    if not os.path.isfile(RUST):
        return
    with open(RUST) as f:
        doc = json.load(f)

    def bump(lst, k=0):
        lst[k] = (lst[k] + 1) % p2.P

    def flip_hex(s):
        return ("1" if s[0] == "0" else "0") + s[1:]

    if _pre_d103(doc):
        print("    (skipped: m1b.json predates the address checksum D103)")
        return
    mutations = {
        "permutation": lambda d: bump(d["permutation"][0]["output"]),
        "sponge": lambda d: bump(d["sponge"][5]["output"]),
        "node": lambda d: bump(d["node"][1]["out"]),
        "nf_leaf": lambda d: bump(d["nf_leaf"][1]["out"]),
        "sponge12": lambda d: bump(d["sponge12"][4]["output"]),
        "keys": lambda d: bump(d["keys"][0]["accounts"][1]["ok"]),
        "notes": lambda d: bump(d["notes"]["notes"][2]["nf"]),
        "coinbase": lambda d: bump(d["coinbase"][3]["rcm"]),
        "channels": lambda d: d["channels"]["outputs"][4].__setitem__(
            "enc_v", flip_hex(d["channels"]["outputs"][4]["enc_v"])),
        "statements": lambda d: d["statements"]["roots"][3].__setitem__(
            "statement_root", flip_hex(d["statements"]["roots"][3]["statement_root"])),
        "empty_roots": lambda d: d["empty_roots"].__setitem__(17, flip_hex(d["empty_roots"][17])),
    }
    scratch = os.environ.get("TMPDIR") or os.path.join(REFIMPL_DIR, "tests", "data")
    path = os.path.join(scratch, "_m1b_mutated.json")
    try:
        for section, mut in mutations.items():
            d = copy.deepcopy(doc)
            mut(d)
            with open(path, "w") as f:
                json.dump(d, f)
            r = _run(path)
            assert r.returncode == 1, section
            line = [ln for ln in r.stdout.splitlines() if ln.strip().startswith(section + " ")]
            assert line and "FAIL" in line[0], (section, r.stdout)
    finally:
        if os.path.exists(path):
            os.remove(path)
