#!/usr/bin/env python3
"""Line-level mutation analysis of the transaction AIR (docs/testing.md).

Each mutant disables one constraint line of `TxAir::eval_constraints` in
`crates/kd-circuit/src/air.rs` (a line inside a loop disables every constraint it emits) or
one register-carry entry, then runs the `kd-circuit` unit tests. A mutant is killed when a
test fails. The fast constraint-coverage tests run first; the full suite only runs for mutants
they do not kill.

Run on a scratch copy of the repository, never on a working tree you edit (the file is
restored afterwards, but an interrupted run leaves a mutant behind):

    python3 -I crates/kd-circuit/scripts/mutate.py <copy of the repository> [target dir]
"""

import os
import re
import subprocess
import sys

WS = os.path.abspath(sys.argv[1])
TARGET = sys.argv[2] if len(sys.argv) > 2 else os.path.join(WS, "target")
SRC = os.path.join(WS, "crates/kd-circuit/src/air.rs")
ENV = dict(os.environ, CARGO_TARGET_DIR=TARGET)
# Shared build machine: few threads per test binary (the parallel tests honour it).
ENV.setdefault("RAYON_NUM_THREADS", "4")
ENV.setdefault("RUST_TEST_THREADS", "4")
DROP = "macro_rules! drop_args { ($($t:expr),* $(,)?) => { { $( let _ = &$t; )* } } }\n"
CARRIES = ["(Sel::CarryA, RA, 11),", "(Sel::CarryB, RB, 9),", "(Sel::CarryFf, R, 11),",
           "(Sel::CarryV, V, 4),", "(Sel::CarryDm, DM, 1),"]


def mutants(lines):
    """Constraint lines of `eval_constraints` (1-based) and the carry entries."""
    start = next(i for i, l in enumerate(lines) if "fn eval_constraints" in l)
    end = next(i for i in range(start, len(lines)) if lines[i].startswith("}"))
    out = []
    for i in range(start, end):
        l = lines[i]
        if "macro_rules!" in l or "($g:expr" in l or "b.assert_zero($g" in l:
            continue  # the gate! macro itself
        if "gate!(" in l or "assert_zero(" in l:
            out.append(("L", i + 1))
    return out + [("R", c) for c in CARRIES]


def kill_line(src, ln):
    l = src[ln - 1]
    if "gate!(" in l:
        l = l.replace("gate!(", "drop_args!(")
    elif "b.when_first_row().assert_zero(" in l:
        l = l.replace("b.when_first_row().assert_zero(", "drop_args!(")
    elif "b.assert_zero(" in l:
        l = l.replace("b.assert_zero(", "drop_args!(")
    elif l.strip().startswith(".assert_zero("):  # continuation of when_transition()
        src[ln - 2] = src[ln - 2].replace("b.when_transition()", "")
        l = l.replace(".assert_zero(", "drop_args!(")
    else:
        raise SystemExit("cannot kill line %d: %s" % (ln, l))
    src[ln - 1] = l


def run_tests(filt):
    cmd = ["cargo", "test", "-q", "-p", "kd-circuit", "--lib", "--"] + filt
    p = subprocess.run(cmd, cwd=WS, env=ENV, capture_output=True, text=True)
    out = p.stdout + p.stderr
    if "error[" in out or "could not compile" in out:
        return "COMPILE_ERROR", out[-2000:]
    fails = sorted(set(re.findall(r"^    (\S+::\S+)$", out, re.M)))
    return ("KILLED" if p.returncode != 0 else "SURVIVED"), ",".join(fails)


def main():
    orig = open(SRC).read()
    lines = orig.split("\n")
    killed = total = 0
    try:
        for kind, what in mutants(lines):
            if kind == "L":
                src = list(lines)
                kill_line(src, what)
                name = "line %d: %s" % (what, lines[what - 1].strip()[:80])
                text = "\n".join(src)
            else:
                assert orig.count(what) == 1, what
                name = "carry %s" % what
                text = orig.replace(what, "")
            open(SRC, "w").write(text.replace("use std::borrow::Cow;",
                                              DROP + "use std::borrow::Cow;", 1))
            res, info = run_tests(["coverage_"])
            if res == "SURVIVED":
                res, info = run_tests([])
            total += 1
            killed += res == "KILLED"
            print("%s: %s %s" % (name, res, info), flush=True)
            if res == "COMPILE_ERROR":
                raise SystemExit(1)
    finally:
        open(SRC, "w").write(orig)
    print("mutation score: %d / %d killed" % (killed, total))


main()
