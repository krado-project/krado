#!/usr/bin/env python3
"""Source-level selector mutants of the transaction AIR (docs/testing.md, "Selector mutation").

The in-process sweep `tests::selectors::selector_mutation_sweep` clears every pattern entry of
every logical selector (slot regions; one segment offset in all inputs, in both outputs; tail
rows) and replays the tests against the mutated AIR by window re-evaluation. This script checks
that replay against real test runs: it patches a test-only hook into `layout::logical_columns`
of a scratch copy (so `TxAir::new` of the prover and of the verifier see the mutant, as with a
source edit), builds the `kd-circuit` unit-test binary once and runs the whole suite per mutant.

A mutant is written `<Selector>@<kind>:<offset>` exactly as the sweep and
`tests::selectors::list_selector_mutants` print it, e.g. `PathIn@path:42` (level 17's phase-0
row) or `CarryAr@inputs:4` (the AR carry at segment offset 4 of every input). Kinds:
`head`, `element start`, `element middle`, `element end`, `checksum`, `path` (offset = pattern
offset, row mod the region's period), `inputs`, `outputs` (segment offset), `tail` (row offset).

A mutant is killed when a test other than the transcript pin
(`stark::tests::transcript_seed_and_order_are_pinned`, which only notices a changed number of
periodic columns and is re-pinned with every layout change) fails. The script exits nonzero if
any mutant is not killed that way.

Mutants run: the six representative mutants of the Q18 review (`--no-representative` drops
them), `--sample N` evenly spaced mutants of the sweep's list, and the specs of
`--mutants FILE` (one per line).

Run on a scratch copy of the repository, never on a working tree you edit (`layout.rs` is
restored afterwards, but an interrupted run leaves the hook behind):

    python3 -I crates/kd-circuit/scripts/layout_mutate.py <copy of the repository> \\
        [--target DIR] [--jobs N] [--sample N] [--mutants FILE] [--no-representative] \\
        [--lock FILE]

Each test binary uses `RAYON_NUM_THREADS` / `RUST_TEST_THREADS` (default 4) threads; `--jobs`
(default 2) mutants run at a time.
"""

import argparse
import concurrent.futures
import json
import os
import re
import subprocess
import sys

# Review Q18 (docs/reviews/hw-slot-q18.md, finding 1): each survived the suite before the
# selector-row tests, or was caught only by the transcript pin.
REPRESENTATIVE = [
    "CarryAr@inputs:4",              # M1: AR carry in every input (a type-1 spend unsigned)
    "GapCopy@inputs:15",             # M2: OK1 -> OK2 copy gap (the owner key free)
    "PathIn@path:42",                # M3: level 17 phase 0 (a pass level forwards any root)
    "StepIn@element middle:0",       # M4: even chain steps of the middle blocks
    "AbsOut@element middle:14",      # M5: the compression output (accumulator reset)
    "CarryAccW@element middle:0",    # M6: the accumulator carry (accumulator reset)
]

TRANSCRIPT_PIN = "stark::tests::transcript_seed_and_order_are_pinned"

ANCHOR = "        set!(Sel::CarryAr, AUTH_ROW + ROWS_PER_PERM);\n    }\n    cols\n}\n"

HOOK = r'''
/// `layout_mutate.py` hook (scratch copies only): clears one selector entry, see the script.
#[cfg(test)]
fn layout_mutant(spec: &str, n_in: usize, cols: &mut [Vec<F>]) {
    const NAMES: &[&str] = &[%(names)s];
    let (sel, place) = spec.split_once('@').expect("Sel@kind:offset");
    let (kind, off) = place.rsplit_once(':').expect("kind:offset");
    let off: usize = off.parse().expect("offset");
    let s = if let Some(i) = sel.strip_prefix("NfOut") {
        Sel::COUNT + i.parse::<usize>().expect("input")
    } else if let Some(j) = sel.strip_prefix("CmOut") {
        Sel::COUNT + n_in + j.parse::<usize>().expect("output")
    } else {
        NAMES.iter().position(|n| *n == sel).expect("selector name")
    };
    let n = cols[s].len();
    let rows: Vec<usize> = match kind {
        "inputs" => (0..n_in).map(|i| input_row(i) + off).collect(),
        "outputs" => (0..N_OUT).map(|j| output_row(n_in, j) + off).collect(),
        "tail" => vec![tail_row(n_in) + off],
        _ => {
            let reg = regions(n_in)
                .into_iter()
                .find(|r| r.name == kind)
                .expect("region");
            reg.blocks
                .iter()
                .flat_map(|&b| b * BLOCK..(b + 1) * BLOCK)
                .filter(|r| r %% reg.period == off)
                .collect()
        }
    };
    for r in rows {
        if r < n {
            cols[s][r] = F::ZERO;
        }
    }
}
'''


def sh(cmd, cwd, env):
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)


def patch(src):
    """`layout.rs` with the mutation hook."""
    body = re.search(r"pub enum Sel \{(.*?)\n\}", src, re.S).group(1)
    names = re.findall(r"^    (\w+),$", body, re.M)
    assert src.count(ANCHOR) == 1, "end of logical_columns not found"
    src = src.replace(ANCHOR, ANCHOR.replace(
        "    cols\n}\n",
        "    #[cfg(test)]\n    if let Ok(spec) = std::env::var(\"KD_LAYOUT_MUTANT\") {\n"
        "        layout_mutant(&spec, n_in, &mut cols);\n    }\n    cols\n}\n"))
    return src + HOOK % {"names": ", ".join('"%s"' % n for n in names)}


def build(ws, env, lock):
    """Builds the kd-circuit unit-test binary (under `flock -o LOCK` if given) and returns its
    path."""
    cmd = ["cargo", "test", "-q", "-p", "kd-circuit", "--lib", "--no-run", "--message-format=json"]
    p = sh((["flock", "-o", lock] if lock else []) + cmd, ws, env)
    if p.returncode != 0:
        raise SystemExit("build failed:\n" + p.stderr[-3000:])
    exe = None
    for line in p.stdout.splitlines():
        try:
            m = json.loads(line)
        except ValueError:
            continue
        if m.get("reason") == "compiler-artifact" and m.get("executable") \
                and m["target"]["name"] == "kd_circuit":
            exe = m["executable"]
    if exe is None:
        raise SystemExit("no test executable in cargo output")
    return exe


def run(exe, env, spec):
    """Failing tests of the whole suite under mutant `spec` ("" = none)."""
    e = dict(env, KD_LAYOUT_MUTANT=spec) if spec else dict(env)
    p = sh([exe, "-q"], env["KD_CRATE_DIR"], e)
    fails = sorted(set(re.findall(r"^    (\S+)$", p.stdout, re.M)))
    if p.returncode != 0 and not fails:
        fails = ["<binary failed: %s>" % (p.stderr.strip().splitlines() or ["?"])[-1]]
    return fails


def listed(exe, env):
    """Every mutant spec of the sweep (2->2 numbering; specs are shape-independent)."""
    p = sh([exe, "tests::selectors::list_selector_mutants", "--ignored", "--nocapture"],
           env["KD_CRATE_DIR"], env)
    specs = re.findall(r"^MUTANT (.+)$", p.stdout + p.stderr, re.M)
    if not specs:
        raise SystemExit("no mutants listed:\n" + p.stdout[-2000:] + p.stderr[-2000:])
    return specs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("ws")
    ap.add_argument("--target")
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--sample", type=int, default=0)
    ap.add_argument("--mutants")
    ap.add_argument("--no-representative", action="store_true")
    ap.add_argument("--lock", help="run the build under `flock -o LOCK` (shared build machines)")
    args = ap.parse_args()
    ws = os.path.abspath(args.ws)
    env = dict(os.environ, CARGO_TARGET_DIR=args.target or os.path.join(ws, "target"),
               KD_CRATE_DIR=os.path.join(ws, "crates/kd-circuit"))
    env.setdefault("RAYON_NUM_THREADS", "4")
    env.setdefault("RUST_TEST_THREADS", "4")
    src_path = os.path.join(ws, "crates/kd-circuit/src/layout.rs")
    orig = open(src_path).read()
    try:
        open(src_path, "w").write(patch(orig))
        exe = build(ws, env, args.lock)
        base = run(exe, env, "")
        if base:
            raise SystemExit("the suite fails without a mutant: %s" % base)
        specs = [] if args.no_representative else list(REPRESENTATIVE)
        if args.sample:
            every = listed(exe, env)
            step = max(1, len(every) // args.sample)
            specs += every[::step][:args.sample]
        if args.mutants:
            specs += [l.strip() for l in open(args.mutants) if l.strip()]
        print("%d mutants" % len(specs), flush=True)
        bad = 0
        with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
            futs = [(s, pool.submit(run, exe, env, s)) for s in specs]
            for spec, fut in futs:
                fails = fut.result()
                dedicated = [f for f in fails if f != TRANSCRIPT_PIN]
                if dedicated:
                    verdict = "KILLED by %s" % ",".join(dedicated)
                elif fails:
                    verdict = "ONLY THE TRANSCRIPT PIN"
                else:
                    verdict = "SURVIVED"
                bad += not dedicated
                print("%s: %s" % (spec, verdict), flush=True)
        print("source mutants: %d / %d killed by a test other than the transcript pin"
              % (len(specs) - bad, len(specs)))
        return 1 if bad else 0
    finally:
        open(src_path, "w").write(orig)


if __name__ == "__main__":
    sys.exit(main())
