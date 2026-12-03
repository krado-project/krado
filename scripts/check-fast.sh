#!/usr/bin/env bash
# Fast gate for commits on feature branches: formatting, clippy (whole workspace),
# the refimpl checkers, and the tests of the crates changed since the merge base
# with main plus every workspace crate that depends on them.
# The full scripts/check.sh is still required before an agent reports and before
# anything is merged into main.
set -euo pipefail
cd "$(dirname "$0")/.."
export RAYON_NUM_THREADS="${RAYON_NUM_THREADS:-12}"
export RUST_TEST_THREADS="${RUST_TEST_THREADS:-12}"

base="${CHECK_BASE:-}"
if [ -z "$base" ]; then
    for ref in main origin/main build/main; do
        if base=$(git merge-base HEAD "$ref" 2>/dev/null); then break; fi
        base=""
    done
fi
[ -n "$base" ] || { echo "check-fast.sh: no merge base with main; run scripts/check.sh"; exit 1; }

changed=$( { git diff --name-only "$base"; git diff --name-only HEAD; git ls-files --others --exclude-standard; } | sort -u)

scripts/check-no-tls12.sh
for c in check_vectors.py check_m1b_vectors.py check_consensus_vectors.py \
         check_bch_asert.py check_m9_vectors.py independent/sponge12_check.py \
         independent/check_d65_vectors.py independent/check_p2pool_vectors.py \
         independent/check_authsig_vectors.py poseidon_params/check_poseidon_params.py \
         tests/run_all.py; do
    python3 -I "refimpl/$c" >/dev/null || { echo "check-fast.sh: refimpl/$c failed"; exit 1; }
done
cargo-fmt --check
cargo-clippy clippy --workspace --all-targets -- -D warnings

# Select the test set: changed workspace packages and their reverse dependencies;
# changes to the root manifest, the lock file, vendored code or the toolchain test everything.
sel=$(cargo metadata --format-version 1 | python3 -I -c '
import json, os, sys
meta = json.load(sys.stdin)
root = os.path.realpath(meta["workspace_root"])
changed = [l for l in sys.argv[1].splitlines() if l]
if any(p in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml") or p.startswith("vendor/")
       or p.startswith(".cargo/") for p in changed):
    print("ALL"); sys.exit()
members = set(meta["workspace_members"])
pkgs = {p["id"]: p for p in meta["packages"] if p["id"] in members}
dirs = {pid: os.path.relpath(os.path.dirname(os.path.realpath(p["manifest_path"])), root)
        for pid, p in pkgs.items()}
hit = set()
for f in changed:
    for pid, d in dirs.items():
        if f == d or f.startswith(d + "/"):
            hit.add(pid)
rdeps = {pid: set() for pid in pkgs}
for node in meta["resolve"]["nodes"]:
    if node["id"] in pkgs:
        for dep in node["deps"]:
            if dep["pkg"] in pkgs:
                rdeps[dep["pkg"]].add(node["id"])
todo, seen = list(hit), set(hit)
while todo:
    for r in rdeps[todo.pop()]:
        if r not in seen:
            seen.add(r); todo.append(r)
print(" ".join(sorted(pkgs[p]["name"] for p in seen)))
' "$changed")

if [ "$sel" = "ALL" ]; then
    echo "check-fast.sh: workspace-wide change, testing everything"
    cargo test --workspace -q "$@"
elif [ -n "$sel" ]; then
    echo "check-fast.sh: testing $sel"
    args=()
    for p in $sel; do args+=(-p "$p"); done
    cargo test -q "${args[@]}" "$@"
else
    echo "check-fast.sh: no Rust package changed, no tests to run"
fi
echo "check-fast.sh: fast gates passed (run scripts/check.sh before merging into main)"
