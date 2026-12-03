#!/usr/bin/env bash
# Full quality gates of the core workspace: formatting, lints, tests.
# The separately published wallet has its own mandatory scripts/check.sh gate.
# cargo-fmt / cargo-clippy are invoked directly so that a misconfigured
# rustup proxy in $CARGO_HOME/bin cannot shadow the system toolchain.
set -euo pipefail
cd "$(dirname "$0")/.."
# Several gates share the build server: bound the provers' rayon pools and the
# test harness unless the caller chose other values.
export RAYON_NUM_THREADS="${RAYON_NUM_THREADS:-12}"
export RUST_TEST_THREADS="${RUST_TEST_THREADS:-12}"
scripts/check-no-tls12.sh
# Independent Python reference (stdlib only, isolated mode): conformance vectors.
for c in check_vectors.py check_m1b_vectors.py check_consensus_vectors.py \
         check_bch_asert.py check_m9_vectors.py independent/sponge12_check.py \
         independent/check_d65_vectors.py independent/check_p2pool_vectors.py \
         independent/check_authsig_vectors.py poseidon_params/check_poseidon_params.py \
         tests/run_all.py; do
    python3 -I "refimpl/$c" >/dev/null || { echo "check.sh: refimpl/$c failed"; python3 -I "refimpl/$c" | grep -v PASS | tail -40; exit 1; }
done
# Workspace members only: `--all` would also reformat the vendored Plonky3-recursion
# (a path dependency outside the workspace), which keeps its upstream formatting.
cargo-fmt --check
cargo-clippy clippy --workspace --all-targets -- -D warnings
cargo test --workspace -q "$@"
echo "check.sh: all gates passed"
