#!/usr/bin/env bash
# Full benchmark run on the build server (run from the project directory under nohup).
# Builds a native (-C target-cpu=native) and a generic binary, runs the tests, then benchmarks
# every named set multi- and single-threaded with both binaries.
set -euo pipefail
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
cd "$(dirname "$0")/.."
echo "=== toolchain"; rustc --version; cargo --version; uname -a; nproc
lscpu | grep -E "Model name|^CPU\(s\)|Flags" | cut -c1-200
echo "=== build native"
t0=$(date +%s)
RUSTFLAGS="-C target-cpu=native" CARGO_TARGET_DIR=target-native cargo build --release 2>&1 | tail -2
t1=$(date +%s); echo "native clean build time: $((t1 - t0)) s"
echo "=== build generic"
CARGO_TARGET_DIR=target-generic cargo build --release 2>&1 | tail -2
t2=$(date +%s); echo "generic clean build time: $((t2 - t1)) s"
echo "=== dependency count"; cargo tree --prefix none -e normal | sort -u | wc -l
echo "=== tests (release)"
RUSTFLAGS="-C target-cpu=native" CARGO_TARGET_DIR=target-native cargo test --release 2>&1 | grep -E "test result|FAILED|panicked" || true
echo "=== tests (debug, prover constraint check on)"
CARGO_TARGET_DIR=target-generic cargo test 2>&1 | grep -E "test result|FAILED|panicked" || true
echo "=== info"
BIN=target-native/release/plonky3-tx scripts/info_all.sh
echo "=== bench native"
BIN=target-native/release/plonky3-tx PROVE_ITERS="${PROVE_ITERS:-20}" scripts/bench_all.sh native
echo "=== bench native, grinding disabled (compute-only timing)"
for s in U2 U3 U4 J4 J5; do
  for th in 0 1; do
    flags="$(scripts/sets.sh "$s")"
    echo "################ set=$s threads=$([ $th = 0 ] && echo all || echo 1) zero-pow"
    # shellcheck disable=SC2086
    if [ $th = 1 ]; then
      RAYON_NUM_THREADS=1 target-native/release/plonky3-tx bench $flags --zero-pow --threads 1 --prove-iters 20 --verify-iters 100
    else
      target-native/release/plonky3-tx bench $flags --zero-pow --prove-iters 20 --verify-iters 100
    fi | grep -E "threads:|median|proof size|breakdown|symbolic|peak"
  done
done
echo "=== bench generic (no target-cpu=native)"
BIN=target-generic/release/plonky3-tx PROVE_ITERS="${PROVE_ITERS:-20}" scripts/bench_all.sh generic
echo "=== done"
