#!/usr/bin/env bash
# M3 build-server benchmark of the transaction circuit (docs/benchmarks/circuit.md).
#
# Run from the repository root:
#   nohup crates/kd-circuit/scripts/server_bench.sh > "${KRADO_BENCH_LOG:?set a local output log path}" 2>&1 &
#
# Builds the `circuit` example natively (AVX2) and generically, then per shape (2->2, 8->2):
# parameter report, prove/verify with all threads and with one thread under /usr/bin/time -v,
# compute-only timing without grinding, and the size distribution over many proofs.
set -euo pipefail
cd "$(dirname "$0")/../../.."
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
ITERS="${ITERS:-20}"
VITERS="${VITERS:-100}"
SIZE_ITERS="${SIZE_ITERS:-200}"

echo "== host"
uname -srm
lscpu | grep -E 'Model name|^CPU\(s\)|Thread|Socket' || true
rustc --version
uptime

echo "== build (native)"
RUSTFLAGS="-C target-cpu=native" cargo build --release -p kd-circuit --example circuit \
  --target-dir "$CARGO_TARGET_DIR/native"
echo "== build (generic)"
cargo build --release -p kd-circuit --example circuit --target-dir "$CARGO_TARGET_DIR/generic"
NATIVE="$CARGO_TARGET_DIR/native/release/examples/circuit"
GENERIC="$CARGO_TARGET_DIR/generic/release/examples/circuit"

timev() { /usr/bin/time -v "$@" 2> >(grep -E 'Maximum resident|Elapsed' >&2); }

for n in 2 8; do
  echo "################ shape $n -> 2"
  "$NATIVE" info --n-in "$n"
  echo "== native, all threads"
  uptime
  timev "$NATIVE" bench --n-in "$n" --prove-iters "$ITERS" --verify-iters "$VITERS" | sed -n '/== results/,$p'
  echo "== native, 1 thread"
  uptime
  RAYON_NUM_THREADS=1 timev "$NATIVE" bench --n-in "$n" --prove-iters "$ITERS" --verify-iters "$VITERS" | sed -n '/== results/,$p'
  echo "== native, 1 thread, no grinding (compute only; not a valid parameter set)"
  RAYON_NUM_THREADS=1 "$NATIVE" bench --n-in "$n" --pow 0 --prove-iters "$ITERS" --verify-iters 20 | grep -E 'prove median|verify median'
  echo "== native, all threads, no grinding"
  "$NATIVE" bench --n-in "$n" --pow 0 --prove-iters "$ITERS" --verify-iters 20 | grep -E 'prove median'
  echo "== generic, all threads / 1 thread"
  "$GENERIC" bench --n-in "$n" --prove-iters 5 --verify-iters 50 | grep -E 'prove median|verify median|proof size'
  RAYON_NUM_THREADS=1 "$GENERIC" bench --n-in "$n" --prove-iters 5 --verify-iters 50 | grep -E 'prove median|verify median'
  echo "== size distribution over $SIZE_ITERS proofs (native, all threads)"
  "$NATIVE" bench --n-in "$n" --seed 99 --prove-iters "$SIZE_ITERS" --verify-iters 1 | grep -E 'proof size'
done
echo "== done"
uptime
