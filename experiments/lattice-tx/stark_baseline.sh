#!/bin/sh
# Q128 STARK baseline on the same build box (docs/benchmarks/q128.md §3 commands; own target dirs).
#   sh experiments/lattice-tx/stark_baseline.sh build|run  [SRC=$WORK/lattice]
set -eu
WORK=${WORK:-$PWD/work}
SRC=${SRC:-$(cd "$(dirname "$0")/../.." && pwd)}
OUT=${OUT:-$WORK/lattice-runs/stark}
mkdir -p "$OUT"
cd "$SRC"
case "${1:-run}" in
build)
  CARGO_TARGET_DIR=$WORK/lattice-target cargo build --release -p kd-circuit --example circuit -j 12
  RUSTFLAGS='-C target-cpu=native' CARGO_TARGET_DIR=$WORK/lattice-target-native \
    cargo build --release -p kd-circuit --example circuit -j 12
  echo BUILD_DONE ;;
run)
  for build in native scalar; do
    if [ "$build" = native ]; then BIN=$WORK/lattice-target-native/release/examples/circuit
    else BIN=$WORK/lattice-target/release/examples/circuit; fi
    for nin in 8 2; do
      echo "== $build n_in=$nin threads=8 load: $(cat /proc/loadavg)"
      RAYON_NUM_THREADS=8 /usr/bin/time -v "$BIN" bench --profile q128 --n-in $nin \
        --prove-iters 21 --verify-iters 50 --seed 1 > "$OUT/$build-n$nin-t8.txt" 2> "$OUT/$build-n$nin-t8.time"
      echo "== $build n_in=$nin threads=1 load: $(cat /proc/loadavg)"
      RAYON_NUM_THREADS=1 /usr/bin/time -v "$BIN" bench --profile q128 --n-in $nin \
        --prove-iters 10 --verify-iters 30 --seed 1 > "$OUT/$build-n$nin-t1.txt" 2> "$OUT/$build-n$nin-t1.time"
      echo "load after: $(cat /proc/loadavg)"
    done
  done
  echo RUN_DONE ;;
esac
