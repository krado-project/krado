#!/usr/bin/env bash
# Build and benchmark the epoch-aggregation prototype on the build server.
# Usage (from prototypes/epoch-agg, after vendor/fetch.sh):
#   nohup scripts/server_run.sh > "${KRADO_BENCH_LOG:?set a local output log path}" 2>&1 &
set -uo pipefail
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
export RUSTFLAGS="-C target-cpu=native"
cd "$(dirname "$0")/.."
echo "== $(date -u) $(nproc) vCPU, $(rustc --version)"
git -C vendor/plonky3-recursion log -1 --format="Plonky3-recursion %H" ; git -C vendor/plonky3-recursion diff --stat | tail -1
time cargo build --release -p epoch-agg -p plonky3-tx --bin epoch-agg --bin txbench 2>&1 | tail -2
CARGO_TARGET_DIR=target-m2 cargo build --release -p plonky3-tx --features m2-geometry --bin txbench 2>&1 | tail -1
T=/usr/bin/time

echo "== transaction proofs: recursion geometry (rate 12, 12-element digests) vs M2 (rate 14, 10)"
for s in U2 U3 U4; do
  target/release/txbench $s 11
  target-m2/release/txbench $s 11
  RAYON_NUM_THREADS=1 target/release/txbench $s 5
  RAYON_NUM_THREADS=1 target-m2/release/txbench $s 5
done

run() {
  echo "################ $*"
  $T -v target/release/epoch-agg "$@" 2>&1 | grep -vE "^tx set|^outer set|^\s+(Page|Volunt|Invol|Swaps|File|Socket|Signals|Average|Exit|Minor|Major|Percent|System time|User time|Command)" | cut -c1-900
}
# Trees of 2^depth transactions (default depth 2: 2 leaves + 1 internal node), 36 threads.
run tree --depth 3 --tx-set U3 --outer A2 --iters 2
run tree --depth 3 --tx-set U3 --outer A3 --iters 1
run tree --tx-set U3 --outer A1 --iters 1
run tree --tx-set U2 --outer A2 --iters 1
run tree --tx-set U4 --outer A2 --iters 1
# Thread scaling of the chosen set.
run tree --tx-set U3 --outer A2 --threads 8 --iters 1
run tree --tx-set U3 --outer A2 --threads 1 --iters 1
echo "== done $(date -u)"
