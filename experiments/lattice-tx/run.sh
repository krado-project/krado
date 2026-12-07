#!/bin/sh
# Every measurement of the lattice-tx experiment, on the build box, after `sh deps.sh`.
#   sh experiments/lattice-tx/run.sh [all|census|lazer|full|estimates|stark]
# Outputs: $OUT (default ${WORK:-$PWD/work}/lattice-runs/final). One process at a time (LaZer is
# single-threaded; parallel runs on the shared box inflate timings); /proc/loadavg is logged
# before and after every process. Peak RSS: GNU time -v of the whole process.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
DEPS=${DEPS:-${WORK:-$PWD/work}/lattice-deps}
OUT=${OUT:-${WORK:-$PWD/work}/lattice-runs/final}
MODE=${MODE:-lazy}
mkdir -p "$OUT"

use_lazer() {  # $1 = LaZer tree (env.sh reads LAZER_DIR when sourced)
  LAZER_DIR=$1; export LAZER_DIR
  set +u; . "$DEPS/env.sh"; set -u
  OMP_NUM_THREADS=1; export OMP_NUM_THREADS
}

prove() {  # $1 tag, $2 k, $3 zk, $4 reps, [$5 extra lazer_prove.py flags]
  f="$OUT/$1-k$2-zk$3${5:+-params}"
  echo "load before: $(cat /proc/loadavg)" > "$f.load"
  /usr/bin/time -v python3 "$HERE/relation/lazer_prove.py" --k "$2" --zk "$3" --mode "$MODE" \
    --reps "$4" ${5:-} > "$f.out" 2> "$f.err" || echo "FAILED $f" >> "$OUT/failures.txt"
  echo "load after: $(cat /proc/loadavg)" >> "$f.load"
  grep -h '^RESULT' "$f.out" | sed "s/^RESULT /{\"tag\": \"$1\", \"run\": /; s/\$/}/" >> "$OUT/results.jsonl" || true
}

step_census() {
  python3 -I "$HERE/census.py" > "$OUT/census.txt"
  python3 -I "$HERE/relation/poseidon_ref.py" > "$OUT/poseidon_ref.txt"
  python3 -I "$HERE/relation/p2f.py" --tx > "$OUT/p2f-tx.txt"
}

step_lazer() {  # k chained permutations; >= 10 runs where a run is < 1 min
  use_lazer "$DEPS/lazer-q128"
  for k in 1 2 4 8 16 32 64; do prove q128 "$k" 1 10; prove q128 "$k" 0 3; done
  for k in 128 256; do prove q128 "$k" 1 3; prove q128 "$k" 0 1; done
  use_lazer "$DEPS/lazer"      # LaZer's own parameters, for comparison
  for k in 1 16 64; do prove default "$k" 1 10; done
}

step_full() {  # the 8->2 permutation count (needs ~100+ GB RAM) and the full shape, parameters only
  use_lazer "$DEPS/lazer-q128"
  prove q128 602 1 1
  prove q128 602 1 1 --params-only
}

step_estimates() { OUT="$OUT/sec" sh "$HERE/security/run_estimates.sh"; }

step_stark() {
  SRC=$REPO OUT="$OUT/stark" sh "$HERE/stark_baseline.sh" build
  SRC=$REPO OUT="$OUT/stark" sh "$HERE/stark_baseline.sh" run
}

case "${1:-all}" in
  all) step_census; step_estimates; step_lazer; step_full; step_stark ;;
  census|lazer|full|estimates|stark) "step_$1" ;;
  *) echo "usage: run.sh [all|census|lazer|full|estimates|stark]"; exit 2 ;;
esac
echo "run.sh $*: done, outputs in $OUT"
