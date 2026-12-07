#!/bin/bash
# usage (build box): bash run_series.sh <outdir> <mode> <reps> <k...>   -- zk=0 and zk=1 for each k, GNU time -v wrapper
OUT=$1; MODE=$2; REPS=$3; shift 3
EXTRA=${EXTRA:-}   # e.g. EXTRA=--params-only
. ${WORK:-$PWD/work}/lattice-deps/env.sh   # env.sh is not set -u clean
export OMP_NUM_THREADS=1
mkdir -p "$OUT"
cd "$(dirname "$0")"
for k in "$@"; do for zk in 0 1; do
  f="$OUT/k${k}_zk${zk}_${MODE}"
  /usr/bin/time -v python3 lazer_prove.py --k "$k" --zk "$zk" --mode "$MODE" --reps "$REPS" $EXTRA > "$f.out" 2> "$f.err"
  grep -h '^RESULT' "$f.out" | sed "s/^RESULT //" >> "$OUT/results.jsonl"
  grep -h 'Maximum resident' "$f.err" | sed "s/^/k=$k zk=$zk /" >> "$OUT/rss.txt"
done; done
echo DONE >> "$OUT/rss.txt"
