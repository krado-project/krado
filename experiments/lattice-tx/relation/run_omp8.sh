#!/bin/bash
# omp8 rerun pinned to the FIRST 8 ids of the container cpuset (non-contiguous). usage: bash run_omp8.sh <outdir>
OUT=$1
export LAZER_DIR=${WORK:-$PWD/work}/lattice-deps/lazer-q128
. ${WORK:-$PWD/work}/lattice-deps/env.sh
cd "$(dirname "$0")"
CPUS=$(python3 -c "import os;print(','.join(map(str,sorted(os.sched_getaffinity(0))[:8])))")
f="$OUT/k64_zk1_omp8_8cpu"
OMP_NUM_THREADS=8 taskset -c "$CPUS" /usr/bin/time -v python3 lazer_prove.py --mode lazy --k 64 --zk 1 --reps 10 > "$f.out" 2> "$f.err"
grep -h '^RESULT' "$f.out" | sed "s/^RESULT //" >> "$OUT/results.jsonl"
echo "$f cpus=$CPUS $(grep -h 'Maximum resident' "$f.err") | $(grep -h 'Percent of CPU' "$f.err")" >> "$OUT/rss.txt"
echo DONE3 >> "$OUT/rss.txt"
