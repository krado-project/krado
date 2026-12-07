#!/bin/bash
# Final series on lazer-q128, ONE process at a time (build box).  usage: bash run_final.sh <outdir> [mode]
OUT=$1; MODE=${2:-lazy}
export LAZER_DIR=${WORK:-$PWD/work}/lattice-deps/lazer-q128
. ${WORK:-$PWD/work}/lattice-deps/env.sh
export OMP_NUM_THREADS=1
mkdir -p "$OUT"; cd "$(dirname "$0")"
one() {  # name, args...
  local f="$OUT/$1"; shift
  /usr/bin/time -v python3 lazer_prove.py --mode "$MODE" "$@" > "$f.out" 2> "$f.err"
  grep -h '^RESULT' "$f.out" | sed "s/^RESULT //" >> "$OUT/results.jsonl"
  echo "$f $(grep -h 'Maximum resident' "$f.err")" >> "$OUT/rss.txt"
  free -g | sed -n 2p >> "$OUT/rss.txt"
}
for k in 1 2 4 8 16 32 64; do one k${k}_zk1 --k $k --zk 1 --reps 10; done
for k in 128 256; do one k${k}_zk1 --k $k --zk 1 --reps 3; done
for k in 1 2 4 8 16 32 64 128 256; do one k${k}_zk0 --k $k --zk 0 --reps 3; done
one tx_zk1_params --tx --zk 1 --params-only --debug
one tx_zk0_params --tx --zk 0 --params-only --debug
one k602_zk1_params --k 602 --zk 1 --params-only --debug
AV=$(free -g | awk '/Mem:/{print $7}')
if [ "$AV" -gt 250 ]; then one k602_zk1 --k 602 --zk 1 --reps 1 --nocheck; else echo "skip k602 prove: avail ${AV}G" >> "$OUT/rss.txt"; fi
echo DONE >> "$OUT/rss.txt"
