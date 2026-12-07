#!/bin/bash
# Queue after run_final.sh (lazer-q128, lazy, ONE process at a time).  usage: bash run_queue.sh <outdir>
OUT=$1
export LAZER_DIR=${WORK:-$PWD/work}/lattice-deps/lazer-q128
. ${WORK:-$PWD/work}/lattice-deps/env.sh
mkdir -p "$OUT"; cd "$(dirname "$0")"
while pgrep -f "run_fina[l].sh" > /dev/null; do sleep 30; done      # wait for the k602 prove
one() {  # name, prefix-cmd..., -- lazer_prove args...
  local f="$OUT/$1"; shift
  local pre=(); while [ "$1" != "--" ]; do pre+=("$1"); shift; done; shift
  "${pre[@]}" /usr/bin/time -v python3 lazer_prove.py --mode lazy "$@" > "$f.out" 2> "$f.err"
  grep -h '^RESULT' "$f.out" | sed "s/^RESULT //" >> "$OUT/results.jsonl"
  echo "$f $(grep -h 'Maximum resident' "$f.err") | $(grep -h 'Percent of CPU' "$f.err")" >> "$OUT/rss.txt"
  free -g | sed -n 2p >> "$OUT/rss.txt"
}
export OMP_NUM_THREADS=1
for k in 128 256; do one k${k}_zk1 env -- --k $k --zk 1 --reps 10; done
for k in 1 2 4 8 16 32 64 128 256; do one k${k}_zk0 env -- --k $k --zk 0 --reps 10; done
one k64_zk1_omp8 env OMP_NUM_THREADS=8 taskset -c 0-7 -- --k 64 --zk 1 --reps 10
AV=$(free -g | awk '/Mem:/{print $7}')
if [ "$AV" -gt 250 ]; then one tx_zk1 env -- --tx --zk 1 --reps 1 --nocheck; else echo "skip tx prove: avail ${AV}G" >> "$OUT/rss.txt"; fi
echo DONE >> "$OUT/rss.txt"
