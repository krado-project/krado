#!/bin/bash
# after run_queue.sh: one more full-tx-shape process with 3 timed proofs. usage: bash run_after.sh <outdir>
OUT=$1
export LAZER_DIR=${WORK:-$PWD/work}/lattice-deps/lazer-q128
. ${WORK:-$PWD/work}/lattice-deps/env.sh
export OMP_NUM_THREADS=1
cd "$(dirname "$0")"
while ! grep -q DONE "$OUT/rss.txt" 2>/dev/null; do sleep 30; done
AV=$(free -g | awk '/Mem:/{print $7}')
if [ "$AV" -gt 250 ]; then
  f="$OUT/tx_zk1_r3"
  /usr/bin/time -v python3 lazer_prove.py --mode lazy --tx --zk 1 --reps 3 --nocheck > "$f.out" 2> "$f.err"
  grep -h '^RESULT' "$f.out" | sed "s/^RESULT //" >> "$OUT/results.jsonl"
  echo "$f $(grep -h 'Maximum resident' "$f.err") | $(grep -h 'Percent of CPU' "$f.err")" >> "$OUT/rss.txt"
  free -g | sed -n 2p >> "$OUT/rss.txt"
else echo "skip tx r3: avail ${AV}G" >> "$OUT/rss.txt"; fi
echo DONE2 >> "$OUT/rss.txt"
