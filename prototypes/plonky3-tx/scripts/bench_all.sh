#!/usr/bin/env bash
# Benchmark every named set, multi-threaded and single-threaded, with peak RSS.
# Usage: scripts/bench_all.sh [label] [sets...]   (BIN overrides the binary path)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
bin="${BIN:-$here/../target/release/plonky3-tx}"
label="${1:-run}"
shift || true
sets=("$@")
[ ${#sets[@]} -eq 0 ] && sets=(U2 U3 U4 J4 J5)
PROVE_ITERS="${PROVE_ITERS:-10}"
VERIFY_ITERS="${VERIFY_ITERS:-100}"
if [ -x /usr/bin/time ]; then TIMEV=(/usr/bin/time -v); else TIMEV=(); echo "(no /usr/bin/time; peak RSS from VmHWM only)"; fi
echo "### label=$label host=$(hostname) cpus=$(nproc) date=$(date -u +%FT%TZ)"
"$bin" info >/dev/null
for s in "${sets[@]}"; do
  flags="$("$here/sets.sh" "$s")"
  for threads in 0 1; do
    tl=$([ "$threads" = 0 ] && echo "all" || echo "1")
    echo "################ set=$s threads=$tl flags: $flags"
    # shellcheck disable=SC2086
    if [ "$threads" = 1 ]; then
      RAYON_NUM_THREADS=1 "${TIMEV[@]}" "$bin" bench $flags --threads 1 \
        --prove-iters "$PROVE_ITERS" --verify-iters "$VERIFY_ITERS" 2>&1 \
        | grep -vE "^\s+(Average|Socket|Signals|Swaps|File system|Page size|Exit status|Minor|Major|Voluntary|Involuntary|Percent|System time|User time)"
    else
      "${TIMEV[@]}" "$bin" bench $flags \
        --prove-iters "$PROVE_ITERS" --verify-iters "$VERIFY_ITERS" 2>&1 \
        | grep -vE "^\s+(Average|Socket|Signals|Swaps|File system|Page size|Exit status|Minor|Major|Voluntary|Involuntary|Percent|System time|User time)"
    fi
  done
done
