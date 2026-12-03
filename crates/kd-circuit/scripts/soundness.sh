#!/usr/bin/env bash
# Project soundness calculator on the exact final shapes of ProofParams::V1 with the
# signature slot (D153; unchanged by D191)
# (docs/benchmarks/circuit-params.md §3). Run from the repository root:
#   crates/kd-circuit/scripts/soundness.sh > docs/benchmarks/circuit-raw/soundness-calculator.log
set -euo pipefail
cd "$(dirname "$0")/../../.."
calc() {
  python3 -I refimpl/soundness/fri_soundness.py --p koalabear --ext-degree 5 --columns 86 \
    --quotient-chunks 8 --batched-polys 262 --constraint-degree 5 --log-blowup 3 \
    --grinding 20 --regime unique --digest-elems 12 "$@"
}
TWO=(--constraints 1022 --fold-arity 8 --final-degree 511 --trace-log 12)
EIGHT=(--constraints 1070 --fold-arity 8 --final-degree 1023 --trace-log 13)
echo "### 2->2: common options --columns 86 --quotient-chunks 8 --batched-polys 262 --constraint-degree 5 --log-blowup 3 --grinding 20 --regime unique --digest-elems 12, plus ${TWO[*]} --queries 132"
calc "${TWO[@]}" --queries 132
echo
echo "### 8->2: same, plus ${EIGHT[*]} --queries 132"
calc "${EIGHT[@]}" --queries 132
echo
echo "### 2->2 / 8->2 with 131 queries"
calc "${TWO[@]}" --queries 131 | grep TOTAL
calc "${EIGHT[@]}" --queries 131 | grep TOTAL
