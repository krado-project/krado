#!/usr/bin/env bash
# Project soundness calculator on the exact final shapes of the transaction proof system.
# Run from the repository root.
#
# Default: the consensus geometry since D350, kd_circuit::q128 (challenge field of degree 16,
# 16 random codewords, 13-element digests, rate 1/16, 133 queries, Johnson regime m = 3 since
# D384; docs/benchmarks/q128.md, docs/design/pq128-jbr.md), with the
# quantum (QROM) line of each shape:
#   crates/kd-circuit/scripts/soundness.sh
# With the argument `v1`: the V1 baseline ProofParams::V1 on the same shapes (D153;
# unchanged by D191; docs/benchmarks/circuit-params.md §3), the consensus output before D350:
#   crates/kd-circuit/scripts/soundness.sh v1 > docs/benchmarks/circuit-raw/soundness-calculator.log
set -euo pipefail
cd "$(dirname "$0")/../../.."
# Shapes of the transaction AIR since D390 (79 columns, trace heights 1 024 / 4 096: committed
# 2^11 / 2^13). Final polynomials: Q128 2^9 / 2^10 since D391, V1 2^9 / 2^10.
TWO=(--constraints 885 --fold-arity 8 --trace-log 11)
EIGHT=(--constraints 939 --fold-arity 8 --trace-log 13)
case "${1:-}" in
  v1)
    calc() {
      python3 -I refimpl/soundness/fri_soundness.py --p koalabear --ext-degree 5 --columns 84 \
        --quotient-chunks 8 --batched-polys 258 --constraint-degree 5 --log-blowup 3 \
        --grinding 20 --regime unique --digest-elems 12 "$@"
    }
    V2=("${TWO[@]}" --final-degree 511)
    V8=("${EIGHT[@]}" --final-degree 1023)
    echo "### 2->2: common options --columns 84 --quotient-chunks 8 --batched-polys 258 --constraint-degree 5 --log-blowup 3 --grinding 20 --regime unique --digest-elems 12, plus ${V2[*]} --queries 132"
    calc "${V2[@]}" --queries 132
    echo
    echo "### 8->2: same, plus ${V8[*]} --queries 132"
    calc "${V8[@]}" --queries 132
    echo
    echo "### 2->2 / 8->2 with 131 queries"
    calc "${V2[@]}" --queries 131 | grep TOTAL
    calc "${V8[@]}" --queries 131 | grep TOTAL
    ;;
  "" | q128)
    # D384: Johnson (list-decoding) regime with multiplicity m = 3, BCIKS20 bounds
    # (docs/design/pq128-jbr.md); the unique-regime lines below are the D350 history.
    q128() {
      python3 -I refimpl/soundness/fri_soundness.py --p koalabear --ext-degree 16 --columns 95 \
        --quotient-chunks 8 --batched-polys 478 --constraint-degree 5 --grinding 20 \
        --digest-elems 13 "$@"
    }
    Q2=("${TWO[@]}" --final-degree 511)
    Q8=("${EIGHT[@]}" --final-degree 1023)
    H8=("${EIGHT[@]}" --final-degree 2047)  # D350-D383: one fold to 2^11
    echo "### Q128 2->2: common options --ext-degree 16 --columns 95 --quotient-chunks 8 --batched-polys 478 --constraint-degree 5 --grinding 20 --digest-elems 13, plus ${Q2[*]} --log-blowup 4 --queries 133 --regime johnson --m 3"
    q128 "${Q2[@]}" --log-blowup 4 --queries 133 --regime johnson --m 3
    echo
    echo "### Q128 8->2: same, plus ${Q8[*]} --log-blowup 4 --queries 133 --regime johnson --m 3"
    q128 "${Q8[@]}" --log-blowup 4 --queries 133 --regime johnson --m 3
    echo
    echo "### one query fewer (m = 3), the minimum over m (--objective quantum), and the D350 unique-regime sets"
    for args in "--log-blowup 4 --queries 132 --regime johnson --m 3" \
                "--log-blowup 4 --queries 1 --regime johnson --objective quantum --min-queries" \
                "--log-blowup 3 --queries 285 --regime unique" "--log-blowup 3 --queries 284 --regime unique"; do
      # shellcheck disable=SC2086
      q128 "${Q2[@]}" $args | grep -E 'work-normalised|minimal queries' | sed "s/^/2->2 $args: /"
      # shellcheck disable=SC2086
      if [[ $args == *unique* ]]; then E=("${H8[@]}"); else E=("${Q8[@]}"); fi
      q128 "${E[@]}" $args | grep -E 'work-normalised|minimal queries' | sed "s/^/8->2 $args: /"
    done
    ;;
  *)
    echo "usage: $0 [q128|v1]" >&2
    exit 2
    ;;
esac
