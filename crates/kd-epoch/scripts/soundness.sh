#!/usr/bin/env bash
# Proven soundness of the epoch-circuit node proofs (consensus parameters, D58, D192) with the
# project calculator, for the measured shapes of the pinned relations (`tests/patches.rs`
# `p0001_w24_table_shape` for the width-24 Poseidon1 table; the other tables are unchanged since
# the S4 analysis). Run from the repository root:
#   crates/kd-epoch/scripts/soundness.sh > docs/benchmarks/epoch-aggregation-raw/d192-soundness.log
#
# Multi-table batch-STARK, conservatively flattened into one STARK:
#   * every table at the tallest height (leaves 2^17, inner 2^18);
#   * committed base columns = main + preprocessed (609) + 5 x permutation columns
#     (450 extension columns; the width-24 permutation table has 120 since vendored patch 0007,
#     Poseidon1 since D191 with the same shape as the Poseidon2 table it replaced) = 2859;
#   * batched FRI polynomials = 2 x 2859 (two opening points) + 5 x 8 quotient chunks = 5758;
#   * constraints = 612 (all tables together), maximal degree 3;
#   * LogUp: the term is ell * h * S / |K| with h = all fractions of all tables
#     (sum over tables of tuples-per-row x height: leaves 3 586 092, inner 9 146 924 since D193,
#     CONST 2^12; 9 143 340 before; the
#     permutation table has 33 tuples per row since patch 0007), passed as
#     M = ceil(h / 2^trace_log) lookups with T = 1, and S = the maximal tuple width 6 (the
#     project's count) or S = W + 2 = 8 (Plonky3's own count, `p3-lookup` `N · (W + 2) / |K|`);
#     4 bits of proof of work before the LogUp challenges (D192, `NodeParams::V1`).
#   * D65 relations (P0: state leaves, T, B, C) have a 56-element statement table (+12 main,
#     +12 preprocessed, +60 permutation columns, +36 constraints, +12 fractions): 3183 columns,
#     6406 batched polynomials, 648 constraints, the same M.
set -euo pipefail
CALC=(python3 -I refimpl/soundness/fri_soundness.py --p koalabear --ext-degree 5 --digest-elems 12
  --constraint-degree 3 --fold-arity 8 --final-degree 0 --log-blowup 2
  --grinding 20 --grind-batch 8 --grind-commit 4 --grind-lookup 4 --regime unique
  --lookup-table-rows 1)
V1=(--columns 2859 --constraints 612 --batched-polys 5758)
D65=(--columns 3183 --constraints 648 --batched-polys 6406)
for s in 6 8; do
  if [ "$s" = 6 ]; then count="project count, S = 6"; else count="Plonky3's count, S = W + 2 = 8"; fi
  for q in 161 165; do
    echo "### $q queries, LogUp $count: inner relations I_2 ... I_24 (tallest table 2^18, h = 9 146 924 -> M = 35)"
    "${CALC[@]}" "${V1[@]}" --lookup-tuple-width "$s" --queries "$q" --trace-log 18 --lookups 35
    echo
    echo "### $q queries, LogUp $count: leaf relations L22, L28, L82, L88 (tallest table 2^17, h = 3 586 092 -> M = 28)"
    "${CALC[@]}" "${V1[@]}" --lookup-tuple-width "$s" --queries "$q" --trace-log 17 --lookups 28
    echo
    echo "### $q queries, LogUp $count: D65 inner and chain relations T, B, C (inner profile, 56-element statement)"
    "${CALC[@]}" "${D65[@]}" --lookup-tuple-width "$s" --queries "$q" --trace-log 18 --lookups 35 | grep -E "LogUp|TOTAL|bottleneck"
    echo
    echo "### $q queries, LogUp $count: D65 state leaves L2, L8 (leaf profile, 56-element statement)"
    "${CALC[@]}" "${D65[@]}" --lookup-tuple-width "$s" --queries "$q" --trace-log 17 --lookups 28 | grep -E "LogUp|TOTAL|bottleneck"
    echo
  done
done
echo "### Without the lookup grinding (before D192), Plonky3's count, D65 inner, 165 queries"
"${CALC[@]}" "${D65[@]}" --lookup-tuple-width 8 --queries 165 --trace-log 18 --lookups 35 --grind-lookup 0 | grep -E "LogUp|TOTAL|bottleneck"
echo
echo "### Without batch grinding (why the vendored batch-PoW patch is needed), inner, 161 queries"
"${CALC[@]}" "${V1[@]}" --lookup-tuple-width 6 --queries 161 --trace-log 18 --lookups 35 --grind-batch 0 | grep -E "TOTAL|bottleneck"
echo
echo "### Margin: one level taller (2^19, h doubled -> M = 35), D65 inner, 165 queries, Plonky3's count"
"${CALC[@]}" "${D65[@]}" --lookup-tuple-width 8 --queries 165 --trace-log 19 --lookups 35 | grep -E "LogUp|TOTAL|bottleneck"
