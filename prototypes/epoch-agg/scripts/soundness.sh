#!/usr/bin/env bash
# Proven soundness of the transaction (child) and aggregation-layer parameter sets with the
# project calculator. Run from the repository root:
#   prototypes/epoch-agg/scripts/soundness.sh > docs/benchmarks/epoch-aggregation-raw/soundness.log
set -euo pipefail
CALC="python3 -I refimpl/soundness/fri_soundness.py --p koalabear --ext-degree 5 --digest-elems 12"

echo "### Transaction proofs (children), 12-element digests; shape as in docs/benchmarks/plonky3.md 5.1"
for s in "U2 2 162" "U3 3 132" "U4 4 120"; do
  set -- $s
  echo "## $1"
  $CALC --columns 279 --constraints 771 --constraint-degree 4 --quotient-chunks 8 \
    --batched-polys 648 --fold-arity 8 --final-degree 0 --trace-log 10 --log-blowup $2 \
    --queries $3 --grinding 20 --regime unique | grep -E "TOTAL|lambda_hash|work-normalised|bottleneck"
done

# Aggregation layer (node proof, non-ZK batch-STARK). Measured node shape (prototype, A2):
#   tables CONST, PUBLIC, ALU (4 lanes), Poseidon2 W24, recompose, statement;
#   committed base columns (main+prep+perm) = 22+17+204+430+52+90 = 815;
#   batched polynomials N_b = 2*815 + 5*8 quotient columns = 1670;
#   tallest table 2^17 (leaf) / 2^18 (internal levels); constraint degree 3 (2 quotient chunks).
# Conservative placeholders for terms far from the bottleneck: 10^4 constraints, 200 LogUp
# lookups over a 2^19-row table.
echo
echo "### Aggregation layer"
for tl in 17 18 19; do
  for s in "A1 1 263 3" "A2 2 161 3" "A3 3 132 3" "A4 4 120 2"; do
    set -- $s
    echo "## $1 (log_blowup $2, $3 queries, arity 2^$4), tallest table 2^$tl"
    $CALC --columns 815 --constraints 10000 --constraint-degree 3 --batched-polys 1670 \
      --lookups 200 --lookup-table-rows $((1 << 19)) --fold-arity $((1 << $4)) --final-degree 0 \
      --trace-log $tl --log-blowup $2 --queries $3 --grinding 20 --grind-batch 8 --grind-commit 4 \
      --regime unique | grep -E "TOTAL|unreachable|bottleneck|work-normalised" || true
  done
done
echo
echo "### Full report: A2 at 2^18"
$CALC --columns 815 --constraints 10000 --constraint-degree 3 --batched-polys 1670 \
  --lookups 200 --lookup-table-rows $((1 << 19)) --fold-arity 8 --final-degree 0 \
  --trace-log 18 --log-blowup 2 --queries 161 --grinding 20 --grind-batch 8 --grind-commit 4 \
  --regime unique
