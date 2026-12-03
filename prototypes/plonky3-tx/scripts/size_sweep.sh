#!/usr/bin/env bash
# Proof-size sweep over FRI arity, final polynomial length and Merkle cap height for one set.
# Grinding is disabled (--zero-pow); sizes do not depend on it.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
bin="${BIN:-$here/../target/release/plonky3-tx}"
set_name="${1:-U3}"
flags="$("$here/sets.sh" "$set_name")"
for arity in 1 2 3 4; do
  for fp in 0 2 4 6; do
    for cap in 0 4; do
      # shellcheck disable=SC2086
      out="$("$bin" bench $flags --arity "$arity" --final-poly "$fp" --cap "$cap" --zero-pow \
        --prove-iters 1 --verify-iters 3 2>&1 || true)"
      size="$(echo "$out" | grep "proof size" | awk '{print $3}')"
      ver="$(echo "$out" | grep "verify median" | awk '{print $3}')"
      echo "set=$set_name arity=2^$arity final_poly=2^$fp cap=$cap size=${size:-FAIL} verify_ms=${ver:-?}"
    done
  done
done
