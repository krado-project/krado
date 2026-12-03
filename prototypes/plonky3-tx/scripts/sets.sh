#!/usr/bin/env bash
# Named parameter sets. Usage: scripts/sets.sh <set>  -> prints CLI flags.
# U*: unique-decoding sets recommended by refimpl/soundness/fri_soundness.py (BCIKS20, default
#     bounds), 20 bits of query grinding only.
# J*: Johnson-regime sets; they reach 128 bits only with the optional BCHKS25 bound of the
#     project calculator (and with Plonky3's own p3-security calculator), and need grinding on
#     the batching (16), every FRI fold (4) and the OOD (4) challenges.
case "$1" in
  U2) echo "--log-blowup 2 --queries 162 --query-pow 20 --batch-pow 0 --commit-pow 0 --ood-pow 0 --arity 3" ;;
  U3) echo "--log-blowup 3 --queries 132 --query-pow 20 --batch-pow 0 --commit-pow 0 --ood-pow 0 --arity 3" ;;
  U4) echo "--log-blowup 4 --queries 120 --query-pow 20 --batch-pow 0 --commit-pow 0 --ood-pow 0 --arity 3" ;;
  J4) echo "--log-blowup 4 --queries 60 --query-pow 20 --batch-pow 16 --commit-pow 4 --ood-pow 4 --arity 3" ;;
  J5) echo "--log-blowup 5 --queries 48 --query-pow 20 --batch-pow 16 --commit-pow 4 --ood-pow 4 --arity 3" ;;
  *) echo "unknown set $1" >&2; exit 1 ;;
esac
