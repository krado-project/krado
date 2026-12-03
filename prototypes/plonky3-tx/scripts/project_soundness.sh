#!/usr/bin/env bash
# Run the project's proven-soundness calculator (refimpl/soundness/fri_soundness.py, from main)
# on the exact shape of this AIR for every named set.
# Usage: scripts/project_soundness.sh /path/to/fri_soundness.py
set -euo pipefail
calc="$1"
common=(--p koalabear --ext-degree 5 --columns 279 --constraints 771 --constraint-degree 4
        --quotient-chunks 8 --batched-polys 648 --fold-arity 8 --final-degree 0)
run() {
  echo "################ $1"
  shift
  python3 -I "$calc" "${common[@]}" "$@"
}
# U sets: N = 512 rows, committed 1024 with zk -> trace-log 10; query grinding only; BCIKS20.
run "U2" --trace-log 10 --log-blowup 2 --queries 162 --grinding 20
run "U3" --trace-log 10 --log-blowup 3 --queries 132 --grinding 20
run "U4" --trace-log 10 --log-blowup 4 --queries 120 --grinding 20
# J sets: Johnson regime, optional BCHKS25 bound, grinding at batch/fold/DEEP too.
jg=(--grinding 20 --grind-batch 16 --grind-commit 4 --grind-deep 4 --gap-bound bchks25)
run "J4 (bchks25)" --trace-log 9 --log-blowup 4 --queries 60 "${jg[@]}"
run "J5 (bchks25)" --trace-log 8 --log-blowup 5 --queries 48 "${jg[@]}"
# J sets under the default BCIKS20 bound (for reference; they do not reach 128 there).
run "J4 (bciks20)" --trace-log 9 --log-blowup 4 --queries 60 --grinding 20 --grind-batch 16 --grind-commit 4 --grind-deep 4
run "J5 (bciks20)" --trace-log 8 --log-blowup 5 --queries 48 --grinding 20 --grind-batch 16 --grind-commit 4 --grind-deep 4
