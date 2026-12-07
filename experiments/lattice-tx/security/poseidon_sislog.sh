#!/bin/bash
# poseidon_sislog.sh ENC_DIR [OUT] -- SISLOG parameter dumps of the P2F Poseidon statements
# (relation/lazer_prove.py) on the sislog-instrumented lazer-q128 copy built by run_estimates.sh.
set -eo pipefail
ENC=${1:?relation dir with lazer_prove.py}; OUT=${2:-${OUT:-${WORK:-$PWD/work}/lattice-runs/sec}}
DEPS=${DEPS:-${WORK:-$PWD/work}/lattice-deps}
. "$DEPS/env.sh"
export LAZER_DIR=$OUT/r1/lazer-q128-sislog; [ -d "$LAZER_DIR" ] || LAZER_DIR=$OUT/lazer-q128-sislog
export PYTHONPATH=$LAZER_DIR/python:$PYTHONPATH LAB_SISLOG=1 OMP_NUM_THREADS=1
mkdir -p "$OUT/poseidon"; cd "$ENC"
[ -n "${SKIP_K8:-}" ] || python3 lazer_prove.py --k 8 --zk 1 --mode lazy --params-only --debug > "$OUT/poseidon/k8_zk1_lazy.log" 2>&1
python3 lazer_prove.py --tx --zk 1 --mode lazy --params-only --debug > "$OUT/poseidon/tx_zk1_lazy.log" 2>&1
[ -n "${K602:-}" ] && python3 lazer_prove.py --k 602 --zk 1 --mode lazy --params-only --debug > "$OUT/poseidon/k602_zk1_lazy.log" 2>&1
echo DONE > "$OUT/poseidon/done"
