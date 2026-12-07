#!/bin/bash
# run_estimates.sh [OUT] -- reproduce every estimator result cited in security/README.md.
#   DEPS (env, default ${WORK:-$PWD/work}/lattice-deps): built $DEPS/lazer and $DEPS/lazer-q128 (deps.sh), env.sh.
#   OUT  (arg 1 or env, default ${WORK:-$PWD/work}/lattice-runs/sec): build copies + logs go here.
#   EXTRA_LOGS (env, optional): extra SISLOG logs of other statements (e.g. the Poseidon relation,
#   produced with LAB_SISLOG=1 on $OUT/lazer-q128-sislog); estimated with the q128 settings.
# Steps: 1. copy each LaZer build, apply sislog.patch (stderr logging of every MSIS check /
# outer commitment / LNP parameter set, no change to the proof), rebuild liblabrador*.so + cffi;
# 2. run python/agg_sig with zk=True and LAB_SISLOG=1; 3. sage estimate.sage on the logs.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
DEPS=${DEPS:-${WORK:-$PWD/work}/lattice-deps}
OUT=${1:-${OUT:-${WORK:-$PWD/work}/lattice-runs/sec}}
mkdir -p "$OUT"
export LD_LIBRARY_PATH=${LD_LIBRARY_PATH:-} PYTHONPATH=${PYTHONPATH:-}
set +u; . "$DEPS/env.sh"; set -u
export CMAKE_POLICY_VERSION_MINIMUM=3.5 CPPFLAGS="-I$DEPS/env/include" LDFLAGS="-L$DEPS/env/lib -Wl,-rpath,$DEPS/env/lib"

build_sislog() {  # $1 = lazer | lazer-q128
  local dst="$OUT/$1-sislog"
  rm -rf "$dst"; cp -a "$DEPS/$1" "$dst"
  (cd "$dst" && patch -p1 < "$HERE/sislog.patch" \
     && make -j 12 liblabrador32.so liblabrador36.so liblabrador38.so && cd python && make)
}
run_aggsig() {    # $1 = build name, $2 = log
  local L="$OUT/$1-sislog"
  (export LAZER_DIR="$L" PYTHONPATH="$L/python:${PYTHONPATH:-}"; cd "$L/python/agg_sig" \
   && sed "s/PRIMESIZE,approx_norm_list=approx_list)/PRIMESIZE,approx_norm_list=approx_list,zk=True)/" \
        agg_sig.py > agg_sig_zk.py && grep -q zk=True agg_sig_zk.py \
   && LAB_SISLOG=1 python3 agg_sig_zk.py > "$2" 2>&1)
}

for b in lazer lazer-q128; do build_sislog $b > "$OUT/build-$b-sislog.log" 2>&1; done
run_aggsig lazer      "$OUT/aggsig-zk-default.log"
run_aggsig lazer-q128 "$OUT/aggsig-zk-q128.log"

cd "$HERE"
E="sage estimate.sage"
# default build: l2-MSIS (3 cost models), MLWE hiding (+ LNP_MLWE_DIM scan), binary outer commitments, delta table
$E --delta --lwe --scan=8,9 --linf --hermite=1.00444 "$OUT/aggsig-zk-default.log" > "$OUT/est-default.log" 2>&1 &
# q128 build (LOGDELTA log2(1.00345), LNP_MLWE_DIM 9)
$E --lwe --linf --hermite=1.00345 "$OUT/aggsig-zk-q128.log" > "$OUT/est-q128.log" 2>&1 &
if [ -n "${EXTRA_LOGS:-}" ]; then
  $E --lwe --linf --hermite=1.00345 $EXTRA_LOGS > "$OUT/est-extra-q128.log" 2>&1 &
fi
wait
grep -H "^MIN" "$OUT"/est-*.log
