#!/bin/sh
# LaZer's own test suite and demos on a built tree: sh selftest.sh <lazer-tree> <outdir>
set -u
T=$1; O=$2; mkdir -p "$O"
DEPS=${DEPS:-${WORK:-$PWD/work}/lattice-deps}
LAZER_DIR=$T; export LAZER_DIR
set +u; . "$DEPS/env.sh"; set -u
export CPPFLAGS="-I$DEPS/env/include" LDFLAGS="-L$DEPS/env/lib -Wl,-rpath,$DEPS/env/lib"
cd "$T"
echo "load before: $(cat /proc/loadavg)" > "$O/selftest.load"
# `make check` also builds tests/valgrind-test, which needs valgrind headers (not installed); build the
# rest with -k and run LaZer's own runner (its list does not include valgrind-test).
nice -n 10 make -k -j 2 check > "$O/make-check.log" 2>&1; echo "make -k check exit $?" >> "$O/make-check.log"
(cd tests && ./run-tests) > "$O/run-tests.log" 2>&1; echo "run-tests exit $?" >> "$O/run-tests.log"
(cd python/demo && make >/dev/null 2>&1; python3 demo.py) > "$O/demo.log" 2>&1; echo "demo exit $?" >> "$O/demo.log"
(cd python/agg_sig && /usr/bin/time -v python3 agg_sig.py) > "$O/agg_sig.log" 2>&1; echo "agg_sig exit $?" >> "$O/agg_sig.log"
echo "load after: $(cat /proc/loadavg)" >> "$O/selftest.load"
echo SELFTEST_DONE >> "$O/selftest.load"
