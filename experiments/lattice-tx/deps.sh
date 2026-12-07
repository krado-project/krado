#!/bin/sh
# Rebuild the third-party dependencies of the lattice-tx experiment on a fresh build box
# (x86-64 with AVX-512 + AES-NI). Nothing here is vendored into the repo.
#   sh experiments/lattice-tx/deps.sh [DEPS_DIR]        (default ${WORK:-$PWD/work}/lattice-deps)
# Produces: $DEPS/env (micromamba env: python 3.11, SageMath, gcc 13, cmake, gmp, mpfr, cffi),
#           $DEPS/lazer (LaZer, default parameters), $DEPS/lazer-q128 (LaZer + security/lazer-q128.patch),
#           $DEPS/lattice-estimator, $DEPS/env.sh (source it before running anything).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
DEPS=${1:-${WORK:-$PWD/work}/lattice-deps}
JOBS=${JOBS:-12}                                              # make -j (the build box is shared: <= 12)
LAZER_COMMIT=b958e247a2fdb9593b3c25c9603c6c5305c19420      # lazer-crypto/lazer main, 2026-10-09
LABRADOS_COMMIT=c1ae0e612d5accd9e7d9d1c264951c1afe949c83   # lazer-crypto/labrador (submodule src/labrados)
ESTIMATOR_COMMIT=67e4e7d7f658b572128c22698a0fb6226e1e8358  # malb/lattice-estimator main, 2026-11-27
mkdir -p "$DEPS"; cd "$DEPS"

# 1. toolchain: the box has gcc 9.4 and python 3.9; LaZer needs gcc >= 13.2, python >= 3.10, Sage >= 10.2.
#    env-lock.txt = `micromamba env export --explicit` of the environment the results were measured
#    with (389 conda-forge packages: python 3.11.18, sage 10.7, gcc 13.4.0, cmake 4.5.1).
if [ ! -x bin/micromamba ]; then
  curl -Ls https://micro.mamba.pm/api/micromamba/linux-64/2.10.0 | tar -xj bin/micromamba
fi
export MAMBA_ROOT_PREFIX="$DEPS/mamba"
if [ ! -x env/bin/sage ]; then
  if [ -f "$HERE/env-lock.txt" ]; then
    ./bin/micromamba create -y -p "$DEPS/env" -f "$HERE/env-lock.txt"
  else
    ./bin/micromamba create -y -p "$DEPS/env" -c conda-forge \
      python=3.11 sage gcc=13 gxx=13 cmake make gmp mpfr cffi pkg-config git time
  fi
fi
export PATH="$DEPS/env/bin:$PATH" CC=gcc CXX=g++
export CMAKE_POLICY_VERSION_MINIMUM=3.5   # cmake 4 refuses hexl's cpu_features (cmake_minimum_required < 3.5)
export CPPFLAGS="-I$DEPS/env/include" LDFLAGS="-L$DEPS/env/lib -Wl,-rpath,$DEPS/env/lib"

# 2. sources at pinned commits
[ -d lattice-estimator ] || git clone -q https://github.com/malb/lattice-estimator.git
(cd lattice-estimator && git checkout -q "$ESTIMATOR_COMMIT")
[ -d lazer ] || git clone -q https://github.com/lazer-crypto/lazer.git
(cd lazer && git checkout -q "$LAZER_COMMIT" && git submodule update --init --recursive \
   && (cd src/labrados && git checkout -q "$LABRADOS_COMMIT"))

build_lazer() {  # $1 = LaZer tree
  (cd "$1"
   if [ ! -f third_party/hexl-development/build/hexl/lib/libhexl.a ]; then
     rm -rf third_party/hexl-development
     make third_party/hexl-development
   fi
   # hexl installs into lib/, LaZer's Makefile links lib64/
   [ -e third_party/hexl-development/build/hexl/lib64 ] || ln -s lib third_party/hexl-development/build/hexl/lib64
   make -j "$JOBS" all
   cd python && make)
}

# 3. LaZer with its own parameters
build_lazer lazer

# 4. LaZer patched to >= 128-bit quantum Core-SVP (see security/README in this directory)
#    Two lines in src/labrados: LOGDELTA log2(1.00444) -> log2(1.00345), LNP_MLWE_DIM 7 -> 9.
if [ ! -d lazer-q128 ]; then
  rm -rf lazer-q128.tmp
  cp -a lazer lazer-q128.tmp
  (cd lazer-q128.tmp && git apply --whitespace=nowarn "$HERE/security/lazer-q128.patch")
  grep -q 'log2(1.00345)' lazer-q128.tmp/src/labrados/data.h
  grep -q 'LNP_MLWE_DIM *9' lazer-q128.tmp/src/labrados/lnp.h
  # lnp.h is not a Makefile prerequisite of liblabrador*.so: force the rebuild
  rm -f lazer-q128.tmp/liblabrador32.so lazer-q128.tmp/liblabrador36.so lazer-q128.tmp/liblabrador38.so
  mv lazer-q128.tmp lazer-q128
fi
build_lazer lazer-q128

# 5. environment file
cat > env.sh <<EOF
# source me: . $DEPS/env.sh   (LAZER_DIR selects the LaZer build: $DEPS/lazer or $DEPS/lazer-q128)
export PATH=$DEPS/env/bin:\$PATH
export LAZER_DIR=\${LAZER_DIR:-$DEPS/lazer}
export LD_LIBRARY_PATH=\$LAZER_DIR:$DEPS/env/lib:\${LD_LIBRARY_PATH:-}
export PYTHONPATH=\$LAZER_DIR/python:$DEPS/lattice-estimator:\${PYTHONPATH:-}
export OMP_NUM_THREADS=\${OMP_NUM_THREADS:-1}
EOF
# 6. smoke test: both builds load and LaZer's own demo proof verifies
for t in lazer lazer-q128; do
  (LAZER_DIR="$DEPS/$t"; export LAZER_DIR; set +u; . "$DEPS/env.sh"; set -u
   # -o demo_params.h: keep the shipped header. LaZer's Sage code generators (scripts/*-codegen.sage)
   # fail under SageMath 10.7 + mpmath 1.4.1 (AssertionError in mpmath normalize); make reruns them
   # whenever git checkout leaves demo_params.py newer than the header. Nothing here needs them.
   cd "$DEPS/$t/python/demo" && make clean >/dev/null    # drop a cffi module built from a bad header
   git -C "$DEPS/$t" checkout -q -- python/demo/demo_params.h   # a failed codegen truncates it
   make -o demo_params.h >/dev/null && python3 demo.py | tail -1 | grep -qx accept) \
    || { echo "smoke test failed for $t"; exit 1; }
done
echo "deps ready in $DEPS: . $DEPS/env.sh"
