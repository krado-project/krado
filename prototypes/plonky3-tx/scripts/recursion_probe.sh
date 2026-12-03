#!/usr/bin/env bash
# Measure the cost of one recursion layer with the upstream Plonky3-recursion examples
# (not part of this prototype; run from a checkout of github.com/Plonky3/Plonky3-recursion).
set -uo pipefail
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
export RUSTFLAGS="-C target-cpu=native"
export RUST_LOG=info
git log -1 --format="Plonky3-recursion commit %H (%cd)"
rustc --version
time cargo build --profile optimized --example recursive_fibonacci --example recursive_keccak 2>&1 | tail -2
bin=target/optimized/examples
run() {
  echo "################ $*"
  local t0 t1
  t0=$(date +%s.%N)
  "$@" 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | grep -vE "^\s*$" | tail -40
  t1=$(date +%s.%N)
  echo "wall: $(echo "$t1 - $t0" | bc) s"
}
# Quintic KoalaBear (D = 5), non-ZK: the only quintic recursion path upstream.
run $bin/recursive_fibonacci --field koala-bear --quintic --n 1000 --num-recursive-layers 1
run $bin/recursive_fibonacci --field koala-bear --quintic --n 1000 --num-recursive-layers 3
# ZK base proof (HidingFriPcs), quartic only upstream.
run $bin/recursive_fibonacci --field koala-bear --zk --n 1000 --num-recursive-layers 1
run $bin/recursive_fibonacci --field koala-bear --zk --n 1000 --num-recursive-layers 3
# Uni-STARK base (Keccak), quintic, as the closest shape to a uni-STARK transaction proof.
run $bin/recursive_keccak --field koala-bear --quintic -n 4 --num-recursive-layers 1
run $bin/recursive_keccak --field koala-bear --quintic -n 4 --num-recursive-layers 3
