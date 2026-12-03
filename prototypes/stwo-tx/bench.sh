#!/bin/sh
# Benchmark protocol of the historical prototype statement. Run from this directory on the build server:
#   nohup sh bench.sh > "${KRADO_BENCH_LOG:?set a local output log path}" 2>&1 &
set -u
T=${CARGO_TARGET_DIR:-target}
echo "== host"; uname -a; lscpu | grep -E "Model name|^CPU\(s\)|Flags" | cut -c1-300
echo "== toolchain"; rustc -V; cargo -V
echo "== clean build (generic x86-64)"
rm -rf "$T-generic" "$T-native"
/usr/bin/time -f "build wall %e s" env CARGO_TARGET_DIR="$T-generic" cargo build --release --quiet
echo "== clean build (target-cpu=native)"
/usr/bin/time -f "build wall %e s" env CARGO_TARGET_DIR="$T-native" RUSTFLAGS="-C target-cpu=native" cargo build --release --quiet
echo "== dependency count"; cargo tree --prefix none -e normal | sed "s/ (\*)//" | sort -u | wc -l

# Parameter sets: log_blowup queries pow (each reaches the field-limited ceiling, see stwo.md).
SETS="2:121:24 3:97:24 4:87:24 3:107:16"
for build in native generic; do
  BIN="$T-$build/release/stwo-tx"
  for hash in blake2s p2wide; do
    for set in $SETS; do
      R=${set%%:*}; rest=${set#*:}; Q=${rest%%:*}; P=${rest#*:}
      for th in 0 1; do
        echo "=================== build=$build hash=$hash log_blowup=$R queries=$Q pow=$P threads=$th"
        timeout 300 /usr/bin/time -v "$BIN" --log-blowup $R --queries $Q --pow $P --threads $th --hash $hash \
          --reps 5 --verify-reps 100 2>&1 | grep -vE "^\s+(Average|Exit status|Page size|Socket|Signals|Swaps|File system|Major|Minor|Voluntary|Involuntary|Percent|Command)"
      done
    done
  done
done
echo "== deterministic proving cost (pow 0, 10 reps)"
for hash in blake2s p2wide; do
  for set in $SETS; do
    R=${set%%:*}; rest=${set#*:}; Q=${rest%%:*}
    for th in 0 1; do
      echo "=================== POW0 build=native hash=$hash log_blowup=$R queries=$Q pow=0 threads=$th"
      timeout 300 /usr/bin/time -f "max RSS %M KB" "$T-native/release/stwo-tx" --log-blowup $R --queries $Q --pow 0 \
        --threads $th --hash $hash --reps 10 --verify-reps 20 2>&1 | grep -E "prove: median|verify: median|max RSS"
    done
  done
done
echo "== grinding cost: mean prove time with pow 24 over 30 reps (geometric PoW => use the mean)"
for th in 0 1; do
  echo "=================== GRIND build=native hash=blake2s log_blowup=3 queries=97 pow=24 threads=$th"
  timeout 600 "$T-native/release/stwo-tx" --log-blowup 3 --queries 97 --pow 24 --threads $th --reps 30 --verify-reps 1 \
    | grep -E "^rep" | awk '{s += $(NF-1); n++} END {printf "mean prove (incl. pow 24) %.1f ms over %d reps\n", s/n, n}'
done
echo "== dummy-input variant (one real input), native, blake2s, set 3:97:24"
"$T-native/release/stwo-tx" --log-blowup 3 --queries 97 --pow 24 --real-inputs 1 --reps 3 --verify-reps 100 --threads 1
echo BENCH DONE
