#!/usr/bin/env bash
# Coverage-guided fuzzing of the untrusted-input decoders (fuzz/, docs/testing.md "Fuzzing").
# Needs a nightly toolchain and cargo-fuzz; meant for the build server (slow; never part of
# scripts/check.sh). Usage:
#
#   scripts/fuzz.sh build                 build every target (release, debug assertions on)
#   scripts/fuzz.sh seed [--epoch]        seed fuzz/corpus/ from the vector files and gen_seeds
#                                         (--epoch also proves a real epoch proof: gen_seeds is
#                                         then an optimised, uninstrumented native build)
#   scripts/fuzz.sh run SECS JOBS [T...]  fuzz each target (default: all) for SECS seconds,
#                                         JOBS targets at a time; logs in $FUZZ_LOGS
#   scripts/fuzz.sh repro T FILE          run target T on one input
#   scripts/fuzz.sh tmin T FILE           minimise a crashing input of T
#   scripts/fuzz.sh list                  list the targets
#
# Environment: FUZZ_TOOLCHAIN (default nightly-2026-10-01), CARGO_TARGET_DIR (default
# fuzz/target), FUZZ_LOGS (default fuzz/logs), FUZZ_NICE (default 10: the build server is
# shared), FUZZ_SEED_THREADS (prover threads of gen_seeds, default 2), FUZZ_SEED_TARGET_DIR
# (target directory of the `seed --epoch` build, default $CARGO_TARGET_DIR/seedgen), FUZZ_RSS_MB
# (libFuzzer's memory limit per target, default 4096).
set -euo pipefail
cd "$(dirname "$0")/.."

TOOLCHAIN=${FUZZ_TOOLCHAIN:-nightly-2026-10-01}
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$PWD/fuzz/target}
LOGS=${FUZZ_LOGS:-$PWD/fuzz/logs}
NICE=(nice -n "${FUZZ_NICE:-10}")
# One thread per fuzzing process (Plonky3 verifies with rayon otherwise).
export RAYON_NUM_THREADS=1
TRIPLE=$(rustc "+$TOOLCHAIN" -vV | sed -n 's/^host: //p')
BIN="$CARGO_TARGET_DIR/$TRIPLE/release"

targets() {
    sed -n 's/^path = "fuzz_targets\/\(.*\)\.rs"$/\1/p' fuzz/Cargo.toml
}

# libFuzzer options shared by every run: the Rust code is memory-safe (no sanitizer); what is
# looked for are panics (debug assertions and overflow checks on), aborts, timeouts and
# allocations above the limit (FUZZ_RSS_MB, default 4096: lower it when many targets share the
# server's memory).
LIBFUZZER_OPTS=(-timeout=60 "-rss_limit_mb=${FUZZ_RSS_MB:-4096}" -print_final_stats=1)

run_one() {
    local t=$1 secs=$2 extra=()
    # libFuzzer truncates inputs to 1 MiB unless told otherwise; the wallet file (~1 MiB),
    # epoch proofs, blocks and a P2Pool `ShareTxs` (up to 64 transactions with witnesses; served
    # in pages of 4 MiB, `kd_p2pool::net::SHARE_TXS_PAGE`) are larger.
    case $t in
        wallet_file | epoch_proof | core_epoch_proof | p2p_message | p2pool_message)
            extra=(-max_len=4194304)
            ;;
    esac
    mkdir -p "fuzz/corpus/$t" "fuzz/artifacts/$t"
    "${NICE[@]}" "$BIN/$t" "fuzz/corpus/$t" "${LIBFUZZER_OPTS[@]}" "${extra[@]}" \
        -max_total_time="$secs" \
        -artifact_prefix="fuzz/artifacts/$t/" >"$LOGS/$t.log" 2>&1 || true
    local runs
    runs=$(sed -n 's/^stat::number_of_executed_units: *//p' "$LOGS/$t.log" | tail -1)
    echo "$t: ${runs:-?} executions, $(find "fuzz/artifacts/$t" -type f | wc -l) artifacts"
}

case "${1:-}" in
    build)
        cargo "+$TOOLCHAIN" fuzz build --release --debug-assertions --sanitizer none
        ;;
    seed)
        python3 -I fuzz/seed_corpus.py fuzz/corpus
        epoch=0
        [ "${2:-}" = "--epoch" ] && epoch=1
        if [ $epoch = 1 ]; then
            # The v1 key generation and epoch proof take hours in the fuzz build (coverage
            # instrumentation, debug assertions, no target CPU features) and minutes in a plain
            # optimised one; the seed bytes do not depend on the build.
            seed_target=${FUZZ_SEED_TARGET_DIR:-$CARGO_TARGET_DIR/seedgen}
            CARGO_TARGET_DIR=$seed_target RUSTFLAGS="${RUSTFLAGS:-} -C target-cpu=native" \
                cargo "+$TOOLCHAIN" build --release --manifest-path fuzz/Cargo.toml \
                --features seedgen --bin gen_seeds
            gen=$seed_target/release/gen_seeds
        else
            cargo "+$TOOLCHAIN" fuzz build --release --debug-assertions --sanitizer none \
                --features seedgen gen_seeds
            gen=$BIN/gen_seeds
        fi
        # gen_seeds works in its libFuzzer `init`.
        KD_FUZZ_SEED_OUT="$PWD/fuzz/corpus" KD_FUZZ_SEED_EPOCH=$epoch \
            RAYON_NUM_THREADS=${FUZZ_SEED_THREADS:-2} "${NICE[@]}" "$gen" -runs=0 -rss_limit_mb=0
        ;;
    run)
        secs=${2:?seconds}
        jobs=${3:?jobs}
        shift 3
        list=("$@")
        [ ${#list[@]} -gt 0 ] || mapfile -t list < <(targets)
        mkdir -p "$LOGS"
        export -f run_one
        export BIN LOGS FUZZ_NICE=${FUZZ_NICE:-10}
        export LIBFUZZER_OPTS_STR="${LIBFUZZER_OPTS[*]}"
        printf '%s\n' "${list[@]}" | xargs -P "$jobs" -I{} bash -c \
            'LIBFUZZER_OPTS=($LIBFUZZER_OPTS_STR); NICE=(nice -n "$FUZZ_NICE"); run_one "$1" "$2"' \
            _ {} "$secs" \
            | tee "$LOGS/summary.txt"
        ;;
    repro)
        "$BIN/${2:?target}" "${3:?input}"
        ;;
    tmin)
        t=${2:?target}
        f=${3:?input}
        "$BIN/$t" -minimize_crash=1 -runs=20000 -exact_artifact_path="$f.min" "$f" || true
        ls -l "$f.min"
        ;;
    list)
        targets
        ;;
    *)
        sed -n '2,20p' "$0"
        exit 2
        ;;
esac
