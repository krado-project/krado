#!/usr/bin/env bash
# WITNESS_MAX measurement of the consensus transaction proofs (D48 procedure, spec 05 §5.1):
# ITERS proofs per shape (default 1000) with the release build for the DEFAULT target (no
# `-C target-cpu=native`: consensus numbers must not depend on the build machine), then the
# largest and mean proof, the witness bytes of the largest proof (proof + 2 + canonical varint
# length of the proof, `kd_consensus::params::witness_bytes`: 5 bytes of framing for proofs of
# 16 KiB .. 2 MiB), rounded up to 4 KiB, and x1.1 rounded up to a whole byte = WITNESS_MAX
# (`witness_max_d48`). Run from anywhere:
#   ITERS=1000 THREADS=12 crates/kd-circuit/scripts/witness_max.sh [log file]
# Prints the line `LARGEST_SAMPLED_PROOF: [u64; 2] = [a, b];` for crates/kd-consensus/src/params.rs.
# PROFILE=v1 measures the V1 baseline instead (not consensus).
set -euo pipefail
cd "$(dirname "$0")/../../.."
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
ITERS="${ITERS:-1000}"
THREADS="${THREADS:-12}"
PROFILE="${PROFILE:-q128}"
LOG="${1:-witness-max-$PROFILE-$(date +%Y%m%d-%H%M%S).log}"
TARGET="${CARGO_TARGET_DIR:-target}"
cargo build --release -p kd-circuit --example circuit
: > "$LOG"
{
  echo "# witness_max.sh: profile $PROFILE, $ITERS proofs per shape, RAYON_NUM_THREADS=$THREADS, $(git rev-parse --short HEAD 2>/dev/null || echo no-git), $(date -u +%FT%TZ)"
  for n in 2 8; do
    echo "== shape $n"
    RAYON_NUM_THREADS="$THREADS" "$TARGET/release/examples/circuit" bench --profile "$PROFILE" \
      --n-in "$n" --prove-iters "$ITERS" --verify-iters 5 --seed 1
  done
} >> "$LOG" 2>&1
echo "raw output: $LOG"
awk -v iters="$ITERS" '
  # kd_core::wire::varint_len: 7 bits per byte.
  function varint(v,  n) { n = 1; while (v >= 128) { v = int(v / 128); n++ } return n }
  function up4k(v) { return int((v + 4095) / 4096) * 4096 }
  /^== shape / { shape = $3; next }
  /^prove [0-9]+: / {
    b = $(NF - 1) + 0
    count[shape]++; sum[shape] += b
    if (b > max[shape]) max[shape] = b
  }
  END {
    worst = 0
    for (i = 1; i <= 2; i++) {
      s = (i == 1) ? 2 : 8
      wm[s] = up4k(max[s] + 2 + varint(max[s]))
      if (count[s] != iters) { printf "shape %d: %d proofs, expected %d\n", s, count[s], iters; bad = 1 }
      w = max[s] + 2 + varint(max[s])
      printf "shape %d->2: %d proofs, largest %d, mean %d bytes; witness %d bytes\n", s, count[s], max[s], int(sum[s] / count[s]), w
      if (w > worst) worst = w
    }
    r = up4k(worst)
    printf "largest witness %d bytes, rounded up to 4 KiB: %d\n", worst, r
    # x1.1 in integers: ceil(r * 11 / 10) (witness_max_d48), per shape and overall.
    printf "WITNESS_MAX = [%d, %d] (2->2, 8->2); over both shapes %d (x1.1 of %d)\n", int((wm[2] * 11 + 9) / 10), int((wm[8] * 11 + 9) / 10), int((r * 11 + 9) / 10), r
    printf "LARGEST_SAMPLED_PROOF: [u64; 2] = [%d, %d];\n", max[2], max[8]
    exit bad
  }
' "$LOG"
