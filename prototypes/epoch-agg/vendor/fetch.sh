#!/usr/bin/env bash
# Fetch Plonky3-recursion at the pinned commit into vendor/plonky3-recursion and apply the
# project patches. The checkout itself is not committed (see .gitignore); the pinned commit plus
# vendor/patches/*.patch fully determine the vendored sources.
#
# Usage: vendor/fetch.sh            (from prototypes/epoch-agg)
set -euo pipefail
cd "$(dirname "$0")"
REPO=https://github.com/Plonky3/Plonky3-recursion.git
COMMIT=3a69ba61f713c8400b14eb3d8f0e52caa13512c7
DIR=plonky3-recursion
if [ ! -d "$DIR/.git" ]; then
  git clone --quiet "$REPO" "$DIR"
fi
git -C "$DIR" fetch --quiet origin "$COMMIT" 2>/dev/null || true
git -C "$DIR" checkout --quiet --force "$COMMIT"
git -C "$DIR" clean --quiet -fdx
for p in patches/*.patch; do
  [ -e "$p" ] || continue
  git -C "$DIR" apply --whitespace=nowarn "../$p"
  echo "applied $p"
done
git -C "$DIR" log -1 --format="Plonky3-recursion %H (%cd)"
