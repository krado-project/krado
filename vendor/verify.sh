#!/usr/bin/env bash
# Rebuild the vendored trees from upstream in a temporary directory and compare them with the
# committed ones:
#   - vendor/plonky3-recursion: upstream commit + patches/*.patch, in file-name order;
#   - vendor/plonky3/<crate>: the crates.io package of Plonky3 0.9.0-rc.2 (sha256-pinned) +
#     patches/plonky3/*.patch (the workspace files vendor/plonky3/Cargo.{toml,lock} are ours,
#     LICENSE-MIT and LICENSE-APACHE are copies of the upstream repository's);
#   - patches/pending/*.patch (prepared, not yet applied; none at present) still apply to the
#     recursion tree.
set -euo pipefail
cd "$(dirname "$0")"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

REPO=https://github.com/Plonky3/Plonky3-recursion.git
COMMIT=3a69ba61f713c8400b14eb3d8f0e52caa13512c7
git clone --quiet "$REPO" "$TMP/src"
git -C "$TMP/src" checkout --quiet "$COMMIT"
rm -rf "$TMP/src/.git" "$TMP/src/.github" "$TMP/src/book"
# Repository-local ignore rules are omitted from the public vendored source.
rm -f "$TMP/src/.gitignore"
for p in patches/*.patch; do
  patch -s -p1 -d "$TMP/src" < "$p"
  echo "applied $p"
done
diff -r --exclude=target "$TMP/src" plonky3-recursion
echo "vendor/plonky3-recursion = upstream $COMMIT + patches/: identical"

for p in patches/pending/*.patch; do
  [ -e "$p" ] || continue
  patch -s -p1 --dry-run -d "$TMP/src" < "$p"
  echo "pending $p applies to vendor/plonky3-recursion"
done

P3_VERSION=0.9.0-rc.2
mkdir "$TMP/plonky3"
while read -r crate sha; do
  curl -sSfL -o "$TMP/$crate.crate" \
    "https://static.crates.io/crates/$crate/$crate-$P3_VERSION.crate"
  echo "$sha  $TMP/$crate.crate" | sha256sum -c --quiet -
  tar xzf "$TMP/$crate.crate" -C "$TMP/plonky3"
  mv "$TMP/plonky3/$crate-$P3_VERSION" "$TMP/plonky3/$crate"
done <<'EOF'
p3-commit e42c4f9a1d5cb79a948cfd991982bd2ae7d2c7378cc003750b981cafd050c342
p3-fri 5375c6915178b6651823e9cd44dbea947a5c1029fd13d83c9904b54056d1a560
p3-uni-stark d6649beb0478effe1007bd6070157a176bfc20b3b9419dcf9b15cd9e73382713
p3-poseidon1-air 3b36f16f53deaf5b8d60a4fbbaf470d02b6d9c1c7e17f2c9002e72034ea70953
p3-monty-31 aa494ffaf526118fe49f975babd5b5d9a7fff7d012a2d9e2b2511572a845a450
p3-koala-bear 2d298600089b470d3236e48386776f0bc2391087a00c46be25db2598285588a6
EOF
for p in patches/plonky3/*.patch; do
  patch -s -p1 -d "$TMP/plonky3" < "$p"
  echo "applied $p"
done
for crate in p3-commit p3-fri p3-uni-stark p3-poseidon1-air p3-monty-31 p3-koala-bear; do
  diff -r --exclude=target "$TMP/plonky3/$crate" "plonky3/$crate"
done
echo "vendor/plonky3 = crates.io Plonky3 $P3_VERSION + patches/plonky3/: identical"
