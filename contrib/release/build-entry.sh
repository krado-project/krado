#!/usr/bin/env bash
# /input: host-prepared committed-only source, never an original checkout; /registry-vendor: independently fetched Cargo vendor;
# /build and /out: fresh writable directories. Run the already pinned image with network none.
set -euo pipefail
export LC_ALL=C TZ=UTC CARGO_NET_OFFLINE=true
export CARGO_HOME=/build/cargo-home TMPDIR=/build/tmp
[ "$(uname -m)" = x86_64 ] || { echo 'builder image requires x86_64' >&2; exit 1; }
[ ! -e /build/krado ] || { echo '/build must be fresh' >&2; exit 1; }
[ -d /input/.git ] || { echo '/input must be a self-contained checkout, not a linked worktree' >&2; exit 1; }

[ -d /registry-vendor ] || { echo 'missing independently prepared Cargo vendor directory' >&2; exit 1; }
flavour_value=0
for arg in "$@"; do
    if [ "$flavour_value" = 1 ]; then
        case "$arg" in native|all) echo 'native flavour is not a portable reproducible release' >&2; exit 1 ;; esac
        flavour_value=0
        continue
    fi
    case "$arg" in
        --flavour) flavour_value=1 ;;
        --allow-dirty|--out|--target-dir)
            echo "unsupported reproducible-builder argument: $arg" >&2; exit 1 ;;
    esac
done
mkdir -p "$CARGO_HOME" "$TMPDIR"
commit="$(GIT_NO_REPLACE_OBJECTS=1 git -C /input rev-parse --verify HEAD^{commit})"
# The host must prepare /input before mounting it: source build scripts must never
# have access to ignored/private files from an original checkout, even read-only.
source_args=(--repo /input --commit "$commit" --out /build/krado)
previous=''
for arg in "$@"; do
    if [ "$previous" = --tag ]; then
        source_args+=(--tag "$arg")
    fi
    previous="$arg"
done
python3 -I /opt/release/prepare-build-source.py "${source_args[@]}"
cat > "$CARGO_HOME/config.toml" <<'EOF'
[source.crates-io]
replace-with = "release-vendor"
[source.release-vendor]
directory = "/registry-vendor"
EOF
cd /build/krado
scripts/release.sh "$@" --out /out --target-dir /build/targets
