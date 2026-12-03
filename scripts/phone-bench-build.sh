#!/usr/bin/env bash
# Diagnostic bundle, NOT an Android release. Run from a reviewed committed checkout
# with a dedicated CARGO_TARGET_DIR work area and serialize it with other heavy jobs.
set -euo pipefail
export GIT_NO_REPLACE_OBJECTS=1
TRUSTED_ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$TRUSTED_ROOT"
[ "$#" = 1 ] || { echo "usage: $0 /absolute/new-output.tar.gz" >&2; exit 2; }
out="$1"
case "$out" in /*.tar.gz) ;; *) echo 'output must be an absolute .tar.gz path' >&2; exit 2 ;; esac
[ ! -e "$out" ] || { echo 'output already exists' >&2; exit 2; }
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:?set a project-local phone build work area}"
case "$CARGO_TARGET_DIR" in /*) ;; *) echo 'CARGO_TARGET_DIR must be absolute' >&2; exit 2 ;; esac
phone_work="$(realpath -m -- "$CARGO_TARGET_DIR")"
case "$phone_work/" in "$TRUSTED_ROOT/"*)
    echo 'phone build work area must be outside the original checkout (Cargo ancestor config)' >&2; exit 2 ;;
esac
source_commit="$(git rev-parse --verify HEAD)"
trusted_helper="$TRUSTED_ROOT/scripts/prepare-build-source.py"
test -f "$trusted_helper"
helper_sha256="$(python3 -I - "$trusted_helper" <<'PY'
import hashlib
from pathlib import Path
import sys
print(hashlib.sha256(Path(sys.argv[1]).read_bytes()).hexdigest())
PY
)"
# Do not run git status here: source-local fsmonitor/filter callbacks are not trusted.
if python3 -I "$trusted_helper" --repo "$TRUSTED_ROOT" --commit "$source_commit" --check-worktree; then
    :
else
    helper_status=$?
    if [ "$helper_status" = 3 ]; then
        echo 'commit the reviewed benchmark sources before building (worktree differs from commit)' >&2
    fi
    exit "$helper_status"
fi
mkdir -p "$phone_work"
phone_work="$(cd "$phone_work" && pwd -P)"
case "$phone_work/" in "$TRUSTED_ROOT/"*)
    echo 'phone build work area resolves inside the original checkout' >&2; exit 2 ;;
esac
source_stage='' stage=''
cleanup() {
    [ -z "$stage" ] || rm -rf -- "$stage"
    [ -z "$source_stage" ] || rm -rf -- "$source_stage"
}
trap cleanup EXIT
source_stage="$(mktemp -d "$phone_work/phone-source.XXXXXX")"
# The original worktree/index may hide modifications. Build only committed blobs,
# materialized by the trusted helper, with fresh Git metadata and no local config/filters.
python3 -I "$trusted_helper" --repo "$TRUSTED_ROOT" --commit "$source_commit" \
    --out "$source_stage/input"
ROOT="$source_stage/input"
cd "$ROOT"
# Each prepared input has a distinct physical path, so it must have a fresh Cargo target.
# Keep compiled output for inspection; only source_stage and packaging stage are ephemeral.
export CARGO_TARGET_DIR="$(mktemp -d "$phone_work/phone-cargo-target.XXXXXX")"
export TMPDIR="$CARGO_TARGET_DIR/tmp"
mkdir -p "$TMPDIR"
printf 'Prepared source: %s\nCargo target: %s\n' "$ROOT" "$CARGO_TARGET_DIR"
musl="${AARCH64_MUSL_CROSS:-aarch64-linux-musl-}"
for tool in gcc g++ ar readelf; do command -v "${musl}${tool}" >/dev/null; done
rust_version="${PHONE_BENCH_RUST_VERSION:-1.96.1}"
[[ "$(rustc --version)" == "rustc $rust_version "* ]] || {
    echo "use the pinned Rust $rust_version toolchain" >&2; exit 2;
}
target=aarch64-unknown-linux-musl
export CC_aarch64_unknown_linux_musl="${musl}gcc"
export CXX_aarch64_unknown_linux_musl="${musl}g++"
export AR_aarch64_unknown_linux_musl="${musl}ar"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$ROOT/scripts/static-pie-cc"
export KRADO_STATIC_PIE_CC="${musl}gcc"
unset RUSTFLAGS RUSTDOCFLAGS CARGO_BUILD_RUSTFLAGS CARGO_BUILD_TARGET
unset CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS
cross_root="$(cd "$(dirname "$(command -v "${musl}gcc")")/.." && pwd -P)"
cargo_root="$(cd "${CARGO_HOME:-$HOME/.cargo}" && pwd -P)"
export SOURCE_DATE_EPOCH="$(git show -s --format=%ct HEAD)"
flags=(-C target-feature=+crt-static)
cflags=()
# rustc uses the last matching mapping. Keep the workspace parent before the more-specific
# target and source paths (also for C/C++ file-prefix maps); all temp paths are below target.
# https://doc.rust-lang.org/nightly/rustc/remap-source-paths.html
for mapping in "$(rustc --print sysroot)=/rustc-sysroot" "$cargo_root=/cargo" \
    "$cross_root=/musl-toolchain" "$phone_work=/phone-work" \
    "$CARGO_TARGET_DIR=/target" "$ROOT=/krado"; do
    flags+=("--remap-path-prefix=$mapping")
    cflags+=("-ffile-prefix-map=$mapping")
done
export CARGO_ENCODED_RUSTFLAGS="$(IFS=$'\x1f'; echo "${flags[*]}")"
export CFLAGS="${cflags[*]}" CXXFLAGS="${cflags[*]}"
export RAYON_NUM_THREADS=1 CARGO_INCREMENTAL=0
cargo build --locked --profile dist --target "$target" -p kd-pow --bin rx-selftest
cargo build --locked --profile dist --target "$target" -p kd-pow --example phone_pow
cargo build --locked --profile dist --target "$target" -p kd-circuit --no-default-features \
    --example phone_tx
stage="$(mktemp -d "$CARGO_TARGET_DIR/phone-bundle.XXXXXX")"
mkdir "$stage/phone-bench"
bundle="$stage/phone-bench"
cp "$CARGO_TARGET_DIR/$target/dist/rx-selftest" "$bundle/rx-selftest"
cp "$CARGO_TARGET_DIR/$target/dist/examples/phone_pow" "$bundle/phone-pow"
cp "$CARGO_TARGET_DIR/$target/dist/examples/phone_tx" "$bundle/phone-tx"
for binary in rx-selftest phone-pow phone-tx; do
    elf="$bundle/$binary"
    header="$("${musl}readelf" -h "$elf")"
    [[ "$header" == *AArch64* && "$header" == *DYN* ]] || {
        echo "not an ARM64 static PIE: $binary" >&2; exit 1;
    }
    if "${musl}readelf" -l "$elf" | grep -q INTERP || \
       "${musl}readelf" -d "$elf" | grep -q NEEDED; then
        echo "dynamic interpreter/library in $binary" >&2; exit 1
    fi
done
cp scripts/phone-bench.py "$bundle/phone-bench.py"
cp docs/benchmarks/pixel7.md "$bundle/README.md"
cp LICENSE "$bundle/LICENSE"
# serde_json and kd-alloc are example-only dependencies: explicitly include them in notices.
python3 -I scripts/third-party-notices.py --target "$target" --out "$bundle/THIRD-PARTY.txt" \
    --manifest Cargo.toml --package kd-circuit --package kd-pow --package kd-alloc --package serde_json
chmod 0755 "$bundle/rx-selftest" "$bundle/phone-pow" "$bundle/phone-tx"
chmod 0644 "$bundle/phone-bench.py" "$bundle/README.md" "$bundle/LICENSE" "$bundle/THIRD-PARTY.txt"
python3 -I - "$bundle" "$musl" "$helper_sha256" <<'PY'
import hashlib
import json
from pathlib import Path
import subprocess
import sys

bundle, prefix = Path(sys.argv[1]), sys.argv[2]
def command(*args):
    return subprocess.check_output(args, text=True).strip()
doc = {
    'schema': 'krado-phone-build-v1',
    'git_commit': command('git', 'rev-parse', 'HEAD'),
    'git_tree': command('git', 'rev-parse', 'HEAD^{tree}'),
    'source_input_method': 'committed-blobs-v1',
    'prepare_build_source_sha256': sys.argv[3],
    'source_date_epoch': int(command('git', 'show', '-s', '--format=%ct', 'HEAD')),
    'target': 'aarch64-unknown-linux-musl', 'profile': 'dist',
    'rustc': command('rustc', '-Vv'), 'cargo': command('cargo', '-V'),
    'cc': command(prefix + 'gcc', '--version').splitlines()[0],
    'cxx': command(prefix + 'g++', '--version').splitlines()[0],
    'ar': command(prefix + 'ar', '--version').splitlines()[0],
    'cmake': command('cmake', '--version').splitlines()[0],
    'rustflags': '-C target-feature=+crt-static; canonical path remappings (see build script)',
    'circuit_default_features': False, 'transaction_params': 'ProofParams::V1',
    'allocator': 'kd-alloc: mimalloc (musl)',
    'randomx_version': Path('crates/kd-pow/randomx/VERSION').read_text().strip(),
    'source_sha256': {name: hashlib.sha256(Path(name).read_bytes()).hexdigest() for name in (
        'Cargo.lock', 'scripts/static-pie-cc', 'scripts/phone-bench-build.sh',
        'scripts/phone-bench.py', 'crates/kd-pow/tests/vectors.json',
        'crates/kd-pow/examples/phone_pow.rs', 'crates/kd-circuit/examples/phone_tx.rs')},
    'files_sha256': {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                     for p in sorted(bundle.iterdir()) if p.is_file()},
}
(bundle / 'BUILDINFO.json').write_text(json.dumps(doc, indent=2, sort_keys=True) + '\n')
PY
chmod 0644 "$bundle/BUILDINFO.json"
tar --sort=name --format=ustar --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 \
    --numeric-owner -C "$stage" -cf - phone-bench | gzip -n > "$out"
sha256sum "$out"
