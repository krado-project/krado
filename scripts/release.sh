#!/usr/bin/env bash
# Release artifacts for Linux x86_64, Linux aarch64 and Windows x86_64 (docs/testnet.md §1.1, D188).
#
#   scripts/release.sh [--flavour generic|x86-64-v3|native|all]... [--windows] [--arm64]
#                      [--all-platforms] [--no-linux] [--no-lite] [--out DIR] [--target-dir DIR]
#                      [--tag TAG] [--allow-dirty] [--no-smoke]
#
# Builds kradod, kd-wallet-cli, kd-wallet-rpc, kd-stratum, krado-aggregator and krado-p2pool with
# `cargo build --locked --profile dist` for each x86-64 CPU flavour (default: generic and
# x86-64-v3, the published pair, as the owner decided on 2026-11-15). On Linux they are fully
# static executables for x86_64-unknown-linux-musl (owner decision 2026-11-16, D188): no shared
# library at all, so they run on any Linux distribution. They are built with a musl cross
# toolchain whose command prefix is $X86_64_MUSL_CROSS (default `x86_64-linux-musl-`; gcc, g++
# with a static libstdc++ for RandomX, ar; e.g. Bootlin's x86-64--musl--stable-2024.05-1:
# `/opt/x86-64--musl--stable-2024.05-1/bin/x86_64-buildroot-linux-musl-`).
#   generic    `-C target-cpu=x86-64`, the x86-64 baseline: runs on every 64-bit x86 CPU.
#   x86-64-v3  AVX2/BMI2/FMA, runs on most x86-64 CPUs since ~2015 (Intel Haswell, AMD
#              Excavator / Zen); faster provers and RandomX.
#   native     opt-in, `-C target-cpu=native`: tuned for the build machine (provers about 2x
#              faster than generic, docs/benchmarks/v1-e2e.md); for aggregators and miners
#              who build on the machine that runs the binaries. Not portable, not reproducible
#              across machines. `all` = generic, x86-64-v3 and native.
# krado-lite is built and released from its separate pinned repository.
# --windows: Windows x86_64 zips, one per flavour except native, cross-compiled for the target
# x86_64-pc-windows-gnullvm with an llvm-mingw toolchain (`x86_64-w64-mingw32-clang` in PATH,
# or the toolchain's root directory in $LLVM_MINGW; docs/testnet.md §1.2): the same programs
# The core executables need only system DLLs (Windows 10 or later).
# --arm64: Linux aarch64 (ARMv8-A) tarballs: the programs static for aarch64-unknown-linux-musl
# with the musl cross toolchain $AARCH64_MUSL_CROSS (default `aarch64-linux-musl-`, e.g.
# `/opt/aarch64--musl--stable-2024.05-1/bin/aarch64-buildroot-linux-musl-`), linked as static
# PIE through scripts/static-pie-cc (Rust's target links them static non-PIE; docs/testnet.md §1.4).
# --all-platforms = --windows --arm64. --no-linux skips the Linux x86_64 builds.
# macOS is not built (no Apple SDK on Linux; D188).
#
# Output (default dist/<version>-<git short>/):
#   krado-<version>-<git>-linux-x86_64-<flavour>.tar.gz       static binaries, README.md,
#                                                              BUILDINFO, licences, SHA256SUMS
#   krado-<version>-<git>-linux-aarch64.tar.gz          with --arm64
#   krado-<version>-<git>-windows-x86_64-<flavour>.zip         with --windows
#   krado-<version>-<git>-source.tar.gz                        committed sources (git archive)
#   SHA256SUMS                                                 of all archives
#   RELEASE.json                                               with --tag (D202)
# (<flavour> in the names: generic, v3, native.)
#
# Every program prints `<name> <version> (<git short>)` for --version (KRADO_GIT_COMMIT, read by
# crates/kd-buildinfo).
# Reproducibility measures: committed sources only (a dirty tree is refused unless
# --allow-dirty, which marks the name `-dirty`), `--locked`, SOURCE_DATE_EPOCH = commit time of
# HEAD, --remap-path-prefix / -ffile-prefix-map for the workspace, the target directory, the
# cargo home, the Rust sysroot and the cross toolchain, no debug info, thin LTO, the toolchain's
# default linker, no compiler cache (RUSTC_WRAPPER is cleared so that sccache cannot hand out
# objects of another configuration), tarballs with sorted names, fixed mtime/owner and
# `gzip -n`; the zips likewise (sorted names, fixed timestamps and attributes, written by
# Python's zipfile).
# After each Linux build the programs are checked to be static PIE executables (ELF type DYN
# with the PIE flag, so the kernel loads them at a random address; no program interpreter, no
# DT_NEEDED and no text relocation).
# The smoke test (skip with --no-smoke) unpacks each archive, checks SHA256SUMS, runs every
# program's --help and --version (which must name the commit) and the RandomX JIT self-test
# `kradod --rx-selftest` / `kd-stratum --rx-selftest` / `krado-p2pool --rx-selftest`: Linux
# x86_64 natively (x86-64-v3 only on a CPU that supports it), aarch64 under qemu-user if
# `qemu-aarch64` is in PATH (or $QEMU_AARCH64),
# Windows under wine if wine is installed
# (WINEPREFIX defaults to <target dir>/wineprefix).
# Source and signature verification, builder environment: docs/release-verification.md.
set -euo pipefail
export LC_ALL=C TZ=UTC
for git_env in "${!GIT_@}"; do unset "$git_env"; done
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1
export GIT_NO_LAZY_FETCH=1 GIT_ALLOW_PROTOCOL=file GIT_NO_REPLACE_OBJECTS=1
umask 022

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

usage() { sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }
die() { echo "release.sh: $*" >&2; exit 1; }

source_stage=""
smoke_stage=""
output_lock=""
target_lock=""
cleanup_release() {
    [ -z "$smoke_stage" ] || rm -rf -- "$smoke_stage" || :
    [ -z "$target_lock" ] || rmdir -- "$target_lock" || :
    [ -z "$output_lock" ] || rmdir -- "$output_lock" || :
    [ -z "$source_stage" ] || rm -rf -- "$source_stage"
}
trap cleanup_release EXIT

flavours=()
windows=0
arm64=0
linux=1
out=""
tbase="$ROOT/target/dist-build"
allow_dirty=0
smoke=1
release_tag=""
while [ $# -gt 0 ]; do
    case "$1" in
        --flavour)
            [ $# -ge 2 ] || usage 1
            case "$2" in
                generic|x86-64-v3|native) flavours+=("$2") ;;
                all) flavours+=(generic x86-64-v3 native) ;;
                *) die "unknown flavour '$2' (generic, x86-64-v3, native, all)" ;;
            esac
            shift 2 ;;
        --no-lite) shift ;; # compatibility: this repository builds only core programs
        --windows) windows=1; shift ;;
        --arm64) arm64=1; shift ;;
        --all-platforms) windows=1; arm64=1; shift ;;
        --no-linux) linux=0; shift ;;
        --out) [ $# -ge 2 ] || usage 1; out="$2"; shift 2 ;;
        --target-dir) [ $# -ge 2 ] || usage 1; tbase="$2"; shift 2 ;;
        --allow-dirty) allow_dirty=1; shift ;;
        --tag) [ $# -ge 2 ] || usage 1; release_tag="$2"; shift 2 ;;
        --no-smoke) smoke=0; shift ;;
        -h|--help) usage 0 ;;
        *) die "unknown argument '$1' (--help)" ;;
    esac
done
[ ${#flavours[@]} -gt 0 ] || flavours=(generic x86-64-v3)
# Deduplicate, keep order.
mapfile -t flavours < <(printf '%s\n' "${flavours[@]}" | awk '!seen[$0]++')
# Windows: every flavour but native (a cross build cannot tune for the machine that runs it).
win_flavours=()
for f in "${flavours[@]}"; do
    [ "$f" = native ] || win_flavours+=("$f")
done
if [ "$windows" = 1 ] && [ ${#win_flavours[@]} = 0 ]; then
    die "--windows needs the flavour generic or x86-64-v3"
fi
[ "$linux" = 1 ] || [ "$windows" = 1 ] || [ "$arm64" = 1 ] ||
    die "--no-linux without --windows or --arm64 builds nothing"

[ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ] || die "Linux x86_64 only"
for tool in cargo rustc git tar gzip sha256sum cmake awk readelf python3; do
    command -v "$tool" >/dev/null || die "'$tool' not found"
done

# The short flavour name in artifact names.
tag_of() {
    case "$1" in
        x86-64-v3) echo v3 ;;
        *) echo "$1" ;;
    esac
}
# The -C target-cpu of a flavour.
cpu_of() {
    case "$1" in
        generic) echo x86-64 ;;
        *) echo "$1" ;;
    esac
}
target_installed() {
    compgen -G "$(rustc --print target-libdir --target "$1")/libstd-*.rlib" >/dev/null
}

#### Windows toolchain ####
WIN_TARGET=x86_64-pc-windows-gnullvm
if [ "$windows" = 1 ]; then
    [ -z "${LLVM_MINGW:-}" ] || export PATH="$LLVM_MINGW/bin:$PATH"
    for tool in x86_64-w64-mingw32-clang x86_64-w64-mingw32-clang++ x86_64-w64-mingw32-ar \
        x86_64-w64-mingw32-windres; do
        command -v "$tool" >/dev/null ||
            die "--windows: '$tool' (llvm-mingw) not found in PATH; set LLVM_MINGW"
    done
    target_installed "$WIN_TARGET" ||
        die "--windows: no Rust standard library for $WIN_TARGET (rustup target add $WIN_TARGET)"
    mingw_root="$(cd "$(dirname "$(command -v x86_64-w64-mingw32-clang)")/.." && pwd -P)"
fi

#### Linux toolchains ####
# The core programs are static musl executables.
X86_TARGET=x86_64-unknown-linux-musl
ARM_TARGET=aarch64-unknown-linux-musl
# Checks the cross toolchain with command prefix $1 (named by variable $2) and the Rust
# standard library for target $3; prints the toolchain's root directory.
cross_root() {
    local tool
    for tool in gcc g++ ar; do
        command -v "$1$tool" >/dev/null ||
            die "'$1$tool' not found; set $2 to the cross toolchain's command prefix"
    done
    target_installed "$3" || die "no Rust standard library for $3 (rustup target add $3)"
    (cd "$(dirname "$(command -v "$1gcc")")/.." && pwd -P)
}
if [ "$linux" = 1 ]; then
    x86_musl="${X86_64_MUSL_CROSS:-x86_64-linux-musl-}"
    x86_musl_root="$(cross_root "$x86_musl" X86_64_MUSL_CROSS "$X86_TARGET")"
fi
if [ "$arm64" = 1 ]; then
    arm_musl="${AARCH64_MUSL_CROSS:-aarch64-linux-musl-}"
    arm_musl_root="$(cross_root "$arm_musl" AARCH64_MUSL_CROSS "$ARM_TARGET")"
    qemu="${QEMU_AARCH64:-$(command -v qemu-aarch64 || true)}"
fi

#### Source identity ####
TOOLS_ROOT="$ROOT"
OUTPUT_ROOT="$ROOT"
commit="$(git rev-parse --verify HEAD^{commit})"
# Git status alone trusts assume-unchanged/skip-worktree index flags. Check actual
# tracked bytes, modes and parent paths too, without invoking checkout filters.
source_check=0
python3 -I -B "$TOOLS_ROOT/scripts/prepare-build-source.py" --repo "$ROOT" \
    --commit "$commit" --check-worktree || source_check=$?
case "$source_check" in 0|3) ;; *) die "cannot authenticate committed source input" ;; esac
if [ "$source_check" = 3 ]; then
    [ "$allow_dirty" = 1 ] || die "the working tree differs from committed sources (--allow-dirty for internal diagnostics)"
    dirty="-dirty"
else
    dirty=""
fi
[ -z "$release_tag" ] || [ -z "$dirty" ] || die "--tag requires a clean committed tree"
if [ -z "$dirty" ]; then
    # Build only committed blobs. Ignored .cargo/config, caches, local Git settings,
    # filters and index flags cannot become clean-release build inputs.
    source_stage="$(mktemp -d)"
    source_args=(--repo "$ROOT" --commit "$commit" --out "$source_stage/input")
    [ -z "$release_tag" ] || source_args+=(--tag "$release_tag")
    python3 -I -B "$TOOLS_ROOT/scripts/prepare-build-source.py" "${source_args[@]}"
    # Resolve operator output paths before switching to the fresh source directory.
    [ -z "$out" ] || out="$(realpath -m -- "$out")"
    tbase="$(realpath -m -- "$tbase")"
    ROOT="$source_stage/input"
    cd "$ROOT"
fi
# A fixed prefix, not Git's collision-dependent abbreviation: unrelated local objects
# must not change otherwise identical archive names or embedded version strings.
short="${commit:0:10}$dirty"
SOURCE_DATE_EPOCH="$(git log -1 --format=%ct HEAD)"
export SOURCE_DATE_EPOCH
# The commit every program shows for --version (kd-buildinfo).
export KRADO_GIT_COMMIT="$short"
pkgid="$(cargo pkgid --locked -p kd-node)"
version="${pkgid##*[#@]}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?$ ]] || die "cannot read the version from '$pkgid'"
[ -n "$out" ] || out="$OUTPUT_ROOT/dist/$version-$short"
mkdir -p "$out" "$tbase"
out="$(cd "$out" && pwd)"
tbase="$(cd "$tbase" && pwd)"
lock_candidate="$out/.release-build-lock"
mkdir -- "$lock_candidate" || die "output directory is already locked; select a separate --out"
output_lock="$lock_candidate"
lock_candidate="$tbase/.release-target-lock"
mkdir -- "$lock_candidate" || die "target staging directory is already locked; select a separate --target-dir"
target_lock="$lock_candidate"
[[ ! -e "$out/SHA256SUMS" && ! -L "$out/SHA256SUMS" ]] ||
    die "output already has an outer checksum set; select a fresh --out"
source "$ROOT/scripts/release-output.sh"
[ -n "$release_tag" ] || [ ! -e "$out/RELEASE.json" ] ||
    die "untagged build cannot reuse an output directory containing RELEASE.json; select --tag or a new --out"

#### Build environment ####
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
sysroot="$(rustc --print sysroot)"
if [ -z "$dirty" ]; then
    for parent in "$tbase" "$cargo_home" "$sysroot"; do
        parent="$(realpath -m -- "$parent")"
        case "$ROOT/" in
            "$parent/"*) die "prepared source is nested under a remapped target/Cargo/toolchain path; choose a disjoint TMPDIR" ;;
        esac
    done
fi
unset RUSTFLAGS RUSTDOCFLAGS
# The toolchain's default linker (cc driving the bundled rust-lld), whatever the environment
# configures for faster development builds (e.g. clang + mold): the linker is part of what
# makes the artifacts reproducible.
unset CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS
unset CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_RUSTFLAGS
unset CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS
unset CARGO_BUILD_RUSTFLAGS CARGO_BUILD_TARGET KRADO_WINDRES KRADO_STATIC_LIBSTDCXX KRADO_STATIC_PIE_CC
export RUSTC_WRAPPER="" RUSTC_WORKSPACE_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER=""
export CARGO_INCREMENTAL=0
export CARGO_PROFILE_RELEASE_DEBUG=0 CARGO_PROFILE_DIST_DEBUG=0

# kradod, kd-stratum and krado-p2pool probe the RandomX JIT by running themselves with
# `--rx-selftest`; the stand-alone `rx-selftest` (kd-pow) is not shipped.
BINS=(kradod kd-wallet-cli kd-wallet-rpc kd-stratum krado-aggregator krado-p2pool)
PKGS=(-p kd-node -p kd-wallet-cli -p kd-wallet-rpc -p kd-stratum -p kd-aggregator -p kd-p2pool)
# Windows: the node with its miner, the CLI wallet, the wallet RPC (the Windows aggregator takes
# its per-epoch payout addresses from it; owner-only token file, as Monero ships
# monero-wallet-rpc.exe), the aggregator, the P2Pool node and the Stratum bridge (solo mining,
# including an external compatible miner).
WIN_BINS=(kradod kd-wallet-cli kd-wallet-rpc krado-aggregator krado-p2pool kd-stratum)
WIN_PKGS=(-p kd-node -p kd-wallet-cli -p kd-wallet-rpc -p kd-aggregator -p kd-p2pool -p kd-stratum)

# The CPU must support the flavour to run the smoke test.
cpu_has_v3() {
    local f
    for f in avx avx2 bmi1 bmi2 f16c fma abm movbe xsave; do
        grep -qw "$f" /proc/cpuinfo || return 1
    done
}

# Dies unless the ELF file $1 is position-independent (ELF type DYN, DF_1_PIE: the kernel maps
# it at a random address) without text relocations (which would leave code writable).
check_pie() {
    local hd dy
    hd="$(readelf --file-header --wide "$1")"
    dy="$(readelf --dynamic --wide "$1")"
    grep -Eq '^ *Type: +DYN ' <<<"$hd" ||
        die "${1##*/} is not position-independent ($(grep -E '^ *Type:' <<<"$hd" | tr -s ' '))"
    grep -Eq '\(FLAGS_1\) +Flags:.* PIE( |$)' <<<"$dy" || die "${1##*/} lacks the PIE flag (DF_1_PIE)"
    [[ "$dy" != *TEXTREL* ]] || die "${1##*/} has text relocations"
}

# Dies unless the ELF files $@ are static PIE executables: position-independent (check_pie), no
# program interpreter (PT_INTERP) and no shared library (DT_NEEDED). A static PIE has a dynamic
# section for its own relocations, which musl's start code (rcrt1.o) applies.
check_static() {
    local f ph dy
    for f in "$@"; do
        ph="$(readelf --program-headers --wide "$f")"
        dy="$(readelf --dynamic --wide "$f")"
        [[ "$ph" != *INTERP* ]] || die "${f##*/} has a program interpreter: not a static executable"
        [[ "$dy" != *"(NEEDED)"* ]] ||
            die "${f##*/} needs shared libraries: $(grep -o '\[.*\]' <<<"$dy" | tr '\n' ' ')"
        check_pie "$f"
    done
}


# What the static programs need, for README.md and BUILDINFO.
STATIC_RUNTIME="static PIE executables, no shared libraries (musl libc, libstdc++ and libgcc linked in)"

# Extracts parts of docs/testnet.md: the preamble (before the first `## `) or the section
# starting at the exact heading $2, up to the next heading of the same or a higher level
# ($3 = top: up to the next heading of any level). Fenced code blocks are skipped when
# looking for headings.
doc_part() {
    awk -v want="$2" -v mode="${3:-}" '
        function level(s) { match(s, /^#+ /); return RLENGTH - 1 }
        /^```/ { fence = !fence }
        !fence && /^#+ / {
            if (want == "" && level($0) == 2) exit
            if (on && (mode == "top" || level($0) <= lvl)) exit
            if ($0 == want) { on = 1; lvl = level($0); found = 1 }
        }
        want == "" && NR > 1 { print }
        on { print }
        END { if (want != "" && !found) exit 3 }
    ' "$1" || die "docs/testnet.md: section '$2' not found"
}

# One line on the CPU a Linux flavour needs.
cpu_line() {
    case "$1" in
        generic)
            echo "- Flavour \`generic\`: the x86-64 baseline, runs on every 64-bit x86 CPU. The \`v3\` tarball is"
            echo "  faster on CPUs with AVX2 (\`grep -wq avx2 /proc/cpuinfo && echo v3\`)." ;;
        x86-64-v3)
            echo "- Flavour \`x86-64-v3\`: needs a CPU with AVX2, BMI2 and FMA (Intel Haswell / AMD Excavator,"
            echo "  2013-2015, or newer); \`grep -wq avx2 /proc/cpuinfo && echo ok\`. Otherwise take \`generic\`." ;;
        native)
            echo "- Flavour \`native\`: built with \`-C target-cpu=native\` for the build machine; it may not run"
            echo "  on other CPUs. Provers are about 2× faster than a generic build (aggregators, miners)." ;;
        aarch64)
            echo "- 64-bit ARM (ARMv8-A, \`aarch64\`), e.g. a Raspberry Pi 4 or 5 with a 64-bit OS, Ampere or"
            echo "  AWS Graviton servers. The RandomX JIT for ARM64 is used where the self-test passes." ;;
    esac
}

write_authentication_notes() {
    cat <<'EOF'
**Authenticate before extracting or running anything.** The archive's own `SHA256SUMS`
checks only its contents; an attacker can replace it along with the binaries. Use an
independently authenticated copy of `scripts/verify-release.py` and authenticated trust
records for the expected release tag, following `docs/release-verification.md` from that
same trusted source. Require the outer signed `SHA256SUMS` (Ed25519 and SLH-DSA), bound
`RELEASE.json`, and the archive hash to verify. Do not accept the archive if any required
verification fails or the expected trust records are unavailable.

EOF
}

write_readme() { # $1 = platform label, $2 = flavour, $3 = architecture (x86-64, aarch64)
    local doc="$ROOT/docs/testnet.md"
    cat <<EOF
# krado $version ($short), $1

Testnet build of commit \`$commit\`. Pre-release software, not audited; coins of the testnet
and devnet have no value. The programs default to the mainnet, which has not launched: run
them with \`--testnet\` (or \`--devnet\`).

- Binaries: \`${BINS[*]}\` (\`<program> --version\` prints the version and the commit). At
  startup \`kradod\` probes the RandomX JIT by running itself as \`kradod --rx-selftest\`; run
  that yourself to check the JIT (it prints "RandomX JIT ok" and exits with status 0).

EOF
    write_authentication_notes
    cpu_line "$2"
    cat <<EOF
- Static executables (musl libc; libstdc++ and libgcc linked in; position-independent, loaded
  at a random address): they need no shared library and run on any 64-bit $3 Linux distribution, glibc- or musl-based (Debian, Ubuntu, Fedora,
  RHEL, Arch, Alpine, ...), with Linux 3.2 or newer.
- After authentication, verify extracted files with \`sha256sum -c SHA256SUMS\`.
  \`BUILDINFO\` records the toolchain and flags; rebuilding
  the same commit with \`scripts/release.sh\` and the same toolchain should give the same
  binaries (docs/testnet.md §1.1).
- Licence: BSD-3-Clause (\`LICENSE\`); RandomX: BSD-3-Clause (\`LICENSE-RandomX\`); musl libc:
  MIT (\`LICENSE-musl\`); the crates compiled in and their licences: \`THIRD-PARTY-NOTICES\`.
- Section references (§n) below point into \`docs/testnet.md\` of the source tree.

EOF
    doc_part "$doc" ""
    echo
    doc_part "$doc" '## 2. Node (`kradod`)' top
    doc_part "$doc" '## 3. Wallet CLI (`kd-wallet-cli`)'
    doc_part "$doc" '## 6. Mining' top
    doc_part "$doc" '### 6.1 Built-in miner'
    echo "Full documentation: \`docs/testnet.md\` at commit \`$commit\`."
}

write_buildinfo() { # $1 = target, $2 = flavour, $3 = cargo line, $4 = rustflags line, $5 = toolchain lines
    cat <<EOF
version: $version
commit: $commit$dirty
release.tag: ${release_tag:-internal-untagged}
target: $1
flavour: $2
SOURCE_DATE_EPOCH: $SOURCE_DATE_EPOCH
KRADO_GIT_COMMIT: $KRADO_GIT_COMMIT
cargo: $3
profile.dist: release + debug=0 strip=debuginfo codegen-units=16 lto=thin
rustflags: $4
cflags/cxxflags: -ffile-prefix-map for the same prefixes
$(cargo -V)
$(rustc -vV)
$5
$(cmake --version | head -1)
EOF
}

# Packs directory $1 (in $2) into $3 reproducibly.
pack() {
    tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
        --format=gnu -C "$2" -cf - "$1" | gzip -9 -n > "$3"
}

stage_files() { # $1 = staging dir: normalises modes, writes SHA256SUMS of the contents
    find "$1" -type d -exec chmod 0755 {} +
    find "$1" -type f -exec chmod 0644 {} +
    ( cd "$1" && sha256sum -- $(find . -maxdepth 1 -type f ! -name SHA256SUMS -printf '%f\n' | sort) > SHA256SUMS )
}

# Licences of a Linux tarball into $1: krado's, RandomX's, musl's (linked into the static
# programs) and the third-party notices of the crates in it ($2 = target, then
# --manifest/--target/--package arguments of scripts/third-party-notices.py).
copy_licences() {
    local dir="$1" target="$2"
    shift 2
    cp LICENSE "$dir/LICENSE"
    cp crates/kd-pow/randomx/LICENSE "$dir/LICENSE-RandomX"
    cp contrib/licences/musl-COPYRIGHT "$dir/LICENSE-musl"
    python3 -I -B scripts/third-party-notices.py --target "$target" --out "$dir/THIRD-PARTY-NOTICES" "$@"
}
# The packages of the Windows archive as arguments of scripts/third-party-notices.py.
NOTICE_MAIN=(--manifest Cargo.toml "${PKGS[@]/#-p/--package}")

# Sets CARGO_ENCODED_RUSTFLAGS, CFLAGS and CXXFLAGS: the rustc flags $1… followed by `--`, then
# the path remappings `from=to`. rustc applies the last matching remapping, so the more
# specific prefixes come last.
set_flags() {
    local rf=() cf=() shown=() m
    while [ "$1" != -- ]; do rf+=("$1"); shown+=("$1"); shift; done
    shift
    for m in "$@"; do
        rf+=("--remap-path-prefix=$m")
        cf+=("-ffile-prefix-map=$m")
        # BUILDINFO shows only the target of each remapping: the build machine's paths would
        # make the archives differ between checkouts.
        shown+=("--remap-path-prefix=<…>=${m##*=}")
    done
    CARGO_ENCODED_RUSTFLAGS="$(IFS=$'\x1f'; echo "${rf[*]}")"
    export CARGO_ENCODED_RUSTFLAGS
    export CFLAGS="${cf[*]}" CXXFLAGS="${cf[*]}"
    RF_TEXT="${shown[*]}"
}

tarballs=()
artifacts=()
declare -A runner=() # archive -> how the smoke test runs it: native, v3, qemu

if [ -n "$release_tag" ]; then
    python3 -I -B "$TOOLS_ROOT/scripts/release-descriptor.py" --repo "$ROOT" --tag "$release_tag" \
        --commit "$commit" --version "$version" --out "$out/RELEASE.json"
    artifacts+=(RELEASE.json)
else
    echo "release.sh: internal untagged build; no verifiable release descriptor"
fi

# Signatures on the outer manifest cover the committed sources with SHA-256 as well as the
# binaries (governance §8.1). A dirty development build still archives HEAD only: uncommitted
# and untracked files can include private material and must never be swept into an archive.
# Such builds are marked -dirty and are not reproducible releases.
source_name="krado-$version-$short-source"
"$TOOLS_ROOT/scripts/source-archive.sh" "$commit" "$source_name" "$out/$source_name.tar.gz"
artifacts+=("$source_name.tar.gz")

# Points cargo and the cc/cmake crates at a C compiler $2, C++ compiler $3 and archiver $4 for
# the Rust target $1; the C compiler is also the linker driver.
use_cross() {
    local t="${1//-/_}"
    local u="${t^^}"
    export "CC_$t=$2" "CXX_$t=$3" "AR_$t=$4" "CARGO_TARGET_${u}_LINKER=$2"
}
# Undoes use_cross for target $1 (x86_64-unknown-linux-gnu is also the host: its build scripts
# do not retain linker settings across target builds).
drop_cross() {
    local t="${1//-/_}"
    local u="${t^^}"
    unset "CC_$t" "CXX_$t" "AR_$t" "CARGO_TARGET_${u}_LINKER"
}

# One line naming a cross toolchain ($1 = command prefix, $2 = its root directory).
toolchain_line() {
    echo "linker, cc, c++, ar: ${1##*/}gcc, g++, ar (${2##*/})"
    echo "cc: $("${1}gcc" --version | head -1)"
}

# Packs the Linux tarballs of one platform/flavour from the pk_* variables set by the caller:
# (platform-flavour part of the names), pk_label, pk_flavour (for the README), pk_arch,
pack_linux() {
    local name="krado-$version-$short-$pk_suffix" stage="$tdir/stage" needs b
    rm -rf "$stage"
    mkdir -p "$stage/$name"
    for b in "${BINS[@]}"; do
        cp "$pk_dist/$b" "$stage/$name/$b"
    done
    check_static "${BINS[@]/#/$stage/$name/}"
    write_readme "$pk_label" "$pk_flavour" "$pk_arch" > "$stage/$name/README.md"
    write_buildinfo "$pk_target" "$pk_flavour" "$pk_cargo" "$pk_rf" "$pk_tc
runtime: $STATIC_RUNTIME" > "$stage/$name/BUILDINFO"
    copy_licences "$stage/$name" "$pk_target" --manifest Cargo.toml "${PKGS[@]/#-p/--package}"
    stage_files "$stage/$name"
    for b in "${BINS[@]}"; do chmod 0755 "$stage/$name/$b"; done
    pack "$name" "$stage" "$out/$name.tar.gz"
    tarballs+=("$name")
    runner[$name]="$pk_run"


}


#### Linux x86_64 ####
# Each platform/flavour has its own target directory and linker settings.
if [ "$linux" = 1 ]; then
    for flavour in "${flavours[@]}"; do
        tdir="$tbase/linux-x86_64-$flavour"
        mkdir -p "$tdir"
        set_flags -C "target-cpu=$(cpu_of "$flavour")" -C target-feature=+crt-static -- \
            "$sysroot=/rustc-sysroot" "$cargo_home=/cargo" "$x86_musl_root=/musl-toolchain" \
            "$ROOT=/krado" "$tdir=/target"
        use_cross "$X86_TARGET" "${x86_musl}gcc" "${x86_musl}g++" "${x86_musl}ar"
        echo "release.sh: building $version-$short (linux-x86_64, $flavour, $X86_TARGET) in $tdir"
        cargo build --locked --profile dist --target "$X86_TARGET" --target-dir "$tdir" "${PKGS[@]}" --bins
        pk_dist="$tdir/$X86_TARGET/dist"
        check_static "${BINS[@]/#/$pk_dist/}"
        pk_rf="$RF_TEXT"
        pk_suffix="linux-x86_64-$(tag_of "$flavour")"
        pk_label="Linux x86_64, \`$flavour\`"
        pk_flavour="$flavour"
        pk_arch=x86-64
        pk_target="$X86_TARGET"
        pk_cargo="cargo build --locked --profile dist --target $X86_TARGET ${PKGS[*]} --bins"
        pk_tc="$(toolchain_line "$x86_musl" "$x86_musl_root")"
        case "$flavour" in x86-64-v3) pk_run=v3 ;; *) pk_run=native ;; esac
        pack_linux
    done
fi

#### Linux aarch64 (cross-compiled) ####
if [ "$arm64" = 1 ]; then
    tdir="$tbase/linux-aarch64"
    mkdir -p "$tdir"
    set_flags -C target-feature=+crt-static -- "$sysroot=/rustc-sysroot" "$cargo_home=/cargo" \
        "$arm_musl_root=/musl-toolchain" "$ROOT=/krado" "$tdir=/target"
    use_cross "$ARM_TARGET" "${arm_musl}gcc" "${arm_musl}g++" "${arm_musl}ar"
    # Rust's aarch64-unknown-linux-musl links +crt-static programs static non-PIE; the wrapper
    # makes them static PIE as on x86-64 (scripts/static-pie-cc).
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$ROOT/scripts/static-pie-cc"
    export KRADO_STATIC_PIE_CC="${arm_musl}gcc"
    echo "release.sh: building $version-$short (linux-aarch64, $ARM_TARGET) in $tdir"
    cargo build --locked --profile dist --target "$ARM_TARGET" --target-dir "$tdir" "${PKGS[@]}" --bins
    pk_dist="$tdir/$ARM_TARGET/dist"
    check_static "${BINS[@]/#/$pk_dist/}"
    pk_rf="$RF_TEXT"
    pk_suffix=linux-aarch64
    pk_label="Linux aarch64"
    pk_flavour=aarch64
    pk_arch=aarch64
    pk_target="$ARM_TARGET"
    pk_cargo="cargo build --locked --profile dist --target $ARM_TARGET ${PKGS[*]} --bins"
    pk_tc="$(toolchain_line "$arm_musl" "$arm_musl_root")
linker driver: scripts/static-pie-cc (static PIE: -static-pie, rcrt1.o, crtbeginS.o, crtendS.o)"
    pk_run=qemu
    pack_linux
fi
for name in "${tarballs[@]}"; do artifacts+=("$name.tar.gz"); done

#### Windows x86_64 (cross-compiled, llvm-mingw) ####
write_win_readme() { # $1 = flavour
    local exes
    exes="$(printf '%s.exe, ' "${WIN_BINS[@]}")"
    cat <<EOF
# krado $version ($short), Windows x86_64, \`$1\`

Testnet build of commit \`$commit\`. Pre-release software, not audited; coins of the testnet
and devnet have no value. The programs default to the mainnet, which has not launched: run
them with \`--testnet\` (or \`--devnet\`).

- Programs: ${exes%, }.
  The node, the CLI wallet, the wallet RPC, the aggregator, the P2Pool node and the Stratum
  bridge are console programs: run them from PowerShell or \`cmd\`. \`<program> --version\` prints the version and
  the commit.
  \`kradod.exe --rx-selftest\` checks the RandomX JIT (the node runs this check itself at
  startup).

EOF
    write_authentication_notes
    if [ "$1" = x86-64-v3 ]; then
        echo "- Needs 64-bit Windows 10 or later and a CPU with AVX2, BMI2 and FMA (Intel Haswell / AMD"
        echo "  Excavator, 2013-2015, or newer); otherwise take the \`generic\` zip."
    else
        echo "- Needs 64-bit Windows 10 or later; runs on every 64-bit x86 CPU. The \`v3\` zip is faster"
        echo "  on CPUs with AVX2 (Intel Haswell / AMD Excavator, 2013-2015, or newer)."
    fi
    cat <<EOF
- Only DLLs of Windows itself are used (the C++ runtime is linked in). The files are not
  code-signed: SmartScreen may ask for confirmation.
- After authentication, verify the extracted files in PowerShell: \`Get-FileHash -Algorithm SHA256 *.exe\`
  and compare with the inner \`SHA256SUMS\`. \`BUILDINFO.txt\` records the toolchain and flags.
- Licence: BSD-3-Clause (\`LICENSE.txt\`); RandomX: BSD-3-Clause (\`LICENSE-RandomX.txt\`); the
  crates compiled in and their licences: \`THIRD-PARTY-NOTICES.txt\`.
- Section references (§n) below point into \`docs/testnet.md\` of the source tree.

EOF
    doc_part "$ROOT/docs/testnet.md" '### 1.3 Windows usage'
    echo "Full documentation: \`docs/testnet.md\` at commit \`$commit\`."
}

# Zips directory $2/$1 into $3 reproducibly: sorted names, every timestamp
# SOURCE_DATE_EPOCH (DOS time, 1980 at the earliest), MS-DOS attributes, deflate level 9.
pack_zip() {
    python3 -I -B - "$2" "$1" "$3" "$SOURCE_DATE_EPOCH" <<'PY'
import os, sys, time, zipfile
stage, name, out, epoch = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
t = time.gmtime(max(epoch, 315532800))
stamp = (t.tm_year, t.tm_mon, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec - t.tm_sec % 2)
def info(arc, attr):
    zi = zipfile.ZipInfo(arc, stamp)
    zi.create_system = 0
    zi.external_attr = attr
    zi.compress_type = zipfile.ZIP_DEFLATED
    return zi
root = os.path.join(stage, name)
with zipfile.ZipFile(out, "w") as z:
    z.writestr(info(name + "/", 0x10), b"")
    for f in sorted(os.listdir(root)):
        with open(os.path.join(root, f), "rb") as fh:
            z.writestr(info(name + "/" + f, 0x20), fh.read(), compresslevel=9)
PY
}

zips=()
if [ "$windows" = 1 ]; then
    # With --target these flags apply to the Windows artifacts only, not to build scripts.
    export CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER=x86_64-w64-mingw32-clang
    export CC_x86_64_pc_windows_gnullvm=x86_64-w64-mingw32-clang
    export CXX_x86_64_pc_windows_gnullvm=x86_64-w64-mingw32-clang++
    export AR_x86_64_pc_windows_gnullvm=x86_64-w64-mingw32-ar
    for flavour in "${win_flavours[@]}"; do
        tdir="$tbase/windows-x86_64-$flavour"
        mkdir -p "$tdir"
        # crt-static: libunwind (and, through kd-pow's build script, libc++) linked statically;
        # --no-insert-timestamp: no link time in the PE header.
        set_flags -C "target-cpu=$(cpu_of "$flavour")" -C target-feature=+crt-static \
            -C link-arg=-Wl,--no-insert-timestamp -- \
            "$sysroot=/rustc-sysroot" "$cargo_home=/cargo" "$mingw_root=/llvm-mingw" \
            "$ROOT=/krado" "$tdir=/target"
        # No symbol tables in the executables (the Linux binaries keep theirs for backtraces).
        export CARGO_PROFILE_DIST_STRIP=symbols
        echo "release.sh: building $version-$short (windows-x86_64, $flavour) in $tdir"
        cargo build --locked --profile dist --target "$WIN_TARGET" --target-dir "$tdir" "${WIN_PKGS[@]}" --bins
        unset CARGO_PROFILE_DIST_STRIP

        wname="krado-$version-$short-windows-x86_64-$(tag_of "$flavour")"
        stage="$tdir/stage"
        rm -rf "$stage"
        mkdir -p "$stage/$wname"
        for b in "${WIN_BINS[@]}"; do
            cp "$tdir/$WIN_TARGET/dist/$b.exe" "$stage/$wname/"
        done
        # CRLF text files for Notepad and friends.
        write_win_readme "$flavour" | sed 's/$/\r/' > "$stage/$wname/README.txt"
        write_buildinfo "$WIN_TARGET" "$flavour" \
            "cargo build --locked --profile dist --target $WIN_TARGET ${WIN_PKGS[*]} --bins" \
            "$RF_TEXT" "profile.dist for Windows: strip=symbols (CARGO_PROFILE_DIST_STRIP)
linker, cc, c++, ar, windres: x86_64-w64-mingw32-clang, -clang++, -ar, -windres (llvm-mingw, UCRT); libc++ and libunwind static
llvm-mingw: ${mingw_root##*/}
cc: $(x86_64-w64-mingw32-clang --version | head -1)" | sed 's/$/\r/' > "$stage/$wname/BUILDINFO.txt"
        sed 's/$/\r/' LICENSE > "$stage/$wname/LICENSE.txt"
        sed 's/$/\r/' crates/kd-pow/randomx/LICENSE > "$stage/$wname/LICENSE-RandomX.txt"
        win_notices=("${NOTICE_MAIN[@]}")
        python3 -I -B scripts/third-party-notices.py --target "$WIN_TARGET" --crlf \
            --out "$stage/$wname/THIRD-PARTY-NOTICES.txt" "${win_notices[@]}"
        stage_files "$stage/$wname"
        pack_zip "$wname" "$stage" "$out/$wname.zip"
        artifacts+=("$wname.zip")
        zips+=("$wname")
        runner[$wname]="$( [ "$flavour" = x86-64-v3 ] && echo v3 || echo native )"
    done
fi

#### Smoke test of the packed artifacts ####
# Runs the programs of directory $2 (archive $1) with the command prefix "${run[@]}": --help,
# --version (which must name the commit) and the RandomX self-tests. $3 = .exe or empty.
smoke_dir() {
    local name="$1" dir="$2" ext="$3" f b v
    shift 3
    require_smoke_programs "$dir" "$ext" "$@" || die "$name: incomplete smoke program set"
    for b in "$@"; do
        f="$dir/$b$ext"
        "${run[@]}" "$f" --help </dev/null >/dev/null || die "$name: $b$ext --help failed"
        v="$("${run[@]}" "$f" --version </dev/null)" || die "$name: $b$ext --version failed"
        [[ "$v" == "$b $version ($short)"* ]] ||
            die "$name: $b$ext --version printed '$v', not '$b $version ($short)'"
        case "$b" in
            kradod | kd-stratum | krado-p2pool)
                "${run[@]}" "$f" --rx-selftest </dev/null || die "$name: $b$ext --rx-selftest failed" ;;
        esac
    done
}

if [ "$smoke" = 1 ]; then
    smoke_stage="$(mktemp -d -- "$tbase/.release-smoke.XXXXXXXX")"
    for name in "${tarballs[@]}"; do
        case "${runner[$name]}" in
            v3) cpu_has_v3 || { echo "release.sh: CPU lacks x86-64-v3, not running $name"; continue; }
                run=() ;;
            native) run=() ;;
            qemu)
                [ -n "$qemu" ] || { echo "release.sh: qemu-aarch64 not found, not running $name"; continue; }
                run=("$qemu")
                ;;
        esac
        sdir="$(mktemp -d -- "$smoke_stage/archive.XXXXXXXX")"
        tar -xzf "$out/$name.tar.gz" -C "$sdir"
        ( cd "$sdir/$name" && sha256sum -c --quiet SHA256SUMS ) || die "$name: SHA256SUMS mismatch"
        smoke_dir "$name" "$sdir/$name" "" "${BINS[@]}"
        echo "release.sh: smoke test of $name passed"
        rm -rf -- "$sdir"
    done
    for wname in "${zips[@]}"; do
        if ! command -v wine >/dev/null; then
            echo "release.sh: wine not found, not running $wname"
            continue
        elif [ "${runner[$wname]}" = v3 ] && ! cpu_has_v3; then
            echo "release.sh: CPU lacks x86-64-v3, not running $wname"
            continue
        fi
        sdir="$(mktemp -d -- "$smoke_stage/archive.XXXXXXXX")"
        python3 -I -B -m zipfile -e "$out/$wname.zip" "$sdir"
        ( cd "$sdir/$wname" && sha256sum -c --quiet SHA256SUMS ) || die "$wname: SHA256SUMS mismatch"
        # A prefix of its own unless the caller chose one (never the default ~/.wine);
        # no Mono / Gecko installation prompts.
        export WINEPREFIX="${WINEPREFIX:-$tbase/wineprefix}" WINEDEBUG="${WINEDEBUG:--all}"
        export WINEDLLOVERRIDES="mscoree,mshtml="
        mkdir -p "$WINEPREFIX"
        run=(wine)
        smoke_dir "$wname" "$sdir/$wname" .exe "${WIN_BINS[@]}"
        echo "release.sh: smoke test of $wname (wine) passed"
        rm -rf -- "$sdir"
    done
fi

echo
echo "release.sh: artifacts in $out"
for name in "${tarballs[@]}"; do
    echo "== $name"
    tar -xzOf "$out/$name.tar.gz" "$name/SHA256SUMS"
done
for wname in "${zips[@]}"; do
    echo "== $wname"
    python3 -I -B -c 'import sys, zipfile; sys.stdout.write(zipfile.ZipFile(sys.argv[1]).read(sys.argv[2]).decode())' \
        "$out/$wname.zip" "$wname/SHA256SUMS"
done
# A failed build or configured smoke check must never leave a new signing input (D220).
mapfile -t sorted_artifacts < <(printf '%s\n' "${artifacts[@]}" | sort)
publish_archive_checksums "$out" "${sorted_artifacts[@]}" ||
    die "could not publish an intact, new outer checksum set"
echo "== $out/SHA256SUMS"
cat "$out/SHA256SUMS"
