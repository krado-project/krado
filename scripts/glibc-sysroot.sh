#!/usr/bin/env bash
# Builds the glibc 2.31 sysroot that scripts/release.sh links krado-lite against on Linux (D188,
# docs/testnet.md §1.1): the C library, the C++ library and the kernel headers of Debian 11
# "bullseye" (glibc 2.31, GCC 10.2.1), so krado-lite runs on Debian 11, Ubuntu 20.04 and every
# newer glibc system. The static programs do not use it (they are musl).
#
#   scripts/glibc-sysroot.sh amd64|arm64 DIR
#
# Downloads the pinned packages below from deb.debian.org (the final bullseye point release,
# 11.11), checks their SHA256 values, unpacks them into DIR/sysroot (absolute symlinks made
# relative) and writes the compiler wrappers DIR/bin/cc and DIR/bin/c++ (the build machine's
# clang with --target and --sysroot, linking with lld: `ld.lld` in PATH, else Rust's rust-lld
# wrapper `gcc-ld/ld.lld`, since the host's GNU ld cannot link aarch64) and DIR/bin/ar
# (llvm-ar). Give DIR to release.sh as X86_64_GLIBC_SYSROOT or AARCH64_GLIBC_SYSROOT. Needs
# curl, dpkg-deb, clang, llvm-ar and lld or rustc.
#
# The pins were taken on 2026-11-16 from the archive's signed metadata: InRelease of bullseye
# (good signatures by the Debian archive keys for 11/bullseye, as shipped in
# debian-archive-keyring) -> the SHA256 of main/binary-<arch>/Packages.xz -> each package's
# SHA256. The packages are permanent on snapshot.debian.org should bullseye leave the mirrors
# (set DEBIAN_MIRROR, e.g. https://snapshot.debian.org/archive/debian/20250809T000000Z).
set -euo pipefail
export LC_ALL=C

die() { echo "glibc-sysroot.sh: $*" >&2; exit 1; }
[ $# = 2 ] || die "usage: scripts/glibc-sysroot.sh amd64|arm64 DIR"
arch="$1"
dir="$2"
mirror="${DEBIAN_MIRROR:-https://deb.debian.org/debian}"

case "$arch" in
    amd64)
        triple=x86_64-linux-gnu
        pkgs=(
            "g/glibc/libc6_2.31-13+deb11u11_amd64.deb 05f7264da867b37f4c5ce49266b558ea1e81e05a9464f623152fca70f3550282"
            "g/glibc/libc6-dev_2.31-13+deb11u11_amd64.deb e7f7b45d9c5cfcf37609f0b6efd3c645272c812144703af89dfd32218fcb0fd3"
            "g/gcc-10/libgcc-s1_10.2.1-6_amd64.deb e478f2709d8474165bb664de42e16950c391f30eaa55bc9b3573281d83a29daf"
            "g/gcc-10/libgcc-10-dev_10.2.1-6_amd64.deb 3b711374092b84e732c4e73cf33e02cff02e34a5f105eb6467de8d9038e4cd9d"
            "g/gcc-10/libstdc++6_10.2.1-6_amd64.deb 5c155c58935870bf3b4bfe769116841c0d286a74f59eccfd5645693ac23f06b1"
            "g/gcc-10/libstdc++-10-dev_10.2.1-6_amd64.deb 20b1f56863dcc5f187d6cb53b2aa6149bd013be4ec67e10c2c31a22fda619a01"
            "l/linux/linux-libc-dev_5.10.223-1_amd64.deb e3be603bd12377bb90fcfb0f2048ca3a81c886e49d6f09945b82159d1c54f7b2"
            "libx/libxcrypt/libcrypt1_4.4.18-4_amd64.deb f617952df0c57b4ee039448e3941bccd3f97bfff71e9b0f87ca6dae15cb3f5ef"
            "libx/libxcrypt/libcrypt-dev_4.4.18-4_amd64.deb 8b04bf00b8c43360d9ba3adec209db290168ba3526d4aef3175fb84372b1bebf"
        )
        ;;
    arm64)
        triple=aarch64-linux-gnu
        pkgs=(
            "g/glibc/libc6_2.31-13+deb11u11_arm64.deb baaa9aa184e2f21738c5819055e6740cc5b22f198e3f416e33f82b40ff6933d8"
            "g/glibc/libc6-dev_2.31-13+deb11u11_arm64.deb 28d478134722dcd4b0bd2045a199301d18713bf95947b9fce66634e7aeacab2e"
            "g/gcc-10/libgcc-s1_10.2.1-6_arm64.deb e2fcdb378d3c1ad1bcb64d4fb6b37aab44011152beca12a4944f435a2582df1f"
            "g/gcc-10/libgcc-10-dev_10.2.1-6_arm64.deb 80fc73d339ada2e194175afe83cd89014565242153b6e3c2128849d8817da367"
            "g/gcc-10/libstdc++6_10.2.1-6_arm64.deb 7869aa540cc46e9f3d4267d5bde2af0e5b429a820c1d6f1a4cfccfe788c31890"
            "g/gcc-10/libstdc++-10-dev_10.2.1-6_arm64.deb cee7ca63613b50a8a51cc670db385c7e6d1181b72c94148fc8b7992e4570782d"
            "l/linux/linux-libc-dev_5.10.223-1_arm64.deb 8b6374a64412d33eac61d74f77b8f932da4b8a707ea8a614791e2a35b8917618"
            "libx/libxcrypt/libcrypt1_4.4.18-4_arm64.deb 22b586b29e840dabebf0bf227d233376628b87954915d064bc142ae85d1b7979"
            "libx/libxcrypt/libcrypt-dev_4.4.18-4_arm64.deb 5309fdf445acc72794b9d134e9625746ffad2b865c6432abcd08ef097587bde1"
        )
        ;;
    *) die "unknown architecture '$arch' (amd64, arm64)" ;;
esac

for tool in curl dpkg-deb sha256sum clang clang++; do
    command -v "$tool" >/dev/null || die "'$tool' not found"
done
llvm_ar="$(command -v llvm-ar || ls /usr/bin/llvm-ar-* 2>/dev/null | sort -V | tail -1 || true)"
[ -n "$llvm_ar" ] || die "llvm-ar not found"
if command -v ld.lld >/dev/null; then
    lld_dir="$(dirname "$(command -v ld.lld)")"
else
    command -v rustc >/dev/null || die "neither ld.lld nor rustc found"
    lld_dir="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/gcc-ld"
    [ -x "$lld_dir/ld.lld" ] || die "$lld_dir/ld.lld not found"
fi

mkdir -p "$dir"
dir="$(cd "$dir" && pwd -P)"
root="$dir/sysroot"
[ ! -e "$root" ] || die "$root exists; give an empty or new DIR"
mkdir -p "$dir/debs" "$root" "$dir/bin"

for p in "${pkgs[@]}"; do
    path="${p% *}" sum="${p#* }"
    deb="$dir/debs/${path##*/}"
    [ -f "$deb" ] || curl -sSf --retry 3 -o "$deb" "$mirror/pool/main/$path"
    echo "$sum  $deb" | sha256sum -c --quiet - || die "${path##*/}: SHA256 mismatch"
    dpkg-deb -x "$deb" "$root"
done

# Absolute symlinks (e.g. /lib64/ld-linux-x86-64.so.2) point into the build machine: make them
# relative to the sysroot.
while IFS= read -r link; do
    target="$(readlink "$link")"
    case "$target" in
        /*) ln -sfn "$(realpath -m --relative-to="$(dirname "$link")" "$root$target")" "$link" ;;
    esac
done < <(find "$root" -type l)

cat > "$dir/bin/cc" <<EOF
#!/bin/sh
exec clang --target=$triple --sysroot="$root" -fuse-ld=lld -B"$lld_dir" -Wno-unused-command-line-argument "\$@"
EOF
cat > "$dir/bin/c++" <<EOF
#!/bin/sh
exec clang++ --target=$triple --sysroot="$root" -fuse-ld=lld -B"$lld_dir" -Wno-unused-command-line-argument "\$@"
EOF
cat > "$dir/bin/ar" <<EOF
#!/bin/sh
exec "$llvm_ar" "\$@"
EOF
chmod 0755 "$dir/bin/cc" "$dir/bin/c++" "$dir/bin/ar"
printf '%s\n' "Debian 11 bullseye sysroot ($arch): glibc 2.31-13+deb11u11, libstdc++ 10.2.1-6, linux-libc-dev 5.10.223-1" > "$dir/VERSION"
echo "glibc-sysroot.sh: $dir ($(cat "$dir/VERSION"))"
