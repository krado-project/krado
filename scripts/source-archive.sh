#!/usr/bin/env bash
# A deterministic archive of a committed tree, including no working-tree files.
# Usage: scripts/source-archive.sh COMMIT PREFIX OUTPUT.tar.gz
set -euo pipefail
export LC_ALL=C TZ=UTC
# Discover the explicitly selected repository, then export it from a fresh bare context.
# Local/global attributes and export substitutions must not change a committed source set.
for git_env in "${!GIT_@}"; do unset "$git_env"; done
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1
export GIT_NO_LAZY_FETCH=1 GIT_ALLOW_PROTOCOL=file
export GIT_NO_REPLACE_OBJECTS=1
umask 022

die() { echo "source-archive.sh: $*" >&2; exit 1; }
[ "$#" = 3 ] || die "usage: scripts/source-archive.sh COMMIT PREFIX OUTPUT.tar.gz"
ref="$1"
prefix="$2"
output="$3"
[[ "$prefix" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]{0,199}$ ]] || die "invalid archive prefix"
commit="$(git rev-parse --verify --end-of-options "$ref^{commit}")" || die "not a commit: $ref"
objects="$(git rev-parse --path-format=absolute --git-path objects)"
format="$(git rev-parse --show-object-format)"
case "$format" in sha1|sha256) ;; *) die "unsupported Git object format" ;; esac
mkdir -p -- "$(dirname -- "$output")"
tmp="$(mktemp "${output}.tmp.XXXXXX")"
context="$(mktemp -d "${output}.git.XXXXXX")"
trap 'rm -f -- "$tmp"; rm -rf -- "$context"' EXIT
git init --template= --bare --quiet --object-format="$format" "$context"
mkdir -p "$context/info"
printf '%s\n' '* -export-ignore -export-subst' > "$context/info/attributes"
printf '%s\n' "$commit" > "$context/shallow"
GIT_OBJECT_DIRECTORY="$objects" git --git-dir="$context" fsck --full --strict \
    --no-reflogs --no-dangling "$commit" >/dev/null
GIT_OBJECT_DIRECTORY="$objects" git --git-dir="$context" -c core.attributesFile=/dev/null \
    -c tar.umask=0022 archive --format=tar --prefix="$prefix/" "$commit" |
    gzip -9 -n > "$tmp"
chmod 0644 "$tmp"
mv -f -- "$tmp" "$output"
