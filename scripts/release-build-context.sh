#!/usr/bin/env bash
# Export only the committed builder recipe and sysroot helper, never the whole worktree.
# Usage: scripts/release-build-context.sh COMMIT NEW-DIRECTORY
set -euo pipefail
export LC_ALL=C TZ=UTC
for git_env in "${!GIT_@}"; do unset "$git_env"; done
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1
export GIT_NO_LAZY_FETCH=1 GIT_ALLOW_PROTOCOL=file
export GIT_NO_REPLACE_OBJECTS=1
[ "$#" = 2 ] || { echo 'usage: release-build-context.sh COMMIT NEW-DIRECTORY' >&2; exit 1; }
[ ! -e "$2" ] || { echo 'context destination already exists' >&2; exit 1; }
commit="$(git rev-parse --verify --end-of-options "$1^{commit}")"
objects="$(git rev-parse --path-format=absolute --git-path objects)"
format="$(git rev-parse --show-object-format)"
case "$format" in sha1|sha256) ;; *) echo 'unsupported Git object format' >&2; exit 1 ;; esac
# Parent creation is idempotent, but the final leaf must belong to this invocation.
mkdir -p -- "$(dirname -- "$2")"
mkdir -- "$2"
context="$(mktemp -d)"
trap 'rm -rf -- "$context"' EXIT
git init --template= --bare --quiet --object-format="$format" "$context"
mkdir -p "$context/info"
printf '%s\n' '* -export-ignore -export-subst' > "$context/info/attributes"
printf '%s\n' "$commit" > "$context/shallow"
GIT_OBJECT_DIRECTORY="$objects" git --git-dir="$context" fsck --full --strict \
    --no-reflogs --no-dangling "$commit" >/dev/null
GIT_OBJECT_DIRECTORY="$objects" git --git-dir="$context" -c core.attributesFile=/dev/null \
    -c tar.umask=0022 archive "$commit" contrib/release scripts/glibc-sysroot.sh scripts/prepare-build-source.py | tar -xf - -C "$2"
