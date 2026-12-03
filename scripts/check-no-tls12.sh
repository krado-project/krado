#!/usr/bin/env bash
# Fails if TLS 1.2 support (`rustls/tls12`, or any `tls12` feature in the
# reverse dependency tree of rustls) is enabled in the normal (non-dev) build
# of this workspace. The split light wallet has its own copy of this gate. Spec 06
# §6.1, §6.11: TLS 1.3 only. `kd-tls` builds rustls without `tls12`, but cargo
# feature unification would silently re-enable it if any other crate pulled it
# in (e.g. an HTTP client with default TLS).
set -euo pipefail
cd "$(dirname "$0")/.."
check() {
    local what="$1"
    shift
    local tree
    tree="$(cargo tree -e features --edges normal --target all -i rustls "$@")"
    if grep -q 'feature "tls12"' <<<"$tree"; then
        echo "check-no-tls12.sh: TLS 1.2 is enabled in the normal build of $what:" >&2
        grep -n -B2 -A6 'feature "tls12"' <<<"$tree" >&2
        exit 1
    fi
}
check "the workspace" --workspace
echo "check-no-tls12.sh: rustls is built without tls12"
