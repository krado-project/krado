#!/usr/bin/env bash
# Dependency audit with cargo-deny (deny.toml): RustSec advisories, licences, duplicate
# versions, sources, for the root and fuzz lock files; the split wallet runs its own audit.
#
#   scripts/deny.sh            update the advisory database (GitHub), then check
#   scripts/deny.sh --offline  use the advisory database fetched before; no network at all
#   scripts/deny.sh -- <args>  extra arguments for `cargo deny check` (e.g. `advisories`)
#
# Not part of scripts/check.sh: the advisory database changes daily and needs the network.
# CARGO_DENY overrides the binary (default `cargo-deny` on PATH). docs/testing.md
# "Dependency audit".
set -euo pipefail
cd "$(dirname "$0")/.."

deny="${CARGO_DENY:-cargo-deny}"
command -v "$deny" >/dev/null || { echo "deny.sh: $deny not found (cargo install --locked cargo-deny)"; exit 1; }

offline=0
extra=()
while [ $# -gt 0 ]; do
    case "$1" in
        --offline) offline=1; shift ;;
        --) shift; extra=("$@"); break ;;
        *) echo "deny.sh: unknown argument $1"; exit 2 ;;
    esac
done

config="$PWD/deny.toml"
# `--frozen` = `--locked --offline`: no lock-file change, no network (advisory database included).
lock=--locked
[ "$offline" = 1 ] && lock=--frozen

status=0
for manifest in Cargo.toml fuzz/Cargo.toml; do
    echo "== cargo deny: $manifest"
    "$deny" --manifest-path "$manifest" --config "$config" "$lock" check "${extra[@]}" || status=1
done
[ "$status" = 0 ] && echo "deny.sh: all checks passed" || echo "deny.sh: findings above"
exit "$status"
