# Sourced by release.sh after selecting the immutable source (D220).

# Print the maximum required glibc version in readelf --version-info output on stdin.
# Unknown glibc ABI tags and missing requirements cannot certify the pinned libc floor.
glibc_floor() {
    local limit="$1" listed version highest
    local -a versions=()
    listed="$(awk '{ for (i=1; i<NF; i++) if ($i == "Name:" && $(i+1) ~ /^GLIBC_/) print substr($(i+1), 7) }')" || return 1
    while IFS= read -r version; do
        [[ "$version" =~ ^[0-9]+(\.[0-9]+)+$ ]] || return 1
        versions+=("$version")
    done <<<"$listed"
    mapfile -t versions < <(printf '%s\n' "${versions[@]}" | LC_ALL=C sort -V)
    [ "${#versions[@]}" -gt 0 ] || return 1
    highest="${versions[-1]}"
    [ "$highest" = "$limit" ] || {
        local -a pair=()
        mapfile -t pair < <(printf '%s\n' "$highest" "$limit" | LC_ALL=C sort -V)
        [ "${pair[1]:-}" = "$limit" ] || return 1
    }
    printf '%s\n' "$highest"
}

# The archive must supply every named program before any smoke command runs.
require_smoke_programs() {
    local dir="$1" ext="$2" name path
    shift 2
    [ "$#" -gt 0 ] || return 1
    for name in "$@"; do
        path="$dir/$name$ext"
        if [ ! -f "$path" ] || [ -L "$path" ] || { [ -z "$ext" ] && [ ! -x "$path" ]; }; then
            printf 'missing or non-executable smoke program: %s\n' "$path" >&2
            return 1
        fi
    done
}

# Write the outer signing input into visibility atomically and without replacing an old one.
# Called only after all configured archive checks have returned successfully.
publish_archive_checksums() {
    local dir="$1" stage
    shift
    [ "$#" -gt 0 ] || return 1
    stage="$(mktemp -- "$dir/.SHA256SUMS.XXXXXX")" || return 1
    if ! (cd -- "$dir" && sha256sum -- "$@") >"$stage" ||
        ! chmod 0644 "$stage" || ! ln -T -- "$stage" "$dir/SHA256SUMS"; then
        rm -f -- "$stage"
        return 1
    fi
    rm -f -- "$stage" || :
}
