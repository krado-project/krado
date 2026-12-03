"""The bounded, deterministic release identity data of owner decision D202.

This module is part of the trusted verification tool installation, never imported
from the repository named by --repo. It contains no cryptographic implementation.
"""

import json
import re
import tomllib

MAX_DESCRIPTOR = 4096


class ReleaseError(ValueError):
    pass


def check(condition, message):
    if not condition:
        raise ReleaseError(message)


def version_string(value):
    check(isinstance(value, str) and 1 <= len(value) <= 96, "invalid release version")
    main, sep, build = value.partition("+")
    if sep:
        check(build and "+" not in build, "invalid build metadata")
        check(all(re.fullmatch(r"[0-9A-Za-z-]+", x) for x in build.split(".")), "invalid build metadata")
    core, sep, pre = main.partition("-")
    check(len(core.split(".")) == 3 and all(re.fullmatch(r"0|[1-9][0-9]*", x) for x in core.split(".")),
          "release version must be semantic versioning")
    if sep:
        check(pre and all(re.fullmatch(r"[0-9A-Za-z-]+", x) and
                         (not x.isdigit() or x == "0" or not x.startswith("0")) for x in pre.split(".")),
              "invalid prerelease version")
    return value


def package_version(data):
    try:
        cargo = tomllib.loads(data.decode("utf-8"))
        workspace = cargo.get("workspace", {})
        package = workspace.get("package", {}) if isinstance(workspace, dict) else {}
        if not package:
            package = cargo.get("package", {})
        check(isinstance(package, dict), "missing committed Cargo package")
        return version_string(package.get("version"))
    except (UnicodeError, tomllib.TOMLDecodeError) as error:
        raise ReleaseError("invalid committed Cargo manifest") from error


def identity(value):
    check(isinstance(value, dict) and set(value) == {"tag", "commit", "version"},
          "RELEASE.json must have exactly tag, commit and version")
    check(all(isinstance(value[x], str) for x in value), "release identity fields must be strings")
    check(1 <= len(value["tag"].encode("utf-8")) <= 256
          and all(ord(c) >= 32 and ord(c) != 127 for c in value["tag"]), "invalid release tag")
    check(re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", value["commit"]), "commit must be its full lower-case id")
    version_string(value["version"])
    return value


def canonical_descriptor(value):
    result = (json.dumps(identity(value), sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    check(len(result) <= MAX_DESCRIPTOR, "oversized release descriptor")
    return result


def parse_descriptor(data):
    check(len(data) <= MAX_DESCRIPTOR, "oversized release descriptor")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            check(key not in result, "duplicate RELEASE.json field")
            result[key] = value
        return result
    try:
        return identity(json.loads(data.decode("utf-8"), object_pairs_hook=unique))
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ReleaseError("invalid UTF-8 release descriptor") from error


def archive_names(entries, descriptor):
    prefixes = [f'{p}-{descriptor["version"]}-{descriptor["commit"][:10]}-' for p in ("krado", "krado-lite")]
    source = [n for n in entries if n.endswith("-source.tar.gz")]
    check(len(source) == 1 and source[0] in {p + "source.tar.gz" for p in prefixes},
          "source archive name does not match release version/commit")
    for name in entries:
        if name.endswith((".tar.gz", ".zip")):
            check(any(name.startswith(prefix) for prefix in prefixes),
                  "archive name does not match release version/commit")
    return source[0]
