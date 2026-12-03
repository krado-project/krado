#!/usr/bin/env python3
"""Writes the third-party notice file of a release archive (D187, docs/dependencies.md "Licences").

    python3 -I scripts/third-party-notices.py --target <triple> --out <file>
        [--crlf] --manifest <Cargo.toml> [--target <triple>] --package <name>...
        [--manifest … --package …]…

A `--target` after a `--manifest` applies to that manifest's packages only (the krado-lite
tarball: krado-lite for glibc, kradod and krado-p2pool static for musl); the first `--target`
is the default and names the archive's platform in the title.

For every Rust crate compiled into the given packages for the target (`cargo tree -e
normal,no-proc-macro`: no build scripts, proc-macros or dev-dependencies) it lists the name,
version and licence expression and appends the licence texts the crate's package carries (files
named LICENSE, LICENCE, COPYING, NOTICE, UNLICENSE, COPYRIGHT and the like, up to one directory
deep, and the licence texts next to bundled fonts), each distinct text once. Crates of the
repository itself are skipped (krado's own licence is LICENSE), except vendored ones
(vendor/), whose licence files are found in their parent directories. The output depends only
on the lock files and the crate sources, so it is reproducible.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

ROOT = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
LICENCE_NAME = re.compile(
    r"^(licen[cs]e|copying|notice|unlicense|copyright|ofl|ufl)([-._].*)?$|.*-licen[cs]e(\.[a-z]+)?$",
    re.IGNORECASE,
)
SKIP_DIRS = {"tests", "test", "benches", "examples", "docs", "doc", ".github", "target", "src"}


def run(cmd, cwd):
    return subprocess.check_output(cmd, cwd=cwd, text=True)


def crates_of(manifest, packages, target):
    """(name, version) of every crate compiled into `packages` for `target`."""
    cmd = ["cargo", "tree", "--locked", "--manifest-path", manifest, "--target", target,
           "-e", "normal,no-proc-macro", "--prefix", "none", "-f", "{p}"]
    for p in packages:
        cmd += ["-p", p]
    out = set()
    for line in run(cmd, ROOT).splitlines():
        m = re.match(r"^(\S+) v(\S+)", line.strip())
        if m:
            out.add((m.group(1), m.group(2)))
    return out


def metadata(manifest):
    meta = json.loads(run(["cargo", "metadata", "--locked", "--format-version", "1",
                           "--manifest-path", manifest], ROOT))
    return {(p["name"], p["version"]): p for p in meta["packages"]}


def licence_files(directory):
    found = []
    for entry in sorted(os.listdir(directory)):
        path = os.path.join(directory, entry)
        if os.path.isfile(path) and LICENCE_NAME.match(entry):
            found.append(path)
        elif os.path.isdir(path) and entry not in SKIP_DIRS and not entry.startswith("."):
            for sub in sorted(os.listdir(path)):
                p = os.path.join(path, sub)
                if not os.path.isfile(p):
                    continue
                if (LICENCE_NAME.match(sub) or LICENCE_NAME.match(entry)
                        or (entry == "fonts" and sub.endswith(".txt"))):
                    found.append(p)
    return found


MIT_TEMPLATE = """Copyright (c) {holders}

Permission is hereby granted, free of charge, to any person obtaining a copy of this software
and associated documentation files (the "Software"), to deal in the Software without
restriction, including without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the
Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or
substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING
BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
"""


def standard_text(licence, package):
    """The standard text of a crate's licence when its package carries no licence file: the
    Apache License 2.0 (upstream Plonky3's copy, vendor/plonky3/LICENSE-APACHE) where the
    expression allows it, else the MIT licence with the package's authors as holders."""
    ids = set(re.findall(r"[A-Za-z0-9.+-]+", licence))
    if "Apache-2.0" in ids:
        with open(os.path.join(ROOT, "vendor", "plonky3", "LICENSE-APACHE"), encoding="utf-8") as fh:
            return [("standard text: Apache-2.0", fh.read())]
    if "MIT" in ids:
        holders = ", ".join(package.get("authors") or []) or f"the {package['name']} authors"
        return [("standard text: MIT, holders from Cargo.toml", MIT_TEMPLATE.format(holders=holders))]
    return []


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--crlf", action="store_true")
    ap.add_argument("--title", default="krado")
    groups, cur = [], None
    rest = sys.argv[1:]
    # --manifest M [--target T] --package P… groups, in order.
    plain = []
    i = 0
    while i < len(rest):
        if rest[i] == "--manifest":
            cur = [rest[i + 1], [], None]
            groups.append(cur)
            i += 2
        elif rest[i] == "--target" and cur is not None:
            cur[2] = rest[i + 1]
            i += 2
        elif rest[i] == "--package":
            if cur is None:
                sys.exit("--package before --manifest")
            cur[1].append(rest[i + 1])
            i += 2
        else:
            plain.append(rest[i])
            i += 1
    args = ap.parse_args(plain)
    if not groups:
        sys.exit("give --manifest <Cargo.toml> --package <name>")

    crates = {}  # (name, version) -> package metadata
    for manifest, packages, target in groups:
        manifest = os.path.join(ROOT, manifest)
        meta = metadata(manifest)
        for key in crates_of(manifest, packages, target or args.target):
            crates[key] = meta[key]

    texts = {}  # digest -> [text, [file label], [crate]]
    rows = []
    for (name, version), p in sorted(crates.items()):
        directory = os.path.dirname(os.path.realpath(p["manifest_path"]))
        local = p["source"] is None
        if local and not directory.startswith(os.path.join(ROOT, "vendor") + os.sep):
            continue  # the project's own crates: LICENSE
        files = licence_files(directory)
        if local:
            # Vendored crates: the licence files of the vendored tree.
            d = directory
            while not files and d.startswith(os.path.join(ROOT, "vendor")):
                d = os.path.dirname(d)
                files = [f for f in licence_files(d) if os.path.dirname(f) == d]
        if p.get("license_file"):
            lf = os.path.join(directory, p["license_file"])
            if os.path.isfile(lf) and lf not in files:
                files.append(lf)
        licence = p["license"] or (f"see {p['license_file']}" if p.get("license_file") else "unknown")
        found = []
        for f in files:
            with open(f, "rb") as fh:
                found.append((os.path.basename(f), fh.read().decode("utf-8", "replace")))
        if not found:
            found = standard_text(licence, p)
        refs = []
        for label, raw in found:
            text = raw.replace("\r\n", "\n").strip("\n") + "\n"
            digest = hashlib.sha256(text.encode()).hexdigest()
            entry = texts.setdefault(digest, [text, set(), []])
            entry[1].add(label)
            entry[2].append(f"{name} {version}")
            refs.append(digest)
        source = "vendored in the krado repository" if local else "crates.io"
        rows.append((name, version, licence, source, refs))

    numbers = {}
    for digest in sorted(texts, key=lambda d: (sorted(texts[d][2])[0], d)):
        numbers[digest] = len(numbers) + 1

    out = []
    out.append(f"Third-party software in {args.title} ({args.target})")
    out.append("")
    out.append("krado itself is under the BSD-3-Clause licence (LICENSE); RandomX, compiled into")
    out.append("kradod, kd-stratum, krado-p2pool and the wallets, is under the BSD-3-Clause licence")
    out.append("(LICENSE-RandomX). The programs also contain the Rust standard library (MIT OR")
    out.append("Apache-2.0) and, on Windows, LLVM's libc++ and libunwind (Apache-2.0 WITH")
    out.append("LLVM-exception) and the mingw-w64 runtime. On Linux they are static executables")
    out.append("with musl libc (MIT, LICENSE-musl), LLVM's libunwind (Apache-2.0 WITH")
    out.append("LLVM-exception) and GCC's libstdc++ and libgcc (GPL-3.0 with the GCC Runtime Library")
    out.append("Exception) linked in; krado-lite on Linux links libstdc++ statically and uses the")
    out.append("system's glibc. Below: every Rust crate compiled into these programs, its licence, and")
    out.append("the licence texts its package carries.")
    out.append("")
    out.append("Crates")
    out.append("------")
    for name, version, licence, source, refs in rows:
        nums = ", ".join(f"[{numbers[r]}]" for r in refs) or "none (no licence file in the package)"
        out.append(f"{name} {version} ({source}): {licence}; texts {nums}")
    out.append("")
    out.append("Licence texts")
    out.append("-------------")
    for digest, n in sorted(numbers.items(), key=lambda kv: kv[1]):
        text, files, users = texts[digest]
        out.append("")
        out.append(f"[{n}] {', '.join(sorted(files))} of {', '.join(sorted(set(users)))}")
        out.append("")
        out.append(text.rstrip("\n"))
    body = "\n".join(out) + "\n"
    if args.crlf:
        body = body.replace("\n", "\r\n")
    with open(args.out, "w", encoding="utf-8", newline="") as fh:
        fh.write(body)


if __name__ == "__main__":
    main()
