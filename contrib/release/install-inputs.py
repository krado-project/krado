#!/usr/bin/env python3
"""Install the checked official compiler archives inside the builder image only."""
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request

lock = json.loads(Path(sys.argv[1]).read_text())
root = Path(sys.argv[2]).resolve()
root.mkdir(parents=True, exist_ok=True)
if lock["schema"] != 1:
    raise SystemExit("unknown compiler-input schema")
for entry in lock["assets"]:
    assert entry["url"].startswith("https://")
    assert re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])
    assert re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]+", entry["directory"])
    with tempfile.TemporaryDirectory(prefix="release-input-", dir=root) as folder:
        stage = Path(folder)
        archive = stage / "input.tar.xz"
        digest = hashlib.sha256()
        with urllib.request.urlopen(entry["url"], timeout=60) as response, archive.open("wb") as output:
            while chunk := response.read(1 << 20):
                digest.update(chunk)
                output.write(chunk)
        if digest.hexdigest() != entry["sha256"]:
            raise SystemExit("compiler archive checksum mismatch: " + entry["directory"])
        subprocess.run(["tar", "-xJf", str(archive), "--no-same-owner", "-C", str(stage)], check=True)
        source = stage / entry["directory"]
        if entry["kind"] == "rust":
            command = ["bash", str(source / "install.sh"), "--prefix=/opt/rust", "--disable-ldconfig"]
            if entry["directory"].startswith("rust-") and not entry["directory"].startswith("rust-std-"):
                command.append("--without=rust-docs")
            subprocess.run(command, check=True)
        elif entry["kind"] == "toolchain":
            target = root / entry["directory"]
            if target.exists():
                raise SystemExit("toolchain destination already exists")
            shutil.move(source, target)
        else:
            raise SystemExit("unknown compiler archive kind")
