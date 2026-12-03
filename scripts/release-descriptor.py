#!/usr/bin/env python3
"""Generate D202 RELEASE.json from an explicitly selected committed release."""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

# Running installed tools must not add untracked inputs to their source tree.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_contract import canonical_descriptor, identity, package_version


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path("."))
    parser.add_argument("--tag", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        descriptor = identity({"tag": args.tag, "commit": args.commit, "version": args.version})
        git = shutil.which("git")
        if not git:
            raise ValueError("git is required")
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update({"LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                    "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": "file", "GIT_NO_REPLACE_OBJECTS": "1"})
        def run(*command):
            p = subprocess.run([git, "-C", str(args.repo), *command], capture_output=True, env=env, timeout=60)
            if p.returncode:
                raise ValueError("Git release identity check failed")
            return p.stdout
        tag = "refs/tags/" + args.tag
        run("check-ref-format", tag)
        if run("cat-file", "-t", tag).strip() != b"tag":
            raise ValueError("explicit tag must be annotated")
        if int(run("cat-file", "-s", tag)) > 1 << 20:
            raise ValueError("oversized tag object")
        raw = run("cat-file", "tag", tag)
        names = [l[4:] for l in raw.split(b"\n\n", 1)[0].splitlines() if l.startswith(b"tag ")]
        if names != [args.tag.encode("utf-8")]:
            raise ValueError("embedded tag name does not match requested release tag")
        if run("rev-parse", "--verify", tag + "^{commit}").decode("ascii").strip() != args.commit:
            raise ValueError("selected tag does not point to selected commit")
        blob = args.commit + ":Cargo.toml"
        if int(run("cat-file", "-s", blob)) > 1 << 20:
            raise ValueError("oversized committed Cargo manifest")
        if package_version(run("cat-file", "blob", blob)) != args.version:
            raise ValueError("selected version differs from committed Cargo package")
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(prefix=".release-descriptor-", dir=args.out.parent, delete=False) as f:
            temporary = Path(f.name)
            try:
                f.write(canonical_descriptor(descriptor))
                f.flush()
                os.fchmod(f.fileno(), 0o644)
                os.replace(temporary, args.out)
            finally:
                temporary.unlink(missing_ok=True)
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as error:
        print(f"release-descriptor.py: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
