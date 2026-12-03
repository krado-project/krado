#!/usr/bin/env python3
"""Verify release hashes, dual signatures and the quorum of governance §8/D195.

Cryptography is delegated to OpenSSH, Git and OpenSSL. The trust index must be
authenticated separately; this program neither downloads nor creates trust roots.
"""

import argparse
import base64
import contextlib
import datetime as dt
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import shlex
import stat
import subprocess
import sys
import tempfile

# Running installed tools must not add untracked inputs to their source tree.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_contract import MAX_DESCRIPTOR, archive_names, package_version, parse_descriptor

CONTEXT = "krado-release"
SLH_ALGORITHM = "SLH-DSA-SHAKE-256s"
SLH_SIGNATURE_BYTES = 29_792
MAX_METADATA = 1 << 20
ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")
FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,199}\Z")
HASH_LINE = re.compile(r"([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]{0,199})\n")


class Invalid(ValueError):
    """An input or a required verification failed."""


def require(condition, message):
    if not condition:
        raise Invalid(message)


@contextlib.contextmanager
def regular_file(path):
    """Reject links and special files without blocking on a FIFO."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    require(not path.is_symlink(), f"symlink is not allowed: {path.name}")
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode), f"not a regular file: {path.name}")
        yield f


def read_regular(path, limit):
    """Read bounded metadata without following a final-component symlink."""
    with regular_file(path) as f:
        require(os.fstat(f.fileno()).st_size <= limit, f"oversized metadata: {path.name}")
        data = f.read(limit + 1)
    require(len(data) <= limit, f"file grew beyond its bound: {path.name}")
    return data


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key: {key}")
        result[key] = value
    return result


def document(path, fields):
    value = json.loads(read_regular(path, MAX_METADATA), object_pairs_hook=unique_object)
    require(isinstance(value, dict) and set(value) == fields
            and type(value.get("schema")) is int and value["schema"] == 1,
            f"invalid schema or fields: {path.name}")
    return value


def under(root, value):
    require(isinstance(value, str) and value and not Path(value).is_absolute(),
            "expected a relative path")
    require(all(FILE.fullmatch(part) for part in Path(value).parts), "unsafe relative path")
    p = (root / value).resolve()
    require(p.is_relative_to(root), "path leaves its input directory")
    return p


def date(value):
    require(isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value),
            "key dates must be YYYY-MM-DD (UTC)")
    return dt.date.fromisoformat(value)


def run(command, *, data=None, cwd=None):
    p = subprocess.run(command, input=data, cwd=cwd, capture_output=True, timeout=60,
                       env=tool_environment())
    if p.returncode:
        raise Invalid(f"{Path(command[0]).name} verification/command failed")
    return p.stdout


def tool_environment():
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update({"LC_ALL": "C", "TZ": "UTC", "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": os.devnull, "GIT_ATTR_NOSYSTEM": "1",
                "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": "file", "GIT_OPTIONAL_LOCKS": "0",
                "GIT_NO_REPLACE_OBJECTS": "1", "GIT_GRAFT_FILE": os.devnull})
    return env


def executables():
    result = {}
    for name in ("git", "ssh-keygen", "openssl"):
        found = shutil.which(name)
        require(found, f"required tool not found: {name}")
        result[name] = str(Path(found).resolve())
    version = run([result["openssl"], "version"]).decode("ascii", errors="replace")
    m = re.match(r"OpenSSL (\d+)\.(\d+)\.(\d+)", version)
    require(m and tuple(map(int, m.groups())) >= (3, 5, 0), "OpenSSL >= 3.5 is required")
    return result


def load_trust(path, tools, temp):
    value = document(path, {"schema", "signers"})
    require(isinstance(value["signers"], list) and 1 <= len(value["signers"]) <= 128,
            "expected 1..128 trust entries")
    root = path.resolve().parent
    signers, ed_keys, slh_keys = {}, set(), set()
    for entry in value["signers"]:
        require(isinstance(entry, dict) and set(entry) == {
            "id", "roles", "status", "not_before", "expires", "ed25519", "slh_dsa", "slh_dsa_sha256"},
            "invalid signer fields")
        name = entry["id"]
        require(isinstance(name, str) and ID.fullmatch(name) and name not in signers,
                "invalid or duplicate signer id")
        roles = entry["roles"]
        require(isinstance(roles, list) and roles and len(set(roles)) == len(roles)
                and set(roles) <= {"builder", "core", "maintainer", "founder"},
                f"invalid release roles: {name}")
        require(entry["status"] in {"active", "suspended", "emeritus", "revoked"},
                f"unknown key status: {name}")
        start, end = date(entry["not_before"]), date(entry["expires"])
        require(start < end, f"empty key validity interval: {name}")
        public = entry["ed25519"]
        require(isinstance(public, str) and "\n" not in public and "\r" not in public,
                f"invalid Ed25519 public key: {name}")
        parts = public.split()
        require(len(parts) == 2 and parts[0] == "ssh-ed25519", f"not Ed25519: {name}")
        raw = base64.b64decode(parts[1], validate=True)
        # SSH string("ssh-ed25519") followed by a 32-byte SSH string (no crypto here).
        require(raw[:19] == b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" and len(raw) == 51,
                f"invalid Ed25519 key encoding: {name}")
        require(base64.b64encode(raw).decode() == parts[1] and raw not in ed_keys,
                "duplicate or noncanonical Ed25519 key")
        ed_keys.add(raw)
        pem_path = under(root, entry["slh_dsa"])
        with regular_file(pem_path) as f:
            require(os.fstat(f.fileno()).st_size <= 16_384, "oversized public key")
            header = f.readline(128)
            require(header == b"-----BEGIN PUBLIC KEY-----\n",
                    f"expected a public SPKI PEM, not a private key: {name}")
            pem = header + f.read(16_385 - len(header))
            require(len(pem) <= 16_384, "public key grew beyond its bound")
        copy = temp / f"{name}.slh.pub"
        copy.write_bytes(pem)
        description = run([tools["openssl"], "pkey", "-pubin", "-in", str(copy), "-text", "-noout"])
        lines = description.splitlines()
        require(lines and lines[0] == f"{SLH_ALGORITHM} Public-Key:".encode(),
                f"wrong post-quantum algorithm: {name}")
        der = run([tools["openssl"], "pkey", "-pubin", "-in", str(copy), "-outform", "DER"])
        require(isinstance(entry["slh_dsa_sha256"], str)
                and re.fullmatch(r"[0-9a-f]{64}", entry["slh_dsa_sha256"])
                and hashlib.sha256(der).hexdigest() == entry["slh_dsa_sha256"],
                f"SLH-DSA public key does not match the authenticated trust index: {name}")
        require(der not in slh_keys, "duplicate SLH-DSA public key")
        slh_keys.add(der)
        signers[name] = {**entry, "roles": set(roles), "start": start, "end": end,
                         "slh_path": copy}
    return signers


def active(signers, name, role):
    require(name in signers, f"untrusted signer: {name}")
    signer = signers[name]
    today = dt.datetime.now(dt.timezone.utc).date()
    require(signer["status"] == "active" and signer["start"] <= today < signer["end"],
            f"inactive, revoked or expired key: {name}")
    require(role in signer["roles"], f"signer lacks role {role}: {name}")
    return signer


def allowed_file(temp, names, signers, namespace):
    path = temp / f"allowed-{namespace}"
    path.write_text("".join(f'{n} namespaces="{namespace}" {signers[n]["ed25519"]}\n'
                            for n in sorted(names)), encoding="ascii")
    return path


def git_command(tools, repo, allowed, *args):
    return [tools["git"], "--no-pager", "-C", str(repo), "-c", "gpg.format=ssh",
            "-c", f'gpg.ssh.program={shlex.quote(tools["ssh-keygen"])}',
            "-c", "gpg.ssh.revocationFile=",
            "-c", f"gpg.ssh.allowedSignersFile={allowed}", *args]


def ssh_signed_object(tools, repo, obj, kind):
    size = int(run([tools["git"], "-C", str(repo), "cat-file", "-s", obj]))
    require(size <= MAX_METADATA, "oversized git signature object")
    raw = run([tools["git"], "-C", str(repo), "cat-file", kind, obj])
    if kind == "tag":
        require(raw.count(b"-----BEGIN ") == 1
                and b"\n-----BEGIN SSH SIGNATURE-----\n" in raw
                and raw.rstrip().endswith(b"-----END SSH SIGNATURE-----"),
                "expected one OpenSSH signed annotated tag")
    else:
        headers = raw.split(b"\n\n", 1)[0].splitlines()
        signatures = [l for l in headers if l.startswith(b"gpgsig")]
        require(signatures == [b"gpgsig -----BEGIN SSH SIGNATURE-----"],
                "expected one OpenSSH signed commit")
    return raw


def verify_tag_and_history(args, tools, signers, temp):
    active(signers, args.tagger, "maintainer")
    tag = f"refs/tags/{args.tag}"
    repo_git = [tools["git"], "-C", str(args.repo)]
    full_id = r"[0-9a-f]{40}|[0-9a-f]{64}"
    run([tools["git"], "check-ref-format", tag])
    # A name is mutable. All checks below must refer to this one object, including peeling.
    oid = run([*repo_git, "rev-parse", "--verify", "--end-of-options", tag]).decode("ascii").strip()
    require(re.fullmatch(full_id, oid), "invalid release tag object id")
    allowed = allowed_file(temp, [args.tagger], signers, "git")
    require(run([*repo_git, "cat-file", "-t", oid]).strip() == b"tag",
            "the release tag must be annotated and signed")
    raw = ssh_signed_object(tools, args.repo, oid, "tag")
    embedded = [line[4:] for line in raw.split(b"\n\n", 1)[0].splitlines() if line.startswith(b"tag ")]
    require(embedded == [args.tag.encode("utf-8")], "embedded tag name does not match requested release tag")
    run(git_command(tools, args.repo, allowed, "verify-tag", oid))
    commit = run([*repo_git, "rev-parse", "--verify", "--end-of-options", f"{oid}^{{commit}}"]).decode("ascii").strip()
    require(re.fullmatch(full_id, commit), "invalid release commit object id")
    count = None
    if args.strict_history_after:
        require(re.fullmatch(full_id, args.strict_history_after),
                "previous checkpoint must be a full authenticated commit id")
        require(run([*repo_git, "rev-parse", "--is-shallow-repository"]).strip() == b"false",
                "strict history verification requires a complete non-shallow repository")
        run([*repo_git, "merge-base", "--is-ancestor", args.strict_history_after, commit])
        commits = run([*repo_git, "rev-list", "--reverse", "--missing=error", "--max-count=100001",
                       f"{args.strict_history_after}..{commit}"]).decode("ascii").splitlines()
        require(len(commits) <= 100_000, "too many commits for one audit")
        names = [n for n, s in signers.items() if "maintainer" in s["roles"]
                 and s["status"] == "active" and s["start"] <= dt.datetime.now(dt.timezone.utc).date() < s["end"]]
        allowed = allowed_file(temp, names, signers, "git")
        for oid in commits:
            changed = run([tools["git"], "-C", str(args.repo), "diff-tree", "--root", "-m",
                           "--no-commit-id", "--name-only", "-r", oid, "--", "KEYS", "MAINTAINERS"])
            require(not changed.strip(), "KEYS/MAINTAINERS changed: authenticate the governance transition separately")
            ssh_signed_object(tools, args.repo, oid, "commit")
            run(git_command(tools, args.repo, allowed, "verify-commit", oid))
        count = len(commits)
    return commit, count


def manifest(data):
    text = data.decode("ascii")
    require(text and text.endswith("\n"), "SHA256SUMS must be nonempty and LF terminated")
    result = {}
    for line in text.splitlines(keepends=True):
        m = HASH_LINE.fullmatch(line)
        require(m, "invalid SHA256SUMS line or unsafe artifact name")
        digest, name = m.groups()
        require(name not in result and "-dirty" not in name, "duplicate artifact or dirty development build")
        result[name] = digest
    require(len([n for n in result if n.endswith("-source.tar.gz")]) == 1,
            "expected exactly one git source archive")
    require("RELEASE.json" in result, "missing mandatory RELEASE.json in SHA256SUMS")
    return result


def verify_builds(args, tools, signers, temp):
    doc = document(args.attestations, {"schema", "builds"})
    require(isinstance(doc["builds"], list) and 1 <= len(doc["builds"]) <= 128,
            "expected 1..128 build records")
    payload, seen_paths, seen_builds, identities, machines = None, set(), set(), set(), set()
    for build in doc["builds"]:
        require(isinstance(build, dict) and set(build) == {"builder", "machine", "directory"},
                "invalid build record fields")
        name, machine = build["builder"], build["machine"]
        require(isinstance(name, str) and ID.fullmatch(name)
                and isinstance(machine, str) and ID.fullmatch(machine), "invalid builder/machine label")
        signer = active(signers, name, "builder")
        if args.policy == "testnet-founders":
            require("founder" in signer["roles"], "founder policy requires founder keys")
        else:
            require(name not in identities, "mainnet builder repeated")
        directory = under(args.attestations.resolve().parent, build["directory"])
        require(directory.is_dir() and directory not in seen_paths and (name, machine) not in seen_builds,
                "duplicate or missing build directory")
        seen_paths.add(directory)
        seen_builds.add((name, machine))
        identities.add(name)
        machines.add(machine)
        data = read_regular(directory / "SHA256SUMS", MAX_METADATA)
        manifest(data)
        require(payload is None or data == payload, "builders disagree on SHA256SUMS")
        payload = data
        snapshot = temp / "SHA256SUMS"
        snapshot.write_bytes(data)
        ssh_sig = temp / "release.sig"
        ssh_sig.write_bytes(read_regular(directory / "SHA256SUMS.sig", 8192))
        slh_sig = temp / "release.slh"
        signature = read_regular(directory / f"SHA256SUMS.{name}.slh", SLH_SIGNATURE_BYTES)
        require(len(signature) == SLH_SIGNATURE_BYTES, "wrong SLH-DSA signature size")
        slh_sig.write_bytes(signature)
        allowed = allowed_file(temp, [name], signers, CONTEXT)
        run([tools["ssh-keygen"], "-Y", "verify", "-f", str(allowed), "-I", name,
             "-n", CONTEXT, "-s", str(ssh_sig)], data=data)
        run([tools["openssl"], "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(signer["slh_path"]),
             "-pkeyopt", f"context-string:{CONTEXT}", "-in", str(snapshot), "-sigfile", str(slh_sig)])
    external = identities - {args.tagger} - {n for n in identities if "core" in signers[n]["roles"]}
    if args.policy == "mainnet":
        require(len(identities) >= 3 and len(external) >= 2,
                "mainnet requires >=3 builders and >=2 neither Core nor the tagger")
    else:
        require(args.founder_machines_reviewed and len(seen_builds) >= 2 and len(machines) >= 2,
                "founder testnet policy requires >=2 machine records and explicit operator review")
    return payload, sorted(identities), len(external), sorted(machines)


def canonical_source_hash(tools, repo, commit, prefix, temp):
    """Generate the complete tree using Git, never helpers from the source repository."""
    objects = run([tools["git"], "-C", str(repo), "rev-parse", "--path-format=absolute", "--git-path", "objects"]).decode().strip()
    fmt = run([tools["git"], "-C", str(repo), "rev-parse", "--show-object-format"]).decode().strip()
    require(fmt in {"sha1", "sha256"}, "unsupported Git object format")
    context = temp / "canonical-git"
    run([tools["git"], "init", "--template=", "--bare", "--quiet", f"--object-format={fmt}", str(context)])
    (context / "info").mkdir(exist_ok=True)
    (context / "info/attributes").write_text("* -export-ignore -export-subst\n", encoding="ascii")
    (context / "shallow").write_text(commit + "\n", encoding="ascii")
    env = {**tool_environment(), "GIT_OBJECT_DIRECTORY": objects}
    checked = subprocess.run([tools["git"], f"--git-dir={context}", "fsck", "--full", "--strict",
                              "--no-reflogs", "--no-dangling", commit],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env, timeout=60)
    require(checked.returncode == 0, "Git source object integrity check failed")
    with tempfile.TemporaryFile() as output:
        exported = subprocess.run([tools["git"], f"--git-dir={context}", "-c", "core.attributesFile=" + os.devnull,
                                   "-c", "tar.umask=0022", "archive", "--format=tar", f"--prefix={prefix}/", commit],
                                  stdout=output, stderr=subprocess.DEVNULL, env=env, timeout=60)
        require(exported.returncode == 0, "canonical Git source export failed")
        output.seek(0)
        digest = hashlib.file_digest(output, "sha256").hexdigest()
    return digest


def verify_artifacts(directory, data, commit, tools, repo, temp, tag):
    entries = manifest(data)
    root = directory.resolve()
    require(root.is_dir(), "artifact directory does not exist")
    descriptor_bytes = read_regular(root / "RELEASE.json", MAX_DESCRIPTOR)
    require(hashlib.sha256(descriptor_bytes).hexdigest() == entries["RELEASE.json"],
            "RELEASE.json checksum mismatch")
    descriptor = parse_descriptor(descriptor_bytes)
    require(descriptor["tag"] == tag, "RELEASE.json tag differs from requested release")
    require(descriptor["commit"] == commit, "RELEASE.json commit differs from verified tag")
    cargo_object = commit + ":Cargo.toml"
    size = int(run([tools["git"], "-C", str(repo), "cat-file", "-s", cargo_object]))
    require(size <= MAX_METADATA, "oversized committed Cargo manifest")
    version = package_version(run([tools["git"], "-C", str(repo), "cat-file", "blob", cargo_object]))
    require(descriptor["version"] == version, "RELEASE.json version differs from committed package")
    source = archive_names(entries, descriptor)
    archived = None
    for name, expected in entries.items():
        path = root / name
        with regular_file(path) as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
            require(digest == expected, f"artifact checksum mismatch: {name}")
            if name == source:
                # Hash the complete uncompressed archive from the same descriptor.
                # PAX comments alone are self-asserted and cannot authenticate the source.
                f.seek(0)
                with gzip.GzipFile(fileobj=f) as compressed:
                    archived = hashlib.file_digest(compressed, "sha256").hexdigest()
    expected = canonical_source_hash(tools, repo, commit, source[:-len(".tar.gz")], temp)
    require(archived == expected, "source archive differs from the complete verified tagged tree")
    return len(entries), descriptor


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trust", type=Path, required=True)
    parser.add_argument("--attestations", type=Path, required=True)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--tagger", required=True)
    parser.add_argument("--strict-history-after", help="extra strict audit: require maintainer SSH signatures on ALL intervening commits, rejecting roster/key changes; not a full governance audit")
    parser.add_argument("--policy", choices=("mainnet", "testnet-founders"), default="mainnet")
    parser.add_argument("--founder-machines-reviewed", action="store_true",
                        help="operator attests that the founder records came from different actual machines")
    args = parser.parse_args()
    try:
        require(sys.version_info >= (3, 11), "Python >= 3.11 is required")
        tools = executables()
        with tempfile.TemporaryDirectory(prefix="krado-release-verify-") as folder:
            temp = Path(folder)
            signers = load_trust(args.trust, tools, temp)
            commit, audited = verify_tag_and_history(args, tools, signers, temp)
            data, names, external, machines = verify_builds(args, tools, signers, temp)
            artifacts, descriptor = verify_artifacts(args.artifacts, data, commit, tools, args.repo, temp, args.tag)
            print(json.dumps({"policy": args.policy, "commit": commit, "tagger": args.tagger,
                              "builders": names, "external_builders": external,
                              "machine_labels": machines, "artifacts": artifacts,
                              "version": descriptor["version"],
                              "strict_audited_commits": audited,
                              "machine_independence": "operator/roster assertion, not cryptographically proven"},
                             sort_keys=True))
    except (Invalid, OSError, ValueError, TypeError, KeyError, RecursionError, subprocess.SubprocessError) as e:
        print(f"verify-release.py: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
