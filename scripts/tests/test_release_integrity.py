#!/usr/bin/env python3
"""Real backend checks with throwaway test identities; never real release keys.

Run locally with Python >=3.11, OpenSSL >=3.5, OpenSSH and Git. These small tool
tests do not build Rust or mine/prove anything. All generated keys are deleted.
"""

import base64
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zlib

ROOT = Path(__file__).resolve().parents[1]
VERIFY = ROOT / "verify-release.py"
ARCHIVE = ROOT / "source-archive.sh"
CONTEXT = ROOT / "release-build-context.sh"
DESCRIPTOR = ROOT / "release-descriptor.py"


def call(*args, cwd=None, data=None):
    return subprocess.run(args, cwd=cwd, input=data, capture_output=True, check=True,
                          env={**os.environ, "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
                               "GIT_CONFIG_GLOBAL": os.devnull})


class ReleaseIntegrity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory(prefix="krado-release-test-only-")
        cls.base = Path(cls.folder.name) / "fixture"
        cls.base.mkdir()
        keys = cls.base / "keys"
        keys.mkdir()
        entries = []
        cls.names = ("core-fixture", "outside-a", "outside-b")
        for name in cls.names:
            ed, slh = keys / name, keys / f"{name}.slh.pem"
            call("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test-only", "-f", str(ed))
            call("openssl", "genpkey", "-algorithm", "SLH-DSA-SHAKE-256s", "-out", str(slh))
            public = keys / f"{name}.slh.pub"
            call("openssl", "pkey", "-in", str(slh), "-pubout", "-out", str(public))
            der = call("openssl", "pkey", "-pubin", "-in", str(public), "-outform", "DER").stdout
            roles = ["builder", "founder"]
            if name == cls.names[0]:
                roles += ["core", "maintainer"]
            entries.append({"id": name, "roles": roles, "status": "active",
                            "not_before": "2000-01-01", "expires": "9999-12-31",
                            "ed25519": " ".join((keys / f"{name}.pub").read_text().split()[:2]),
                            "slh_dsa": f"keys/{name}.slh.pub",
                            "slh_dsa_sha256": hashlib.sha256(der).hexdigest()})
        (cls.base / "trust.json").write_text(json.dumps({"schema": 1, "signers": entries}))
        repo = cls.base / "repo"
        repo.mkdir()
        call("git", "init", "--quiet", "--initial-branch=main", str(repo))
        cls.git = ["git", "-C", str(repo), "-c", "core.hooksPath=" + os.devnull,
                   "-c", "user.name=John Doe", "-c", "user.email=john@doe", "-c", "gpg.format=ssh",
                   "-c", "user.signingkey=" + str(keys / cls.names[0])]
        (repo / "README").write_text("throwaway test repository\n")
        (repo / "Cargo.toml").write_text('[workspace]\nmembers = []\n[workspace.package]\nversion = "0.1.0"\n')
        call(*cls.git, "add", "README", "Cargo.toml")
        call(*cls.git, "commit", "--quiet", "-S", "-m", "fixture checkpoint")
        cls.checkpoint = call(*cls.git, "rev-parse", "HEAD").stdout.decode().strip()
        (repo / "README").write_text("throwaway test release\n")
        call(*cls.git, "add", "README")
        call(*cls.git, "commit", "--quiet", "-S", "-m", "fixture release")
        call(*cls.git, "tag", "-s", "-m", "fixture release", "fixture-v1")
        cls.commit = call(*cls.git, "rev-parse", "HEAD").stdout.decode().strip()
        cls.source_prefix = f"krado-0.1.0-{cls.commit[:10]}-source"
        cls.source_name = cls.source_prefix + ".tar.gz"
        cls.binary_name = f"krado-0.1.0-{cls.commit[:10]}-linux-x86_64-generic.tar.gz"
        artifacts = cls.base / "artifacts"
        artifacts.mkdir()
        call(str(ARCHIVE), "HEAD", cls.source_prefix, str(artifacts / cls.source_name), cwd=repo)
        (artifacts / cls.binary_name).write_bytes(b"not executed by the verifier\n")
        call(sys.executable, "-I", str(DESCRIPTOR), "--repo", str(repo), "--tag", "fixture-v1",
             "--commit", cls.commit, "--version", "0.1.0", "--out", str(artifacts / "RELEASE.json"))
        lines = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in sorted(artifacts.iterdir())]
        payload = "".join(lines).encode()
        records = []
        for name in cls.names:
            directory = cls.base / "builds" / name
            directory.mkdir(parents=True)
            (directory / "SHA256SUMS").write_bytes(payload)
            call("ssh-keygen", "-Y", "sign", "-f", str(keys / name), "-n", "krado-release",
                 str(directory / "SHA256SUMS"))
            call("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(keys / f"{name}.slh.pem"),
                 "-pkeyopt", "context-string:krado-release", "-in", str(directory / "SHA256SUMS"),
                 "-out", str(directory / f"SHA256SUMS.{name}.slh"))
            records.append({"builder": name, "machine": f"fixture-{name}", "directory": f"builds/{name}"})
        (cls.base / "builds.json").write_text(json.dumps({"schema": 1, "builds": records}))

    @classmethod
    def tearDownClass(cls):
        cls.folder.cleanup()

    def setUp(self):
        self.case = tempfile.TemporaryDirectory(prefix="krado-release-case-")
        self.path = Path(self.case.name) / "fixture"
        shutil.copytree(self.base, self.path)

    def tearDown(self):
        self.case.cleanup()

    def update(self, name, change):
        path = self.path / name
        value = json.loads(path.read_text())
        change(value)
        path.write_text(json.dumps(value))

    def verify(self, *extra, success=True, repo=None):
        p = subprocess.run([sys.executable, "-I", str(VERIFY), "--trust", str(self.path / "trust.json"),
                            "--attestations", str(self.path / "builds.json"),
                            "--artifacts", str(self.path / "artifacts"), "--repo", str(repo or self.path / "repo"),
                            "--tag", "fixture-v1", "--tagger", self.names[0], *extra], capture_output=True, timeout=15)
        self.assertEqual(p.returncode, 0 if success else 1, p.stderr.decode(errors="replace"))
        return p

    def resign_artifacts(self):
        """The source-binding attacks retain fully valid quorum signatures."""
        payload = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
                          for p in sorted((self.path / "artifacts").iterdir())).encode()
        for name in self.names:
            directory = self.path / "builds" / name
            (directory / "SHA256SUMS").write_bytes(payload)
            (directory / "SHA256SUMS.sig").unlink()
            call("ssh-keygen", "-Y", "sign", "-f", str(self.path / "keys" / name), "-n", "krado-release",
                 str(directory / "SHA256SUMS"))
            call("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(self.path / "keys" / f"{name}.slh.pem"),
                 "-pkeyopt", "context-string:krado-release", "-in", str(directory / "SHA256SUMS"),
                 "-out", str(directory / f"SHA256SUMS.{name}.slh"))

    def descriptor(self, *, tag="fixture-v1", commit=None, version="0.1.0", out=None, success=True):
        result = subprocess.run([sys.executable, "-I", str(DESCRIPTOR), "--repo", str(self.path / "repo"),
                                 "--tag", tag, "--commit", commit or self.commit, "--version", version,
                                 "--out", str(out or self.path / "artifacts/RELEASE.json")],
                                capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0 if success else 1, result.stderr.decode(errors="replace"))
        return result

    def test_valid_quorum_tag_and_static_history(self):
        result = json.loads(self.verify("--strict-history-after", self.checkpoint).stdout)
        self.assertEqual(result["builders"], list(self.names))
        self.assertEqual(result["external_builders"], 2)
        self.assertEqual(result["strict_audited_commits"], 1)

    def test_release_tag_checks_use_one_object_id(self):
        spec = importlib.util.spec_from_file_location("release_verifier_fixture", VERIFY)
        verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
        repo = self.path / "repo"
        work = self.path / "tag-validation"
        work.mkdir()
        tools = verifier.executables()
        signers = verifier.load_trust(self.path / "trust.json", tools, work)
        ref = "refs/tags/fixture-v1"
        oid = call("git", "-C", str(repo), "rev-parse", "--verify", ref).stdout.decode().strip()
        args = SimpleNamespace(repo=repo, tag="fixture-v1", tagger=self.names[0],
                               strict_history_after=None)
        with patch.object(verifier, "run", wraps=verifier.run) as recorded:
            self.assertEqual(verifier.verify_tag_and_history(args, tools, signers, work),
                             (self.commit, None))
        commands = [request.args[0] for request in recorded.call_args_list]
        self.assertEqual(sum(ref in command for command in commands), 2)
        self.assertIn([tools["git"], "-C", str(repo), "cat-file", "tag", oid], commands)
        self.assertTrue(any(command[-2:] == ["verify-tag", oid] for command in commands))
        self.assertTrue(any(command[-1] == f"{oid}^{{commit}}" for command in commands))

    def test_shallow_clone_is_not_a_strict_history_attestation(self):
        shallow = self.path / "shallow"
        call("git", "clone", "--quiet", "--depth=1", "--branch", "fixture-v1",
             (self.path / "repo").as_uri(), str(shallow))
        self.assertEqual(json.loads(self.verify(repo=shallow).stdout)["commit"], self.commit)
        p = self.verify("--strict-history-after", self.commit, success=False, repo=shallow)
        self.assertIn(b"complete non-shallow repository", p.stderr)

    def test_both_signatures_required(self):
        for name in ("SHA256SUMS.sig", "SHA256SUMS.outside-a.slh"):
            p = self.path / "builds/outside-a" / name
            saved = p.read_bytes()
            p.unlink()
            self.verify(success=False)
            p.write_bytes(saved)

    def test_wrong_ssh_namespace(self):
        directory = self.path / "builds/outside-a"
        p = directory / "wrong-input"
        p.write_bytes((directory / "SHA256SUMS").read_bytes())
        call("ssh-keygen", "-Y", "sign", "-f", str(self.path / "keys/outside-a"), "-n", "other-context", str(p))
        (directory / "SHA256SUMS.sig").write_bytes(p.with_suffix(".sig").read_bytes())
        self.verify(success=False)

    def test_wrong_slh_context(self):
        directory = self.path / "builds/outside-a"
        call("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(self.path / "keys/outside-a.slh.pem"),
             "-pkeyopt", "context-string:other-context", "-in", str(directory / "SHA256SUMS"),
             "-out", str(directory / "SHA256SUMS.outside-a.slh"))
        self.verify(success=False)

    def test_expired_and_revoked_keys(self):
        original = (self.path / "trust.json").read_bytes()
        for field, value in (("expires", "2001-01-01"), ("status", "revoked")):
            (self.path / "trust.json").write_bytes(original)
            self.update("trust.json", lambda x: x["signers"][1].update({field: value}))
            self.verify(success=False)

    def test_duplicate_builder_identity(self):
        self.update("builds.json", lambda x: x["builds"].append(x["builds"][0]))
        self.verify(success=False)

    def test_reused_ed25519_key(self):
        self.update("trust.json", lambda x: x["signers"][1].update({"ed25519": x["signers"][0]["ed25519"]}))
        self.verify(success=False)

    def test_reused_slh_key(self):
        self.update("trust.json", lambda x: x["signers"][1].update(
            {k: x["signers"][0][k] for k in ("slh_dsa", "slh_dsa_sha256")}))
        self.verify(success=False)

    def test_replaced_slh_file_does_not_replace_trust(self):
        shutil.copyfile(self.path / "keys/outside-b.slh.pub", self.path / "keys/outside-a.slh.pub")
        self.verify(success=False)

    def test_mismatched_manifests(self):
        path = self.path / "builds/outside-b/SHA256SUMS"
        path.write_bytes(path.read_bytes().replace(b"  krado", b"  other", 1))
        self.verify(success=False)

    def test_tampered_artifact(self):
        (self.path / "artifacts" / self.binary_name).write_bytes(b"tampered")
        self.verify(success=False)

    def test_tampered_matching_manifest(self):
        for path in (self.path / "builds").glob("*/SHA256SUMS"):
            data = path.read_bytes()
            path.write_bytes((b"1" if data[:1] == b"0" else b"0") + data[1:])
        self.verify(success=False)

    def test_wrong_post_quantum_algorithm(self):
        key = self.path / "wrong-test-only.pem"
        public = self.path / "keys/outside-a.slh.pub"
        call("openssl", "genpkey", "-algorithm", "SLH-DSA-SHAKE-128s", "-out", str(key))
        call("openssl", "pkey", "-in", str(key), "-pubout", "-out", str(public))
        der = call("openssl", "pkey", "-pubin", "-in", str(public), "-outform", "DER").stdout
        self.update("trust.json", lambda x: x["signers"][1].update({"slh_dsa_sha256": hashlib.sha256(der).hexdigest()}))
        self.assertIn(b"wrong post-quantum algorithm", self.verify(success=False).stderr)

    def test_wrong_classical_algorithm(self):
        self.update("trust.json", lambda x: x["signers"][1].update({"ed25519": x["signers"][1]["ed25519"].replace("ssh-ed25519", "ssh-rsa")}))
        self.assertIn(b"not Ed25519", self.verify(success=False).stderr)

    def test_repository_cannot_select_its_own_verification_program(self):
        marker = self.path / "program-must-not-run"
        script = self.path / "untrusted-git-verifier"
        script.write_text(f"#!/bin/sh\ntouch '{marker}'\nexit 0\n")
        script.chmod(0o755)
        call("git", "-C", str(self.path / "repo"), "config", "gpg.ssh.program", str(script))
        self.verify()
        self.assertFalse(marker.exists())

    def test_unsafe_artifact_paths(self):
        p = self.path / "builds/core-fixture/SHA256SUMS"
        p.write_bytes(p.read_bytes().replace(b"  krado", b"  ../krado", 1))
        self.assertIn(b"unsafe artifact name", self.verify(success=False).stderr)

    def test_artifact_symlink(self):
        p = self.path / "artifacts" / self.binary_name
        p.rename(self.path / "outside-artifact")
        p.symlink_to(self.path / "outside-artifact")
        self.verify(success=False)

    def test_missing_source_archive(self):
        p = self.path / "builds/core-fixture/SHA256SUMS"
        p.write_bytes(b"".join(l for l in p.read_bytes().splitlines(keepends=True) if b"-source.tar.gz" not in l))
        self.assertIn(b"source archive", self.verify(success=False).stderr)

    def test_mainnet_threshold_and_core_exclusion(self):
        original = (self.path / "builds.json").read_bytes()
        self.update("builds.json", lambda x: x["builds"].pop())
        self.verify(success=False)
        (self.path / "builds.json").write_bytes(original)
        self.update("trust.json", lambda x: x["signers"][1]["roles"].append("core"))
        self.verify(success=False)

    def test_founder_mode_needs_two_results_and_operator_attestation(self):
        target = self.path / "builds/second-founder-machine"
        shutil.copytree(self.path / "builds/core-fixture", target)
        self.update("builds.json", lambda x: x.update({"builds": [x["builds"][0], {
            "builder": "core-fixture", "machine": "second-physical-machine-assertion",
            "directory": "builds/second-founder-machine"}]}))
        self.verify("--policy", "testnet-founders", success=False)
        self.verify("--policy", "testnet-founders", "--founder-machines-reviewed")
        self.update("builds.json", lambda x: x["builds"][1].update({"machine": x["builds"][0]["machine"]}))
        self.verify("--policy", "testnet-founders", "--founder-machines-reviewed", success=False)

    def test_source_archive_is_deterministic_and_uses_only_commit(self):
        repo = self.path / "repo"
        (repo / "README").write_text("uncommitted data must not be archived\n")
        (repo / "untracked").write_text("untracked data must not be archived\n")
        a, b = self.path / "one/a.tar.gz", self.path / "two/b.tar.gz"
        call(str(ARCHIVE), "HEAD", "fixture-source", str(a), cwd=repo)
        call(str(ARCHIVE), "HEAD", "fixture-source", str(b), cwd=repo)
        self.assertEqual(a.read_bytes(), b.read_bytes())
        import tarfile
        with tarfile.open(a) as archive:
            self.assertNotIn("fixture-source/untracked", archive.getnames())
            self.assertEqual(archive.extractfile("fixture-source/README").read(), b"throwaway test release\n")

    def test_tag_alias_does_not_relabel_an_authenticated_tag(self):
        call("git", "-C", str(self.path / "repo"), "update-ref", "refs/tags/alias-v2", "refs/tags/fixture-v1")
        self.assertIn(b"embedded tag name", self.verify("--tag", "alias-v2", success=False).stderr)

    def test_genuine_new_tag_cannot_replay_old_dual_signed_set(self):
        repo = self.path / "repo"
        call("git", "-C", str(repo), "-c", "user.name=John Doe", "-c", "user.email=john@doe",
             "-c", "gpg.format=ssh", "-c", "user.signingkey=" + str(self.path / "keys/core-fixture"),
             "tag", "-s", "-m", "a genuinely new classical tag at the old commit", "fixture-v2")
        # No builder signature or SHA256SUMS byte changes. A new classical tag is not
        # authority to re-label the old dual-signed release payload.
        self.assertIn(b"RELEASE.json tag", self.verify("--tag", "fixture-v2", success=False).stderr)
        # Freshly binding that explicit new tag and obtaining new dual endorsements is valid;
        # this verifier does not infer which release is latest.
        self.descriptor(tag="fixture-v2")
        self.resign_artifacts()
        self.verify("--tag", "fixture-v2")

    def test_descriptor_producer_is_deterministic_and_checks_explicit_identity(self):
        a, b = self.path / "one/RELEASE.json", self.path / "two/RELEASE.json"
        self.descriptor(out=a)
        self.descriptor(out=b)
        self.assertEqual(a.read_bytes(), b.read_bytes())
        self.assertEqual(json.loads(a.read_bytes()), {"tag": "fixture-v1", "commit": self.commit, "version": "0.1.0"})
        self.assertEqual(a.read_bytes(), (json.dumps(json.loads(a.read_bytes()), sort_keys=True, separators=(",", ":")) + "\n").encode())
        self.descriptor(version="0.2.0", success=False)
        self.descriptor(commit=self.checkpoint, success=False)
        call("git", "-C", str(self.path / "repo"), "update-ref", "refs/tags/producer-alias", "refs/tags/fixture-v1")
        self.descriptor(tag="producer-alias", success=False)
        self.descriptor(tag="missing-tag", success=False)

    def test_descriptor_missing_from_manifest_or_artifact(self):
        path = self.path / "artifacts/RELEASE.json"
        data = path.read_bytes()
        path.unlink()
        self.verify(success=False)  # Hash entry exists, artifact does not.
        self.resign_artifacts()  # Now genuine signatures cover an incomplete artifact set.
        self.assertIn(b"missing mandatory RELEASE.json", self.verify(success=False).stderr)
        path.write_bytes(data)

    def test_descriptor_tampering_is_bound_by_both_signatures(self):
        path = self.path / "artifacts/RELEASE.json"
        obj = json.loads(path.read_bytes())
        obj["tag"] = "changed-without-resigning"
        path.write_text(json.dumps(obj))
        self.assertIn(b"checksum mismatch", self.verify(success=False).stderr)

    def test_descriptor_mismatches_even_with_genuine_quorum_signatures(self):
        path = self.path / "artifacts/RELEASE.json"
        original = json.loads(path.read_bytes())
        for field, value, message in [("tag", "wrong-release", b"RELEASE.json tag"),
                                      ("commit", "0" * 40, b"RELEASE.json commit"),
                                      ("version", "0.2.0", b"committed package")]:
            path.write_text(json.dumps({**original, field: value}))
            self.resign_artifacts()
            self.assertIn(message, self.verify(success=False).stderr)

    def test_descriptor_schema_is_exact_and_bounded(self):
        path = self.path / "artifacts/RELEASE.json"
        original = path.read_bytes()
        bad = [original.rstrip()[:-1] + b',"tag":"fixture-v1"}\n',
               json.dumps({**json.loads(original), "sha256sums": "0" * 64}).encode(),
               json.dumps({**json.loads(original), "tag": True}).encode(),
               b" " * 4097]
        for data in bad:
            path.write_bytes(data)
            self.resign_artifacts()
            self.verify(success=False)

    def test_archive_name_must_match_descriptor_version_and_commit(self):
        path = self.path / "artifacts" / self.binary_name
        path.rename(path.with_name(self.binary_name.replace("0.1.0", "0.2.0")))
        self.resign_artifacts()
        self.assertIn(b"archive name", self.verify(success=False).stderr)

    def test_git_replacements_do_not_redefine_committed_package_version(self):
        repo = self.path / "repo"
        old = call("git", "-C", str(repo), "rev-parse", "HEAD:Cargo.toml").stdout.decode().strip()
        cargo = (repo / "Cargo.toml").read_bytes().replace(b"0.1.0", b"0.2.0")
        replacement = call("git", "-C", str(repo), "hash-object", "-w", "--stdin", data=cargo).stdout.decode().strip()
        call("git", "-C", str(repo), "replace", old, replacement)
        self.descriptor(version="0.2.0", success=False)
        prefix = f"krado-0.2.0-{self.commit[:10]}-source"
        old_source = self.path / "artifacts" / self.source_name
        old_source.unlink()
        call(str(ARCHIVE), "HEAD", prefix, str(old_source.with_name(prefix + ".tar.gz")), cwd=repo)
        old_binary = self.path / "artifacts" / self.binary_name
        old_binary.rename(old_binary.with_name(self.binary_name.replace("0.1.0", "0.2.0")))
        descriptor = self.path / "artifacts/RELEASE.json"
        obj = json.loads(descriptor.read_bytes())
        obj["version"] = "0.2.0"
        descriptor.write_text(json.dumps(obj))
        self.resign_artifacts()
        self.assertIn(b"committed package", self.verify(success=False).stderr)

    def test_partial_git_archive_is_not_the_complete_source(self):
        repo = self.path / "repo"
        # README alone omits the committed Cargo manifest but retains the real PAX id.
        raw = call("git", "-C", str(repo), "archive", "--format=tar", f"--prefix={self.source_prefix}/", "HEAD", "README").stdout
        (self.path / "artifacts" / self.source_name).write_bytes(gzip.compress(raw, mtime=0))
        self.resign_artifacts()
        self.assertIn(b"complete verified tagged tree", self.verify(success=False).stderr)

    def test_replaced_source_preserving_git_pax_comment_is_rejected(self):
        import io
        import tarfile
        path = self.path / "artifacts" / self.source_name
        raw = bytearray(gzip.decompress(path.read_bytes()))
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            offset = archive.getmember(self.source_prefix + "/README").offset_data
        raw[offset] ^= 1  # Preserve the entire PAX header and every tar header.
        self.assertEqual(call("git", "get-tar-commit-id", data=raw[:16384]).returncode, 0)
        path.write_bytes(gzip.compress(raw, mtime=0))
        self.resign_artifacts()
        self.assertIn(b"complete verified tagged tree", self.verify(success=False).stderr)

    def test_uncommitted_attributes_cannot_change_canonical_source(self):
        repo = self.path / "repo"
        expected = (self.path / "artifacts" / self.source_name).read_bytes()
        info = repo / ".git/info/attributes"
        info.parent.mkdir(exist_ok=True)
        info.write_text("README export-ignore\n")
        global_attrs = self.path / "global-attributes"
        global_attrs.write_text("README export-ignore\n")
        config = self.path / "global-gitconfig"
        config.write_text(f"[core]\n attributesFile = {global_attrs}\n")
        output = self.path / "canonical.tar.gz"
        subprocess.run([str(ARCHIVE), "HEAD", self.source_prefix, str(output)], cwd=repo,
                       check=True, capture_output=True, env={**os.environ, "GIT_CONFIG_GLOBAL": str(config),
                       "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.attributesFile",
                       "GIT_CONFIG_VALUE_0": str(global_attrs)})
        self.assertEqual(output.read_bytes(), expected)
        self.verify()  # The verifier also ignores the repository's info attributes.

    def test_repository_source_helper_is_never_executed(self):
        repo = self.path / "repo"
        (repo / "scripts").mkdir()
        marker = self.path / "source-helper-must-not-run"
        helper = repo / "scripts/source-archive.sh"
        helper.write_text(f"#!/bin/sh\ntouch '{marker}'\nexit 0\n")
        helper.chmod(0o755)
        self.verify()
        self.assertFalse(marker.exists())

    def test_corrupt_object_store_cannot_redefine_the_signed_tree(self):
        import io
        import tarfile
        repo = self.path / "repo"
        oid = call("git", "-C", str(repo), "rev-parse", "HEAD:README").stdout.decode().strip()
        obj = repo / ".git/objects" / oid[:2] / oid[2:]
        content = bytearray(zlib.decompress(obj.read_bytes()))
        content[content.index(0) + 1] ^= 1
        obj.chmod(0o644)
        obj.write_bytes(zlib.compress(content))
        path = self.path / "artifacts" / self.source_name
        raw = bytearray(gzip.decompress(path.read_bytes()))
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            offset = archive.getmember(self.source_prefix + "/README").offset_data
        raw[offset] ^= 1
        path.write_bytes(gzip.compress(raw, mtime=0))
        self.resign_artifacts()
        self.assertIn(b"object integrity", self.verify(success=False).stderr)

    def test_committed_export_attributes_do_not_omit_or_rewrite_sources(self):
        import tarfile
        repo = self.path / "repo"
        (repo / "README").write_text("literal $Format:%H$ marker\n")
        (repo / ".gitattributes").write_text("README export-ignore export-subst\n")
        call("git", "-C", str(repo), "add", "README", ".gitattributes")
        call("git", "-C", str(repo), "-c", "user.name=John Doe", "-c", "user.email=john@doe",
             "commit", "-q", "-m", "fixture export attributes")
        output = self.path / "complete.tar.gz"
        call(str(ARCHIVE), "HEAD", "complete", str(output), cwd=repo)
        with tarfile.open(output) as archive:
            self.assertEqual(archive.extractfile("complete/README").read(), b"literal $Format:%H$ marker\n")

    def test_builder_context_is_a_committed_whitelist(self):
        repo = self.path / "repo"
        (repo / "contrib/release").mkdir(parents=True)
        (repo / "contrib/release/Containerfile").write_text("FROM fixture-only\n")
        (repo / "scripts").mkdir()
        (repo / "scripts/glibc-sysroot.sh").write_text("fixture helper\n")
        (repo / "scripts/prepare-build-source.py").write_text("fixture materializer\n")
        (repo / "private-outside-context").write_text("fixture, never a real secret\n")
        call("git", "-C", str(repo), "add", ".")
        call("git", "-C", str(repo), "-c", "user.name=John Doe", "-c", "user.email=john@doe",
             "commit", "-q", "-m", "fixture builder context")
        (repo / ".git/info/attributes").write_text("contrib/release export-ignore\n")
        output = self.path / "image-context"
        call(str(CONTEXT), "HEAD", str(output), cwd=repo)
        files = sorted(p.relative_to(output).as_posix() for p in output.rglob("*") if p.is_file())
        self.assertEqual(files, ["contrib/release/Containerfile", "scripts/glibc-sysroot.sh",
                                 "scripts/prepare-build-source.py"])
        already_owned = output / "contrib/release/Containerfile"
        already_owned.write_bytes(b"first exporter owns this directory\n")
        with self.assertRaises(subprocess.CalledProcessError):
            call(str(CONTEXT), "HEAD", str(output), cwd=repo)
        self.assertEqual(already_owned.read_bytes(), b"first exporter owns this directory\n")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX special-file check")
    def test_fifo_metadata_does_not_block(self):
        p = self.path / "builds/core-fixture/SHA256SUMS"
        p.unlink()
        os.mkfifo(p)
        self.verify(success=False)


if __name__ == "__main__":
    unittest.main()
