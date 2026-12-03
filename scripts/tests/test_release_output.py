"""Local fixture tests for the combined release builder's output gates (D220)."""

import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest

HELPER = Path(__file__).resolve().parents[1] / "release-output.sh"


def helper(*args, input_text=None):
    return subprocess.run(
        ["bash", "-euo", "pipefail", "-c", 'source "$1"; shift; "$@"',
         "release-test", str(HELPER), *args],
        input=input_text,
        text=True,
        capture_output=True,
        check=False,
    )


class ReleaseOutput(unittest.TestCase):
    def test_glibc_floor_matches_pinned_requirements(self):
        result = helper(
            "glibc_floor", "2.31",
            input_text=("  0x0010: Name: GLIBC_2.31  Flags: none  Version: 5\n"
                        "  0x0020: Name: GLIBC_2.9  Flags: none  Version: 4\n"
                        "  0x0030: Name: GLIBC_2.2.5  Flags: none  Version: 3\n"
                        "  0x0040: Name: GCC_3.0  Flags: none  Version: 2\n"),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "2.31\n")

    def test_glibc_floor_refuses_unknown_or_new_requirements(self):
        for text in (
            "  0x0010: Name: GLIBC_2.34  Flags: none\n",
            "  0x0010: Name: GLIBC_2.31.1  Flags: none\n",
            "  Name: GLIBC_2.17  Name: GLIBC_ABI_DT_RELR\n",
            "  Name: GLIBC_PRIVATE\n",
            "  Name: GCC_3.0\n",
        ):
            with self.subTest(text=text):
                result = helper("glibc_floor", "2.31", input_text=text)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")

    def test_smoke_requires_every_named_program(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            args = ("require_smoke_programs", tmp, "", "kradod", "krado-p2pool")
            node = path / "kradod"
            pool = path / "krado-p2pool"
            node.write_bytes(b"not executed by this fixture")
            node.chmod(0o700)
            self.assertNotEqual(helper(*args).returncode, 0)
            pool.write_bytes(b"not executed by this fixture")
            self.assertNotEqual(helper(*args).returncode, 0)
            pool.chmod(0o700)
            result = helper(*args)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_missing_archive_cannot_leave_a_partial_checksum_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / "good.tar.gz").write_bytes(b"fixture archive bytes")
            result = helper("publish_archive_checksums", tmp, "good.tar.gz", "missing.zip")
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(sorted(p.name for p in path.iterdir()), ["good.tar.gz"])

    def test_existing_checksum_set_is_never_replaced(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            archive = path / "fixture.zip"
            payload = b"fixture archive bytes"
            archive.write_bytes(payload)
            args = ("publish_archive_checksums", tmp, archive.name)
            result = helper(*args)
            self.assertEqual(result.returncode, 0, result.stderr)
            manifest = path / "SHA256SUMS"
            expected = f"{hashlib.sha256(payload).hexdigest()}  fixture.zip\n"
            self.assertEqual(manifest.read_text(), expected)
            archive.write_bytes(b"other fixture bytes")
            self.assertNotEqual(helper(*args).returncode, 0)
            self.assertEqual(manifest.read_text(), expected)
            self.assertEqual(sorted(p.name for p in path.iterdir()), ["SHA256SUMS", "fixture.zip"])


if __name__ == "__main__":
    unittest.main()
