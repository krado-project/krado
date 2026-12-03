#!/usr/bin/env python3
"""Local control-flow tests; no daemon, network, or live store."""

import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "stage-archive-recovery.py"
SPEC = importlib.util.spec_from_file_location("stage_archive_recovery", SOURCE)
stage = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(stage)


class ArchiveStage(unittest.TestCase):
    info = {"height": 20, "tip": "aa" * 32, "synchronized": True, "resync": False,
            "base": None, "history": "complete", "state_only": False}
    anchor = {"height": 19, "id": "bb" * 32, "verified": True}

    def test_exact_verified_anchor_with_stable_applied_tip(self):
        with patch.object(stage, "rpc", side_effect=[self.info, [self.anchor], self.info]) as rpc:
            self.assertEqual(stage.checked_anchor(1234, 19, self.anchor["id"]),
                             {"height": 20, "tip": self.info["tip"]})
            self.assertEqual(rpc.call_args_list[1].args,
                             (1234, "get_blocks", [{"from": 19, "count": 1, "epoch_proofs": False}]))

    def test_snapshot_base_and_unchecked_anchor_are_refused(self):
        with patch.object(stage, "rpc", return_value={**self.info, "base": {"height": 10}}):
            with self.assertRaisesRegex(stage.StageError, "not a full archive sync"):
                stage.checked_anchor(1234, 19, self.anchor["id"])
        unchecked = {**self.anchor, "verified": False}
        with patch.object(stage, "rpc", side_effect=[self.info, [unchecked]]):
            with self.assertRaisesRegex(stage.StageError, "not marked verified"):
                stage.checked_anchor(1234, 19, self.anchor["id"])

    def test_still_syncing_or_tip_changed(self):
        with patch.object(stage, "rpc", return_value={**self.info, "synchronized": False}) as rpc:
            self.assertIsNone(stage.checked_anchor(1234, 19, self.anchor["id"]))
            self.assertEqual(rpc.call_count, 1)
        different = {**self.info, "tip": "cc" * 32}
        with patch.object(stage, "rpc", side_effect=[self.info, [self.anchor], different]):
            self.assertIsNone(stage.checked_anchor(1234, 19, self.anchor["id"]))

    def test_valid_but_different_branch_is_not_accepted(self):
        with patch.object(stage, "rpc", side_effect=[self.info, [self.anchor], self.info]):
            with self.assertRaisesRegex(stage.StageError, "expected branch anchor"):
                stage.checked_anchor(1234, 19, "dd" * 32)

    def test_offline_inspection_includes_no_network_or_live_arguments(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            args = SimpleNamespace(kradod=Path('/trusted/node'), network='devnet', height=19,
                                   id=self.anchor['id'], timeout=60, peer=['127.0.0.1:42'],
                                   tor_proxy='127.0.0.1:9050', genesis_time=123,
                                   genesis_btc_hash=None, initial_difficulty=512)
            reopened = {'height': 20, 'tip': self.info['tip'], 'cumulative_work': '1234',
                        'anchor': {'height': 19, 'id': args.id}, 'sha256': 'cc' * 32}
            run = SimpleNamespace(returncode=0, stdout=json.dumps(reopened).encode())
            with patch.object(stage.subprocess, 'run', return_value=run) as invoke:
                self.assertEqual(stage.inspect_candidate(args, path, {}), reopened)
            argv = invoke.call_args.args[0]
            self.assertEqual(argv[-2:], ['--inspect-archive-anchor', f'19:{args.id}'])
            self.assertIn(str(path / 'chain'), argv)
            self.assertFalse(any(s.startswith(('--peer', '--exclusive-peer', '--tor-', '--rpc-bind',
                                              '--p2p-bind', '--archive-outbound-only')) for s in argv))
            sync = stage.command(args, path)
            self.assertIn('--archive-outbound-only', sync)
            self.assertIn('--exclusive-peer=127.0.0.1:42', sync)
            self.assertIn('--tor-only', sync)
            self.assertNotIn('--p2p-bind', sync)
            self.assertEqual(sync[sync.index('--rpc-bind') + 1], '127.0.0.1:0')

    def test_confirmed_candidate_digest_must_match_the_locked_receipt(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'node.db'
            checked = b'private stopped fixture database'
            path.write_bytes(checked)
            digest = hashlib.sha256(checked).hexdigest()
            stage.confirm_candidate_digest(path, digest)
            path.write_bytes(checked[::-1])
            with self.assertRaisesRegex(stage.StageError, 'no longer matches the locked inspection'):
                stage.confirm_candidate_digest(path, digest)

    def test_receipt_is_not_visible_when_flush_fails(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            with patch.object(stage.os, 'fsync', side_effect=OSError('local write failed')):
                with self.assertRaisesRegex(OSError, 'local write failed'):
                    stage.publish_receipt(path, {'schema': 2, 'active': False})
            self.assertFalse(list(path.iterdir()))

    def test_receipt_is_published_whole_without_replacing(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            receipt = {'schema': 2, 'active': False}
            stage.publish_receipt(path, receipt)
            final = path / 'candidate.json'
            before = final.read_bytes()
            self.assertEqual(json.loads(before), receipt)
            with self.assertRaises(FileExistsError):
                stage.publish_receipt(path, {**receipt, 'unexpected': True})
            self.assertEqual(final.read_bytes(), before)
            self.assertEqual(list(path.iterdir()), [final])

    def test_existing_directory_is_neither_opened_nor_modified(self):
        with tempfile.TemporaryDirectory() as root:
            earlier = Path(root) / "earlier"
            earlier.mkdir()
            canary = earlier / "untouched"
            canary.write_bytes(b"not a node directory")
            args = SimpleNamespace(kradod=Path(sys.executable), stage=earlier)
            with patch.object(stage.subprocess, "Popen") as launch:
                with self.assertRaises(FileExistsError):
                    stage.stage_archive(args)
            launch.assert_not_called()
            self.assertEqual(canary.read_bytes(), b"not a node directory")
            self.assertEqual(list(earlier.iterdir()), [canary])


if __name__ == "__main__":
    unittest.main()
