#!/usr/bin/env python3
"""Small runner failure-path tests; no cryptographic work, phone or build required."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    'phone_bench', Path(__file__).with_name('phone-bench.py'))
BENCH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BENCH)


class RunnerTests(unittest.TestCase):
    def stage(self, script, *, timeout=5, limit=128 * 1024):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            return BENCH.run_stage(root, root, 'fixture',
                                   [sys.executable, '-c', script], timeout, {}, limit)

    def test_valid_measurement_and_nonzero_exit(self):
        result = self.stage('print(\'{"value": 7}\')')
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(result['records'], [{'value': 7}])
        self.assertEqual(self.stage('raise SystemExit(3)')['status'], 'failed')

    def test_bad_or_absent_measurement_is_not_success(self):
        for script in ('pass', 'print("not json")'):
            self.assertEqual(self.stage(script)['status'], 'invalid_output')

    def test_unobserved_rss_is_unknown_instead_of_zero(self):
        original_read = BENCH.read

        def without_process_status(path):
            if str(path).startswith('/proc/') and str(path).endswith('/status'):
                return None
            return original_read(path)

        with mock.patch.object(BENCH, 'read', side_effect=without_process_status):
            result = self.stage('print(\'{"value": 7}\')')
        self.assertEqual(result['status'], 'ok')
        self.assertIsNone(result['sampled_peak_rss_kib'])

    def test_deadline_and_memory_watchdog(self):
        self.assertEqual(self.stage('import time; time.sleep(10)', timeout=0)['status'],
                         'timeout')
        self.assertEqual(self.stage('import time; time.sleep(10)', limit=1)['status'],
                         'rss_watchdog')

    def test_interrupt_records_and_reaps_exact_child(self):
        with mock.patch.object(BENCH.time, 'sleep', side_effect=KeyboardInterrupt):
            result = self.stage('import time; time.sleep(10)')
        self.assertEqual(result['status'], 'interrupted')
        self.assertLess(result['returncode'], 0)
        self.assertIn('elapsed_ms', result)
        self.assertIn('after', result)

    def test_manifest_rejects_modified_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            names = ('phone-bench.py', 'phone-pow', 'phone-tx', 'rx-selftest')
            for name in names:
                (root / name).write_bytes(b'fixture')
            manifest = {'files_sha256': {n: hashlib.sha256(b'fixture').hexdigest()
                                         for n in names}}
            (root / 'BUILDINFO.json').write_text(json.dumps(manifest))
            BENCH.verify_bundle(root)
            (root / 'phone-tx').write_bytes(b'modified')
            with self.assertRaises(ValueError):
                BENCH.verify_bundle(root)


if __name__ == '__main__':
    unittest.main()
