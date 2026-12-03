#!/usr/bin/env python3
"""No-key regressions: running installed release tools must not dirty their source."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parents[1]


class ReleaseToolInstallation(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='krado-release-tool-installation-')
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.repo = self.base / 'repo'
        scripts = self.repo / 'scripts'
        scripts.mkdir(parents=True)
        for name in ('release-descriptor.py', 'verify-release.py', 'release_contract.py',
                     'prepare-build-source.py'):
            shutil.copyfile(TOOLS / name, scripts / name)
        (self.repo / 'Cargo.toml').write_text('[workspace.package]\nversion="0.1.0"\n')
        # In particular, do not inherit -B equivalents or an alternate pycache
        # location: ordinary Python must exercise the tools' own import behavior.
        self.env = {k: v for k, v in os.environ.items()
                    if not k.startswith(('GIT_', 'PYTHON'))}
        self.env.update(LC_ALL='C', GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull)
        self.call('git', 'init', '--quiet', '--template=', '--initial-branch=main', str(self.repo))
        self.call('git', '-C', str(self.repo), 'add', '.')
        self.call('git', '-C', str(self.repo), '-c', 'user.name=Release tool fixture',
                  '-c', 'user.email=fixture@example.invalid', '-c', 'commit.gpgsign=false',
                  'commit', '--quiet', '-m', 'unsigned tool installation fixture')
        self.commit = self.call('git', '-C', str(self.repo), 'rev-parse', 'HEAD').stdout.decode().strip()
        self.call('git', '-C', str(self.repo), '-c', 'user.name=Release tool fixture',
                  '-c', 'user.email=fixture@example.invalid', '-c', 'tag.gpgsign=false',
                  'tag', '-a', '-m', 'unsigned test annotation', 'fixture-v1')
        self.assert_clean()

    def call(self, *args):
        return subprocess.run(args, cwd=self.repo, env=self.env, capture_output=True, check=True)

    def assert_clean(self):
        self.assertEqual(list(self.repo.rglob('__pycache__')), [])
        self.call(sys.executable, str(self.repo / 'scripts/prepare-build-source.py'),
                  '--repo', str(self.repo), '--commit', self.commit, '--check-worktree')

    def test_descriptor_repeated_runs_leave_installed_tools_clean(self):
        results = []
        for i in range(2):
            output = self.base / f'descriptor-{i}.json'
            self.call(sys.executable, str(self.repo / 'scripts/release-descriptor.py'),
                      '--repo', str(self.repo), '--tag', 'fixture-v1', '--commit', self.commit,
                      '--version', '0.1.0', '--out', str(output))
            results.append(output.read_bytes())
            self.assert_clean()
        self.assertEqual(results[0], results[1])
        self.assertEqual(json.loads(results[0]),
                         {'tag': 'fixture-v1', 'commit': self.commit, 'version': '0.1.0'})

    def test_verifier_help_leaves_installed_tools_clean(self):
        result = self.call(sys.executable, str(self.repo / 'scripts/verify-release.py'), '--help')
        self.assertIn(b'--tag', result.stdout)
        self.assert_clean()


if __name__ == '__main__':
    unittest.main()
