#!/usr/bin/env python3
"""Small no-key source-materialization regressions; no compiler or runtime required."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HELPER = Path(__file__).resolve().parents[1] / 'prepare-build-source.py'


class BuildSource(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='krado-committed-source-test-')
        self.base = Path(self.temp.name)
        self.repo = self.base / 'repo'
        self.repo.mkdir()
        self.git('init', '-q', '--initial-branch=main')
        self.git('config', 'user.name', 'Fixture')
        self.git('config', 'user.email', 'fixture@example.invalid')
        (self.repo / 'input').write_text('committed A\n')
        (self.repo / 'run').write_text('#!/bin/sh\nexit 0\n')
        (self.repo / 'run').chmod(0o755)
        self.git('add', '.')
        self.git('commit', '-q', '-m', 'ancestor')
        self.ancestor = self.git('rev-parse', 'HEAD').stdout.strip()
        (self.repo / 'input').write_text('committed B\n')
        self.git('add', '.')
        self.git('commit', '-q', '-m', 'selected source')
        self.commit = self.git('rev-parse', 'HEAD').stdout.decode().strip()
        self.git('tag', '-a', '-m', 'test-only annotation', 'fixture-v1')

    def tearDown(self):
        self.temp.cleanup()

    def git(self, *args, cwd=None, data=None, check=True):
        return subprocess.run(['git', '-C', str(cwd or self.repo), *args], input=data,
                              capture_output=True, check=check,
                              env={**os.environ, 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull})

    def helper(self, *args, check=True):
        return subprocess.run([sys.executable, '-I', str(HELPER), '--repo', str(self.repo),
                               '--commit', self.commit, *args], capture_output=True, check=check)

    def test_ignored_configs_private_objects_and_hooks_are_absent(self):
        (self.repo / '.git/info/exclude').write_text('.cargo/\nprivate-cache/\n')
        (self.repo / '.cargo').mkdir()
        (self.repo / '.cargo/config.toml').write_text('[build]\nrustflags=["synthetic-uncommitted"]\n')
        (self.repo / 'private-cache').mkdir()
        (self.repo / 'private-cache/synthetic-token').write_text('test-only-private-text\n')
        self.git('config', 'core.worktree', str(self.repo))
        self.git('config', 'filter.fixture.smudge', 'touch NEVER_RUN')
        self.git('hash-object', '-w', '--stdin', data=b'unreachable synthetic object\n')
        self.assertEqual(self.git('status', '--porcelain').stdout, b'')
        out = self.base / 'prepared'
        self.helper('--tag', 'fixture-v1', '--out', str(out))
        self.assertEqual((out / 'input').read_text(), 'committed B\n')
        self.assertEqual(self.git('rev-parse', 'HEAD', cwd=out).stdout.decode().strip(), self.commit)
        self.assertEqual(self.git('rev-parse', 'fixture-v1', cwd=out).stdout,
                         self.git('rev-parse', 'fixture-v1').stdout)
        self.assertEqual(self.git('status', '--porcelain', cwd=out).stdout, b'')
        self.assertNotEqual(self.git('cat-file', '-e', self.ancestor, cwd=out, check=False).returncode, 0)
        self.assertFalse((out / '.cargo').exists())
        self.assertFalse((out / 'private-cache').exists())
        self.assertFalse((out / 'NEVER_RUN').exists())
        self.assertFalse((out / '.git/hooks').exists())
        self.assertFalse((out / '.git/objects/info/alternates').exists())
        self.assertNotIn(b'worktree', (out / '.git/config').read_bytes())
        objects = self.git('cat-file', '--batch-all-objects', '--batch-check=%(objectname)', cwd=out).stdout
        hidden = self.git('hash-object', '--stdin', data=b'unreachable synthetic object\n').stdout.strip()
        self.assertNotIn(hidden, objects)

    def test_assume_unchanged_and_skip_worktree_do_not_hide_modified_bytes(self):
        for flag in ('--assume-unchanged', '--skip-worktree'):
            with self.subTest(flag=flag):
                self.git('update-index', flag, 'input')
                (self.repo / 'input').write_text('uncommitted hidden change\n')
                self.assertEqual(self.git('status', '--porcelain').stdout, b'')
                self.assertEqual(self.helper('--check-worktree', check=False).returncode, 3)
                out = self.base / flag[2:]
                self.helper('--out', str(out))
                self.assertEqual((out / 'input').read_text(), 'committed B\n')
                (self.repo / 'input').write_text('committed B\n')
                self.git('update-index', '--no-assume-unchanged', '--no-skip-worktree', 'input')
        self.assertEqual(self.helper('--check-worktree').returncode, 0)

    def test_untracked_inputs_checked_without_original_git_callbacks(self):
        marker = self.base / 'CALLBACK_EXECUTED'
        callback = self.base / 'callback.sh'
        callback.write_text('#!/bin/sh\ntouch "' + str(marker) + '"\n')
        callback.chmod(0o755)
        self.git('config', 'core.fsmonitor', str(callback))
        self.git('config', 'filter.fixture.clean', str(callback))
        (self.repo / '.git/info/attributes').write_text('input filter=fixture\n')
        self.assertEqual(self.helper('--check-worktree').returncode, 0)
        self.assertFalse(marker.exists())
        (self.repo / '.cargo').mkdir()
        (self.repo / '.cargo/config.toml').write_text('[build]\nrustflags=["synthetic-extra-input"]\n')
        self.assertEqual(self.helper('--check-worktree', check=False).returncode, 3)
        self.assertFalse(marker.exists())
        # Confirm the original status command really executes the synthetic callback.
        self.git('status', '--porcelain')
        self.assertTrue(marker.exists())

    def test_replace_objects_and_checkout_filters_are_ignored(self):
        oid = self.git('rev-parse', self.commit + ':input').stdout.strip()
        replacement = self.git('hash-object', '-w', '--stdin', data=b'replacement\n').stdout.strip()
        self.git('replace', oid, replacement)
        self.git('config', 'filter.fixture.smudge', 'touch NEVER_RUN')
        (self.repo / '.git/info/attributes').write_text('input filter=fixture export-ignore\n')
        out = self.base / 'prepared'
        self.helper('--out', str(out))
        self.assertEqual((out / 'input').read_text(), 'committed B\n')
        self.assertFalse((self.repo / 'NEVER_RUN').exists())
        self.assertFalse((out / 'NEVER_RUN').exists())

    def test_new_destination_explicit_commit_and_tag_identity_required(self):
        self.assertNotEqual(self.helper('--out', str(self.repo), check=False).returncode, 0)
        self.git('update-ref', 'refs/tags/alias', self.git('rev-parse', 'fixture-v1').stdout.strip())
        self.assertNotEqual(self.helper('--tag', 'alias', '--out', str(self.base / 'alias'), check=False).returncode, 0)
        self.git('tag', 'lightweight')
        self.assertNotEqual(self.helper('--tag', 'lightweight', '--out', str(self.base / 'light'), check=False).returncode, 0)

    def test_symlink_and_gitlink_fail_closed(self):
        (self.repo / 'escape').symlink_to('/tmp')
        self.git('add', 'escape')
        self.git('commit', '-q', '-m', 'unsupported symlink')
        self.commit = self.git('rev-parse', 'HEAD').stdout.decode().strip()
        self.assertNotEqual(self.helper('--out', str(self.base / 'symlink'), check=False).returncode, 0)
        self.git('reset', '--hard', '-q', 'HEAD~')
        self.git('update-index', '--add', '--cacheinfo', '160000,' + self.commit + ',submodule')
        self.git('commit', '-q', '-m', 'unsupported gitlink')
        self.commit = self.git('rev-parse', 'HEAD').stdout.decode().strip()
        self.assertNotEqual(self.helper('--out', str(self.base / 'gitlink'), check=False).returncode, 0)

    def test_destination_cannot_inherit_original_ancestor_cargo_config(self):
        (self.repo / '.cargo').mkdir()
        (self.repo / '.cargo/config.toml').write_text('[build]\ntarget-dir="synthetic-ancestor-config"\n')
        (self.repo / '.git/info/exclude').write_text('.cargo/\ntarget/\n')
        nested = self.repo / 'target/prepared-input'
        self.assertNotEqual(self.helper('--out', str(nested), check=False).returncode, 0)
        self.assertFalse(nested.exists())
        alias = self.base / 'repo-alias'
        alias.symlink_to(self.repo, target_is_directory=True)
        self.assertNotEqual(self.helper('--out', str(alias / 'target/prepared'), check=False).returncode, 0)
        external = self.base / 'external-input'
        self.helper('--out', str(external))
        self.assertFalse((external / '.cargo/config.toml').exists())

    def test_worktree_parent_symlink_and_mode_change_detected(self):
        (self.repo / 'run').chmod(0o644)
        self.assertEqual(self.helper('--check-worktree', check=False).returncode, 3)
        (self.repo / 'run').chmod(0o755)
        (self.repo / 'input').unlink()
        (self.repo / 'input').symlink_to('/dev/null')
        self.assertEqual(self.helper('--check-worktree', check=False).returncode, 3)


if __name__ == '__main__':
    unittest.main()
