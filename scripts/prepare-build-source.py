#!/usr/bin/env python3
"""Materialize one committed tree with fresh, shallow Git metadata; no checkout filters.

This trusted external helper never executes code from --repo. It deliberately rejects
symlinks and gitlinks: the current release tree needs neither. --check-worktree checks
actual tracked bytes/modes independently of Git's index flags (exit 3 for differences).
"""
import argparse
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile


def environment():
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    env.update(LC_ALL='C', TZ='UTC', GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
               GIT_ATTR_NOSYSTEM='1', GIT_NO_LAZY_FETCH='1', GIT_NO_REPLACE_OBJECTS='1',
               GIT_ALLOW_PROTOCOL='file', GIT_OPTIONAL_LOCKS='0')
    return env


def run(args, *, env, data=None):
    return subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env=env, check=True).stdout


def prepare(args):
    env = environment()
    git = shutil.which('git')
    if not git:
        raise ValueError('Git is required')
    repo = Path(args.repo).resolve(strict=True)
    original = [git, '-C', str(repo)]
    if not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', args.commit):
        raise ValueError('--commit must be the full explicit object ID')
    commit = args.commit
    if run(original + ['rev-parse', '--verify', '--end-of-options', commit + '^{commit}'], env=env).decode().strip() != commit:
        raise ValueError('selected object is not a commit')
    objects = run(original + ['rev-parse', '--path-format=absolute', '--git-path', 'objects'], env=env).decode().strip()
    fmt = run(original + ['rev-parse', '--show-object-format'], env=env).decode().strip()
    if fmt not in ('sha1', 'sha256'):
        raise ValueError('unsupported Git object format')
    with tempfile.TemporaryDirectory(prefix='krado-source-objects-') as temporary:
        context = Path(temporary) / 'objects.git'
        run([git, 'init', '--quiet', '--bare', '--template=', '--object-format=' + fmt, str(context)], env=env)
        (context / 'shallow').write_text(commit + '\n')
        borrowed = dict(env, GIT_OBJECT_DIRECTORY=objects)
        base = [git, '--git-dir=' + str(context)]
        run(base + ['fsck', '--full', '--strict', '--no-reflogs', '--no-dangling', commit], env=borrowed)
        tree = run(base + ['rev-parse', commit + '^{tree}'], env=borrowed).strip()
        entries = []
        ids = {commit.encode(), tree}
        listing = run(base + ['ls-tree', '-r', '-t', '-z', commit], env=borrowed)
        for record in listing.split(b'\0'):
            if not record:
                continue
            header, rawpath = record.split(b'\t', 1)
            mode, kind, oid = header.split(b' ')
            path = os.fsdecode(rawpath)
            parts = path.split('/')
            if any(p in ('', '.', '..') or p.lower() == '.git' for p in parts) or path.startswith('/'):
                raise ValueError('unsafe committed path')
            if mode not in (b'040000', b'100644', b'100755'):
                raise ValueError('symlinks and gitlinks are unsupported build inputs: ' + path)
            ids.add(oid)
            if kind == b'blob':
                entries.append((path, mode, oid))
        tag_oid = None
        if args.tag is not None:
            run(original + ['check-ref-format', 'refs/tags/' + args.tag], env=env)
            tag_oid = run(original + ['rev-parse', '--verify', '--end-of-options', 'refs/tags/' + args.tag], env=env).strip()
            raw = run(base + ['cat-file', 'tag', tag_oid], env=borrowed)
            headers = raw.split(b'\n\n', 1)[0].split(b'\n')
            expected = [b'object ' + commit.encode(), b'type commit', b'tag ' + args.tag.encode()]
            if headers[:3] != expected:
                raise ValueError('tag must be annotated, directly target selected commit, and embed requested name')
            ids.add(tag_oid)
        if args.check_worktree:
            for path, mode, oid in entries:
                file = repo / path
                # lstat every parent: never follow a substituted working-tree symlink.
                current = repo
                for part in Path(path).parts[:-1]:
                    current = current / part
                    if not stat.S_ISDIR(current.lstat().st_mode):
                        return 3
                metadata = file.lstat()
                if not stat.S_ISREG(metadata.st_mode) or bool(metadata.st_mode & 0o111) != (mode == b'100755'):
                    return 3
                fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, 'rb') as stream:
                    actual = subprocess.run(base + ['hash-object', '--no-filters', '--stdin'], stdin=stream,
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=borrowed, check=True).stdout.strip()
                if actual != oid:
                    return 3
            # Never run status against the original index/config: fsmonitor and
            # clean-filter commands can execute even for a clean checkout.
            # A fresh index/config checks extra paths without callbacks. Only
            # .gitignore patterns apply; local info/exclude is intentionally absent.
            run(base + ['read-tree', commit], env=borrowed)
            extra = run(base + ['--work-tree=' + str(repo), '-c', 'core.bare=false',
                                '-c', 'core.excludesFile=' + os.devnull,
                                'ls-files', '--others', '--exclude-standard', '-z'], env=borrowed)
            return 3 if extra else 0
        out = Path(args.out).absolute()
        # Cargo searches parent directories for .cargo/config[.toml]. A fresh
        # tree nested under the original checkout would still inherit ignored
        # source-local configuration. Symlinked destination parents count too.
        if out.resolve().is_relative_to(repo):
            raise ValueError('--out must be outside the original repository; choose an external source/target/TMPDIR')
        if out.exists() or out.is_symlink():
            raise ValueError('--out must be a new directory')
        out.parent.mkdir(parents=True, exist_ok=True)
        stage = Path(tempfile.mkdtemp(prefix=out.name + '.tmp-', dir=out.parent))
        try:
            run([git, 'init', '--quiet', '--template=', '--object-format=' + fmt, str(stage)], env=env)
            meta = stage / '.git'
            (meta / 'shallow').write_text(commit + '\n')
            # Exact reachable tree objects only: no parent history, refs, configuration,
            # index, hooks, alternates, or unreachable/private objects are copied.
            pack = run(base + ['-c', 'pack.threads=1', 'pack-objects', '--stdout',
                              '--no-reuse-delta', '--no-reuse-object'], env=borrowed,
                       data=b'\n'.join(sorted(ids)) + b'\n')
            target = [git, '--git-dir=' + str(meta)]
            run(target + ['index-pack', '--stdin'], env=env, data=pack)
            run(target + ['fsck', '--full', '--strict', '--no-reflogs', '--no-dangling', commit], env=env)
            for path, mode, oid in entries:
                file = stage / path
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_bytes(run(target + ['cat-file', 'blob', oid], env=env))
                file.chmod(0o755 if mode == b'100755' else 0o644)
            (meta / 'HEAD').write_text(commit + '\n')
            if tag_oid is not None:
                run(target + ['update-ref', 'refs/tags/' + args.tag, tag_oid], env=env)
            # Build a fresh index from the tree without checking out/smudging files.
            run(target + ['read-tree', commit], env=env)
            stage.rename(out)
        finally:
            if stage.exists():
                shutil.rmtree(stage)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', required=True)
    parser.add_argument('--commit', required=True)
    parser.add_argument('--tag')
    destination = parser.add_mutually_exclusive_group(required=True)
    destination.add_argument('--out')
    destination.add_argument('--check-worktree', action='store_true')
    args = parser.parse_args()
    try:
        return prepare(args)
    except FileNotFoundError as error:
        if args.check_worktree:
            return 3
        parser.exit(1, 'prepare-build-source: ' + str(error) + '\n')
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, 'prepare-build-source: ' + str(error) + '\n')


if __name__ == '__main__':
    raise SystemExit(main())
