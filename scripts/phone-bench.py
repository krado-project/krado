#!/usr/bin/env python3
"""Run the internal ARM64 phone bundle manually, without network or wallet access."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import time


def read(path):
    try:
        return Path(path).read_text().strip()
    except (OSError, UnicodeError):
        return None


def memory():
    text = read('/proc/meminfo') or ''
    return {k.rstrip(':'): int(v.split()[0]) for k, v in
            (line.split(None, 1) for line in text.splitlines())
            if k in ('MemTotal:', 'MemAvailable:')}


def thermal():
    out = []
    for zone in sorted(Path('/sys/class/thermal').glob('thermal_zone*')):
        kind, temp = read(zone / 'type'), read(zone / 'temp')
        if kind is not None and temp is not None:
            out.append({'type': kind, 'raw_temp': temp})
    battery = Path('/sys/class/power_supply/battery')
    return {'zones': out, 'battery': {k: read(battery / k)
                                     for k in ('temp', 'status', 'capacity')}}


def device():
    props = {}
    for name in ('ro.product.model', 'ro.build.version.release',
                 'ro.build.version.sdk', 'ro.product.cpu.abi'):
        try:
            props[name] = subprocess.check_output(
                ['getprop', name], text=True, timeout=2, stderr=subprocess.DEVNULL).strip()
        except (OSError, subprocess.SubprocessError):
            props[name] = None
    allowed = {'CPU implementer', 'CPU architecture', 'CPU variant',
               'CPU part', 'CPU revision', 'Features'}
    cpu = {}
    for line in (read('/proc/cpuinfo') or '').splitlines():
        if ':' in line:
            key, value = (s.strip() for s in line.split(':', 1))
            if key in allowed:
                cpu.setdefault(key, set()).add(value)
    return {'android': props, 'machine': platform.machine(),
            'kernel_release': platform.release(), 'logical_cpus': os.cpu_count(),
            'cpu': {k: sorted(v) for k, v in cpu.items()}, 'memory_kib': memory()}


def run_stage(root, output, name, command, timeout, env, rss_limit_kib):
    """No shell or subprocess tree: terminate only the exact owned native child PID."""
    result = {'name': name, 'command': command, 'timeout_seconds': timeout,
              'rss_watchdog_limit_kib': rss_limit_kib, 'before': thermal(),
              'memory_before_kib': memory(), 'records': []}
    start = time.monotonic()
    with (output / (name + '.stdout')).open('wb') as stdout, \
            (output / (name + '.stderr')).open('wb') as stderr:
        try:
            child = subprocess.Popen([str(root / command[0]), *command[1:]],
                                     stdout=stdout, stderr=stderr, env=env,
                                     cwd=output)
        except OSError as error:
            result.update(status='cannot_execute', error=str(error))
        else:
            reason, peak = None, None
            try:
                while child.poll() is None:
                    for line in (read(f'/proc/{child.pid}/status') or '').splitlines():
                        if line.startswith(('VmRSS:', 'VmHWM:')):
                            sample = int(line.split()[1])
                            peak = sample if peak is None else max(peak, sample)
                    if peak is not None and peak > rss_limit_kib:
                        reason = 'rss_watchdog'
                    elif time.monotonic() - start > timeout:
                        reason = 'timeout'
                    if reason:
                        break
                    time.sleep(0.1)
            except KeyboardInterrupt:
                reason = 'interrupted'
            finally:
                if child.poll() is None:
                    try:
                        # Popen owns this exact child; native stages spawn no subprocesses.
                        # Killing its PID also terminates its Rayon/RandomX worker threads.
                        child.kill()
                    except ProcessLookupError:
                        pass
                code = child.wait()
            result.update(returncode=code, sampled_peak_rss_kib=peak,
                          status=reason or ('ok' if code == 0 else 'failed'))
    result.update(elapsed_ms=round((time.monotonic() - start) * 1000), after=thermal(),
                  memory_after_kib=memory())
    text = read(output / (name + '.stdout')) or ''
    if name != 'jit-selftest' and result['status'] == 'ok':
        try:
            result['records'] = [json.loads(line) for line in text.splitlines()]
            if not result['records']:
                raise ValueError('no measurement records')
        except (ValueError, TypeError) as error:
            result.update(status='invalid_output', error=str(error))
    return result


def verify_bundle(root):
    manifest = json.loads((root / 'BUILDINFO.json').read_text())
    expected = manifest['files_sha256']
    # Scripts and binaries must be regular files inside this exact bundle.
    for name in ('phone-bench.py', 'phone-pow', 'phone-tx', 'rx-selftest'):
        path = root / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f'not a regular bundle file: {name}')
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected[name]:
            raise ValueError(f'bundle hash mismatch: {name}')
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, help='new private result directory')
    parser.add_argument('--seconds', type=int, choices=range(1, 31), default=10)
    parser.add_argument('--pow-only', action='store_true', help='skip transaction proving')
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    manifest = verify_bundle(root)
    if platform.machine() not in ('aarch64', 'arm64'):
        raise SystemExit('This bundle requires a real ARM64 execution environment.')
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    output = (args.output or Path('phone-results-' + stamp)).resolve()
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    doc = {'schema': 'krado-phone-bench-v1', 'started_utc': stamp,
           'build': manifest, 'device': device(), 'threads': 1, 'stages': [],
           'limits': {'rss_watchdog_kib': 1536 * 1024, 'poll_ms': 100},
           'scope': 'internal diagnostic; no Android product release; no chain or wallet data'}

    def save():
        path = output / 'results.json.tmp'
        path.write_text(json.dumps(doc, indent=2, sort_keys=True) + '\n')
        path.replace(output / 'results.json')

    env = {k: v for k, v in os.environ.items() if k in ('PATH', 'TMPDIR', 'PREFIX',
                                                     'ANDROID_ROOT', 'ANDROID_DATA')}
    env.update(RAYON_NUM_THREADS='1', OMP_NUM_THREADS='1', OPENBLAS_NUM_THREADS='1')

    def stage(name, cmd, timeout, min_available_kib):
        available = memory().get('MemAvailable')
        print(name, flush=True)
        if available is not None and available < min_available_kib:
            result = {'name': name, 'status': 'skipped_low_available_memory',
                      'available_kib': available, 'required_kib': min_available_kib}
        else:
            result = run_stage(root, output, name, cmd, timeout, env, 1536 * 1024)
        doc['stages'].append(result)
        save()
        if result['status'] == 'interrupted':
            raise KeyboardInterrupt
        return result

    save()
    jit = stage('jit-selftest', ['rx-selftest'], 120, 768 * 1024)
    text = read(output / 'jit-selftest.stdout') or ''
    jit_ok = jit['status'] == 'ok' and text.strip() == 'rx-selftest: RandomX JIT ok'
    doc['jit_selftest_passed_with_jit'] = jit_ok
    doc['randomx_arm_jit_result'] = 'PASS' if jit_ok else 'FAILED'
    doc['randomx_interpreter_fallback'] = not jit_ok
    # Match daemon fallback behaviour if the sandbox cannot execute JIT code.
    if not jit_ok:
        env['KRADO_RANDOMX_JIT'] = 'off'
    vectors = stage('vectors', ['phone-pow', 'vectors'], 180, 768 * 1024)
    vector_records = vectors.get('records', [])
    vectors_ok = (vectors['status'] == 'ok' and len(vector_records) == 1
                  and len(vector_records[0].get('vectors', [])) == 5
                  and all(v.get('ok') for v in vector_records[0]['vectors']))
    if vectors_ok:
        stage('light-rate', ['phone-pow', 'light', str(args.seconds)],
              args.seconds + 120, 768 * 1024)
    if not args.pow_only:
        for n in (2, 8):
            stage(f'tx-{n}-to-2', ['phone-tx', str(n)], 300, 2560 * 1024)
    doc['finished_utc'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    doc['complete_requested_stages'] = (vectors_ok and all(
        s['status'] == 'ok' for s in doc['stages']))
    save()
    print(f'Results: {output / "results.json"}', flush=True)
    return 0 if doc['complete_requested_stages'] else 1


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130) from None
