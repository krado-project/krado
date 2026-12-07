#!/usr/bin/env python3
"""Feed the P2F encoding (p2f.py) to LaZer/LaBRADOR (labrados.proof_statement, primesize "38").
One JSON line per run.  Needs LaZer's python dir on PYTHONPATH (env.sh does it)."""
import argparse, ctypes, json, math, os, resource, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import p2f
import labrados as L
from lazer import ffi, poly_t

PRIMESIZE = "38"
DEBUG = False          # --debug: LaZer prints its full parameter set (dch_pack_params_print) at param generation


def maxrss_gb():
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 2**20


def loadavg():
    with open('/proc/loadavg') as fh:
        return fh.read().split()[0]
RING = L.LAB_RING_38


class Capture:
    """capture C-level stdout (LaZer prints the estimated proof size with printf)"""
    def __enter__(self):
        sys.stdout.flush()
        self.tmp = tempfile.TemporaryFile(mode='w+b')
        self.saved = os.dup(1)
        os.dup2(self.tmp.fileno(), 1)
        return self

    def __exit__(self, *a):
        ctypes.CDLL(None).fflush(None)   # LaZer printf output is block-buffered when redirected
        sys.stdout.flush()
        os.dup2(self.saved, 1)
        os.close(self.saved)
        self.tmp.seek(0)
        self.text = self.tmp.read().decode(errors='replace')
        sys.stderr.write(self.text)


def statement(e, zk):
    A, C = e.atoms, e.cons
    n = len(A)
    for a in A:
        assert max(abs(v) for v in a['c']) < 2**15, ('witness coefficient exceeds int16', a['kind'])
    norms = [a['nsq'] for a in A]
    approx = [(i, a['req']) for i, a in enumerate(A) if a['norm'] == 'approx']
    PS = L.proof_statement([256] * n, [1] * n, norms, len(C), PRIMESIZE,
                           num_int_constraints=1, zk=bool(zk), approx_norm_list=approx, debug=DEBUG)
    for a in A:
        c = list(a['c']) + [0] * (256 - len(a['c']))
        PS.append_witness_pointer(ffi.new("int64_t[]", c), 256, 1)
    for c in C:
        stat = [poly_t(RING, p2f.negacyclic(p)) for p, _ in c['lin']]
        wits = [i for _, i in c['lin']]
        rhs = poly_t(RING, p2f.negacyclic(c['rhs']))
        if c['quad']:
            PS.append_quadratic_statement(stat, wits, [s for s, _, _ in c['quad']],
                                          [i for _, i, _ in c['quad']], [j for _, _, j in c['quad']], rhs)
        else:
            PS.append_statement(stat, wits, rhs)
    # degree bounds: sum of all coefficients above each binary poly's bound = 0
    bins = [i for i, a in enumerate(A) if a['norm'] == 'bin' and a['deg'] < 255]
    coeffs = []
    for i in bins:
        d = A[i]['deg']
        coeffs += [0] * (d + 1) + [1] * (255 - d)
    PS.append_integer_statement(coeffs, bins, 0)
    return PS


def run(a):
    """build + check the encoding once, then a.reps x (prove, verify) on the same statement.
    --params-only: only LaZer parameter generation (its 'Estimated proof size'), no proof."""
    t0 = time.time()
    e, x, y = p2f.build_tx(a.mode) if a.tx else p2f.build(a.k, a.mode)
    t1 = time.time()
    if not a.nocheck:
        p2f.check(e)
    t2 = time.time()
    PS = statement(e, a.zk)
    t3 = time.time()
    cnt = p2f.counts(e)
    base = dict(k=a.k, tx=a.tx, zk=a.zk, mode=a.mode, LAZER_DIR=os.environ.get('LAZER_DIR', ''),
                labrados_py=L.__file__, primesize=PRIMESIZE,
                omp=os.environ.get('OMP_NUM_THREADS'), cpus=len(os.sched_getaffinity(0)),
                encode_s=round(t1 - t0, 2), check_s=round(t2 - t1, 2), statement_build_s=round(t3 - t2, 2),
                witness_polys=cnt['witness_polys'], by_norm=cnt['by_norm'],
                rq_linear=cnt['rq_linear'], rq_quadratic=cnt['rq_quadratic'], int_constraints=1)
    if a.params_only:
        with Capture() as cp:
            ts = time.time()
            err = PS.gen_params(PS.params, PS.statement, 1 if PS.zk else 0, 0)
            tg = time.time() - ts
        out = dict(base, load1=loadavg(), params_only=True, gen_params_err=err, proof_kb_est=size_of(cp.text),
                   params_s=round(tg, 3))
        print('RESULT ' + json.dumps(out), flush=True)
        return
    rss_before = round(maxrss_gb(), 3)          # encoder + statement peak, before LaZer proves
    with Capture() as sv:
        PS.smpl_verify()
    ok_simple = 'Simple Verify = True' in sv.text
    for r in range(a.reps):
        with Capture() as cp:
            ts = time.time()
            err, params, proof = PS.pack_prove()
            tp = time.time() - ts
        tv, ok = None, False
        if err == 0:
            with Capture():
                ts = time.time()
                ok = L.pack_verify((params, proof), PS.output_statement(), PRIMESIZE)
                tv = time.time() - ts
        out = dict(base, rep=r, load1=loadavg(), rss_before_prove_gb=rss_before, rss_after_gb=round(maxrss_gb(), 3), simple_verify=ok_simple, gen_params_err=err, verify_ok=ok,
                   proof_kb_est=size_of(cp.text), prove_s=round(tp, 3), verify_s=tv and round(tv, 3))
        print('RESULT ' + json.dumps(out), flush=True)


def size_of(text):
    for line in text.splitlines():
        if line.startswith('Estimated proof size:'):
            return float(line.split(':')[1].strip().rstrip('KB'))
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--k', type=int, default=1)
    ap.add_argument('--zk', type=int, default=0)
    ap.add_argument('--mode', default='reduce', choices=['lazy', 'reduce'])
    ap.add_argument('--reps', type=int, default=1)
    ap.add_argument('--nocheck', action='store_true')
    ap.add_argument('--params-only', action='store_true')
    ap.add_argument('--debug', action='store_true')
    ap.add_argument('--tx', action='store_true', help='full 8->2 shape: 602 perms + census glue (params-only)')
    a = ap.parse_args()
    global DEBUG
    DEBUG = a.debug
    run(a)


if __name__ == '__main__':
    main()
