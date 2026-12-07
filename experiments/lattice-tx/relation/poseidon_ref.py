#!/usr/bin/env python3
"""Pure-Python Poseidon1 over KoalaBear, width 24, x^3, R_F=8 (4+4), R_P=23.

Ground truth: crates/kd-crypto/src/poseidon.rs and
crates/kd-crypto/tests/vectors/poseidon1_koalabear_w24_constants.json (structure field):
  no linear layer before round 0;
  full round r:    x[i] <- (x[i] + rc[r][i])^3 for all i; x <- M x
  partial round r: x[i] <- x[i] + rc[r][i];  x[0] <- x[0]^3;  x <- M x
"""
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
JSON_PATH = os.path.normpath(os.path.join(
    HERE, '..', '..', '..', 'crates', 'kd-crypto', 'tests', 'vectors',
    'poseidon1_koalabear_w24_constants.json'))


def load(path=None):
    path = path or os.environ.get('POSEIDON_JSON')
    if not path:  # repo path, else a copy staged next to this file (build box)
        local = os.path.join(HERE, os.path.basename(JSON_PATH))
        path = JSON_PATH if os.path.exists(JSON_PATH) else local
    with open(path) as fh:
        d = json.load(fh)
    P = d['field']['p']
    assert P == 2**31 - 2**24 + 1
    W = d['width']
    RF, RP = d['full_rounds'], d['partial_rounds']
    M = d['mds_matrix']['rows']
    RC = d['round_constants']
    assert d['sbox_degree'] == 3 and W == 24 and RF == 8 and RP == 23
    assert len(RC) == RF + RP and all(len(r) == W for r in RC)
    assert len(M) == W and all(len(r) == W for r in M)
    # sanity: M is the Cauchy matrix 1/(x_i + y_j)
    xs, ys = d['mds_matrix']['x'], d['mds_matrix']['y']
    for i in range(W):
        for j in range(W):
            assert M[i][j] * (xs[i] + ys[j]) % P == 1
    return dict(P=P, W=W, RF=RF, RP=RP, M=M, RC=RC, vectors=d['test_vectors'])


PARAMS = None


def params():
    global PARAMS
    if PARAMS is None:
        PARAMS = load()
    return PARAMS


def is_full(r, prm=None):
    prm = prm or params()
    h = prm['RF'] // 2
    return r < h or r >= h + prm['RP']


def mds(x, prm=None):
    prm = prm or params()
    P = prm['P']
    return [sum(m * v for m, v in zip(row, x)) % P for row in prm['M']]


def permute(x, prm=None):
    prm = prm or params()
    P = prm['P']
    x = [v % P for v in x]
    for r in range(prm['RF'] + prm['RP']):
        rc = prm['RC'][r]
        x = [(v + c) % P for v, c in zip(x, rc)]
        if is_full(r, prm):
            x = [pow(v, 3, P) for v in x]
        else:
            x[0] = pow(x[0], 3, P)
        x = mds(x, prm)
    return x


def selftest():
    prm = params()
    for tv in prm['vectors']:
        out = permute(tv['input'], prm)
        assert out == tv['output'], ('mismatch', tv['source'])
        print('ok:', tv['source'])
    print('poseidon_ref: all %d test vectors match' % len(prm['vectors']))


if __name__ == '__main__':
    selftest()
