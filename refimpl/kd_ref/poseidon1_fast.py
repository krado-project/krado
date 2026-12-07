"""A faster (but equivalent) evaluation of the width-24 Poseidon (Poseidon1) permutation, the
MD2 node and H (spec 01 §1.2, D191, D368, D371).

Same permutation as kd_ref.poseidon1.permute (the textbook rounds of the constants file's
`structure` field); only the evaluation differs, so that note trees of depth 32 can be
recomputed in pure Python within a few seconds. The 23 partial rounds use the sparse
factorisation of the Poseidon paper's Appendix B (ePrint 2019/458), derived here:

* Constants: in a partial round only x[0] passes the S-box, so the constants of x[1..24] commute
  with it and are carried into the next round: c'_0 = c_0,
  c'_{r+1} = c_{r+1} + M (0, c'_r[1..24]); round r adds the scalar k_r = c'_r[0], and
  M (0, c'_22[1..24]) is added after the last partial round.
* Matrices: a dense A = [[a, w^T], [v, Â]] factors as A = A'' · diag(1, Â) with the sparse
  A'' = [[a, w^T Â^-1], [v, I]]; diag(1, Â) fixes x[0], so it commutes with the S-box and the
  scalar constant of the round before it. Starting from the last round (A = M) and moving
  diag(1, Â) one round back each time (A ← diag(1, Â) · M) leaves 23 sparse matrices and one
  dense diag(1, Â_0) applied before the first partial round.

`self_check()` compares it with kd_ref.poseidon1.permute and the reference test vectors.
"""

import operator

from . import poseidon1 as _ref

P = _ref.P
WIDTH = 24
WIDE = 13  # D369
HALF = _ref.HALF_FULL
PARTIAL = _ref.PARTIAL_ROUNDS

_K = None
_mul = operator.mul


def _inv(a):
    return pow(a, P - 2, P)


def _mat_inv(a):
    """Inverse of a square matrix mod P (Gauss-Jordan); raises if singular."""
    n = len(a)
    m = [list(r) + [int(i == j) for j in range(n)] for i, r in enumerate(a)]
    for c in range(n):
        piv = next((r for r in range(c, n) if m[r][c] % P), None)
        if piv is None:
            raise ValueError("singular matrix")
        m[c], m[piv] = m[piv], m[c]
        iv = _inv(m[c][c])
        m[c] = [x * iv % P for x in m[c]]
        for r in range(n):
            if r != c and m[r][c]:
                f = m[r][c]
                m[r] = [(x - f * y) % P for x, y in zip(m[r], m[c])]
    return [r[n:] for r in m]


def _mat_mul(a, b):
    bt = list(zip(*b))
    return [[sum(map(_mul, r, col)) % P for col in bt] for r in a]


def _mv(m, x):
    return [sum(map(_mul, r, x)) % P for r in m]


def _consts():
    global _K
    if _K is None:
        c = _ref._load()
        m = c["m"]
        rc = c["rc"]
        full = [tuple(r) for r in rc[:HALF]] + [tuple(r) for r in rc[HALF + PARTIAL:]]
        # Constants of the partial rounds: scalars and the residual.
        cur = list(rc[HALF])
        scal = []
        for r in range(PARTIAL):
            scal.append(cur[0])
            carry = _mv(m, [0] + cur[1:])
            cur = [(a + b) % P for a, b in zip(rc[HALF + r + 1], carry)] if r + 1 < PARTIAL \
                else carry
        residual = cur
        # Sparse factorisation, last round first.
        sparse = [None] * PARTIAL
        a = [list(r) for r in m]
        for r in reversed(range(PARTIAL)):
            hat = [row[1:] for row in a[1:]]
            hat_inv = _mat_inv(hat)
            w = a[0][1:]
            w_hat = [sum(w[k] * hat_inv[k][j] for k in range(WIDTH - 1)) % P
                     for j in range(WIDTH - 1)]
            v = [row[0] for row in a[1:]]
            sparse[r] = (a[0][0], tuple(w_hat), tuple(v))
            # diag(1, Â) moves one round back: A ← diag(1, Â) · M.
            d = [[int(i == j) for j in range(WIDTH)] for i in range(WIDTH)]
            for i in range(1, WIDTH):
                for j in range(1, WIDTH):
                    d[i][j] = hat[i - 1][j - 1]
            if r > 0:
                a = _mat_mul(d, m)
            else:
                first = [tuple(row) for row in hat]
        _K = (
            [tuple(row) for row in m],
            full,
            first,
            tuple(scal),
            sparse,
            tuple(residual),
        )
    return _K


def _full(x, rc, m):
    t = [(v + c) % P for v, c in zip(x, rc)]
    t = [v * v % P * v for v in t]
    return [sum(map(_mul, row, t)) % P for row in m]


def permute(state):
    m, full, first, scal, sparse, residual = _consts()
    if len(state) != WIDTH:
        raise ValueError("state must have 24 elements")
    for v in state:
        if not 0 <= v < P:
            raise ValueError("non-canonical field element")
    x = list(state)
    for r in range(HALF):
        x = _full(x, full[r], m)
    # Partial rounds: diag(1, Â_0), then per round the scalar constant, the S-box on x[0] and
    # the sparse matrix [[a, ŵ^T], [v, I]].
    x0 = x[0]
    xs = [sum(map(_mul, row, x[1:])) % P for row in first]
    for k, (a, w_hat, v) in zip(scal, sparse):
        t = (x0 + k) % P
        t = t * t % P * t
        x0 = (a * t + sum(map(_mul, w_hat, xs))) % P
        xs = [(y + t * vi) % P for y, vi in zip(xs, v)]
    x = [(y + r) % P for y, r in zip([x0] + xs, residual)]
    for r in range(HALF, 2 * HALF):
        x = _full(x, full[r], m)
    return x


def compress(x):
    """f(x) = first13(pi(x) + x) (spec 01 §1.2, D371)."""
    out = permute(list(x))
    return [(out[i] + x[i]) % P for i in range(WIDE)]


def h2(a, b):
    """MD2 tree node (D371): f(f(a || b[0..11]) || b[11..13] || [DS_NODE] || 0^8)."""
    if len(a) != WIDE or len(b) != WIDE:
        raise ValueError("node inputs must be wide digests")
    h1 = compress(list(a) + list(b[:11]))
    return compress(h1 + list(b[11:]) + [_ref.DS_NODE] + [0] * 8)


def nf_leaf(v, u):
    """Nullifier-tree leaf f(v || [DS_NFLEAF] || u || 0^5) (spec 05 §5.3, D371)."""
    if len(v) != 9 or len(u) != 9:
        raise ValueError("nf_leaf inputs must be digests")
    return compress(list(v) + [_ref.DS_NFLEAF] + list(u) + [0] * 5)


def sponge12(xs):
    """Sponge12 as in kd_ref.poseidon1.sponge12 (rate 12, overwrite, no padding; V1 only)."""
    state = [0] * WIDTH
    for k in range(0, len(xs), 12):
        chunk = xs[k:k + 12]
        state[:len(chunk)] = chunk
        state = permute(state)
    return state[:12]


def sponge(ds, xs, out_len):
    """H(ds, x[]) as in kd_ref.poseidon1.sponge: rate 11, squeeze for 13 (D368)."""
    if out_len not in (9, 13):
        raise ValueError("out_len must be 9 or 13")
    xs = list(xs)
    for v in xs + [ds]:
        if not 0 <= v < P:
            raise ValueError("non-canonical field element")
    if len(xs) >= 1 << 24:
        raise ValueError("input too long")
    e = [ds, len(xs)] + xs
    state = [0] * WIDTH
    for k in range(0, len(e), 11):
        chunk = e[k:k + 11]
        state[:len(chunk)] = chunk
        state = permute(state)
    if out_len <= 11:
        return state[:out_len]
    return state[:11] + permute(state)[:out_len - 11]


def self_check():
    """Raise if the fast path disagrees with kd_ref.poseidon1 or the reference vectors."""
    import random
    c = _ref._load()
    for tv in c["test_vectors"]:
        if permute([v % P for v in tv["input"]]) != [v % P for v in tv["output"]]:
            raise AssertionError("fast Poseidon fails a reference test vector")
    rnd = random.Random(7)
    for _ in range(2):
        s = [rnd.randrange(P) for _ in range(WIDTH)]
        if permute(s) != _ref.permute(s):
            raise AssertionError("fast Poseidon differs from kd_ref.poseidon1")
    xs = [rnd.randrange(P) for _ in range(20)]
    for n in (0, 9, 10, 19, 20):
        for w in (9, 13):
            if sponge(5, xs[:n], w) != _ref.sponge(5, xs[:n], w):
                raise AssertionError("fast H differs")
    a = [rnd.randrange(P) for _ in range(WIDE)]
    b = [rnd.randrange(P) for _ in range(WIDE)]
    if h2(a, b) != _ref.h2(a, b):
        raise AssertionError("fast node differs")
    if nf_leaf(a[:9], b[:9]) != _ref.nf_leaf(a[:9], b[:9]):
        raise AssertionError("fast nf_leaf differs")
    return len(c["test_vectors"])
