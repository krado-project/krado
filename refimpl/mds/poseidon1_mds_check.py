#!/usr/bin/env python3
"""Provenance and structural checks of Plonky3's KoalaBear width-24 Poseidon1 matrix
(D191; report: docs/reviews/poseidon1-mds-provenance.md). The first draft of D191 used it; it is
not MDS over KoalaBear, and krado uses the Poseidon authors' Cauchy matrix instead (checked by
refimpl/poseidon_params/; the last section here re-checks its construction).

The matrix M is Plonky3's `MDSKoalaBearData::MATRIX_CIRC_MDS_24_COL`, a 24 x 24 circulant
(M[i][j] = c[(j - i) mod 24], c the first row, `PLONKY3_ROW` below). Stdlib only; run with
`python3 -I refimpl/mds/poseidon1_mds_check.py [--minors K] [--quick]`.

Sections (each prints PASS / FAIL / INFO lines; exit status 0 iff no FAIL):

  provenance   the first row equals, entry for entry, Plonky3's BabyBear matrix
               `MATRIX_CIRC_MDS_24_BABYBEAR` (Plonky3 PR #61, 2023, "from Ulrich Haboeck's
               database"), copied into `koala-bear/src/mds.rs` by Plonky3 PR #1397 (2026-03-05).
  basics       entries canonical, det(M) != 0, M^-1 circulant (first row printed).
  mds          NOT MDS over KoalaBear: singular 7 x 7 minors of M^-1 found by refimpl/mds/minors.c
               (exhaustive search, report §3) are re-checked here, with the complementary
               singular 17 x 17 minors of M (Jacobi) and a vector x with wt(x) = 17,
               wt(Mx) = 7 (branch number <= 24 = t, MDS would be 25). Reported as FAIL.
  minors       every k x k minor of M and of M^-1 for k <= K (default 3; Jacobi: a k x k minor
               of M^-1 vanishes iff the complementary (24 - k) x (24 - k) minor of M does), so
               sizes 1..K and 24-K..24 of M are proved non-singular. Circulant symmetry:
               det M[I + s, J + s] = det M[I, J], so only row sets containing 0 are visited.
               Sizes 4..7 were searched exhaustively by refimpl/mds/minors.c (results in the
               report); the middle sizes are NOT covered by any proof here.
  grs21        Algorithms 1, 2, 3 of Grassi-Rechberger-Schofnegger, "Proving Resistance Against
               Infinitely Long Subspace Trails: How to Choose the Linear Layer" (ToSC 2021(2)),
               as in the Poseidon reference parameter script (s = 1 S-box per partial round).
  invariants   characteristic polynomial of M: square-free (24 distinct eigenvalues), factor
               degrees over F_p; observability and controllability of (M^l, e_0) for
               l = 1..4t (no non-zero M^l-invariant subspace inside {x_0 = 0}, none containing
               e_0 other than the whole space): the exact criteria for invariant subspace
               trails through the partial rounds with one S-box.
  cauchy       the authors' Cauchy matrix of the constants file: distinct points, no zero
               x_i + y_j (so MDS by construction), rows = 1/(x_i + y_j), Algorithms 1-2 and the
               invariant-subspace ranks.
  rounds       the Poseidon round-number inequalities (ePrint 2019/458 §5.5, with the
               ePrint 2023/537 Groebner term of the reference script) give (R_F, R_P) = (8, 23)
               for p = KoalaBear, t = 24, alpha = 3, M = 128 bits.
"""

import itertools
import json
import math
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CONSTS = os.path.join(ROOT, "crates/kd-crypto/tests/vectors/poseidon1_koalabear_w24_constants.json")

P = 2**31 - 2**24 + 1  # KoalaBear
BABYBEAR = 2**31 - 2**27 + 1
T = 24

# Plonky3 commit 7fb73b897d04e928138c58b51e5b0755be7d634b (PR #61, "Circulant MDS matrices",
# 2023-08-20), mds/src/babybear.rs: MATRIX_CIRC_MDS_24_BABYBEAR, "from Ulrich Haboeck's database".
BABYBEAR_DATABASE_ROW = PLONKY3_ROW = [
    0x2D0AAAAB, 0x64850517, 0x17F5551D, 0x04ECBEB5, 0x6D91A8D5, 0x60703026,
    0x18D6F3CA, 0x729601A7, 0x77CDA9E2, 0x3C0F5038, 0x26D52A61, 0x0360405D,
    0x68FC71C8, 0x2495A71D, 0x5D57AFC2, 0x1689DD98, 0x3C2C3DBE, 0x0C23DC41,
    0x0524C7F2, 0x6BE4DF69, 0x0A6E572C, 0x5C7790FA, 0x17E118F6, 0x0878A07F,
]

# Singular 7 x 7 minors (I, J) of M^-1 found by minors.c (rows I, columns J; one representative
# per circulant orbit as reported). Each gives the singular 17 x 17 minor M[J^c, I^c].
# The search over all 7 x 7 minors of M^-1 found exactly these 4 orbits (28 reports).
SINGULAR_MINV_7 = [
    ((0, 1, 3, 4, 8, 13, 21), (1, 5, 7, 8, 10, 16, 18)),
    ((0, 1, 3, 7, 14, 16, 22), (0, 4, 5, 7, 8, 11, 19)),
    ((0, 1, 3, 13, 15, 18, 20), (2, 3, 8, 9, 17, 21, 22)),
    ((0, 1, 5, 6, 10, 18, 19), (0, 2, 3, 7, 9, 12, 14)),
]

FAILS = []


def out(status, section, msg):
    print("%-4s %-10s %s" % (status, section, msg))
    if status == "FAIL":
        FAILS.append((section, msg))


# ---------------------------------------------------------------- linear algebra mod p

def circulant(row, p=P):
    t = len(row)
    return [[row[(j - i) % t] % p for j in range(t)] for i in range(t)]


def mat_mul(a, b, p=P):
    bt = list(zip(*b))
    return [[sum(x * y for x, y in zip(r, c)) % p for c in bt] for r in a]


def mat_vec(a, v, p=P):
    return [sum(x * y for x, y in zip(r, v)) % p for r in a]


def vec_mat(v, a, p=P):
    return [sum(v[k] * a[k][j] for k in range(len(v))) % p for j in range(len(a[0]))]


def identity(n):
    return [[int(i == j) for j in range(n)] for i in range(n)]


def mat_pow(a, e, p=P):
    r = identity(len(a))
    b = [row[:] for row in a]
    while e:
        if e & 1:
            r = mat_mul(r, b, p)
        b = mat_mul(b, b, p)
        e >>= 1
    return r


def rref(rows, ncols, p=P):
    """Row-reduced echelon form; returns (rows, pivot columns)."""
    m = [r[:] for r in rows]
    piv = []
    rk = 0
    for c in range(ncols):
        k = next((i for i in range(rk, len(m)) if m[i][c] % p), None)
        if k is None:
            continue
        m[rk], m[k] = m[k], m[rk]
        iv = pow(m[rk][c], p - 2, p)
        m[rk] = [x * iv % p for x in m[rk]]
        for i in range(len(m)):
            if i != rk and m[i][c]:
                f = m[i][c]
                m[i] = [(x - f * y) % p for x, y in zip(m[i], m[rk])]
        piv.append(c)
        rk += 1
        if rk == len(m):
            break
    return m[:rk], piv


def rank(rows, ncols, p=P):
    return len(rref(rows, ncols, p)[0]) if rows else 0


def span(vectors, n, p=P):
    """Canonical basis (RREF rows) of the span."""
    return rref(vectors, n, p)[0] if vectors else []


def null_space(a, ncols, p=P):
    """Basis of {x : a x = 0}."""
    r, piv = rref(a, ncols, p) if a else ([], [])
    free = [c for c in range(ncols) if c not in piv]
    basis = []
    for f in free:
        x = [0] * ncols
        x[f] = 1
        for row, pc in zip(r, piv):
            x[pc] = (-row[f]) % p
        basis.append(x)
    return basis


def intersection(b1, b2, n, p=P):
    """Basis of span(b1) ∩ span(b2)."""
    if not b1 or not b2:
        return []
    # x = sum a_i b1_i = sum c_j b2_j  <=>  [b1^T | -b2^T] (a, c) = 0
    cols = [list(v) for v in b1] + [[(-x) % p for x in v] for v in b2]
    a = [[cols[k][i] for k in range(len(cols))] for i in range(n)]
    sol = null_space(a, len(cols), p)
    vecs = []
    for s in sol:
        x = [0] * n
        for k, v in enumerate(b1):
            if s[k]:
                x = [(xi + s[k] * vi) % p for xi, vi in zip(x, v)]
        vecs.append(x)
    return span(vecs, n, p)


def det(a, p=P):
    a = [r[:] for r in a]
    n = len(a)
    d = 1
    for c in range(n):
        k = next((r for r in range(c, n) if a[r][c] % p), None)
        if k is None:
            return 0
        if k != c:
            a[c], a[k] = a[k], a[c]
            d = -d
        d = d * a[c][c] % p
        iv = pow(a[c][c], p - 2, p)
        for r in range(c + 1, n):
            f = a[r][c] * iv % p
            if f:
                a[r] = [(x - f * y) % p for x, y in zip(a[r], a[c])]
    return d % p


def inverse(a, p=P):
    n = len(a)
    r, piv = rref([row + identity(n)[i] for i, row in enumerate(a)], 2 * n, p)
    assert piv[:n] == list(range(n)), "singular"
    return [row[n:] for row in r]


# ---------------------------------------------------------------- polynomials mod p
# Lists of coefficients, lowest degree first, no trailing zeros (zero polynomial = []).

def ptrim(f):
    f = list(f)
    while f and f[-1] == 0:
        f.pop()
    return f


def pmul(f, g, p=P):
    if not f or not g:
        return []
    r = [0] * (len(f) + len(g) - 1)
    for i, x in enumerate(f):
        if x:
            for j, y in enumerate(g):
                r[i + j] = (r[i + j] + x * y) % p
    return ptrim(r)


def pdivmod(f, g, p=P):
    f = ptrim(f)
    g = ptrim(g)
    q = [0] * max(0, len(f) - len(g) + 1)
    iv = pow(g[-1], p - 2, p)
    while len(f) >= len(g) and f:
        c = f[-1] * iv % p
        s = len(f) - len(g)
        q[s] = c
        for i, y in enumerate(g):
            f[s + i] = (f[s + i] - c * y) % p
        f = ptrim(f)
    return ptrim(q), f


def pmod(f, g, p=P):
    return pdivmod(f, g, p)[1]


def pgcd(f, g, p=P):
    f, g = ptrim(f), ptrim(g)
    while g:
        f, g = g, pmod(f, g, p)
    if f:
        iv = pow(f[-1], p - 2, p)
        f = [x * iv % p for x in f]
    return f


def ppowmod(base, e, m, p=P):
    r = [1]
    b = pmod(base, m, p)
    while e:
        if e & 1:
            r = pmod(pmul(r, b, p), m, p)
        b = pmod(pmul(b, b, p), m, p)
        e >>= 1
    return r


def psub(f, g, p=P):
    n = max(len(f), len(g))
    return ptrim([((f[i] if i < len(f) else 0) - (g[i] if i < len(g) else 0)) % p
                  for i in range(n)])


def pderiv(f, p=P):
    return ptrim([i * f[i] % p for i in range(1, len(f))])


def charpoly(a, p=P):
    """Characteristic polynomial det(xI - a) by Faddeev-LeVerrier (n < p)."""
    n = len(a)
    c = [0] * (n + 1)
    c[n] = 1
    mk = identity(n)
    for k in range(1, n + 1):
        am = mat_mul(a, mk, p)
        tr = sum(am[i][i] for i in range(n)) % p
        c[n - k] = (-tr * pow(k, p - 2, p)) % p
        mk = [[(am[i][j] + (c[n - k] if i == j else 0)) % p for j in range(n)]
              for i in range(n)]
    return c


def distinct_degree(f, p=P):
    """[(d, product of the irreducible factors of degree d)] of a square-free monic f."""
    res = []
    x = [0, 1]
    h = x
    d = 0
    f = ptrim(f)
    while len(f) - 1 >= 2 * (d + 1):
        d += 1
        h = ppowmod(h, p, f, p)  # x^(p^d) mod f
        g = pgcd(f, psub(h, x, p), p)
        if len(g) > 1:
            res.append((d, g))
            f = pdivmod(f, g, p)[0]
            h = pmod(h, f, p)
    if len(f) > 1:
        res.append((len(f) - 1, f))
    return res


def roots(f, p=P, rng=random.Random(5)):
    """Roots in F_p of a monic f (Cantor-Zassenhaus on gcd(f, x^p - x))."""
    g = pgcd(f, psub(ppowmod([0, 1], p, f, p), [0, 1], p), p)

    def split(g):
        if len(g) <= 1:
            return []
        if len(g) == 2:
            return [(-g[0]) * pow(g[1], p - 2, p) % p]
        while True:
            a = rng.randrange(p)
            h = pgcd(g, psub(ppowmod([a, 1], (p - 1) // 2, g, p), [1], p), p)
            if 1 < len(h) < len(g):
                return split(h) + split(pdivmod(g, h, p)[0])
    return sorted(split(g))


# ---------------------------------------------------------------- GRS21 algorithms

def generate_vectorspace(round_num, m_round, t, p=P):
    """S_i of Algorithm 1: vectors with x_0 = 0 that keep x_0 = 0 for i - 1 more rounds."""
    s = 1
    full = identity(t)
    if round_num == 0:
        return full
    if round_num == 1:
        return full[s:]
    rows = []
    for i in range(round_num - 1):
        for j in range(s):
            rows.append(m_round[i][j][s:])
    ker = null_space(rows, t - s, p)
    return span([[0] * s + v for v in ker], t, p)


def algorithm_1(m, t, p=P):
    s = 1
    r = (t - s) // s
    m_round = [mat_pow(m, j + 1, p) for j in range(t + 1)]
    full = identity(t)
    for i in range(1, r + 1):
        mat_test = m_round[i - 1]  # M^i
        e = mat_test[0][0]
        if all(mat_test[a][b] == (e if a == b else 0) for a in range(t) for b in range(t)):
            return False, "M^%d is a scalar matrix" % i
        sp = generate_vectorspace(i, m_round, t, p)
        basis = []
        for lam in roots(charpoly(mat_test, p), p):
            eig = null_space([[(mat_test[a][b] - (lam if a == b else 0)) % p for b in range(t)]
                              for a in range(t)], t, p)
            basis += intersection(sp, eig, t, p)
        is_ = span(basis, t, p)
        if len(is_) >= 1 and len(is_) != t:
            return False, "round %d: S_i meets an eigenspace of M^%d (dim %d)" % (i, i, len(is_))
        for j in range(1, i + 1):
            mj = m_round[j - 1]
            moved = span([mat_vec(mj, v, p) for v in sp], t, p)
            if moved == sp:
                return False, "round %d: S_i is invariant under M^%d" % (i, j)
    del full
    return True, "no subspace S_i (i <= %d) meets an F_p-eigenspace of M^i or is M^j-invariant" % r


def algorithm_2(m, t, p=P):
    s = 1
    full = identity(t)
    for i_s in [(0,)]:  # non-empty subsets of {0, ..., s - 1}; s = 1
        test_next = False
        is_ = span([full[l] for l in i_s], t, p)
        full_iota = span([full[l] for l in i_s] + full[s:], t, p)
        for l in i_s:
            v = full[l]
            while True:
                delta = len(is_)
                v = mat_vec(m, v, p)
                is_ = span(is_ + [v], t, p)
                if len(is_) == t or intersection(is_, full_iota, t, p) != is_:
                    test_next = True
                    break
                if len(is_) <= delta:
                    break
            if test_next:
                break
        if test_next:
            continue
        return False, "invariant subspace of dimension %d containing e_%s" % (len(is_), i_s)
    return True, "the M-orbit of e_0 spans F_p^%d" % t


def algorithm_3(m, t, p=P):
    l = 4 * t
    mr = m
    for r in range(2, l + 1):
        mr = mat_mul(mr, m, p)
        ok, why = algorithm_2(mr, t, p)
        if not ok:
            return False, "M^%d: %s" % (r, why)
    return True, "Algorithm 2 passes for M^r, r = 2..%d" % l


# ---------------------------------------------------------------- round numbers

def sat_inequalities(p, t, r_f, r_p, alpha, m_sec):
    """The security inequalities of the Poseidon reference round-number script
    (ePrint 2019/458 §5.5: statistical, interpolation, three Groebner bounds; plus the
    ePrint 2023/537 binomial Groebner term). Floating point: an offline analysis, not
    consensus code."""
    n = math.ceil(math.log(p, 2))
    r_f_1 = 6 if m_sec <= (math.floor(math.log(p, 2) - ((alpha - 1) / 2.0))) * (t + 1) else 10
    r_f_2 = 1 + math.ceil(math.log(2, alpha) * min(m_sec, n)) + math.ceil(math.log(t, alpha)) - r_p
    r_f_3 = (math.log(2, alpha) * min(m_sec, math.log(p, 2))) - r_p
    r_f_4 = t - 1 + math.log(2, alpha) * min(m_sec / float(t + 1), math.log(p, 2) / 2.0) - r_p
    r_f_5 = (t - 2 + (m_sec / float(2 * math.log(alpha, 2))) - r_p) / float(t - 1)
    r_f_max = max(math.ceil(r_f_1), math.ceil(r_f_2), math.ceil(r_f_3), math.ceil(r_f_4),
                  math.ceil(r_f_5))
    r_temp = math.floor(t / 3.0)
    over = (r_f - 1) * t + r_p + r_temp + r_temp * (r_f / 2.0) + r_p + alpha
    under = r_temp * (r_f / 2.0) + r_p + alpha
    binom_log = math.log(math.comb(int(over), int(under)), 2)
    cost_gb4 = math.ceil(2 * binom_log)
    return r_f >= r_f_max and cost_gb4 >= m_sec


def round_numbers(p, t, alpha, m_sec=128):
    best = None
    for r_p in range(1, 500):
        for r_f in range(4, 100, 2):
            if sat_inequalities(p, t, r_f, r_p, alpha, m_sec):
                cand = (t * (r_f + 2) + math.ceil(r_p * 1.075), r_f + 2, math.ceil(r_p * 1.075))
                if best is None or cand < best:
                    best = cand
                break
    return best[1], best[2]


# ---------------------------------------------------------------- checks

def minors_of(m, k, p=P):
    """(number of row-set representatives, singular (I, J) found) over all k x k minors."""
    bad = []
    reps = 0
    for rest in itertools.combinations(range(1, T), k - 1):
        rows_i = (0,) + rest
        reps += 1
        sub = [m[i] for i in rows_i]
        for cols_j in itertools.combinations(range(T), k):
            if det([[r[j] for j in cols_j] for r in sub], p) == 0:
                bad.append((rows_i, cols_j))
    return reps, bad


def main(argv):
    max_minor = 3
    if "--minors" in argv:
        max_minor = int(argv[argv.index("--minors") + 1])
    quick = "--quick" in argv

    with open(CONSTS) as f:
        c = json.load(f)
    assert c["field"]["p"] == P and c["width"] == T
    row = PLONKY3_ROW  # also Plonky3's KoalaBear MATRIX_CIRC_MDS_24 (PR #1397)

    # provenance
    if row == BABYBEAR_DATABASE_ROW:
        out("INFO", "provenance", "first row == Plonky3 MATRIX_CIRC_MDS_24_BABYBEAR (PR #61, "
            "BabyBear p = 2^31 - 2^27 + 1), copied to KoalaBear by PR #1397")
    else:
        out("FAIL", "provenance", "first row differs from the documented BabyBear database row")
    out("INFO", "provenance", "entries < BabyBear p: %s; entries < KoalaBear p: %s"
        % (all(x < BABYBEAR for x in row), all(x < P for x in row)))

    # basics
    m = circulant(row)
    d = det(m)
    out("PASS" if d else "FAIL", "basics", "det(M) = %d" % d)
    minv = inverse(m)
    inv_row = minv[0]
    circ = minv == circulant(inv_row)
    out("PASS" if circ else "FAIL", "basics", "M^-1 is circulant, first row %s" % inv_row)
    out("INFO", "basics", "row sum (eigenvalue of (1, ..., 1)) = %d" % (sum(row) % P))

    # mds: the counterexamples
    for rows_i, cols_j in SINGULAR_MINV_7:
        d7 = det([[minv[i][j] for j in cols_j] for i in rows_i])
        rr = [r for r in range(T) if r not in cols_j]
        cc = [q for q in range(T) if q not in rows_i]
        d17 = det([[m[r][q] for q in cc] for r in rr])
        ker = null_space([[minv[i][j] for j in cols_j] for i in rows_i], len(cols_j))
        y = [0] * T
        for k, j in enumerate(cols_j):
            y[j] = ker[0][k]
        x = mat_vec(minv, y)
        ok = d7 == 0 and d17 == 0 and mat_vec(m, x) == y
        wx, wy = sum(1 for v in x if v), sum(1 for v in y if v)
        if ok:
            out("FAIL", "mds", "M is not MDS: det M^-1[%s, %s] = 0 = det M[J^c, I^c] (17 x 17); "
                "x = %s has wt(x) = %d, wt(Mx) = %d (sum %d < 25)"
                % (list(rows_i), list(cols_j), x, wx, wy, wx + wy))
        else:
            out("INFO", "mds", "recorded witness %s does not reproduce" % ((rows_i, cols_j),))

    # minors
    for k in range(1, max_minor + 1):
        for name, a in (("M", m), ("M^-1", minv)):
            reps, bad = minors_of(a, k)
            size = k if name == "M" else T - k
            if bad:
                out("FAIL", "minors", "%s: %d singular %dx%d minors (M size %d), first %s"
                    % (name, len(bad), k, k, size, bad[0]))
            else:
                out("PASS", "minors", "%s: every %dx%d minor non-singular (%d row-set "
                    "representatives x %d column sets; proves M size %d)"
                    % (name, k, k, reps, math.comb(T, k), size))

    # invariants
    f = charpoly(m)
    sqfree = len(pgcd(f, pderiv(f))) == 1
    out("PASS" if sqfree else "FAIL", "invariants",
        "charpoly(M) square-free (24 distinct eigenvalues in the algebraic closure): %s" % sqfree)
    degs = []
    for dd, g in distinct_degree(f):
        degs += [dd] * ((len(g) - 1) // dd)
    out("INFO", "invariants", "irreducible factor degrees of charpoly(M) over F_p: %s"
        % sorted(degs))
    out("INFO", "invariants", "eigenvalues of M in F_p: %s" % roots(f))
    e0 = [1] + [0] * (T - 1)
    worst_obs = worst_ctl = T
    ml = m
    for l in range(1, 4 * T + 1):
        if l > 1:
            ml = mat_mul(ml, m)
        obs = []
        v = e0
        for _ in range(T):
            obs.append(v)
            v = vec_mat(v, ml)
        ctl = []
        v = e0
        for _ in range(T):
            ctl.append(v)
            v = mat_vec(ml, v)
        ro, rc = rank(obs, T), rank(ctl, T)
        worst_obs, worst_ctl = min(worst_obs, ro), min(worst_ctl, rc)
        if ro < T or rc < T:
            out("FAIL", "invariants", "l = %d: observability rank %d, controllability rank %d"
                % (l, ro, rc))
        if quick and l >= 4:
            break
    out("PASS" if worst_obs == T else "FAIL", "invariants",
        "(M^l, e_0) observable for every l checked (min rank %d): no non-zero M^l-invariant "
        "subspace inside {x_0 = 0}" % worst_obs)
    out("PASS" if worst_ctl == T else "FAIL", "invariants",
        "(M^l, e_0) controllable for every l checked (min rank %d): no proper M^l-invariant "
        "subspace containing e_0" % worst_ctl)

    # GRS21
    for name, alg in (("1", algorithm_1), ("2", algorithm_2), ("3", algorithm_3)):
        if quick and name == "3":
            continue
        ok, why = alg(m, T)
        out("PASS" if ok else "FAIL", "grs21", "Algorithm %s: %s" % (name, why))

    # cauchy: the matrix krado uses (D191)
    xs, ys = c["mds_matrix"]["x"], c["mds_matrix"]["y"]
    ok = len(set(xs + ys)) == 2 * T and all((x + y) % P for x in xs for y in ys)
    out("PASS" if ok else "FAIL", "cauchy", "distinct points, no zero x_i + y_j: MDS by construction")
    cm = [[pow((x + y) % P, P - 2, P) for y in ys] for x in xs]
    out("PASS" if cm == c["mds_matrix"]["rows"] else "FAIL", "cauchy", "rows = 1/(x_i + y_j)")
    for name, alg in (("1", algorithm_1), ("2", algorithm_2)):
        okk, why = alg(cm, T)
        out("PASS" if okk else "FAIL", "cauchy", "Algorithm %s: %s" % (name, why))
    e0 = [1] + [0] * (T - 1)
    obs, ctl, v, w = [], [], e0, e0
    for _ in range(T):
        obs.append(v)
        ctl.append(w)
        v, w = vec_mat(v, cm), mat_vec(cm, w)
    out("PASS" if rank(obs, T) == T and rank(ctl, T) == T else "FAIL", "cauchy",
        "(M, e_0) observable and controllable")

    # round numbers
    rf, rp = round_numbers(P, T, 3)
    ok = (rf, rp) == (c["full_rounds"], c["partial_rounds"]) == (8, 23)
    out("PASS" if ok else "FAIL", "rounds", "Poseidon round-number rule: (R_F, R_P) = (%d, %d) "
        "for KoalaBear, t = 24, alpha = 3, 128 bits" % (rf, rp))

    print("%s: %d failure(s)" % ("FAILED" if FAILS else "ALL CHECKS PASSED", len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
