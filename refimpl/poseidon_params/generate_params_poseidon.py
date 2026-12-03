#!/usr/bin/env python3
"""Python port of the Poseidon authors' parameter script (D191).

Source: `code/generate_params_poseidon.sage` of the Poseidon authors' reference repository
https://extgit.iaik.tugraz.at/krypto/hadeshash, commit 053a1390ebf248d40124f0084ccc8efa0c7317f5
(2023-05-02, file SHA-256 a451c8b8d8f1ba051c6825ace499591c29635241ef0da8e40a5e3de634ba8577),
Copyright (c) 2019 Graz University of Technology, MIT licence. The repository's README names this
script as the one to use for round numbers, round constants and matrices ("The scripts
`calc_round_numbers.py` and `generate_parameters_grain.sage` are deprecated").

The port follows the Sage script statement by statement for prime fields (`FIELD = 1`,
`SBOX = 0`): the round-number search with the security margin (including its in-loop update of
the loop variables), the Grain LFSR in self-shrinking mode, the round constants (rejection
sampling below p), the Cauchy matrix `M[i][j] = 1/(x_i + y_j)` from `2t` further Grain draws
reduced mod p (`F(grain_random_bits(n))`; the whole list is redrawn while it has duplicates, and
redrawn while some `x_i + y_j = 0`), resampled until Algorithms 1, 2, 3 of
Grassi-Rechberger-Schofnegger all pass, and the text of the parameter file
`poseidon_params_n{n}_t{t}_alpha{alpha}_M{M}.txt` byte for byte. Sage's `eigenspaces_right(
format='galois')` keeps only eigenvalues in F; they are the roots of the characteristic
polynomial in F_p, found here by gcd with x^p - x and Cantor-Zassenhaus splitting.

Usage (the Sage script's arguments):
  python3 -I generate_params_poseidon.py 1 0 31 24 3 128 0x7f000001 [--out FILE]
`--rounds R_F R_P` fixes the round numbers instead of searching (only to reproduce older
published parameter sets, whose script version had other round-number rules).
Stdlib only.
"""

import math
import random
import sys


# ---------------------------------------------------------------- linear algebra mod p

def identity(n):
    return [[int(i == j) for j in range(n)] for i in range(n)]


def mat_mul(a, b, p):
    bt = list(zip(*b))
    return [[sum(x * y for x, y in zip(r, c)) % p for c in bt] for r in a]


def mat_vec(a, v, p):
    return [sum(x * y for x, y in zip(r, v)) % p for r in a]


def rref(rows, ncols, p):
    m = [list(r) for r in rows]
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


def span(vectors, n, p):
    """Canonical (echelon) basis of the span; equal subspaces give equal lists."""
    return rref(vectors, n, p)[0] if vectors else []


def null_space(a, ncols, p):
    r, piv = rref(a, ncols, p) if a else ([], [])
    basis = []
    for f in (c for c in range(ncols) if c not in piv):
        x = [0] * ncols
        x[f] = 1
        for row, pc in zip(r, piv):
            x[pc] = (-row[f]) % p
        basis.append(x)
    return basis


def intersection(b1, b2, n, p):
    if not b1 or not b2:
        return []
    cols = [list(v) for v in b1] + [[(-x) % p for x in v] for v in b2]
    a = [[cols[k][i] for k in range(len(cols))] for i in range(n)]
    vecs = []
    for s in null_space(a, len(cols), p):
        x = [0] * n
        for k, v in enumerate(b1):
            if s[k]:
                x = [(xi + s[k] * vi) % p for xi, vi in zip(x, v)]
        vecs.append(x)
    return span(vecs, n, p)


# ---------------------------------------------------------------- polynomials mod p

def ptrim(f):
    f = list(f)
    while f and f[-1] == 0:
        f.pop()
    return f


def pmul(f, g, p):
    if not f or not g:
        return []
    r = [0] * (len(f) + len(g) - 1)
    for i, x in enumerate(f):
        if x:
            for j, y in enumerate(g):
                r[i + j] = (r[i + j] + x * y) % p
    return ptrim(r)


def pdivmod(f, g, p):
    f, g = ptrim(f), ptrim(g)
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


def pgcd(f, g, p):
    f, g = ptrim(f), ptrim(g)
    while g:
        f, g = g, pdivmod(f, g, p)[1]
    if f:
        iv = pow(f[-1], p - 2, p)
        f = [x * iv % p for x in f]
    return f


def ppowmod(base, e, m, p):
    r = [1]
    b = pdivmod(base, m, p)[1]
    while e:
        if e & 1:
            r = pdivmod(pmul(r, b, p), m, p)[1]
        b = pdivmod(pmul(b, b, p), m, p)[1]
        e >>= 1
    return r


def psub(f, g, p):
    n = max(len(f), len(g))
    return ptrim([((f[i] if i < len(f) else 0) - (g[i] if i < len(g) else 0)) % p
                  for i in range(n)])


def charpoly(a, p):
    """det(xI - a) (Faddeev-LeVerrier; n < p)."""
    n = len(a)
    c = [0] * (n + 1)
    c[n] = 1
    mk = identity(n)
    for k in range(1, n + 1):
        am = mat_mul(a, mk, p)
        c[n - k] = (-sum(am[i][i] for i in range(n)) * pow(k, p - 2, p)) % p
        mk = [[(am[i][j] + (c[n - k] if i == j else 0)) % p for j in range(n)] for i in range(n)]
    return c


def roots_in_field(f, p):
    """Distinct roots of f in F_p."""
    rng = random.Random(0)
    g = pgcd(f, psub(ppowmod([0, 1], p, f, p), [0, 1], p), p)

    def split(g):
        if len(g) <= 1:
            return []
        if len(g) == 2:
            return [(-g[0]) * pow(g[1], p - 2, p) % p]
        if p == 2:
            return [r for r in (0, 1) if sum(g[i] * r ** i for i in range(len(g))) % 2 == 0]
        while True:
            a = rng.randrange(p)
            h = pgcd(g, psub(ppowmod([a, 1], (p - 1) // 2, g, p), [1], p), p)
            if 1 < len(h) < len(g):
                return split(h) + split(pdivmod(g, h, p)[0])
    return sorted(split(g))


# ---------------------------------------------------------------- the script

class Params:
    """One run of the script (its global state)."""

    def __init__(self, field, sbox, field_size, num_cells, alpha, security_level, prime,
                 fixed_rounds=None):
        if field != 1 or sbox != 0:
            raise ValueError("only GF(p) with x^alpha is ported")
        self.FIELD, self.SBOX = field, sbox
        self.FIELD_SIZE, self.NUM_CELLS = field_size, num_cells
        self.ALPHA, self.SECURITY_LEVEL = alpha, security_level
        self.PRIME_NUMBER = prime
        if fixed_rounds is None:
            self.ROUND_NUMBERS = self.calc_final_numbers_fixed(prime, num_cells, alpha,
                                                               security_level, True)
        else:
            r_f, r_p = fixed_rounds
            self.ROUND_NUMBERS = [r_f, r_p, num_cells * r_f + r_p,
                                  field_size * num_cells * r_f
                                  + math.ceil(field_size * num_cells / num_cells) * r_p]
        self.R_F_FIXED, self.R_P_FIXED = self.ROUND_NUMBERS[0], self.ROUND_NUMBERS[1]
        self.lines = []

    # ---- round numbers

    def sat_inequiv_alpha(self, p, t, R_F, R_P, alpha, M):
        if alpha > 0:
            R_F_1 = 6 if M <= ((math.floor(math.log(p, 2) - ((alpha - 1) / 2.0))) * (t + 1)) else 10
            R_F_2 = 1 + math.ceil(math.log(2, alpha) * min(M, self.FIELD_SIZE)) \
                + math.ceil(math.log(t, alpha)) - R_P
            R_F_3 = (math.log(2, alpha) * min(M, math.log(p, 2))) - R_P
            R_F_4 = t - 1 + math.log(2, alpha) * min(M / float(t + 1), math.log(p, 2) / float(2)) - R_P
            R_F_5 = (t - 2 + (M / float(2 * math.log(alpha, 2))) - R_P) / float(t - 1)
            R_F_max = max(math.ceil(R_F_1), math.ceil(R_F_2), math.ceil(R_F_3),
                          math.ceil(R_F_4), math.ceil(R_F_5))
            # Addition due to https://eprint.iacr.org/2023/537.pdf
            r_temp = math.floor(t / 3.0)
            over = (R_F - 1) * t + R_P + r_temp + r_temp * (R_F / 2.0) + R_P + alpha
            under = r_temp * (R_F / 2.0) + R_P + alpha
            assert over == int(over) and under == int(under)
            binom_log = math.log(math.comb(int(over), int(under)), 2)
            if binom_log == math.inf:
                binom_log = M + 1
            cost_gb4 = math.ceil(2 * binom_log)
            return (R_F >= R_F_max) and (cost_gb4 >= M)
        raise ValueError("Invalid value for alpha!")

    @staticmethod
    def get_sbox_cost(R_F, R_P, N, t):
        return int(t * R_F + R_P)

    @staticmethod
    def get_size_cost(R_F, R_P, N, t):
        n = math.ceil(float(N) / t)
        return int((N * R_F) + (n * R_P))

    def find_FD_round_numbers(self, p, t, alpha, M, cost_function, security_margin):
        N = int(self.FIELD_SIZE * self.NUM_CELLS)
        R_P = 0
        R_F = 0
        min_cost = float("inf")
        max_cost_rf = 0
        for R_P_t in range(1, 500):
            for R_F_t in range(4, 100):
                if R_F_t % 2 == 0:
                    if self.sat_inequiv_alpha(p, t, R_F_t, R_P_t, alpha, M):
                        if security_margin:
                            # As in the script: the loop variables themselves are updated.
                            R_F_t += 2
                            R_P_t = int(math.ceil(float(R_P_t) * 1.075))
                        cost = cost_function(R_F_t, R_P_t, N, t)
                        if (cost < min_cost) or ((cost == min_cost) and (R_F_t < max_cost_rf)):
                            R_P = math.ceil(R_P_t)
                            R_F = math.ceil(R_F_t)
                            min_cost = cost
                            max_cost_rf = R_F
        return (int(R_F), int(R_P))

    def calc_final_numbers_fixed(self, p, t, alpha, M, security_margin):
        N = int(self.FIELD_SIZE * self.NUM_CELLS)
        (R_F, R_P) = self.find_FD_round_numbers(p, t, alpha, M, self.get_sbox_cost,
                                                 security_margin)
        return [R_F, R_P, self.get_sbox_cost(R_F, R_P, N, t), self.get_size_cost(R_F, R_P, N, t)]

    # ---- Grain LFSR

    def init_generator(self):
        bits = (bin(self.FIELD)[2:].zfill(2) + bin(self.SBOX)[2:].zfill(4)
                + bin(self.FIELD_SIZE)[2:].zfill(12) + bin(self.NUM_CELLS)[2:].zfill(12)
                + bin(self.R_F_FIXED)[2:].zfill(10) + bin(self.R_P_FIXED)[2:].zfill(10))
        self.seq = [int(b) for b in bits] + [1] * 30
        assert len(self.seq) == 80
        self.gen = self.grain_sr_generator()

    def grain_sr_generator(self):
        b = self.seq

        def clock():
            nb = b[62] ^ b[51] ^ b[38] ^ b[23] ^ b[13] ^ b[0]
            b.pop(0)
            b.append(nb)
            return nb

        for _ in range(0, 160):
            clock()
        while True:
            new_bit = clock()
            while new_bit == 0:
                clock()
                new_bit = clock()
            yield clock()

    def grain_random_bits(self, num_bits):
        random_bits = [next(self.gen) for _ in range(0, num_bits)]
        return int("".join(str(i) for i in random_bits), 2)

    def generate_constants(self):
        n, p = self.FIELD_SIZE, self.PRIME_NUMBER
        out = []
        for _ in range(0, (self.R_F_FIXED + self.R_P_FIXED) * self.NUM_CELLS):
            r = self.grain_random_bits(n)
            while r >= p:
                r = self.grain_random_bits(n)
            out.append(r)
        return out

    # ---- matrix

    def create_mds_p(self):
        n, t, p = self.FIELD_SIZE, self.NUM_CELLS, self.PRIME_NUMBER
        while True:
            flag = True
            rand_list = [self.grain_random_bits(n) % p for _ in range(0, 2 * t)]
            while len(rand_list) != len(set(rand_list)):
                rand_list = [self.grain_random_bits(n) % p for _ in range(0, 2 * t)]
            xs, ys = rand_list[:t], rand_list[t:]
            m = [[0] * t for _ in range(t)]
            for i in range(0, t):
                for j in range(0, t):
                    if (not flag) or (xs[i] + ys[j]) % p == 0:
                        flag = False
                    else:
                        m[i][j] = pow((xs[i] + ys[j]) % p, p - 2, p)
            if not flag:
                continue
            self.xs, self.ys = xs, ys
            return m

    def generate_vectorspace(self, round_num, m_round, t):
        p, s = self.PRIME_NUMBER, 1
        full = identity(t)
        if round_num == 0:
            return full
        if round_num == 1:
            return span(full[s:], t, p)
        rows = []
        for i in range(0, round_num - 1):
            for j in range(0, s):
                rows.append(m_round[i][j][s:])
        ker = null_space(rows, t - s, p)
        return span([[0] * s + v for v in ker], t, p)

    def algorithm_1(self, m, t):
        p, s = self.PRIME_NUMBER, 1
        r = math.floor((t - s) / float(s))
        m_round = [m]
        for _ in range(1, t + 1):
            m_round.append(mat_mul(m_round[-1], m, p))  # M^(j + 1)
        for i in range(1, r + 1):
            mat_test = m_round[i - 1]
            entry = mat_test[0][0]
            if all(mat_test[a][b] == (entry if a == b else 0) for a in range(t) for b in range(t)):
                return [False, 1]
            sp = self.generate_vectorspace(i, m_round, t)
            basis_vectors = []
            for lam in roots_in_field(charpoly(mat_test, p), p):
                eig = null_space([[(mat_test[a][b] - (lam if a == b else 0)) % p
                                   for b in range(t)] for a in range(t)], t, p)
                basis_vectors += intersection(sp, eig, t, p)
            is_ = span(basis_vectors, t, p)
            if len(is_) >= 1 and len(is_) != t:
                return [False, 2]
            for j in range(1, i + 1):
                if span([mat_vec(m_round[j - 1], v, p) for v in sp], t, p) == sp:
                    return [False, 3]
        return [True, 0]

    def algorithm_2(self, m, t):
        p, s = self.PRIME_NUMBER, 1
        full = identity(t)
        for i_s in [(0,)]:  # list(powerset(range(0, s)))[1:] for s = 1
            test_next = False
            new_basis = [full[l] for l in i_s]
            is_ = span(new_basis, t, p)
            new_basis += [full[i] for i in range(s, t)]
            full_iota_space = span(new_basis, t, p)
            for l in i_s:
                v = full[l]
                while True:
                    delta = len(is_)
                    v = mat_vec(m, v, p)
                    is_ = span(is_ + [v], t, p)
                    if len(is_) == t or intersection(is_, full_iota_space, t, p) != is_:
                        test_next = True
                        break
                    if len(is_) <= delta:
                        break
                if test_next:
                    break
            if test_next:
                continue
            return [False, [is_, i_s]]
        return [True, None]

    def algorithm_3(self, m, t):
        p = self.PRIME_NUMBER
        mr = m
        for r in range(2, 4 * t + 1):
            mr = mat_mul(mr, m, p)
            if not self.algorithm_2(mr, t)[0]:
                return [False, None]
        return [True, None]

    def generate_matrix(self):
        t = self.NUM_CELLS
        self.attempts = 1
        m = self.create_mds_p()
        r1, r2, r3 = self.algorithm_1(m, t), self.algorithm_2(m, t), self.algorithm_3(m, t)
        while not r1[0] or not r2[0] or not r3[0]:
            self.attempts += 1
            m = self.create_mds_p()
            r1, r2, r3 = self.algorithm_1(m, t), self.algorithm_2(m, t), self.algorithm_3(m, t)
        self.results = (r1, r2, r3)
        return m

    # ---- the run and the parameter file

    def run(self):
        n, t = self.FIELD_SIZE, self.NUM_CELLS
        w = self.lines.append
        w("Params: n=%d, t=%d, alpha=%d, M=%d, R_F=%d, R_P=%d\n"
          % (n, t, self.ALPHA, self.SECURITY_LEVEL, self.R_F_FIXED, self.R_P_FIXED))
        w("Modulus = %d\n" % self.PRIME_NUMBER)
        w("Number of S-boxes: %d\n" % self.ROUND_NUMBERS[2])
        self.init_generator()
        self.round_constants = self.generate_constants()
        w("Number of round constants: " + str(len(self.round_constants)) + "\n")
        w("Round constants for GF(p):\n")
        hex_length = int(math.ceil(float(n) / 4)) + 2
        w(str(["{0:#0{1}x}".format(e, hex_length) for e in self.round_constants]) + "\n")
        self.mds = self.generate_matrix()
        r1, r2, r3 = self.results
        w("n: " + str(n) + "\n")
        w("t: " + str(t) + "\n")
        w("N: " + str(n * t) + "\n")
        w("Result Algorithm 1:\n" + str(r1) + "\n")
        w("Result Algorithm 2:\n" + str(r2) + "\n")
        w("Result Algorithm 3:\n" + str(r3) + "\n")
        w("Prime number: " + hex(self.PRIME_NUMBER) + "\n")
        ms = "["
        for i in range(0, t):
            ms += str(["{0:#0{1}x}".format(int(e), hex_length) for e in self.mds[i]])
            if i < (t - 1):
                ms += ","
        ms += "]"
        w("MDS matrix:\n" + str(ms))
        return "".join(self.lines)

    def file_name(self):
        return "poseidon_params_n%d_t%d_alpha%d_M%d.txt" % (
            self.FIELD_SIZE, self.NUM_CELLS, self.ALPHA, self.SECURITY_LEVEL)


def permute(state, round_constants, mds, r_f, r_p, alpha, p):
    """The authors' textbook permutation (`perm` / `perm_original` of their reference files):
    every round adds t constants; full rounds raise every element to alpha, partial rounds only
    element 0; then state = M * state."""
    t = len(state)
    x = list(state)
    k = 0
    for r in range(r_f + r_p):
        x = [(v + round_constants[k + i]) % p for i, v in enumerate(x)]
        k += t
        if r < r_f // 2 or r >= r_f // 2 + r_p:
            x = [pow(v, alpha, p) for v in x]
        else:
            x[0] = pow(x[0], alpha, p)
        x = mat_vec(mds, x, p)
    return x


def main(argv):
    out = None
    rounds = None
    if "--out" in argv:
        i = argv.index("--out")
        out = argv[i + 1]
        argv = argv[:i] + argv[i + 2:]
    if "--rounds" in argv:
        i = argv.index("--rounds")
        rounds = (int(argv[i + 1]), int(argv[i + 2]))
        argv = argv[:i] + argv[i + 3:]
    if len(argv) < 7:
        print("Usage: <script> <field> <s_box> <field_size> <num_cells> <alpha> "
              "<security_level> <modulus_hex> [--rounds R_F R_P] [--out FILE]")
        return 2
    prm = Params(int(argv[0]), int(argv[1]), int(argv[2]), int(argv[3]), int(argv[4]),
                 int(argv[5]), int(argv[6], 16), rounds)
    text = prm.run()
    with open(out or prm.file_name(), "w", newline="") as f:
        f.write(text)
    print("Params: n=%d, t=%d, alpha=%d, M=%d, R_F=%d, R_P=%d" % (
        prm.FIELD_SIZE, prm.NUM_CELLS, prm.ALPHA, prm.SECURITY_LEVEL, prm.R_F_FIXED,
        prm.R_P_FIXED))
    print("matrix attempts:", prm.attempts, "->", out or prm.file_name())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
