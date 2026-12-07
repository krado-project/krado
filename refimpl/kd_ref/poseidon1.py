"""KoalaBear field, the width-24 Poseidon (Poseidon1) permutation, Sponge12, the protocol sponge
H and H2 (spec 01 §1.1-1.2, D64, D191).

The permutation logic is written from the round-structure description in
crates/kd-crypto/tests/vectors/poseidon1_koalabear_w24_constants.json (textbook form of the
Poseidon paper, ePrint 2019/458: every round adds 24 constants, full rounds cube every element,
partial rounds only x[0], then the dense MDS matrix M); only the numeric constants (round
constants, the Cauchy points x, y of M) are loaded from that file. The round constants and the
Cauchy points are also re-generated here from the Grain LFSR of the Poseidon paper (Appendix F of
ePrint 2019/458; the authors' instance, D191: `regenerate_round_constants`,
`regenerate_cauchy_points`), and `_load` refuses a constants file they do not reproduce.
"""

import json
import os

P = 2130706433  # KoalaBear, 2^31 - 2^24 + 1
WIDTH = 24
RATE = 11  # D368
CAPACITY = 13
MAX_INPUT_LEN = 1 << 24  # len(x) < 2^24 (spec 01 §1.2)
DIGEST = 9  # D337
WIDE = 13  # D337, D369; also ok and pd (D338)
PROOF_DIGEST = 13  # D370
SPONGE12_RATE = 12  # V1 benchmark hash only
SPONGE12_OUT = 12
NODE_SPLIT = WIDTH - WIDE  # 11
FULL_ROUNDS = 8
PARTIAL_ROUNDS = 23
HALF_FULL = FULL_ROUNDS // 2

# Domain-separation constants (spec 01 §1.2).
DS_AK = 1
DS_NK = 2
DS_OK = 3
DS_PD = 4
DS_CM = 5
DS_NF = 6
DS_RHO = 7
DS_CBRHO = 8
DS_CBRCM = 9
DS_STMT = 16
DS_STMTROOT = 17
DS_STMTNODE = 18
DS_NFLEAF = 20  # element of the f input of a nullifier-tree leaf (D69, D371)
DS_NODE = 33  # element 15 of the second f block of the MD2 node (D371)

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CONSTANTS_PATH = os.path.join(
    _REPO, "crates", "kd-crypto", "tests", "vectors", "poseidon1_koalabear_w24_constants.json")

_C = None


# ---------------------------------------------------------------- Grain LFSR (round constants)

def _grain_bits(n, t, r_f, r_p):
    """The Grain LFSR of the Poseidon paper in self-shrinking mode: an 80-bit state seeded with
    field type (2 bits, 1 = prime field), S-box type (4 bits, 0 = x^alpha), n (12), t (12),
    R_F (10), R_P (10) and 30 one-bits (most significant bit first); feedback
    b_{i+80} = b_{i+62} + b_{i+51} + b_{i+38} + b_{i+23} + b_{i+13} + b_i; 160 warm-up clocks;
    output bits taken in pairs (a, b): b is output iff a = 1."""
    seed = "{:02b}{:04b}{:012b}{:012b}{:010b}{:010b}".format(1, 0, n, t, r_f, r_p) + "1" * 30
    state = [int(c) for c in seed]
    assert len(state) == 80

    def clock():
        new = state[0] ^ state[13] ^ state[23] ^ state[38] ^ state[51] ^ state[62]
        state.pop(0)
        state.append(new)
        return new

    for _ in range(160):
        clock()
    while True:
        a = clock()
        b = clock()
        if a:
            yield b


def _draw(bits, n):
    v = 0
    for _ in range(n):
        v = (v << 1) | next(bits)
    return v


def regenerate_round_constants(p=P, t=WIDTH, r_f=FULL_ROUNDS, r_p=PARTIAL_ROUNDS, bits=None):
    """(R_F + R_P) rounds x t constants: each one n = bitlen(p) bits from the Grain stream,
    most significant first, rejection-sampled below p (the Poseidon reference script)."""
    n = p.bit_length()
    if bits is None:
        bits = _grain_bits(n, t, r_f, r_p)
    out = []
    for _ in range(r_f + r_p):
        row = []
        while len(row) < t:
            v = _draw(bits, n)
            if v < p:
                row.append(v)
        out.append(row)
    return out


def regenerate_cauchy_points(p=P, t=WIDTH, r_f=FULL_ROUNDS, r_p=PARTIAL_ROUNDS):
    """The authors' Cauchy points: after the round constants, 2t further draws reduced mod p
    (not rejection-sampled), redrawn while two coincide or some x_i + y_j = 0; x first. (The
    script then checks the matrix with Algorithms 1-3 and would draw again on failure; for this
    instance the first matrix passes, which refimpl/poseidon_params checks.)"""
    n = p.bit_length()
    bits = _grain_bits(n, t, r_f, r_p)
    regenerate_round_constants(p, t, r_f, r_p, bits)
    while True:
        pts = [_draw(bits, n) % p for _ in range(2 * t)]
        while len(set(pts)) != len(pts):
            pts = [_draw(bits, n) % p for _ in range(2 * t)]
        xs, ys = pts[:t], pts[t:]
        if all((x + y) % p for x in xs for y in ys):
            return xs, ys


def _load():
    global _C
    if _C is None:
        with open(CONSTANTS_PATH, "r", encoding="utf-8") as f:
            d = json.load(f)
        if d["field"]["p"] != P or d["width"] != WIDTH or d["sbox_degree"] != 3:
            raise ValueError("unexpected Poseidon instance in constants file")
        if d["full_rounds"] != FULL_ROUNDS or d["partial_rounds"] != PARTIAL_ROUNDS:
            raise ValueError("round numbers must be R_F = 8, R_P = 23 (spec 01 §1.2)")
        rc = [[x % P for x in r] for r in d["round_constants"]]
        xs = [x % P for x in d["mds_matrix"]["x"]]
        ys = [y % P for y in d["mds_matrix"]["y"]]
        assert len(rc) == FULL_ROUNDS + PARTIAL_ROUNDS and all(len(r) == WIDTH for r in rc)
        assert len(xs) == WIDTH and len(ys) == WIDTH
        if rc != regenerate_round_constants():
            raise ValueError("round constants are not the Grain LFSR output (spec 01 §1.2)")
        if (xs, ys) != regenerate_cauchy_points():
            raise ValueError("Cauchy points are not the Grain LFSR output (spec 01 §1.2)")
        # M[i][j] = 1 / (x_i + y_j)
        m = [[pow((xs[i] + ys[j]) % P, P - 2, P) for j in range(WIDTH)] for i in range(WIDTH)]
        if d["mds_matrix"].get("rows") is not None and d["mds_matrix"]["rows"] != m:
            raise ValueError("matrix rows are not the Cauchy matrix of x, y")
        _C = {
            "rc": rc,
            "xs": xs,
            "ys": ys,
            "m": m,
            "test_vectors": d.get("test_vectors", []),
        }
    return _C


# ---------------------------------------------------------------- field

def fadd(a, b):
    return (a + b) % P


def fmul(a, b):
    return a * b % P


def check_felt(x):
    if not isinstance(x, int) or isinstance(x, bool) or not 0 <= x < P:
        raise ValueError("not a canonical field element: %r" % (x,))
    return x


# ---------------------------------------------------------------- permutation

def _mds(m, x):
    return [sum(m[i][j] * x[j] for j in range(WIDTH)) % P for i in range(WIDTH)]


def permute(state):
    """The Poseidon permutation pi on 24 canonical KoalaBear elements (textbook form)."""
    c = _load()
    if len(state) != WIDTH:
        raise ValueError("state must have 24 elements")
    x = [check_felt(v) for v in state]
    for r, rc in enumerate(c["rc"]):
        x = [(x[i] + rc[i]) % P for i in range(WIDTH)]
        if r < HALF_FULL or r >= HALF_FULL + PARTIAL_ROUNDS:
            x = [pow(v, 3, P) for v in x]
        else:
            x[0] = pow(x[0], 3, P)
        x = _mds(c["m"], x)
    return x


def self_test():
    """Check the permutation against the test vectors in the constants file."""
    c = _load()
    bad = []
    for tv in c["test_vectors"]:
        if permute(tv["input"]) != [x % P for x in tv["output"]]:
            bad.append(tv.get("source", "?"))
    return len(c["test_vectors"]), bad


# ---------------------------------------------------------------- hashes

def sponge(ds, xs, out_len):
    """H(ds, x[]) = Sponge11_w([ds, len(x)] || x), w in {9, 13} (spec 01 §1.2, D368).

    Rate 11, capacity 13, overwrite absorption, no padding, zero initial state; output
    state[0..w] for w <= 11, for w = 13 state[0..11] then one more permutation and its
    first two elements (the squeeze).
    """
    if out_len not in (DIGEST, WIDE):
        raise ValueError("out_len must be 9 or 13")
    check_felt(ds)
    xs = [check_felt(v) for v in xs]
    if len(xs) >= MAX_INPUT_LEN:
        raise ValueError("input too long")
    e = [ds, len(xs)] + xs
    state = [0] * WIDTH
    for k in range(0, len(e), RATE):
        for i, v in enumerate(e[k:k + RATE]):
            state[i] = v
        state = permute(state)
    if out_len <= RATE:
        return state[:out_len]
    return state[:RATE] + permute(state)[:out_len - RATE]


def compress(x):
    """f(x) = first13(pi(x) + x) on 24 elements (spec 01 §1.2, D371)."""
    if len(x) != WIDTH:
        raise ValueError("f input must be 24 elements")
    x = [check_felt(v) for v in x]
    out = permute(x)
    return [(out[i] + x[i]) % P for i in range(WIDE)]


def h2(a, b):
    """MD2 tree node (D371, [RISK]): f(f(a || b[0..11]) || b[11..13] || [DS_NODE] || 0^8)."""
    if len(a) != WIDE or len(b) != WIDE:
        raise ValueError("node inputs must be wide digests")
    h1 = compress(list(a) + list(b[:NODE_SPLIT]))
    return compress(h1 + list(b[NODE_SPLIT:]) + [DS_NODE] + [0] * 8)


def nf_leaf(v, u):
    """Nullifier-tree leaf f(v || [DS_NFLEAF] || u || 0^5) (spec 05 §5.3, D371)."""
    if len(v) != DIGEST or len(u) != DIGEST:
        raise ValueError("nf_leaf inputs must be digests")
    return compress(list(v) + [DS_NFLEAF] + list(u) + [0] * 5)


def sponge12(xs):
    """Sponge12(x[]) (spec 01 §1.2): rate 12, capacity 12, overwrite absorption, no padding.

    State starts all zero; chunks of 12 elements replace state[0..len(chunk)] (the rest of the
    state keeps its values) and each chunk is followed by one permutation. Nothing is absorbed
    or permuted after the last chunk; empty input returns the zero state prefix.
    """
    xs = [check_felt(v) for v in xs]
    state = [0] * WIDTH
    for k in range(0, len(xs), SPONGE12_RATE):
        chunk = xs[k:k + SPONGE12_RATE]
        for i, v in enumerate(chunk):
            state[i] = v
        state = permute(state)
    return state[:SPONGE12_OUT]


# ---------------------------------------------------------------- byte forms

def digest_to_bytes(d):
    return b"".join(check_felt(x).to_bytes(4, "little") for x in d)


def digest_from_bytes(b):
    b = bytes(b)
    if len(b) % 4:
        raise ValueError("digest bytes must be a multiple of 4")
    out = []
    for k in range(0, len(b), 4):
        x = int.from_bytes(b[k:k + 4], "little")
        if x >= P:
            raise ValueError("non-canonical digest")
        out.append(x)
    return out
