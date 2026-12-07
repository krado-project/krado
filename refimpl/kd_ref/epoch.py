"""Epoch-proof support computed natively (spec 04 §4.5.1, §4.5.3, §4.5.4, §4.5.7; 05 §5.7, §5.10).

Written from the specification only. Contents:

- the canonical transition-tree shape of `n` leaves: `d(n)`, the task level `K`, the
  positional payee list (level-major positions, the root last; the chain step is not a payee
  position, D145), `P(n)`, the work units of every position and `U(n)` (04 §4.5.3, §4.5.7;
  D83, D145);
- the positional payee digest `Y` (native computation of 04 §4.5.7);
- the split of a payout among the payee positions (05 §5.7, D81 amended by D83);
- packing v1: the canonical leaf count `n(E)` from per-block summaries (04 §4.5.3, 05 §5.10);
- header records `rec_h`, the record tree `P_E` and the header accumulator `A_E` (04 §4.5.1);
- the 58-element chain statement and its byte form (04 §4.5.4, 05 §5.10).

Standard library only; integer arithmetic only.
"""

from . import poseidon1_fast as pf
from .encoding import pack_fixed
from .poseidon1 import P

# ---------------------------------------------------------------- constants (05 §5.1, 01 §1.2)

PAYEE_DEPTH = 6
U_LEAF = 2
U_INNER = 5
U_CHAIN = 5
MAX_EPOCH_PAYEES = 128
MAX_DEPTH = 24
MAX_LEAF_COUNT = 1 << 23          # 1 <= n_leaves <= 2^23 (05 §5.10)
REC_SLOTS = 1024

DS_PREC = 22
DS_HIST = 23
DS_PAYEE = 24
DS_PRECNODE = 28

ZERO12 = (0,) * 13  # the zero proof digest (13 elements since D370; name kept)
# VK_C = S12(DS_VK, commit(C)), the digest of the pinned preprocessing commitment of the chain
# relation (04 §4.5.4-4.5.5; 13 elements / 52 bytes since D377): a consensus constant, pinned by
# the key generation of D394 (the same value as kd_consensus::params::VK_C, 4-byte little-endian
# elements daa80e3d ... ab5d2f71).
VK_C = (1024370906, 1817531400, 1340011575, 167343077, 1288842663, 1343743327, 786339379,
        167787208, 315178836, 1046510588, 2117141206, 301847999, 1898929579)


def S12(ds, xs):
    return tuple(pf.sponge(ds, list(xs), 13))


def limbs16(v, n):
    if not isinstance(v, int) or isinstance(v, bool) or not 0 <= v < 1 << (16 * n):
        raise ValueError("value out of range for %d 16-bit limbs: %r" % (n, v))
    return [(v >> (16 * k)) & 0xFFFF for k in range(n)]


def limbs16_u64(v):
    return limbs16(v, 4)


def limbs16_u128(v):
    return limbs16(v, 8)


def _ceil_shift(n, s):
    """ceil(n / 2^s) for n >= 0, s >= 0."""
    return (n + (1 << s) - 1) >> s


def check_leaf_count(n):
    if not isinstance(n, int) or isinstance(n, bool) or not 1 <= n <= MAX_LEAF_COUNT:
        raise ValueError("leaf count %r outside 1..2^23" % (n,))
    return n


# ---------------------------------------------------------------- tree shape and payee positions

def tree_depth(n):
    """d(n) = max(2, 1 + ceil(log2 n)): the level of the root (leaves are level 1)."""
    check_leaf_count(n)
    return max(2, 1 + (n - 1).bit_length())


def task_level(n):
    """K = max(1, d(n) - PAYEE_DEPTH)."""
    return max(1, tree_depth(n) - PAYEE_DEPTH)


def level_width(n, k):
    """Number of positions (k, i) of the canonical tree of n leaves: ceil(n / 2^(k-1))."""
    return _ceil_shift(n, k - 1)


def payee_count(n):
    """P(n) = sum_{k=K}^{d} ceil(n / 2^(k-1)) (no chain position, D145)."""
    d, K = tree_depth(n), task_level(n)
    return sum(level_width(n, k) for k in range(K, d + 1))


def payee_positions(n):
    """The payee positions in level-major order: [(k, i)] for the task and upper positions,
    the root (d, 0) last. The chain step is not a payee position (D145)."""
    d, K = tree_depth(n), task_level(n)
    return [(k, i) for k in range(K, d + 1) for i in range(level_width(n, k))]


def position_index(n, k, i):
    """Index of position (k, i) in the positional list (04 §4.5.7)."""
    d, K = tree_depth(n), task_level(n)
    if not K <= k <= d or not 0 <= i < level_width(n, k):
        raise ValueError("(%d, %d) is not a payee position for n = %d" % (k, i, n))
    return sum(level_width(n, kk) for kk in range(K, k)) + i


def task_units(K, c):
    """Units of a task position at level K with c leaves under it:
    U_LEAF * c + U_INNER * sum_{j=1}^{K-1} ceil(c / 2^j)."""
    return U_LEAF * c + U_INNER * sum(_ceil_shift(c, j) for j in range(1, K))


def position_units(n):
    """Work units of every payee position, in positional order (04 §4.5.7): the root position
    carries the chain step, U_INNER + U_CHAIN (D145)."""
    d, K = tree_depth(n), task_level(n)
    units = []
    for pos in payee_positions(n):
        if pos[0] == K:
            i = pos[1]
            c = min(1 << (K - 1), n - i * (1 << (K - 1)))
            units.append(task_units(K, c))
        elif pos == (d, 0):
            units.append(U_INNER + U_CHAIN)
        else:
            units.append(U_INNER)
    return units


def total_units(n):
    """U(n) = U_LEAF * n + U_INNER * sum_{k=2}^{d} ceil(n / 2^(k-1)) + U_CHAIN."""
    d = tree_depth(n)
    return U_LEAF * n + U_INNER * sum(level_width(n, k) for k in range(2, d + 1)) + U_CHAIN


def payee_digest(n, pds):
    """Native Y of 04 §4.5.7 from n and the positional list (P(n) wide digests of 13 elements, D338, D369): the
    chain statement's Y = S12(DS_PAYEE, pd(d, 0) || Y(d, 0)) reuses the root's pd (D145)."""
    d, K = tree_depth(n), task_level(n)
    pds = [tuple(x) for x in pds]
    if len(pds) != payee_count(n):
        raise ValueError("positional list of %d entries, P(n) = %d" % (len(pds), payee_count(n)))
    for x in pds:
        if len(x) != 13 or not all(0 <= v < P for v in x):
            raise ValueError("pd is not a canonical 13-element wide digest")
    at = 0
    w = level_width(n, K)
    level = [S12(DS_PAYEE, pds[at + i]) for i in range(w)]
    at += w
    for k in range(K + 1, d + 1):
        w = level_width(n, k)
        nxt = []
        for i in range(w):
            pd = list(pds[at + i])
            if 2 * i + 1 < len(level):
                nxt.append(S12(DS_PAYEE, pd + list(level[2 * i]) + list(level[2 * i + 1])))
            else:
                nxt.append(S12(DS_PAYEE, pd + list(level[2 * i])))
        level = nxt
        at += w
    assert len(level) == 1 and at == len(pds)
    return S12(DS_PAYEE, list(pds[-1]) + list(level[0]))


def split_payout(payout, units):
    """05 §5.7: v_p = floor(payout * u_p / U); the remainder to the smallest p with the most units."""
    if not units or any(u < 1 for u in units):
        raise ValueError("units must be a non-empty list of positive integers")
    U = sum(units)
    vals = [payout * u // U for u in units]
    r = payout - sum(vals)
    assert 0 <= r < len(units)
    vals[units.index(max(units))] += r
    return vals


def payee_split(payout, n):
    return split_payout(payout, position_units(n))


# ---------------------------------------------------------------- packing v1 (04 §4.5.3)

UNIT_B, UNIT_C, UNIT_T2, UNIT_T8 = "B", "C", "T2", "T8"
TEMPLATES = {
    "L2": (UNIT_B, UNIT_B, UNIT_T2, UNIT_B, UNIT_T2, UNIT_B),
    "L8": (UNIT_B, UNIT_B, UNIT_T8, UNIT_B, UNIT_B),
    "BL": (UNIT_B,) * 32,
    "CL": (UNIT_C,) * 64,
}


def unit_sequence(blocks):
    """blocks: [(m_h, shapes, o_h)] for h = s(E) .. last(E) in order, `shapes` the transaction
    shapes (2 or 8 inputs) in block order. -> list of unit kinds (04 §4.5.3 *Units*)."""
    seq = [UNIT_B]
    for m, shapes, o in blocks:
        seq.extend([UNIT_C] * max(0, m - 2))
        for s in shapes:
            if s not in (2, 8):
                raise ValueError("transaction shape must be 2 or 8 inputs")
            seq.append(UNIT_T2 if s == 2 else UNIT_T8)
        seq.extend([UNIT_C] * max(0, o - 2))
        seq.append(UNIT_B)
    return seq


def pack_units(seq):
    """Greedy rule of packing v1 -> [(template name, [unit kinds per slot or None])]."""
    leaves = []
    pos = 0
    n = len(seq)
    while pos < n:
        r = 0
        while pos + r < n and seq[pos + r] == UNIT_B:
            r += 1
        v = seq[pos + r] if pos + r < n else None
        if r >= 3:
            t = "BL"
        elif v == UNIT_T2:
            t = "L2"
        elif v == UNIT_T8:
            t = "L8"
        elif r >= 1:
            t = "BL"
        else:
            t = "CL"
        slots = []
        for kind in TEMPLATES[t]:
            if pos < n and seq[pos] == kind:
                slots.append(kind)
                pos += 1
            else:
                slots.append(None)
        if all(s is None for s in slots):
            raise AssertionError("packing v1 formed an empty leaf")
        leaves.append((t, slots))
    return leaves


def leaf_count(blocks):
    """n(E) from the per-block summaries of the epoch (see unit_sequence)."""
    return len(pack_units(unit_sequence(blocks)))


def epoch_start(E, epoch_len):
    """s(E): 1 for E = 0, else first(E) = E * EPOCH_LEN."""
    return 1 if E == 0 else E * epoch_len


def epoch_blocks(E, epoch_len, coinbase_maturity, n_out, shapes):
    """Per-block summaries (m_h, shapes_h, o_h) of epoch E from `n_out[h]` and `shapes[h]`
    (sequences indexed by height, covering at least 0 .. last(E))."""
    last = (E + 1) * epoch_len - 1
    out = []
    for h in range(epoch_start(E, epoch_len), last + 1):
        m = n_out[h - coinbase_maturity] if h >= coinbase_maturity else 0
        out.append((m, list(shapes[h]), n_out[h]))
    return out


# ---------------------------------------------------------------- header records, P_E, A_E (04 §4.5.1)

def header_record(h, block_id, R_h, F_min, W_prime, fees, cb_total, k_h, payouts):
    """rec_h = S12(DS_PREC, ... 78 elements; pack_fixed of the 48-byte block id is 16, D340)."""
    if not 0 <= k_h <= 4 or len(payouts) != k_h:
        raise ValueError("k_h / payouts")
    x = (limbs16_u64(h) + pack_fixed(bytes(block_id)) + list(R_h) + limbs16_u128(F_min)
         + limbs16_u64(W_prime) + limbs16_u128(fees) + limbs16_u128(cb_total) + [k_h])
    for v in list(payouts) + [0] * (4 - k_h):
        x += limbs16_u64(v)
    if len(x) != 78:
        raise AssertionError("rec_h layout")
    return S12(DS_PREC, x)


def record_tree_root(E, recs, epoch_len, anchor_window, rec_slots=REC_SLOTS):
    """P_E: slot j holds rec_{h(j)}, h(j) = first(E) - ANCHOR_WINDOW + j, if 0 <= h(j) <= last(E);
    empty slots are 0^13 at the leaf level only. `recs` maps height -> rec_h."""
    first, last = E * epoch_len, (E + 1) * epoch_len - 1
    level = {}
    for j in range(rec_slots):
        hj = first - anchor_window + j
        if 0 <= hj <= last:
            level[j] = recs[hj]
    zero = ZERO12
    width = rec_slots
    while width > 1:
        nxt = {}
        for j in sorted({j >> 1 for j in level}):
            nxt[j] = S12(DS_PRECNODE, list(level.get(2 * j, zero)) + list(level.get(2 * j + 1, zero)))
        zero = S12(DS_PRECNODE, list(zero) + list(zero))
        level = nxt
        width >>= 1
    return level.get(0, zero)


def accumulator(prev_A, P_E, E):
    """A_E = S12(DS_HIST, A_{E-1} || P_E || limbs16_u64(E)), A_{-1} = 0^13."""
    return S12(DS_HIST, list(prev_A) + list(P_E) + limbs16_u64(E))


# ---------------------------------------------------------------- chain statement (04 §4.5.4)

def chain_statement(E, R, A, Y, n, vk=VK_C):
    """limbs16_u64(E) || R || A_E || VK_C || Y || [n] || [d(n)] (58 elements, D372)."""
    st = limbs16_u64(E) + list(R) + list(A) + list(vk) + list(Y) + [n, tree_depth(n)]
    if len(st) != 58 or not all(0 <= x < P for x in st):
        raise ValueError("chain statement layout")
    return st


def statement_bytes(st):
    """The byte form of a statement: every element as 4 bytes little-endian."""
    return b"".join(int(x).to_bytes(4, "little") for x in st)


__all__ = [n for n in dir() if not n.startswith("_")]
