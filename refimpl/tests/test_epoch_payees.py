"""Self-tests for kd_ref.epoch: positional payees, work units, Y, split, packing v1
(spec 04 §4.5.3, §4.5.7; 05 §5.7, §5.10), built from the spec text only."""

import random

from _path import raises
from kd_ref import epoch as epo
from kd_ref import poseidon1 as p2

P = p2.P


# ---------------------------------------------------------------- brute-force canonical tree

def brute_tree(n):
    """The canonical tree of n leaves built top-down from the existence rule of 04 §4.5.3:
    (k, i) exists iff i * 2^(k-1) < n; root (d, 0) with d the smallest d >= 2, 2^(d-1) >= n.
    -> (d, {(k, i): (n_leaves_under, padded)})."""
    d = 2
    while 1 << (d - 1) < n:
        d += 1
    nodes = {}

    def build(k, i):
        assert i * (1 << (k - 1)) < n
        if k == 1:
            nodes[(k, i)] = (1, False)
            return 1
        c = build(k - 1, 2 * i)
        padded = not (2 * i + 1) * (1 << (k - 2)) < n
        if not padded:
            right = build(k - 1, 2 * i + 1)
            # I_k: an unpadded node has a complete left child (L.c = 2^(k-2))
            assert c == 1 << (k - 2)
            c += right
        nodes[(k, i)] = (c, padded)
        return c

    assert build(d, 0) == n
    return d, nodes


def test_shape_positions_units_bruteforce():
    for n in range(1, 71):
        d, nodes = brute_tree(n)
        assert epo.tree_depth(n) == d == max(2, 1 + (n - 1).bit_length())
        K = epo.task_level(n)
        assert K == max(1, d - epo.PAYEE_DEPTH)
        for (k, i), (c, padded) in nodes.items():
            assert c == min(1 << (k - 1), n - i * (1 << (k - 1)))
            if padded:  # padding occurs only on the right edge
                assert i == epo.level_width(n, k) - 1
            # class of 04 §4.5.7 from (k, d): upper / task / below
            if k >= 2:
                upper, task = k <= d <= k + 5, d == k + 6
            else:
                upper, task = False, d <= 7
            assert (k > K) == upper and (k == K) == task
        for k in range(1, d + 1):
            assert epo.level_width(n, k) == sum(1 for (kk, _) in nodes if kk == k)
        # payee positions: level-major over k >= K, the root last (no chain position, D145)
        want = sorted((k, i) for (k, i) in nodes if k >= K)
        assert want[-1] == (d, 0)
        assert epo.payee_positions(n) == want
        assert epo.payee_count(n) == len(want)
        for idx, pos in enumerate(want):
            assert epo.position_index(n, *pos) == idx
        # units: every node credited once, to its task ancestor or as an upper position, and
        # the chain step to the root position
        credit = {pos: 0 for pos in want}
        for (k, i), _ in nodes.items():
            u = epo.U_LEAF if k == 1 else epo.U_INNER
            owner = (k, i) if k >= K else (K, i >> (K - k))
            credit[owner] += u
        credit[(d, 0)] += epo.U_CHAIN
        units = epo.position_units(n)
        assert units == [credit[pos] for pos in want]
        assert sum(units) == epo.total_units(n)
        for idx, pos in enumerate(want[:-1]):
            if pos[0] == K and nodes[pos][0] == 1 << (K - 1):
                assert units[idx] == 7 * (1 << (K - 1)) - 5   # a full task
            if pos[0] > K:
                assert units[idx] == epo.U_INNER
        assert units[-1] == epo.U_INNER + epo.U_CHAIN


def test_small_examples():
    assert epo.payee_positions(1) == [(1, 0), (2, 0)] and epo.position_units(1) == [2, 10]
    assert epo.total_units(1) == 12
    assert epo.payee_count(3) == 6 and epo.position_units(3) == [2, 2, 2, 5, 5, 10]
    assert epo.payee_count(64) == 127 and epo.task_level(64) == 1
    # n = 65: d = 8, K = 2, S = 33 tasks (32 full of 9 units, the last one of 1 leaf: 7)
    u = epo.position_units(65)
    assert epo.tree_depth(65) == 8 and epo.task_level(65) == 2 and epo.payee_count(65) == 70
    assert u[:32] == [9] * 32 and u[32] == 7 and u[33:-1] == [5] * 36 and u[-1] == 10
    assert sum(u) == epo.total_units(65) == 2 * 65 + 5 * (33 + 17 + 9 + 5 + 3 + 2 + 1) + 5
    for n in (0, 2 ** 23 + 1, -1):
        raises(ValueError, epo.payee_count, n)


def test_payee_count_bound_sampled():
    rng = random.Random(1)
    sample = set(range(1, 5000))
    for e in range(1, 24):
        sample |= {(1 << e) - 1, 1 << e, (1 << e) + 1}
    sample |= {rng.randrange(1, (1 << 23) + 1) for _ in range(3000)}
    sample = sorted(x for x in sample if 1 <= x <= 1 << 23)
    for n in sample:
        p = epo.payee_count(n)
        K, d = epo.task_level(n), epo.tree_depth(n)
        assert 2 <= p <= epo.MAX_EPOCH_PAYEES - 1 == 127, n
        assert epo.level_width(n, K) <= 64 and d <= epo.MAX_DEPTH and d - K <= epo.PAYEE_DEPTH
        assert epo.total_units(n) < 1 << 26
    assert epo.payee_count(1 << 23) == 127 and epo.tree_depth(1 << 23) == 24
    # spot checks of the closed form of units against the per-position sum
    for n in sample[::97] + [1 << 23]:
        assert sum(epo.position_units(n)) == epo.total_units(n)


def _brute_digest(n, pds):
    """Y by recursion over the canonical tree with the node-local rule of 04 §4.5.7."""
    d, nodes = brute_tree(n)
    K = epo.task_level(n)

    def Y(k, i):
        if k < K:
            return epo.ZERO12
        pd = list(pds[epo.position_index(n, k, i)])
        if k == K:
            return epo.S12(epo.DS_PAYEE, pd)
        left = Y(k - 1, 2 * i)
        if nodes[(k, i)][1]:
            return epo.S12(epo.DS_PAYEE, pd + list(left))
        return epo.S12(epo.DS_PAYEE, pd + list(left) + list(Y(k - 1, 2 * i + 1)))

    return epo.S12(epo.DS_PAYEE, list(pds[-1]) + list(Y(d, 0)))


def test_payee_digest():
    rng = random.Random(2)
    for n in (1, 2, 3, 5, 8, 33, 64, 65, 70, 129, 200, 300):
        pds = [[rng.randrange(P) for _ in range(13)] for _ in range(epo.payee_count(n))]  # D338, D369
        y = epo.payee_digest(n, pds)
        assert y == _brute_digest(n, pds) and len(y) == 13
        # order matters, and the digest binds n through the shape
        if len(set(map(tuple, pds))) > 1:
            assert epo.payee_digest(n, pds[1:] + pds[:1]) != y
    # n = 1: Y = S12(pd_r || S12(pd_r || S12(pd_t))): the chain step reuses the root's pd
    # (D145; the root (2, 0) is padded)
    pd_t, pd_r = [1] * 13, [2] * 13
    pds = [pd_t, pd_r]
    t = epo.S12(24, pd_t)
    assert epo.payee_digest(1, pds) == epo.S12(24, pd_r + list(epo.S12(24, pd_r + list(t))))
    raises(ValueError, epo.payee_digest, 1, pds[:1])
    raises(ValueError, epo.payee_digest, 1, pds + [[3] * 13])   # the former chain position
    raises(ValueError, epo.payee_digest, 1, [[P] + [0] * 12] + pds[1:])
    raises(ValueError, epo.payee_digest, 1, [[1] * 11, [2] * 11])  # pre-D369 width


def test_split_rounding():
    # n = 1: units [2, 10], U = 12 (the root carries the chain step, D145); the remainder
    # goes to the root (index 1, the maximum)
    assert epo.payee_split(13, 1) == [2, 11]
    assert epo.payee_split(0, 1) == [0, 0]
    assert epo.payee_split(1, 1) == [0, 1]
    assert epo.payee_split(11, 1) == [1, 10]       # floor: 1, 9; r = 1 -> index 1
    # n <= 64 (K = 1): tasks 2 units, upper 5, the root 10 -> p* = the root (last)
    payout = 10 ** 12 + 7
    base = [payout * u // 26 for u in epo.position_units(3)]
    v = epo.payee_split(payout, 3)
    assert sum(v) == payout and v[:-1] == base[:-1] and v[-1] - base[-1] == payout - sum(base)
    # n = 65: the root (10) has more units than a full task (9): p* = the root
    units = epo.position_units(65)
    payout = 2 ** 64 - 1
    v = epo.payee_split(payout, 65)
    U = sum(units)
    base = [payout * u // U for u in units]
    assert sum(v) == payout and v[-1] == base[-1] + (payout - sum(base)) and v[:-1] == base[:-1]
    rng = random.Random(3)
    for _ in range(300):
        n = rng.randrange(1, 1 << 23)
        payout = rng.randrange(0, 1 << 64)
        units = epo.position_units(n)
        v = epo.payee_split(payout, n)
        U = sum(units)
        assert len(v) == epo.payee_count(n) and sum(v) == payout
        r = payout - sum(payout * u // U for u in units)
        assert 0 <= r < len(units)
        p_star = units.index(max(units))
        for p, (x, u) in enumerate(zip(v, units)):
            assert x == payout * u // U + (r if p == p_star else 0)
    raises(ValueError, epo.split_payout, 5, [])
    raises(ValueError, epo.split_payout, 5, [1, 0])


# ---------------------------------------------------------------- packing v1

def _pack(seq):
    return [t for t, _ in epo.pack_units(seq)]


def test_packing_examples():
    B, C, T2, T8 = epo.UNIT_B, epo.UNIT_C, epo.UNIT_T2, epo.UNIT_T8
    assert _pack([B, T2, B]) == ["L2"]
    assert epo.pack_units([B, T2, B])[0][1] == [B, None, T2, B, None, None]
    assert _pack([B, T2, T2, B]) == ["L2"]
    assert _pack([B, T2, T2, T2, B]) == ["L2", "L2"]
    assert _pack([B, T8, B]) == ["L8"]
    assert _pack([B, T8, T8, B]) == ["L8", "L8"]
    assert _pack([B, T2, T8, B]) == ["L2", "L8"]       # alternating shapes cannot share a leaf
    assert _pack([B, B, B, T2, B]) == ["BL", "L2"]     # r >= 3: BL first
    assert _pack([B, B, T2, B]) == ["L2"]
    assert _pack([B] * 33) == ["BL", "BL"]
    assert _pack([B] + [C] * 64 + [B]) == ["BL", "CL", "BL"]
    assert _pack([B] + [C] * 65 + [B]) == ["BL", "CL", "CL", "BL"]
    assert _pack([C, B]) == ["CL", "BL"]
    # unit sequences from block summaries (m_h, shapes, o_h)
    assert epo.unit_sequence([(0, [], 1)]) == [B, B]
    assert epo.unit_sequence([(3, [2, 8], 4), (2, [], 2)]) == [B, C, T2, T8, C, C, B, B]
    # an empty epoch of 720 blocks with one coinbase output each: 721 B units -> 23 BL leaves
    assert epo.leaf_count([(1, [], 1)] * 720) == 23
    assert epo.leaf_count([(0, [2], 1)]) == 1
    # epoch boundaries: s(0) = 1, s(E) = first(E); m_h from n_out(h - COINBASE_MATURITY)
    n_out = [0, 1, 5, 1, 1, 3, 1, 1, 1, 1]
    shapes = [(), (), (2,), (), (8, 2), (), (), (), (), ()]
    assert epo.epoch_blocks(0, 5, 3, n_out, shapes) == [(0, [], 1), (0, [2], 5), (0, [], 1), (1, [8, 2], 1)]
    assert epo.epoch_blocks(1, 5, 3, n_out, shapes) == [(5, [], 3), (1, [], 1), (1, [], 1), (3, [], 1), (1, [], 1)]


def test_packing_properties_and_bound():
    """Every unit packed once and in order, every leaf non-empty and template-shaped; the leaf
    count within the bound of 05 §5.10, n(E) <= floor(2 leaves(E) / 3) + 34 EPOCH_LEN + 2."""
    rng = random.Random(4)
    for trial in range(400):
        n_blocks = rng.randrange(1, 12)
        blocks = []
        for _ in range(n_blocks):
            m = rng.choice([0, 1, 2, 3, rng.randrange(0, 1025)])
            o = rng.choice([0, 1, 2, 3, rng.randrange(0, 1025)])
            mode = rng.randrange(4)
            k = rng.randrange(0, 40)
            if mode == 0:
                shapes = [2] * k
            elif mode == 1:
                shapes = [8] * k
            elif mode == 2:
                shapes = [2, 8] * (k // 2)
            else:
                shapes = [rng.choice([2, 8]) for _ in range(k)]
            blocks.append((m, shapes, o))
        seq = epo.unit_sequence(blocks)
        leaves = epo.pack_units(seq)
        flat = [u for _, slots in leaves for u in slots if u is not None]
        assert flat == seq
        for t, slots in leaves:
            assert any(s is not None for s in slots)
            assert all(s is None or s == ts for s, ts in zip(slots, epo.TEMPLATES[t]))
        n_leaves_slots = sum(1 if s == 2 else 2 for _, sh, _ in blocks for s in sh)
        assert len(leaves) <= 2 * n_leaves_slots // 3 + 34 * n_blocks + 2
