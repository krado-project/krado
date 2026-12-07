"""State-snapshot checks of 06 §6.9 over the state of 05 §5.3.

Field elements are ints; digests are lists of elements (digest = 9, wide = 13, proof digest = 13;
D337, D369, D370).
Hashes: the MD2 node, the nullifier leaf f and the protocol sponge S12(ds, x) = H(ds, x) with a
13-element output of 01 §1.2 (rate 11, D368)
(kd_ref.poseidon1_fast, checked against kd_ref.poseidon1 by its self_check).

Standard library only. Written from the specification.
"""

from . import poseidon1_fast as p2

P = p2.P
DS_STATE = 19
DS_NFLEAF = 20
DS_CBQ = 21
DS_CBQSTEP = 26
DS_CBQNODE = 27

NOTE_TREE_DEPTH = 32
NF_TREE_DEPTH = 40
CHUNK_HEIGHT = 16
CBQ_SLOTS = 64
SIGMA_ELEMS = 47   # 05 §5.3: 13 + 4 + 13 + 4 + 13 (D132, D337, D369, D370)
DIGEST = 9
WIDE = 13

_E = None


def E(k):
    """Empty subtree roots: E_0 = 0^13, E_{k+1} = node(E_k, E_k)."""
    global _E
    if _E is None:
        e = [[0] * WIDE]
        for _ in range(NF_TREE_DEPTH):
            e.append(p2.h2(e[-1], e[-1]))
        _E = e
    return _E[k]


def S12(ds, xs):
    return p2.sponge(ds, xs, 13)


def felts(b, n=None):
    b = bytes(b)
    if len(b) % 4 or (n is not None and len(b) != 4 * n):
        raise ValueError("bad digest length")
    out = [int.from_bytes(b[i:i + 4], "little") for i in range(0, len(b), 4)]
    if any(x >= P for x in out):
        raise ValueError("non-canonical element")
    return out


def fbytes(xs):
    return b"".join(int(x).to_bytes(4, "little") for x in xs)


def limbs16_u64(v):
    return [(v >> (16 * k)) & 0xFFFF for k in range(4)]


def subtree_root(items, height, base=0):
    """Root of a subtree of `height` levels whose items (left-packed, at level `base`) fill
    its first positions; empty positions are E_base."""
    if not items:
        return E(base + height)
    level = list(items)
    for h in range(height):
        if len(level) % 2:
            level.append(E(base + h))
        level = [p2.h2(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


# ------------------------------------------------------------------ state vector, state root

def state_root(h, sigma):
    """R_h = S12(DS_STATE, limbs16_u64(h) || sigma_h), sigma_h the 47 elements (D132, D337, D369)."""
    if len(sigma) != SIGMA_ELEMS:
        raise ValueError("sigma has 47 elements")
    return S12(DS_STATE, limbs16_u64(h) + list(sigma))


# ------------------------------------------------------------------ nullifier tree

def nf_leaf(v, u):
    """nf_leaf(v, u) = f(v || [DS_NFLEAF] || u || 0^5) (D371)."""
    return p2.nf_leaf(v, u)


def chunk_root(leaves):
    """Chunk root: height-16 subtree, nf_leaf per leaf in insertion order, 0^13 for empty."""
    if len(leaves) > 1 << CHUNK_HEIGHT:
        raise ValueError("chunk with more than 2^16 leaves")
    return subtree_root([nf_leaf(v, u) for v, u in leaves], CHUNK_HEIGHT, 0)


def nf_root_from_chunk_roots(roots):
    """The chunk roots with the empty subtrees E_16 ... E_39 above the last one."""
    return subtree_root(roots, NF_TREE_DEPTH - CHUNK_HEIGHT, CHUNK_HEIGHT)


def nf_root_from_leaves(leaves):
    """The depth-40 nullifier root directly from all leaves (index order)."""
    return subtree_root([nf_leaf(v, u) for v, u in leaves], NF_TREE_DEPTH, 0)


def digest_key(d):
    """05 §5.3 order: lexicographic with element 8 (the last) most significant."""
    return list(reversed(list(d)))


def sorted_list_ok(leaves):
    """06 §6.9 step 3: the leaves form a single list sorted by value (every next is the next
    larger value present, the largest has next = 0^9)."""
    if not leaves:
        return False
    order = sorted(leaves, key=lambda l: digest_key(l[0]))
    for a, b in zip(order, order[1:]):
        if not digest_key(a[0]) < digest_key(b[0]):
            return False
        if list(a[1]) != list(b[0]):
            return False
    return list(order[-1][1]) == [0] * DIGEST


# ------------------------------------------------------------------ note frontier

def frontier_from_leaves(cms):
    """For each k = 0..31 with bit k of note_count set, ascending: the root of the complete
    subtree of height k over positions [(n >> (k+1)) << (k+1), (n >> k) << k)."""
    n = len(cms)
    out = []
    for k in range(NOTE_TREE_DEPTH):
        if n >> k & 1:
            lo = (n >> (k + 1)) << (k + 1)
            hi = (n >> k) << k
            out.append(subtree_root(cms[lo:hi], k, 0))
    return out


def frontier_note_root(note_count, frontier):
    """cur = E_0; for k = 0..31: cur = H2(frontier_k, cur) if bit k set else H2(cur, E_k)."""
    if len(frontier) != bin(note_count & (2 ** 32 - 1)).count("1"):
        raise ValueError("frontier length != popcount(note_count)")
    it = iter(frontier)
    cur = E(0)
    for k in range(NOTE_TREE_DEPTH):
        if note_count >> k & 1:
            cur = p2.h2(next(it), cur)
        else:
            cur = p2.h2(cur, E(k))
    return cur


# ------------------------------------------------------------------ coinbase queue

def queue_digest(j, cms):
    """q <- S12(DS_CBQ, limbs16_u64(j) || [n]); q <- S12(DS_CBQSTEP, q || cm_k) per output."""
    q = S12(DS_CBQ, limbs16_u64(j) + [len(cms)])
    for cm in cms:
        q = S12(DS_CBQSTEP, q + list(cm))
    return q


def queue_root(b, stale, lists):
    """cbq_root at boundary b: stale q_j of j = b-63..b-60, recomputed q_j of j = b-59..b,
    each in slot j mod 64; depth-6 tree with nodes S12(DS_CBQNODE, left || right)."""
    if len(stale) != 4 or len(lists) != 60 or b < 63:
        raise ValueError("bad queue")
    slots = [[0] * 13 for _ in range(CBQ_SLOTS)]
    for i, q in enumerate(stale):
        slots[(b - 63 + i) % CBQ_SLOTS] = list(q)
    for i, cms in enumerate(lists):
        j = b - 59 + i
        slots[j % CBQ_SLOTS] = queue_digest(j, cms)
    level = slots
    while len(level) > 1:
        level = [S12(DS_CBQNODE, level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]
