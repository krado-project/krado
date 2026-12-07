import hashlib

from kd_ref import merkle


def H(*parts):
    return hashlib.sha3_384(b"".join(parts)).digest()  # D340


Z = b"\x00" * 48


def _root(n_le, tree):
    return H(b"krado/v1/root", n_le.to_bytes(8, "little"), tree)


def nd(a, b):
    return H(b"krado/v1/node", a, b)


def test_leaf_node():
    assert merkle.leaf(b"abc") == H(b"krado/v1/leafabc")
    assert merkle.node(Z, Z) == H(b"krado/v1/node", Z, Z)


def test_roots_by_hand():
    L = [merkle.leaf(bytes([k])) for k in range(8)]
    assert merkle.merkle_root([]) == _root(0, Z)
    assert merkle.merkle_root(L[:1]) == _root(1, L[0])
    assert merkle.merkle_root(L[:2]) == _root(2, nd(L[0], L[1]))
    assert merkle.merkle_root(L[:3]) == _root(3, nd(nd(L[0], L[1]), nd(L[2], Z)))
    assert merkle.merkle_root(L[:5]) == _root(5, nd(nd(nd(L[0], L[1]), nd(L[2], L[3])),
                                                   nd(nd(L[4], Z), nd(Z, Z))))
    full8 = nd(nd(nd(L[0], L[1]), nd(L[2], L[3])), nd(nd(L[4], L[5]), nd(L[6], L[7])))
    assert merkle.merkle_root(L) == _root(8, full8)


def test_length_binding():
    # zero padding makes [x, 0, 0] and [x, 0, 0, 0] share a tree root; the length prefix
    # separates them
    x = merkle.leaf(b"x")
    assert merkle.tree_root([x, Z, Z]) == merkle.tree_root([x, Z, Z, Z])
    assert merkle.tree_root([x, Z]) == nd(x, Z) != merkle.tree_root([x])
    assert merkle.merkle_root([x, Z, Z]) != merkle.merkle_root([x, Z, Z, Z])
    assert merkle.tree_root([x]) == x  # a single leaf is its own tree root
    assert merkle.merkle_root([]) != merkle.merkle_root([Z])
