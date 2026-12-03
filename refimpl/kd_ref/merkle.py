"""SHA3 Merkle roots of block data (spec 05 §5.2 as clarified by the brief)."""

from .kdf import sha3_labeled

ZERO32 = b"\x00" * 32


def leaf(x):
    return sha3_labeled("leaf", x)


def node(left, right):
    left, right = bytes(left), bytes(right)
    if len(left) != 32 or len(right) != 32:
        raise ValueError("node children must be 32 bytes")
    return sha3_labeled("node", left + right)


def tree_root(leaves):
    """Pad already-leafed values with zero bytes to a power of two, then fold with node()."""
    level = [bytes(x) for x in leaves]
    for x in level:
        if len(x) != 32:
            raise ValueError("leaves must be 32 bytes")
    if not level:
        level = [ZERO32]
    size = 1
    while size < len(level):
        size *= 2
    level += [ZERO32] * (size - len(level))
    while len(level) > 1:
        level = [node(level[k], level[k + 1]) for k in range(0, len(level), 2)]
    return level[0]


def merkle_root(leaves):
    """root(list) = SHA3-256("krado/v1/root" || u64le(len(list)) || tree_root)."""
    leaves = list(leaves)
    return sha3_labeled("root", len(leaves).to_bytes(8, "little") + tree_root(leaves))
