#!/usr/bin/env python3
"""Independent reference for the P2Pool share-chain math (spec 06 §6.12, 02 §2.7; D164-D171).

Written from the specification text only (06 §6.12, 01 §1.1/§1.3/§1.6, 02 §2.2/§2.7,
03 §3.6, 05 §5.2); no Rust source and no design document was read. Primitives (KDF,
labelled SHA3, SHA3 Merkle roots, Poseidon H (Poseidon1, D191), bech32m, F4Jumble, the header and coinbase
decoders of 05 §5.2 / 03 §3.6) come from `refimpl/kd_ref`, itself an independent reference.
Stdlib only; runs under `python3 -I`. Every function on share-chain data is integer-only.

Covered:
  * chain_params, consensus_id (6.12.1)
  * SideData encoding / decoding with every encoding check (6.12.2), side_commit, the
    34-byte coinbase extra_nonce
  * Share encoding / decoding, share_id, tx_root (6.12.2, 05 §5.2)
  * split_seed and the split (exact / sampled / none / invalid; 6.12.5, D166)
  * window(S) over an abstract share graph (6.12.5)
  * retarget(P) (6.12.4)
  * uncle eligibility, rule 2 of 6.12.3
  * the mining key: mine_a, mdiv_{a,j}, pd_{a,j}, the kdm / kdmt encoding (02 §2.7, 01 §1.6)

Abstract share graph: a dict  id (48 bytes) -> dict with keys
  parent (48 B), side_height (int), difficulty (int), pd (52 B), uncles (list of ids),
  timestamp (int), cum_difficulty (int)
(only the keys a function needs must be present). See P2POOL_AMBIGUITIES.md for the
readings chosen where the spec text is not exact.

`python3 -I p2pool_ref.py` runs the self-tests.
"""

import hashlib
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REFIMPL = os.path.dirname(HERE)
ROOT = os.path.dirname(REFIMPL)
if REFIMPL not in sys.path:
    sys.path.insert(0, REFIMPL)

from kd_ref import bech32m  # noqa: E402
from kd_ref import chain as kchain  # noqa: E402
from kd_ref import poseidon1_fast as pf  # noqa: E402
from kd_ref.f4jumble import f4jumble, f4jumble_inv  # noqa: E402
from kd_ref.kdf import DOMAIN_PREFIX, kdf, kdf_field, labels_prefix_free, sha3_labeled, u32le  # noqa: E402
from kd_ref.merkle import leaf as merkle_leaf  # noqa: E402
from kd_ref.merkle import merkle_root  # noqa: E402
from kd_ref.poseidon1 import DS_PD  # noqa: E402

P = 2130706433  # KoalaBear 2^31 - 2^24 + 1 (01 §1.1)
assert P == (1 << 31) - (1 << 24) + 1

U64_MAX = (1 << 64) - 1
U128_MAX = (1 << 128) - 1
ID_LEN = 48         # share_id = block_id, txid, prev_id: SHA3-384 (D340)
PD_LEN = 52         # pd: a wide digest, 13 elements (D337, D338, D369)
PD_ELEMS = 13
HASH_LEN = 32       # side_commit, split seed: SHA3-256 with own tags (06 §6.12, D340 exception)
ZERO_ID = b"\x00" * ID_LEN

# 05 §5.1 parameters the split needs
MIN_COINBASE_OUTPUT = 1_000_000
MAX_COINBASE_OUTPUTS = 1024

# 6.12.2 bounds
SIDE_VERSION = 1
MAX_SHARE_TXIDS = 6144
MAX_SHARE_BYTES = 256 * 1024
EXTRA_NONCE_TAG = b"\x50\x01"

SALT_LEN = 16


class P2PoolError(ValueError):
    """Invalid input to a P2Pool function."""


class DecodeError(P2PoolError):
    """Non-canonical / out-of-bound encoding."""


# ============================================================ 6.12.1 parameters

class Chain:
    FIELDS = ("name", "t_s", "k", "w_max", "uncle_depth", "max_uncles", "uncle_penalty",
              "min_share_difficulty", "q", "split_version")

    def __init__(self, name, t_s, k, w_max, uncle_depth, max_uncles, uncle_penalty,
                 min_share_difficulty, q, split_version):
        self.name = name
        self.t_s = t_s
        self.k = k
        self.w_max = w_max
        self.uncle_depth = uncle_depth
        self.max_uncles = max_uncles
        self.uncle_penalty = uncle_penalty
        self.min_share_difficulty = min_share_difficulty
        self.q = q
        self.split_version = split_version

    def as_dict(self):
        return {f: getattr(self, f) for f in self.FIELDS}


# Decoding bound on n_uncles (06 §6.12.2: more than 16 uncles is malformed; MAX_UNCLES is rule 2).
MAX_UNCLES_DECODE = 16
# Decoding bound on side_height (06 §6.12.2).
MAX_SIDE_HEIGHT = 1 << 48

MAIN = Chain("main", 30, 2, 2160, 3, 4, 10, 100_000, 256, 1)        # mainnet and testnet
MAIN_DEVNET = Chain("main", 30, 2, 2160, 3, 4, 10, 16, 256, 1)      # devnet MIN_SHARE_DIFFICULTY


def _uint(x, bits, what):
    if not isinstance(x, int) or isinstance(x, bool) or not 0 <= x < (1 << bits):
        raise P2PoolError("%s out of u%d range: %r" % (what, bits, x))
    return x


# ------------------------------------------------------------ varints (01 §1.1, 6.12.1)

def varint_u(value, bits=64):
    """Canonical (shortest) LEB128 of an unsigned integer of `bits` bits."""
    _uint(value, bits, "varint")
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def varint(value):
    return varint_u(value, 64)


def varint_u128(value):
    return varint_u(value, 128)


def read_varint(buf, pos, bits=64):
    """Read one canonical varint of a `bits`-bit integer at `pos`; returns (value, new_pos).

    At most ceil(bits / 7) bytes (10 for u64, 19 for u128), value < 2^bits, no overlong form
    (a last byte 0x00 after the first byte), no truncation."""
    max_len = -(-bits // 7)
    value = 0
    for i in range(max_len):
        if pos + i >= len(buf):
            raise DecodeError("truncated varint")
        b = buf[pos + i]
        value |= (b & 0x7F) << (7 * i)
        if not b & 0x80:
            if i > 0 and b == 0:
                raise DecodeError("overlong varint")
            if value >> bits:
                raise DecodeError("varint above 2^%d - 1" % bits)
            return value, pos + i + 1
    raise DecodeError("varint longer than %d bytes" % max_len)


def check_chain(c):
    name = c.name.encode("ascii") if isinstance(c.name, str) else bytes(c.name)
    if not 1 <= len(name) <= 32 or any(not 0x21 <= x <= 0x7E for x in name):
        raise P2PoolError("chain name must be 1-32 bytes of printable ASCII (0x21-0x7e)")
    for f in ("t_s", "k", "w_max", "uncle_depth", "max_uncles", "uncle_penalty", "q",
              "split_version"):
        _uint(getattr(c, f), 64, f)
    _uint(c.min_share_difficulty, 128, "min_share_difficulty")
    return name


def chain_params(c):
    """u8(len(name)) ‖ name ‖ varint(T_S) ‖ varint(K) ‖ varint(W_MAX) ‖ varint(UNCLE_DEPTH)
    ‖ varint(MAX_UNCLES) ‖ varint(UNCLE_PENALTY) ‖ varint_u128(MIN_SHARE_DIFFICULTY)
    ‖ varint(Q) ‖ varint(SPLIT_VERSION)."""
    name = check_chain(c)
    return (bytes([len(name)]) + name + varint(c.t_s) + varint(c.k) + varint(c.w_max)
            + varint(c.uncle_depth) + varint(c.max_uncles) + varint(c.uncle_penalty)
            + varint_u128(c.min_share_difficulty) + varint(c.q) + varint(c.split_version))


def consensus_id(network_id, c):
    """KDF("p2pool-chain", network_id, chain_params, 32): two length-prefixed inputs (01 §1.3)."""
    network_id = bytes(network_id)
    if len(network_id) != 32:
        raise P2PoolError("network_id must be 32 bytes")
    return kdf("p2pool-chain", [network_id, chain_params(c)], 32)


# ============================================================ 6.12.2 SideData

def is_canonical_digest(b):
    """A wide digest (02 §2.2, 01 §1.1; `pd`, `ok`): 52 bytes = thirteen 4-byte LE elements,
    each < p."""
    b = bytes(b)
    return len(b) == PD_LEN and all(int.from_bytes(b[i:i + 4], "little") < P
                                    for i in range(0, PD_LEN, 4))


def _sha3_256_tagged(label, data):
    """SHA3-256("krado/v1/" ‖ label ‖ data): the P2Pool-own hashes stay SHA3-256 (D340)."""
    return hashlib.sha3_256(DOMAIN_PREFIX + label.encode("ascii") + bytes(data)).digest()


class SideData:
    def __init__(self, parent, uncles, side_height, difficulty, cum_difficulty, pd, salt,
                 version=SIDE_VERSION):
        self.version = version
        self.parent = bytes(parent)
        self.uncles = [bytes(u) for u in uncles]
        self.side_height = side_height
        self.difficulty = difficulty
        self.cum_difficulty = cum_difficulty
        self.pd = bytes(pd)
        self.salt = bytes(salt)

    def key(self):
        return (self.version, self.parent, tuple(self.uncles), self.side_height, self.difficulty,
                self.cum_difficulty, self.pd, self.salt)

    def __eq__(self, other):
        return isinstance(other, SideData) and self.key() == other.key()

    def __repr__(self):
        return "SideData(h=%d, d=%d, cd=%d, %d uncles)" % (
            self.side_height, self.difficulty, self.cum_difficulty, len(self.uncles))


def side_semantic_errors(sd):
    """The field constraints of 6.12.2 beyond the byte encoding (see ambiguity A2): returns a
    list of violated constraints (empty if none)."""
    errs = []
    if not 1 <= sd.difficulty <= sd.cum_difficulty:
        errs.append("not 1 <= difficulty <= cum_difficulty")
    if sd.side_height == 0 and sd.parent != ZERO_ID:
        errs.append("side_height 0 with a non-zero parent")
    if sd.parent == ZERO_ID and sd.side_height != 0:
        errs.append("parent 0^48 with side_height != 0")
    if sd.side_height == 0 and sd.uncles:
        errs.append("first share (side_height 0) with uncles")
    return errs


def _check_side_encoding(sd, max_uncles):
    if sd.version != SIDE_VERSION:
        raise DecodeError("SideData version %r != 1" % (sd.version,))
    if len(sd.parent) != ID_LEN:
        raise P2PoolError("parent must be 48 bytes")
    if len(sd.uncles) > max_uncles:
        raise DecodeError("n_uncles %d > MAX_UNCLES %d" % (len(sd.uncles), max_uncles))
    for u in sd.uncles:
        if len(u) != ID_LEN:
            raise P2PoolError("uncle id must be 48 bytes")
    for a, b in zip(sd.uncles, sd.uncles[1:]):
        if not a < b:
            raise DecodeError("uncle ids not strictly ascending")
    _uint(sd.side_height, 64, "side_height")
    if sd.side_height > MAX_SIDE_HEIGHT:
        raise DecodeError("side_height above 2^48")
    _uint(sd.difficulty, 128, "difficulty")
    _uint(sd.cum_difficulty, 128, "cum_difficulty")
    if not is_canonical_digest(sd.pd):
        raise DecodeError("pd is not a canonical digest")
    if len(sd.salt) != SALT_LEN:
        raise P2PoolError("salt must be 16 bytes")


def encode_side(sd, max_uncles=MAX_UNCLES_DECODE, strict=True):
    _check_side_encoding(sd, max_uncles)
    if strict:
        errs = side_semantic_errors(sd)
        if errs:
            raise P2PoolError("; ".join(errs))
    return (bytes([sd.version]) + sd.parent + bytes([len(sd.uncles)]) + b"".join(sd.uncles)
            + varint(sd.side_height) + varint_u128(sd.difficulty)
            + varint_u128(sd.cum_difficulty) + sd.pd + sd.salt)


def read_side(buf, pos, max_uncles=MAX_UNCLES_DECODE):
    """Read one SideData (encoding checks only); returns (SideData, new_pos)."""
    buf = bytes(buf)

    def take(n):
        nonlocal pos
        if pos + n > len(buf):
            raise DecodeError("truncated SideData")
        out = buf[pos:pos + n]
        pos += n
        return out

    version = take(1)[0]
    if version != SIDE_VERSION:
        raise DecodeError("SideData version %d != 1" % version)
    parent = take(ID_LEN)
    n_uncles = take(1)[0]
    if n_uncles > max_uncles:
        raise DecodeError("n_uncles %d > MAX_UNCLES %d" % (n_uncles, max_uncles))
    uncles = [take(ID_LEN) for _ in range(n_uncles)]
    for a, b in zip(uncles, uncles[1:]):
        if not a < b:
            raise DecodeError("uncle ids not strictly ascending")
    side_height, pos = read_varint(buf, pos, 64)
    if side_height > MAX_SIDE_HEIGHT:
        raise DecodeError("side_height above 2^48")
    difficulty, pos = read_varint(buf, pos, 128)
    cum_difficulty, pos = read_varint(buf, pos, 128)
    pd = take(PD_LEN)
    if not is_canonical_digest(pd):
        raise DecodeError("pd is not a canonical digest")
    salt = take(SALT_LEN)
    return SideData(parent, uncles, side_height, difficulty, cum_difficulty, pd, salt, version), pos


def decode_side(b, max_uncles=MAX_UNCLES_DECODE, strict=True):
    """Decode a SideData that must consume exactly `b`. strict=True also applies the field
    constraints of 6.12.2 (`1 ≤ difficulty ≤ cum_difficulty`, the first-share shape)."""
    b = bytes(b)
    sd, pos = read_side(b, 0, max_uncles)
    if pos != len(b):
        raise DecodeError("%d trailing bytes after SideData" % (len(b) - pos))
    if strict:
        errs = side_semantic_errors(sd)
        if errs:
            raise DecodeError("; ".join(errs))
    return sd


def side_commit(cid, side_bytes):
    """SHA3-256("krado/v1/p2pool-side" ‖ consensus_id ‖ SideData)."""
    cid = bytes(cid)
    if len(cid) != 32:
        raise P2PoolError("consensus_id must be 32 bytes")
    return _sha3_256_tagged("p2pool-side", cid + bytes(side_bytes))


def extra_nonce(commit):
    """coinbase.extra_nonce = 0x50 ‖ 0x01 ‖ side_commit (34 bytes)."""
    commit = bytes(commit)
    if len(commit) != 32:
        raise P2PoolError("side_commit must be 32 bytes")
    return EXTRA_NONCE_TAG + commit


# ============================================================ shares

def share_id(header_bytes):
    """share_id = block_id(Header) = SHA3-384("krado/v1/block" ‖ Header) (D340)."""
    return sha3_labeled("block", bytes(header_bytes))


def tx_root(coinbase_bytes, txids):
    """root([leaf(SHA3("krado/v1/coinbase" ‖ coinbase)), leaf(txid_1), …]) (05 §5.2)."""
    for t in txids:
        if len(t) != ID_LEN:
            raise P2PoolError("txid must be 48 bytes")
    cb_hash = sha3_labeled("coinbase", bytes(coinbase_bytes))
    return merkle_root([merkle_leaf(cb_hash)] + [merkle_leaf(bytes(t)) for t in txids])


def encode_share(header_bytes, coinbase_bytes, txids, side_bytes):
    """Share = Header ‖ Coinbase ‖ n: varint ‖ n × txid ‖ SideData (each part already encoded)."""
    if len(txids) > MAX_SHARE_TXIDS:
        raise P2PoolError("more than MAX_SHARE_TXIDS txids")
    for t in txids:
        if len(t) != ID_LEN:
            raise P2PoolError("txid must be 48 bytes")
    out = (bytes(header_bytes) + bytes(coinbase_bytes) + varint(len(txids))
           + b"".join(bytes(t) for t in txids) + bytes(side_bytes))
    if len(out) > MAX_SHARE_BYTES:
        raise P2PoolError("share longer than 256 KiB")
    return out


def decode_share(b, max_uncles=MAX_UNCLES_DECODE, strict=True):
    """Split and decode a Share; returns a dict with the byte slices and the decoded parts.
    Checks: the encoded size bound, the consensus encodings of Header and Coinbase
    (kd_ref.chain), n ≤ MAX_SHARE_TXIDS, the SideData, exact length. The extra_nonce rule
    needs the consensus_id: see check_extra_nonce."""
    b = bytes(b)
    if len(b) > MAX_SHARE_BYTES:
        raise DecodeError("share longer than 256 KiB")
    r = kchain.Reader(b)
    try:
        header = kchain.read_header(r)
        h_end = r.pos
        coinbase = kchain.read_coinbase(r)
        c_end = r.pos
    except kchain.DecodeError as e:
        raise DecodeError("header / coinbase: %s" % e)
    n, pos = read_varint(b, c_end, 64)
    if n > MAX_SHARE_TXIDS:
        raise DecodeError("share with %d > MAX_SHARE_TXIDS txids" % n)
    if pos + ID_LEN * n > len(b):
        raise DecodeError("truncated txid list")
    txids = [b[pos + ID_LEN * i: pos + ID_LEN * (i + 1)] for i in range(n)]
    pos += ID_LEN * n
    side_bytes = b[pos:]
    side = decode_side(side_bytes, max_uncles, strict)
    return {"header": b[:h_end], "coinbase": b[h_end:c_end], "txids": txids, "side": side_bytes,
            "header_obj": header, "coinbase_obj": coinbase, "side_obj": side}


def check_extra_nonce(cid, coinbase_obj, side_bytes):
    """Rule 1: coinbase.extra_nonce = 0x50 ‖ 0x01 ‖ side_commit(S.side)."""
    return bytes(coinbase_obj.extra_nonce) == extra_nonce(side_commit(cid, side_bytes))


# ============================================================ 6.12.5 split

def split_seed(cid, prev_id, parent):
    """SHA3-256("krado/v1/p2pool-split" ‖ consensus_id ‖ header.prev_id ‖ side.parent)."""
    for x, what, n in ((cid, "consensus_id", 32), (prev_id, "prev_id", ID_LEN),
                       (parent, "parent", ID_LEN)):
        if len(x) != n:
            raise P2PoolError("%s must be %d bytes" % (what, n))
    return _sha3_256_tagged("p2pool-split", bytes(cid) + bytes(prev_id) + bytes(parent))


def entries_of(contributions):
    """Sum the contributions per pd and sort by pd ascending as 52-byte strings."""
    acc = {}
    for pd, w in contributions:
        pd = bytes(pd)
        if len(pd) != PD_LEN:
            raise P2PoolError("pd must be 52 bytes")
        if not isinstance(w, int) or w < 0:
            raise P2PoolError("weight must be a non-negative integer")
        acc[pd] = acc.get(pd, 0) + w
    return sorted(acc.items())


def _count_below(x, u, T, qe):
    """#{ j ∈ [0, qe) : u + j·T < x } for 0 ≤ u < T."""
    if x <= u:
        return 0
    return min(qe, (x - u + T - 1) // T)


def sampled_counts(entries, u, T, qe):
    """n_i = #{ j ∈ [0, Q_eff) : Q_eff·C_{i−1} ≤ u + j·T < Q_eff·C_i }."""
    out, c_prev = [], 0
    for _, w in entries:
        c = c_prev + w
        out.append(_count_below(qe * c, u, T, qe) - _count_below(qe * c_prev, u, T, qe))
        c_prev = c
    return out


def sampled_counts_brute(entries, u, T, qe):
    """The definition of n_i evaluated point by point (self-test only)."""
    bounds, c = [], 0
    for _, w in entries:
        bounds.append((qe * c, qe * (c + w)))
        c += w
    return [sum(1 for j in range(qe) if lo <= u + j * T < hi) for lo, hi in bounds]


def split(M, contributions, seed, q=MAIN.q, min_coinbase_output=MIN_COINBASE_OUTPUT):
    """Returns (mode, [(pd, v) …]) with mode in {"none", "invalid", "exact", "sampled"}."""
    _uint(M, 64, "M")
    seed = bytes(seed)
    if len(seed) != 32:
        raise P2PoolError("seed must be 32 bytes")
    if not isinstance(min_coinbase_output, int) or min_coinbase_output < 1:
        raise P2PoolError("MIN_COINBASE_OUTPUT must be >= 1")
    entries = entries_of(contributions)
    if M == 0:
        return "none", []
    qe = min(q, M // min_coinbase_output)
    if qe == 0:
        return "invalid", []
    T = sum(w for _, w in entries)
    if T == 0:
        raise P2PoolError("empty window (T = 0) with M > 0")
    m = len(entries)
    if m <= qe:
        vs, c_prev = [], 0
        for _, w in entries:
            c = c_prev + w
            vs.append(c * M // T - c_prev * M // T)
            c_prev = c
        if all(v >= min_coinbase_output for v in vs):
            assert sum(vs) == M
            return "exact", [(pd, v) for (pd, _), v in zip(entries, vs)]
    qv = M // qe
    r = M - qe * qv
    u = int.from_bytes(seed, "little") % T
    ns = sampled_counts(entries, u, T, qe)
    assert sum(ns) == qe
    best = max(range(m), key=lambda i: (ns[i], -i))
    vs = [n * qv for n in ns]
    vs[best] += r
    outs = [(entries[i][0], vs[i]) for i in range(m) if ns[i] >= 1]
    assert sum(v for _, v in outs) == M
    return "sampled", outs


# ============================================================ share graph helpers

def _node(graph, sid, what="share"):
    try:
        return graph[bytes(sid)]
    except KeyError:
        raise P2PoolError("%s %s not in the share graph" % (what, bytes(sid).hex()[:16]))


def uncle_credit(difficulty, uncle_penalty):
    """c(U) = ⌊U.difficulty · (100 − UNCLE_PENALTY) / 100⌋."""
    return difficulty * (100 - uncle_penalty) // 100


# ============================================================ 6.12.5 window

def window(s_id, graph, L, w_max, uncle_penalty):
    """The (pd, weight) contributions of window(S) in walk order."""
    S = _node(graph, s_id, "S")
    total, n, X, out = 0, 0, S, []
    while True:
        w = X["difficulty"]
        for uid in sorted(bytes(u) for u in X["uncles"]):
            U = _node(graph, uid, "uncle")
            if S["side_height"] - U["side_height"] >= w_max:
                continue
            c = uncle_credit(U["difficulty"], uncle_penalty)
            if total + c > L:
                continue
            out.append((bytes(U["pd"]), c))
            total += c
            w += U["difficulty"] - c
        out.append((bytes(X["pd"]), w))
        total += w
        n += 1
        if total >= L or n == w_max or X["side_height"] == 0:
            return out
        X = _node(graph, X["parent"], "parent")


def main_difficulty(target):
    """D_main(h) = ⌊2^256 / (target(h) + 1)⌋ (6.12.3 rule 4)."""
    return (1 << 256) // (target + 1)


# ============================================================ 6.12.4 retarget

def retarget(p_id, graph, t_s, w_max, min_share_difficulty):
    """retarget(P): the difficulty of a child of P (p_id None: P absent)."""
    if p_id is None:
        return min_share_difficulty
    Pn = _node(graph, p_id, "P")
    ph = Pn["side_height"]
    if ph + 1 < 10:
        return min_share_difficulty
    count = min(w_max, ph + 1)
    pts, X = [], Pn
    for i in range(count):
        pts.append((X["timestamp"], X["cum_difficulty"]))
        for uid in X["uncles"]:
            U = _node(graph, uid, "uncle")
            if ph - U["side_height"] < w_max:
                pts.append((U["timestamp"], U["cum_difficulty"]))
        if i + 1 < count:
            X = _node(graph, X["parent"], "parent")
    n = len(pts)
    ts = sorted(t for t, _ in pts)
    c = -(-n // 10)  # ceil(n / 10), P2Pool's cut size (D184)
    i1, i2 = c - 1, n - c
    t1, t2 = ts[i1], ts[i2]
    kept = [(t, cd) for t, cd in pts if t1 <= t <= t2]
    # P2Pool's floor: the index distance index2 - index1, 1 if not positive (D184, 2026-11-16).
    dt = max(t2 - t1, i2 - i1 if i2 > i1 else 1)
    dcd = max(cd for _, cd in kept) - min(cd for _, cd in kept)
    return min(U128_MAX, max(min_share_difficulty, dcd * t_s // dt))


# ============================================================ 6.12.3 rule 2 (uncles)

def uncle_eligible(uncle_depth, s_parent, s_side_height, uncle_id, graph):
    """Rule 2 for one uncle U of a share S with parent s_parent and height s_side_height.
    Returns (eligible, reason)."""
    uncle_id = bytes(uncle_id)
    s_parent = bytes(s_parent)
    U = graph.get(uncle_id)
    if U is None:
        return False, "uncle is not a stored share"
    uh = U["side_height"]
    if uh < 1:
        # 06 §6.12.3 rule 2 (after ambiguity A6): a competing first share is never an uncle.
        return False, "uncle height 0"
    if not (s_side_height - uncle_depth <= uh < s_side_height):
        return False, "uncle height %d outside [%d, %d)" % (uh, s_side_height - uncle_depth,
                                                           s_side_height)
    # ancestors of S by height, from s_side_height - 1 down to the lowest height needed
    lowest = max(0, min(uh - 1, s_side_height - uncle_depth))
    anc, cur, h = {}, s_parent, s_side_height - 1
    while h >= lowest:
        node = graph.get(cur)
        if node is None:
            return False, "ancestor at height %d is not stored" % h
        if node["side_height"] != h:
            return False, "inconsistent ancestor heights"
        anc[h] = cur
        cur, h = bytes(node["parent"]), h - 1
    if anc.get(uh) == uncle_id:
        return False, "uncle is an ancestor of S"
    for h in range(s_side_height - 1, s_side_height - uncle_depth - 1, -1):
        if h < 0:
            break
        if uncle_id in [bytes(x) for x in graph[anc[h]]["uncles"]]:
            return False, "uncle already included by the ancestor at height %d" % h
    want = anc[uh - 1]
    if bytes(U["parent"]) != want:
        return False, "uncle's parent is not the ancestor of S at height %d" % (uh - 1)
    return True, "eligible"


# ============================================================ 02 §2.7 mining key

MINING_HRP = {"mainnet": "kdm", "testnet": "kdmt"}
MINING_KEY_LEN = PD_LEN + 32   # ok_a (52 B) ‖ mine_a (32 B) = 84 B (D342, D372)
CHECKSUM_LEN = 8


def mine_root(view):
    """mine_a = KDF("mining", view_a, 32)."""
    view = bytes(view)
    if len(view) != 32:
        raise P2PoolError("view_a must be 32 bytes")
    return kdf("mining", [view], 32)


def mining_div(mine, j):
    """mdiv_{a,j} = KDF_F("mining-div", mine_a, j, 4), j a u32."""
    mine = bytes(mine)
    if len(mine) != 32:
        raise P2PoolError("mine_a must be 32 bytes")
    return kdf_field("mining-div", [mine, u32le(j)], 4, P)


def digest_elems(b):
    b = bytes(b)
    if not is_canonical_digest(b):
        raise P2PoolError("not a canonical digest")
    return [int.from_bytes(b[i:i + 4], "little") for i in range(0, PD_LEN, 4)]


def elems_bytes(xs):
    return b"".join(int(x).to_bytes(4, "little") for x in xs)


def mining_pd(ok, mdiv):
    """pd_{a,j} = H(DS_PD, ok_a ‖ mdiv_{a,j}) as 52 bytes (17 input elements, 13 output)."""
    return elems_bytes(pf.sponge(DS_PD, digest_elems(ok) + list(mdiv), PD_ELEMS))


def mining_destination(ok, mine, j):
    d = mining_div(mine, j)
    return d, mining_pd(ok, d)


def _addr_checksum(hrp, payload):
    hb = hrp.encode("ascii")
    return sha3_labeled("addr-checksum", bytes([len(hb)]) + hb + payload)[:CHECKSUM_LEN]


def encode_mining_key(ok, mine, network="mainnet"):
    """kdm / kdmt long encoding of ok_a ‖ mine_a (01 §1.6)."""
    hrp = MINING_HRP[network]
    payload = bytes(ok) + bytes(mine)
    if len(payload) != MINING_KEY_LEN:
        raise P2PoolError("mining key payload must be %d bytes" % MINING_KEY_LEN)
    if not is_canonical_digest(payload[:PD_LEN]):
        raise P2PoolError("ok_a is not canonical")
    return bech32m.encode(hrp, f4jumble(payload + _addr_checksum(hrp, payload)))


def decode_mining_key(s, network="mainnet"):
    """Returns (ok_a, mine_a); raises P2PoolError on any failure."""
    hrp_want = MINING_HRP[network]
    try:
        hrp, data = bech32m.decode(s)
    except ValueError as e:
        raise P2PoolError("bech32m: %s" % e)
    if hrp != hrp_want:
        raise P2PoolError("wrong HRP %r" % hrp)
    if len(data) != MINING_KEY_LEN + CHECKSUM_LEN:
        raise P2PoolError("encoded payload must be %d bytes" % (MINING_KEY_LEN + CHECKSUM_LEN))
    raw = f4jumble_inv(data)
    x, chk = raw[:MINING_KEY_LEN], raw[MINING_KEY_LEN:]
    if _addr_checksum(hrp, x) != chk:
        raise P2PoolError("payload checksum mismatch")
    if not is_canonical_digest(x[:PD_LEN]):
        raise P2PoolError("ok_a is not canonical")
    return x[:PD_LEN], x[PD_LEN:]


def encoded_length(network):
    """len(hrp) + 1 + ⌈8 · 84 / 5⌉ + 6."""
    return len(MINING_HRP[network]) + 1 + -(-8 * (MINING_KEY_LEN + CHECKSUM_LEN) // 5) + 6


# ============================================================ self-tests

def _id(n):
    """A deterministic 48-byte id for hand-made graphs."""
    return sha3_labeled("leaf", b"p2pool-ref-test-%d" % n)


def _pd(n):
    """A canonical 52-byte pd whose first byte orders it (n < 256)."""
    return bytes([n]) + b"\x00" * (PD_LEN - 1)


class _T:
    def __init__(self):
        self.n = 0
        self.fails = []

    def eq(self, name, got, want):
        self.n += 1
        if got != want:
            self.fails.append("%s: got %r, want %r" % (name, got, want))

    def ok(self, name, cond):
        self.eq(name, bool(cond), True)

    def raises(self, name, fn, *a, **kw):
        self.n += 1
        try:
            fn(*a, **kw)
        except P2PoolError:
            return
        self.fails.append("%s: no error raised" % name)


def _test_varints(t):
    t.eq("u128 max length", len(varint_u128(U128_MAX)), 19)
    t.eq("u64 max length", len(varint(U64_MAX)), 10)
    for v in (0, 1, 127, 128, 16383, 16384, U64_MAX, 1 << 64, U128_MAX):
        t.eq("u128 roundtrip %d" % v, read_varint(varint_u128(v), 0, 128), (v, len(varint_u128(v))))
    t.raises("u128 20 bytes", read_varint, b"\x80" * 19 + b"\x01", 0, 128)
    t.raises("u128 >= 2^128", read_varint, b"\xff" * 18 + b"\x04", 0, 128)
    t.raises("u128 overlong", read_varint, b"\x81\x00", 0, 128)
    t.raises("u64 >= 2^64", read_varint, b"\xff" * 9 + b"\x02", 0, 64)
    t.raises("truncated", read_varint, b"\x80", 0, 64)


def _test_chain(t):
    t.eq("chain_params(main)", chain_params(MAIN).hex(), "046d61696e1e02f01003040aa08d06800201")
    t.eq("chain_params(devnet)", chain_params(MAIN_DEVNET).hex(), "046d61696e1e02f01003040a10800201")
    cid = consensus_id(b"\x11" * 32, MAIN)
    t.eq("consensus_id length", len(cid), 32)
    t.ok("consensus_id depends on the parameters", cid != consensus_id(b"\x11" * 32, MAIN_DEVNET))
    t.ok("consensus_id depends on the network", cid != consensus_id(b"\x12" * 32, MAIN))
    for bad in ("", "a" * 33, "ma in", "m\x7f"):
        c = Chain(bad, 30, 2, 2160, 3, 4, 10, 100000, 256, 1)
        t.raises("bad chain name %r" % bad, chain_params, c)
    labels = ("txid", "wtxid", "block", "epoch", "coinbase", "seed-checksum", "addr-checksum",
              "leaf", "node", "root", "shortid", "vkey", "p2pool-side", "p2pool-split")
    t.ok("SHA3 labels with p2pool-side / p2pool-split stay prefix-free", labels_prefix_free(labels))


def _side_example(**kw):
    d = dict(parent=_id(1), uncles=[_id(3), _id(2)], side_height=7, difficulty=1000,
             cum_difficulty=50_000, pd=_pd(9), salt=b"\x5a" * 16)
    d.update(kw)
    d["uncles"] = sorted(d["uncles"])
    return SideData(**d)


def _test_side(t):
    sd = _side_example()
    b = encode_side(sd)
    t.eq("side roundtrip", decode_side(b), sd)
    t.eq("side length", len(b), 1 + 48 + 1 + 96 + 1 + 2 + 3 + 52 + 16)
    first = SideData(ZERO_ID, [], 0, 16, 16, _pd(1), b"\x00" * 16)
    t.eq("first share roundtrip", decode_side(encode_side(first)), first)
    big = _side_example(difficulty=U128_MAX, cum_difficulty=U128_MAX, side_height=MAX_SIDE_HEIGHT)
    t.eq("u128 max roundtrip", decode_side(encode_side(big)), big)
    t.eq("side bytes layout", b[:1] + b[49:50], b"\x01\x02")
    bad = []
    bad.append(("version 2", b"\x02" + b[1:]))
    bad.append(("trailing byte", b + b"\x00"))
    bad.append(("truncated", b[:-1]))
    bad.append(("empty", b""))
    u = sorted([_id(2), _id(3)])
    bad.append(("uncles descending", b[:50] + u[1] + u[0] + b[146:]))
    bad.append(("uncles equal", b[:50] + u[0] + u[0] + b[146:]))
    many = sorted(_id(10 + i) for i in range(17))
    bad.append(("17 uncles", b[:49] + b"\x11" + b"".join(many) + b[146:]))
    pdpos = len(b) - 68  # pd 52 B ‖ salt 16 B
    bad.append(("non-canonical pd", b[:pdpos] + P.to_bytes(4, "little") + b[pdpos + 4:]))
    bad.append(("pd element 0xffffffff", b[:pdpos + 48] + b"\xff" * 4 + b[pdpos + 52:]))
    # overlong side_height: 7 -> 0x87 0x00
    bad.append(("overlong side_height", b[:146] + b"\x87\x00" + b[147:]))
    # 20-byte difficulty varint
    pre = b[:147]
    bad.append(("20-byte difficulty", pre + b"\x80" * 19 + b"\x01" + b[149:]))
    bad.append(("difficulty >= 2^128", pre + b"\xff" * 18 + b"\x04" + b[149:]))
    for name, x in bad:
        t.raises("side invalid: %s" % name, decode_side, x)
    for name, kw in (("difficulty 0", dict(difficulty=0)),
                     ("difficulty > cum", dict(difficulty=60_000)),
                     ("height 0, parent non-zero", dict(side_height=0, uncles=[])),
                     ("parent 0, height 7", dict(parent=ZERO_ID)),
                     ("height 0 with uncles", dict(side_height=0, parent=ZERO_ID))):
        sx = _side_example(**kw)
        lax = encode_side(sx, strict=False)
        t.eq("side lax decode: %s" % name, decode_side(lax, strict=False), sx)
        t.raises("side strict decode: %s" % name, decode_side, lax)
    t.eq("max_uncles param", decode_side(encode_side(_side_example(uncles=[_id(4)]), max_uncles=1),
                                         max_uncles=1).uncles, [_id(4)])
    t.raises("max_uncles param rejects", decode_side, b, max_uncles=1)
    cid = consensus_id(b"\x22" * 32, MAIN)
    sc = side_commit(cid, b)
    en = extra_nonce(sc)
    t.eq("extra_nonce length", len(en), 34)
    t.eq("extra_nonce prefix", en[:2], b"\x50\x01")
    t.eq("side_commit", sc, hashlib.sha3_256(b"krado/v1/p2pool-side" + cid + b).digest())


def _test_share(t):
    cid = consensus_id(b"\x33" * 32, MAIN)
    sd = _side_example()
    sb = encode_side(sd)
    cb = kchain.Coinbase(height=5, outputs=[(_pd(2), 7_000_000)],
                         extra_nonce=extra_nonce(side_commit(cid, sb)), claims=[])
    cbb = kchain.encode_coinbase(cb)
    txids = [_id(100), _id(101)]
    root = tx_root(cbb, txids)
    hdr = kchain.Header(height=5, timestamp=1_800_000_000, prev_id=_id(50), tx_root=root,
                        witness_root=_id(51), state_root=b"\x00" * 52, epoch_root=_id(52),
                        weight=4000, fees=0, generated=10 ** 12, epochs_proven=0, nonce=42)
    hb = kchain.encode_header(hdr)
    s = encode_share(hb, cbb, txids, sb)
    d = decode_share(s)
    t.eq("share header slice", d["header"], hb)
    t.eq("share coinbase slice", d["coinbase"], cbb)
    t.eq("share txids", d["txids"], txids)
    t.eq("share side", d["side_obj"], sd)
    t.ok("share extra_nonce", check_extra_nonce(cid, d["coinbase_obj"], d["side"]))
    t.ok("share extra_nonce other chain", not check_extra_nonce(consensus_id(b"\x33" * 32, MAIN_DEVNET),
                                                                d["coinbase_obj"], d["side"]))
    t.eq("share_id = block_id", share_id(hb), sha3_labeled("block", hb))
    t.eq("tx_root no txids", tx_root(cbb, []),
         merkle_root([merkle_leaf(sha3_labeled("coinbase", cbb))]))
    t.raises("share trailing byte", decode_share, s + b"\x00")
    t.raises("share truncated", decode_share, s[:-1])
    t.raises("share too many txids", decode_share, hb + cbb + varint(MAX_SHARE_TXIDS + 1))
    t.eq("split_seed", split_seed(cid, _id(50), sd.parent),
         hashlib.sha3_256(b"krado/v1/p2pool-split" + cid + _id(50) + sd.parent).digest())


def _test_split(t):
    M6 = MIN_COINBASE_OUTPUT
    z = b"\x00" * 32
    A, B, C, D = _pd(1), _pd(2), _pd(3), _pd(4)
    t.eq("split M = 0", split(0, [(A, 1)], z), ("none", []))
    t.eq("split Q_eff = 0", split(M6 - 1, [(A, 1)], z), ("invalid", []))
    t.eq("split exact even", split(10 ** 9, [(B, 1), (A, 2), (B, 1)], z),
         ("exact", [(A, 5 * 10 ** 8), (B, 5 * 10 ** 8)]))
    t.eq("split exact rounding", split(10 ** 8, [(C, 1), (B, 1), (A, 1)], z),
         ("exact", [(A, 33333333), (B, 33333333), (C, 33333334)]))
    # m > Q_eff: Q_eff = 3, T = 4, u = 0 -> points 0, 4, 8 in [0,3) [3,6) [6,9) [9,12)
    four = [(D, 1), (C, 1), (B, 1), (A, 1)]
    t.eq("split sampled m > Q_eff", split(3 * M6, four, z),
         ("sampled", [(A, M6), (B, M6), (C, M6)]))
    t.eq("split sampled remainder", split(3 * M6 + 5, four, z),
         ("sampled", [(A, M6 + 1 + 2), (B, M6 + 1), (C, M6 + 1)]))
    # u = 3: points 3, 7, 11 -> entries B, C, D
    s3 = (3).to_bytes(32, "little")
    t.eq("split sampled u = 3", split(3 * M6, four, s3),
         ("sampled", [(B, M6), (C, M6), (D, M6)]))
    # u = int_le(seed) mod T with a large seed
    sbig = (4 * 12345 + 2).to_bytes(32, "little")
    t.eq("split sampled u = seed mod T", split(3 * M6, four, sbig), split(3 * M6, four, (2).to_bytes(32, "little")))
    t.eq("split seed is little-endian", split(3 * M6, four, b"\x03" + b"\x00" * 31)[1],
         split(3 * M6, four, s3)[1])
    # small amount forces sampling with m <= Q_eff: Q_eff = 100, T = 1000
    for u, want in ((0, [(A, M6), (B, 99 * M6)]), (99, [(A, M6), (B, 99 * M6)]),
                    (100, [(B, 100 * M6)]), (999, [(B, 100 * M6)])):
        t.eq("split small entry u=%d" % u, split(10 ** 8, [(A, 1), (B, 999)], u.to_bytes(32, "little")),
             ("sampled", want))
    # zero-weight entry: v = 0 < MIN_COINBASE_OUTPUT forces sampled mode; it gets no output
    t.eq("split zero-weight entry", split(10 ** 9, [(A, 0), (B, 1)], z), ("sampled", [(B, 10 ** 9)]))
    # remainder tie -> lowest index
    t.eq("split remainder tie", split(2 * M6 + 1, [(B, 1), (A, 1), (C, 0)], z),
         ("sampled", [(A, M6 + 1), (B, M6)]))
    # Q caps Q_eff
    many = [(_pd(i), 1) for i in range(1, 11)]
    mode, outs = split(10 ** 12, many, z, q=4)
    t.eq("split Q caps outputs", (mode, len(outs)), ("sampled", 4))


def _test_split_exhaustive(t):
    """For small T enumerate every u: Σ_u n_i(u) = Q_eff · w_i exactly, |n_i·T − Q_eff·w_i| < T,
    and the closed form equals the definition."""
    rnd = random.Random(1)
    for case in range(60):
        m = rnd.randint(1, 7)
        entries = sorted({_pd(rnd.randint(1, 200)): rnd.randint(0, 9) for _ in range(m)}.items())
        T = sum(w for _, w in entries)
        if T == 0:
            continue
        qe = rnd.randint(1, 12)
        sums = [0] * len(entries)
        for u in range(T):
            ns = sampled_counts(entries, u, T, qe)
            if ns != sampled_counts_brute(entries, u, T, qe):
                t.fails.append("closed form != definition (case %d, u %d)" % (case, u))
            if sum(ns) != qe:
                t.fails.append("sum n_i != Q_eff (case %d)" % case)
            for i, (n, (_, w)) in enumerate(zip(ns, entries)):
                if abs(n * T - qe * w) >= T:
                    t.fails.append("|n_i - Q w_i / T| >= 1 (case %d)" % case)
                sums[i] += n
        t.n += 1
        if sums != [qe * w for _, w in entries]:
            t.fails.append("E[n_i] != Q_eff w_i / T over all u (case %d)" % case)


def _test_split_statistical(t, rounds=1500):
    """Random seeds: each entry's mean payout is within 5 standard errors of M·w_i/T, and every
    sampled count is within 1 of Q_eff·w_i/T (strictly)."""
    rnd = random.Random(2)
    m = 300
    pds = sorted({bytes([rnd.randrange(256) for _ in range(4)]) + b"\x00" * (PD_LEN - 4) for _ in range(m)})
    m = len(pds)
    # mostly comparable weights (every entry has a fair chance of a quantum), some tiny, a few
    # holding more than one quantum
    ws = [rnd.choice([rnd.randint(1, 50), rnd.randint(10 ** 5, 10 ** 6), rnd.randint(10 ** 5, 10 ** 6),
                      rnd.randint(10 ** 5, 10 ** 6), rnd.randint(10 ** 6, 10 ** 7)]) for _ in range(m)]
    contributions = list(zip(pds, ws))
    T = sum(ws)
    M = 123_456_789_123
    qe = min(MAIN.q, M // MIN_COINBASE_OUTPUT)
    qv = M // qe
    sums = [0] * m
    bad = 0
    for _ in range(rounds):
        seed = bytes(rnd.randrange(256) for _ in range(32))
        mode, outs = split(M, contributions, seed)
        if mode != "sampled" or len(outs) > qe or sum(v for _, v in outs) != M:
            bad += 1
            continue
        got = dict(outs)
        u = int.from_bytes(seed, "little") % T
        ns = sampled_counts(list(zip(pds, ws)), u, T, qe)
        for i in range(m):
            if abs(ns[i] * T - qe * ws[i]) >= T:
                bad += 1
            v = got.get(pds[i], 0)
            if (v != 0) != (ns[i] >= 1) or v < ns[i] * qv or (v and v < MIN_COINBASE_OUTPUT):
                bad += 1
            if v // qv != ns[i]:
                bad += 1
            sums[i] += v // qv * qv  # the output without the remainder r < Q_eff <= q
    t.n += 1
    if bad:
        t.fails.append("statistical split: %d structural failures" % bad)
    worst = 0.0
    for i in range(m):
        # n_i takes the values floor(x) and ceil(x), x = Q_eff w_i / T, with P(ceil) = frac(x), so
        # the number of rounds with n_i = ceil(x) is binomial(rounds, frac(x)) and the mean payout
        # is exactly q (floor(x) + frac(x)) = q x. Integer bookkeeping, float only for the bound.
        lo = qe * ws[i] // T
        f = (qe * ws[i] % T) / T
        hits = sums[i] // qv - rounds * lo  # rounds with n_i = ceil(x) (0 if x is an integer)
        t.n += 1
        if f == 0:
            ok = hits == 0
        else:
            sd = (rounds * f * (1 - f)) ** 0.5
            dev = abs(hits - rounds * f)
            if rounds * min(f, 1 - f) >= 10:
                worst = max(worst, dev / sd)
            ok = dev <= 5 * sd + 5  # +5: rare events (rounds * f small) are far from normal
        if not ok:
            t.fails.append("statistical split: entry %d mean %.1f vs %.1f" % (
                i, sums[i] / rounds, qv * qe * ws[i] / T))
    return worst


def _graph(nodes):
    g = {}
    for n in nodes:
        g[n["id"]] = n
    return g


def _sh(i, parent, h, d, pd, uncles=(), ts=0, cd=0):
    return {"id": i, "parent": parent, "side_height": h, "difficulty": d, "pd": pd,
            "uncles": sorted(uncles), "timestamp": ts, "cum_difficulty": cd}


def _test_window(t):
    A, B, C = _pd(1), _pd(2), _pd(3)
    a0, a1, a2, u1 = _id(0), _id(1), _id(2), _id(11)
    g = _graph([_sh(a0, ZERO_ID, 0, 10, A), _sh(a1, a0, 1, 20, B), _sh(a2, a1, 2, 30, A, [u1]),
                _sh(u1, a0, 1, 50, C)])
    t.eq("window all", window(a2, g, 1000, 2160, 10), [(C, 45), (A, 35), (B, 20), (A, 10)])
    t.eq("window L=50", window(a2, g, 50, 2160, 10), [(C, 45), (A, 35)])
    t.eq("window L=45 (uncle exactly fits)", window(a2, g, 45, 2160, 10), [(C, 45), (A, 35)])
    t.eq("window L=40 (uncle skipped)", window(a2, g, 40, 2160, 10), [(A, 30), (B, 20)])
    t.eq("window W_MAX=1", window(a2, g, 1000, 1, 10), [(A, 30)])
    t.eq("window W_MAX=2", window(a2, g, 1000, 2, 10), [(C, 45), (A, 35), (B, 20)])
    t.eq("window penalty 0", window(a2, g, 1000, 2160, 0), [(C, 50), (A, 30), (B, 20), (A, 10)])
    t.eq("window penalty 100", window(a2, g, 1000, 2160, 100), [(C, 0), (A, 80), (B, 20), (A, 10)])
    # uncle outside the window: S at height 3 with W_MAX 2 includes an uncle at height 1
    a3, u2 = _id(3), _id(12)
    g2 = dict(g)
    g2[u2] = _sh(u2, a1, 2, 40, C)
    g2[a3] = _sh(a3, a2, 3, 5, B, [u2])
    t.eq("window two levels of uncles", window(a3, g2, 10 ** 6, 2160, 10),
         [(C, 36), (B, 9), (C, 45), (A, 35), (B, 20), (A, 10)])
    g3 = dict(g2)
    g3[a3] = _sh(a3, a2, 3, 5, B, [u2, u1])  # u1 at height 1: 3 - 1 = 2 >= W_MAX 2
    t.eq("window uncle beyond W_MAX skipped", window(a3, g3, 10 ** 6, 2, 10)[:2], [(C, 36), (B, 9)])
    t.raises("window missing parent", window, a2, {a2: g[a2], u1: g[u1]}, 1000, 2160, 10)


def _test_retarget(t):
    ids = [_id(200 + i) for i in range(12)]
    nodes = []
    for i in range(12):
        nodes.append(_sh(ids[i], ids[i - 1] if i else ZERO_ID, i, 100, _pd(1),
                         ts=30 * i, cd=100 * (i + 1)))
    g = _graph(nodes)
    t.eq("retarget absent", retarget(None, g, 30, 2160, 16), 16)
    t.eq("retarget height 8", retarget(ids[8], g, 30, 2160, 16), 16)
    t.eq("retarget height 11", retarget(ids[11], g, 30, 2160, 16), 100)
    t.eq("retarget height 9 (10 points, c = 1)", retarget(ids[9], g, 30, 2160, 16),
         # ts 0..270, c = ceil(10/10) = 1: t1 = ts[0] = 0, t2 = ts[9] = 270, kept cds
         # 100..1000: 900*30/270 (D184: the former floor form trimmed to 30..240, 700*30/210)
         900 * 30 // 270)
    t.eq("retarget W_MAX 5", retarget(ids[11], g, 30, 5, 16), 100)
    t.eq("retarget min clamp", retarget(ids[11], g, 30, 2160, 10 ** 6), 10 ** 6)
    flat = _graph([dict(n, timestamp=1000) for n in nodes])
    # 12 points, c = 2: dt = index2 - index1 = 10 - 1 = 9 (P2Pool's floor, D184; the former
    # |kept| - 1 gave 11)
    t.eq("retarget equal timestamps (dt = index2 - index1)",
         retarget(ids[11], flat, 30, 2160, 16), 1100 * 30 // 9)
    u = _id(299)
    gu = dict(g)
    gu[u] = _sh(u, ids[9], 10, 100, _pd(2), ts=305, cd=1050)
    gu[ids[11]] = dict(g[ids[11]], uncles=[u])
    t.eq("retarget with an uncle point", retarget(ids[11], gu, 30, 2160, 16), 900 * 30 // 275)
    t.eq("retarget uncle beyond W_MAX ignored", retarget(ids[11], gu, 30, 1, 16),
         16)  # count 1: one point, n = 1, Δcd = 0 -> MIN
    t.eq("retarget cap 2^128 - 1", retarget(ids[11], _graph([dict(n, cum_difficulty=n["cum_difficulty"] << 130)
                                                             for n in nodes]), 30, 2160, 16), U128_MAX)


def _test_uncles(t):
    g0, g1, g2, g3 = (_id(300 + i) for i in range(4))
    b0, b1, b2, b2x = _id(310), _id(311), _id(312), _id(313)
    nodes = [_sh(g0, ZERO_ID, 0, 1, _pd(1)), _sh(g1, g0, 1, 1, _pd(1)), _sh(g2, g1, 2, 1, _pd(1)),
             _sh(g3, g2, 3, 1, _pd(1)), _sh(b0, ZERO_ID, 0, 1, _pd(2)), _sh(b1, g0, 1, 1, _pd(2)),
             _sh(b2, g1, 2, 1, _pd(2)), _sh(b2x, b1, 2, 1, _pd(2))]
    g = _graph(nodes)
    cases = [
        ("sibling of the grandparent", g3, 4, b2, True),
        ("sibling at depth 3", g3, 4, b1, True),
        ("parent not on S's chain", g3, 4, b2x, False),
        ("an ancestor", g3, 4, g2, False),
        ("the parent", g3, 4, g3, False),
        ("too deep", g3, 4, b0, False),
        ("competing first share (never an uncle, 6.12.3 rule 2)", g2, 3, b0, False),
        ("not stored", g3, 4, _id(399), False),
        ("height not below S", g2, 3, g3, False),
    ]
    for name, sp, sh, uid, want in cases:
        t.eq("uncle: %s" % name, uncle_eligible(3, sp, sh, uid, g)[0], want)
    g_inc = dict(g)
    g_inc[g3] = dict(g[g3], uncles=[b2])
    t.eq("uncle already included by an ancestor", uncle_eligible(3, g3, 4, b2, g_inc)[0], False)
    t.eq("uncle depth 1", uncle_eligible(1, g3, 4, b2, g)[0], False)


def _test_mining_key(t):
    rnd = random.Random(3)
    view = bytes(rnd.randrange(256) for _ in range(32))
    ok = elems_bytes([rnd.randrange(P) for _ in range(PD_ELEMS)])
    mine = mine_root(view)
    t.eq("mine_a", mine, kdf("mining", [view], 32))
    d0 = mining_div(mine, 0)
    t.eq("mdiv length", len(d0), 4)
    t.ok("mdiv canonical", all(0 <= x < P for x in d0))
    t.ok("mdiv differs per j", d0 != mining_div(mine, 1))
    pd0 = mining_pd(ok, d0)
    t.ok("pd canonical", is_canonical_digest(pd0))
    t.eq("pd via the slow sponge", pd0, elems_bytes(__import__("kd_ref.poseidon1", fromlist=["x"]).sponge(
        DS_PD, digest_elems(ok) + d0, PD_ELEMS)))
    for net in ("mainnet", "testnet"):
        s = encode_mining_key(ok, mine, net)
        t.eq("kdm length %s" % net, len(s), encoded_length(net))
        t.eq("kdm prefix %s" % net, s.split("1")[0], MINING_HRP[net])
        t.eq("kdm roundtrip %s" % net, decode_mining_key(s, net), (ok, mine))
    t.eq("kdm length 158", encoded_length("mainnet"), 158)
    s = encode_mining_key(ok, mine)
    t.raises("kdm wrong network", decode_mining_key, s, "testnet")
    bad_ok = P.to_bytes(4, "little") + ok[4:]
    t.raises("kdm non-canonical ok encode", encode_mining_key, bad_ok, mine)
    payload = bad_ok + mine
    s_bad = bech32m.encode("kdm", f4jumble(payload + _addr_checksum("kdm", payload)))
    t.raises("kdm non-canonical ok decode", decode_mining_key, s_bad)
    s_chk = bech32m.encode("kdm", f4jumble(ok + mine + b"\x00" * 8))
    t.raises("kdm bad payload checksum", decode_mining_key, s_chk)


def run_self_tests(verbose=True):
    t = _T()
    _test_varints(t)
    _test_chain(t)
    _test_side(t)
    _test_share(t)
    _test_split(t)
    _test_split_exhaustive(t)
    worst = _test_split_statistical(t)
    _test_window(t)
    _test_retarget(t)
    _test_uncles(t)
    _test_mining_key(t)
    pf.self_check()
    if verbose:
        for f in t.fails:
            print("FAIL self-test %s" % f)
        print("%s p2pool_ref self-tests %d/%d (sampled split: worst |z| %.2f)"
              % ("PASS" if not t.fails else "FAIL", t.n - len(t.fails), t.n, worst))
    return 1 if t.fails else 0


if __name__ == "__main__":
    sys.exit(run_self_tests())
