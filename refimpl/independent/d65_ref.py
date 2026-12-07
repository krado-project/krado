#!/usr/bin/env python3
"""Independent reference for the D65 consensus definitions (succinct state).

Written from the spec text only (01 §1.1-1.3, 03 §3.1/§3.6, 04 §4.5, 05 §5.1-5.11,
06 §6.7 size limits, D64-D84 with D76 as amended); no Rust source and no other agent's
code was read.
The Poseidon permutation (Poseidon1, D191) and Sponge12 are taken from `sponge12_check.py` in this directory,
which is itself written from the spec and the normative constants file.
Stdlib only; runs under `python3 -I`.

Covered:
  * header encoding / decoding (05 §5.2), block_id, SHA3 Merkle roots
  * coinbase (03 §3.6, claims section n_claims ‖ one n_leaves per claim, D83) and
    EpochProof (05 §5.10, epoch ‖ n_leaves ‖ P(n_leaves) × pd ‖ proof) encodings, the
    payee section and its size
  * proven state σ_h and state_root R_h (05 §5.3), genesis R_0
  * note tree, nullifier indexed Merkle tree (insertion, non-membership proofs),
    coinbase-maturity queue (q_j chaining, cbq_root)
  * the 47-element σ (188 B), R_h over 51 elements, D(ρ) over 106 elements (the registry
    tree of D102/D105 and its σ fields were removed by D132)
  * header-derived economics (05 §5.7-5.8): G, base, medians, penalty, F_min,
    agg, AGG[E], incl_i, payout_i, miner_cap, cb_total, W'_h, header rules 2-5
    (evaluated in the order listed, first failure wins; rule 4 starts with the D82
    bound fees_h <= G(h); the genesis header is exempt, k_0 = 0)
  * decoding failures (D82): every malformed object (non-canonical encoding,
    version != 1, leaf count outside 1..2^23, positional list of the wrong length or
    with a non-canonical pd, malformed claims section) raises DecodeError; validity
    failures are reported separately
  * positional payees (04 §4.5.3 "Shape", §4.5.7; D76 amended, D83): d(n), task level K,
    payee positions in level-major order and their indices, P(n), work units per
    position, U(n), the positional digest Y, the split with the remainder rule (D81),
    the payee part of body rule 5. Isolated in the section "PAYEE MECHANISM"
  * canonical packing v1 (04 §4.5.3, D83): units B/C/T2/T8, templates L2/L8/BL/CL,
    greedy rule, leaves and n(E) from per-block data (m_h, shapes, o_h)
  * epoch leaves limit (05 §5.10, D75, D84)
  * header records rec_h, P_E, A_E, chain and node statements with [n] / [c] and [d]
    (04 §4.5.1, 4.5.3-4.5.4), running-state digest D(ρ) (DS_RUNSTATE, D82)
  * the 01 §1.2 table of H uses (ds, input length, output width) for every D65 hash

`python3 -I d65_ref.py` runs the self-tests (spec-derived cases, cross-checked by
two independent code paths and against Rust-generated m1b vectors for the
primitives). `python3 -I d65_ref.py --constants` prints R_0 and the other
genesis constants. Ambiguities: D65_AMBIGUITIES.md.
"""

import bisect
import hashlib
import importlib.util
import json
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
M1B = os.path.join(ROOT, "crates/kd-core/tests/vectors/m1b.json")


def _load_sponge_module():
    spec = importlib.util.spec_from_file_location("kd_indep_sponge12", os.path.join(HERE, "sponge12_check.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_S = _load_sponge_module()
P = _S.P
PERMUTE = _S.PERMUTE
sponge12 = _S.sponge12
WIDTH = 24

# ---------------------------------------------------------------- domain constants (01 §1.2)

DS_CM = 5
DS_CBRHO = 8
DS_CBRCM = 9
DS_STATE = 19
DS_NFLEAF = 20
DS_CBQ = 21
DS_PREC = 22
DS_HIST = 23
DS_PAYEE = 24
DS_PAYEE_CH = 25  # retired by D83, reserved (MUST NOT be reused); unused here
DS_CBQSTEP = 26
DS_CBQNODE = 27
DS_PRECNODE = 28
DS_RUNSTATE = 29  # D82: D(ρ) has its own constant (was DS_STATE)
DS_REGLEAF = 30  # retired by D132 (was the registry-tree leaf of D105), reserved; unused here

ZERO8 = (0,) * 9  # zero digest, 9 elements (D337; name kept)
ZERO10 = (0,) * 13  # zero wide digest (D337, D369; name kept)
ZERO12 = (0,) * 13  # zero proof digest (D370; name kept)

# ---------------------------------------------------------------- parameters (05 §5.1)

MAINNET = {
    "atomic_per_coin": 10**12,
    "money_supply": 2**64 - 1,
    "emission_speed_factor": 19,
    "tail_reward": 600_000_000_000,
    "slow_start": 10_080,
    "coinbase_maturity": 60,
    "min_coinbase_output": 10**6,
    "max_coinbase_outputs": 1024,
    "anchor_window": 100,
    "note_tree_depth": 32,
    "nf_tree_depth": 40,
    "cbq_slots": 64,
    "rec_slots": 1024,
    "epoch_len": 720,
    "epoch_min_depth": 60,
    "max_epoch_proofs_per_block": 4,
    "max_epoch_proof_bytes": 3_955_917,
    "epoch_proof_weight": 1_200_000,
    "max_epoch_payees": 128,
    "payee_depth": 6,
    "u_leaf": 2,
    "u_inner": 5,
    "u_chain": 5,
    "max_epoch_leaves": 12_000_000,
    "prune_depth": 1440,
    "witness_max": [540_672, 653_312],  # D392 (D385: 657 818 / 720 896; D374: 1 180 468 / 1 297 613)
    "perm_mult": 16,
    "witness_discount": 4,
    "z": 4_000_000,
    "fee_num": 10,
    "fee_den": 1000,
    "fee_tiers": [1, 5, 25, 1000],
    "long_window": 100_000,
    "short_window": 100,
    "short_term_cap": 10,
    "max_extra_nonce": 64,
}


class Params(dict):
    """Consensus parameters; attribute access, mainnet defaults, JSON overrides."""

    def __getattr__(self, k):
        try:
            return self[k]
        except KeyError:
            raise AttributeError(k)

    @classmethod
    def make(cls, **over):
        p = cls(MAINNET)
        for k, v in over.items():
            if k not in MAINNET:
                raise KeyError("unknown parameter %s" % k)
            p[k] = v
        p.validate()
        return p

    def validate(self):
        # Constraints written in the 05 §5.1 table.
        if not self.coinbase_maturity < self.cbq_slots:
            raise ValueError("COINBASE_MATURITY must be < CBQ_SLOTS")
        if self.cbq_slots & (self.cbq_slots - 1) or self.rec_slots & (self.rec_slots - 1):
            raise ValueError("CBQ_SLOTS / REC_SLOTS must be powers of two")
        if not (self.anchor_window < 256 and self.anchor_window + self.epoch_len <= self.rec_slots):
            raise ValueError("ANCHOR_WINDOW constraints")
        if self.prune_depth < max(self.anchor_window, self.coinbase_maturity, 2 * self.epoch_len):
            raise ValueError("PRUNE_DEPTH constraint")
        if not 0 <= self.payee_depth or 2 ** (self.payee_depth + 1) > self.max_epoch_payees:
            raise ValueError("P(n) <= 2^(PAYEE_DEPTH+1) <= MAX_EPOCH_PAYEES")


MAIN = Params.make()

# Named v1 constants (D82 B2: the spec writes COINBASE_MATURITY and CBQ_SLOTS, never
# the literals 60 and 64; every use below goes through the Params object).
COINBASE_MATURITY = MAIN.coinbase_maturity
CBQ_SLOTS = MAIN.cbq_slots
MAX_EPOCH_PAYEES = MAIN.max_epoch_payees
VK_C_PLACEHOLDER = (0,) * 13  # VK_C until the chain relation exists after P0 (04 §4.5.4, D82 B15)


class DecodeError(ValueError):
    """A decoding failure (malformed data, D82): non-canonical encodings, trailing
    bytes, version != 1, a leaf count outside 1..2^23, a positional payee list that is
    not P(n_leaves) canonical digests, a malformed claims section.
    Such an object is invalid data (never relayed or included), unlike a
    validity failure of a well-formed object."""

# ---------------------------------------------------------------- encodings (01 §1.1, README)


def check_felts(xs):
    for v in xs:
        if not (isinstance(v, int) and 0 <= v < P):
            raise ValueError("non-canonical field element")
    return xs


def felts_from_bytes(b, n):
    if len(b) != 4 * n:
        raise DecodeError("expected %d bytes" % (4 * n))
    out = tuple(int.from_bytes(b[4 * i:4 * i + 4], "little") for i in range(n))
    if any(v >= P for v in out):
        raise DecodeError("non-canonical field element")
    return out


def felts_to_bytes(xs):
    check_felts(xs)
    return b"".join(v.to_bytes(4, "little") for v in xs)


def pack_fixed(b):
    """Fixed-length bytes -> 3-byte LE chunks, last zero-padded, no length (01 §1.1)."""
    return [int.from_bytes(b[i:i + 3].ljust(3, b"\0"), "little") for i in range(0, len(b), 3)]


def limbs16(v, n):
    if not (isinstance(v, int) and 0 <= v < 2 ** (16 * n)):
        raise ValueError("value out of range for %d limbs" % n)
    return [(v >> (16 * k)) & 0xFFFF for k in range(n)]


def limbs16_u64(v):
    return limbs16(v, 4)


def limbs16_u128(v):
    return limbs16(v, 8)


def write_varint(v):
    if v < 0:
        raise ValueError("negative varint")
    out = bytearray()
    while True:
        byte = v & 0x7F
        v >>= 7
        if v:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def varint_len(v):
    return len(write_varint(v))


def read_varint(b, pos, bits=64):
    """Canonical (shortest) LEB128; value < 2^bits; at most ceil(bits/7) bytes."""
    max_bytes = (bits + 6) // 7
    v = 0
    start = pos
    for i in range(max_bytes):
        if pos >= len(b):
            raise DecodeError("truncated varint")
        byte = b[pos]
        pos += 1
        v |= (byte & 0x7F) << (7 * i)
        if not byte & 0x80:
            if pos - start > 1 and byte == 0:
                raise DecodeError("non-canonical varint")
            if v >= 2**bits:
                raise DecodeError("varint out of range")
            return v, pos
    raise DecodeError("varint too long")


class Reader:
    def __init__(self, b):
        self.b = bytes(b)
        self.pos = 0

    def take(self, n):
        if self.pos + n > len(self.b):
            raise DecodeError("truncated")
        out = self.b[self.pos:self.pos + n]
        self.pos += n
        return out

    def u8(self):
        return self.take(1)[0]

    def varint(self, bits=64):
        v, self.pos = read_varint(self.b, self.pos, bits)
        return v

    def digest(self):
        raw = self.take(52)  # a pd: wide digest (D338, D369)
        return felts_from_bytes(raw, 13)

    def end(self):
        if self.pos != len(self.b):
            raise DecodeError("trailing bytes")


# ---------------------------------------------------------------- hashes (01 §1.2, §1.3)


def H(ds, x, w):
    """H(ds, x) = Sponge11_w([ds, len(x)] ‖ x) (D64, D368): rate 11, overwrite absorption, the
    squeeze (one more permutation, 2 elements) for w = 13."""
    x = list(x)
    check_felts(x)
    if len(x) >= 2**24 or w not in (9, 13):
        raise ValueError("H input")
    if H_LOG is not None:
        H_LOG.append((ds, len(x), w))
    e = [ds, len(x)] + x
    st = [0] * 24
    for k in range(0, len(e), 11):
        c = e[k:k + 11]
        st[:len(c)] = c
        st = PERMUTE(st)
    if w <= 11:
        return tuple(st[:w])
    return tuple(st[:11] + PERMUTE(st)[:w - 11])


H_LOG = None  # self-tests: set to a list to record every (ds, len(x), w) use of H


def S12(ds, x):
    return H(ds, x, 13)


def F(s):
    """f(x) = first13(π(x) + x) on 24 elements (01 §1.2, D371)."""
    s = list(s)
    if len(s) != 24:
        raise ValueError("f takes 24 elements")
    check_felts(s)
    out = PERMUTE(s)
    return tuple((out[i] + s[i]) % P for i in range(13))


DS_NODE = 33  # D371


def H2(a, b):
    """The MD2 tree node (01 §1.2, D371): f(f(a ‖ b[0..11]) ‖ b[11..13] ‖ [DS_NODE] ‖ 0^8)."""
    if len(a) != 13 or len(b) != 13:
        raise ValueError("node takes wide digests")
    h1 = F(list(a) + list(b[:11]))
    return F(list(h1) + list(b[11:]) + [DS_NODE] + [0] * 8)


def sha3_labeled(label, data):
    return hashlib.sha3_384(b"krado/v1/" + label + data).digest()


def merkle_leaf(x):
    return sha3_labeled(b"leaf", x)


def merkle_root(items):
    """root(list) of 05 §5.2 over already-computed leaf hashes."""
    n = len(items)
    level = list(items) if items else [bytes(48)]
    size = 1
    while size < len(level):
        size *= 2
    level += [bytes(48)] * (size - len(level))
    while len(level) > 1:
        level = [sha3_labeled(b"node", level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return sha3_labeled(b"root", n.to_bytes(8, "little") + level[0])


# ---------------------------------------------------------------- digest order (05 §5.3)


def digest_key(d):
    """Lexicographic, element 8 (the last) most significant."""
    if len(d) != 9:
        raise ValueError("digest")
    return tuple(reversed(d))


def digest_lt(a, b):
    return digest_key(a) < digest_key(b)


# ---------------------------------------------------------------- header (05 §5.2)

HEADER_FIELDS = ("version", "height", "timestamp", "prev_id", "tx_root", "witness_root",
                 "state_root", "epoch_root", "weight", "fees", "generated", "epochs_proven", "nonce")


def encode_header(h):
    out = bytearray([h["version"]])
    out += write_varint(_u(h["height"], 64))
    out += write_varint(_u(h["timestamp"], 64))
    for k in ("prev_id", "tx_root", "witness_root"):
        out += _b32(h[k])
    out += felts_to_bytes(_n(h["state_root"], 13))
    out += _b32(h["epoch_root"])
    out += write_varint(_u(h["weight"], 64))
    out += write_varint(_u(h["fees"], 128))
    out += write_varint(_u(h["generated"], 128))
    out += write_varint(_u(h["epochs_proven"], 64))
    out += _u(h["nonce"], 64).to_bytes(8, "little")
    return bytes(out)


def decode_header(b):
    """Decoders reject version != 1 (05 §5.2, D82 B12)."""
    r = Reader(b)
    h = {"version": r.u8()}
    if h["version"] != 1:
        raise DecodeError("version")
    h["height"] = r.varint(64)
    h["timestamp"] = r.varint(64)
    h["prev_id"] = r.take(48)
    h["tx_root"] = r.take(48)
    h["witness_root"] = r.take(48)
    h["state_root"] = felts_from_bytes(r.take(52), 13)
    h["epoch_root"] = r.take(48)
    h["weight"] = r.varint(64)
    h["fees"] = r.varint(128)
    h["generated"] = r.varint(128)
    h["epochs_proven"] = r.varint(64)
    h["nonce"] = int.from_bytes(r.take(8), "little")
    r.end()
    return h


def block_id(header_bytes):
    return sha3_labeled(b"block", header_bytes)


def _u(v, bits):
    if not (isinstance(v, int) and 0 <= v < 2**bits):
        raise ValueError("not a u%d" % bits)
    return v


def _b32(x):
    if len(x) != 48:
        raise ValueError("expected 48 bytes")
    return bytes(x)


def _n(x, n):
    if len(x) != n:
        raise ValueError("expected %d elements" % n)
    return tuple(x)


# ================================================================ PAYEE MECHANISM (D76 amended, D81, D83, D145)
#
# Positional payees (04 §4.5.3 "Shape", §4.5.7; 05 §5.4 rule 5, §5.7, §5.8, §5.10; 03 §3.6).
# Everything that depends on the payee mechanism lives in this section; the rest of the
# file uses only this interface:
#   check_leaf_count(n)                         1 <= n <= 2^23, else DecodeError (05 §5.10)
#   tree_depth(n) = d(n)                        max(2, 1 + ceil(log2 n))           (04 §4.5.3)
#   task_level(n, params) = K                   max(1, d(n) - PAYEE_DEPTH)         (04 §4.5.7)
#   level_count(n, k)                           ceil(n / 2^(k-1)) positions at level k
#   position_exists(n, k, i), is_padded(n, k, i)
#   payee_positions(n, params)                  the P(n) tree positions, level-major, root last
#   payee_count(n, params) = P(n)               no chain position (D145)
#   position_index(n, k, i, params)             index in the positional list
#   task_leaf_count(n, K, i) = c_i
#   position_units(n, params)                   units per position, the root with U_CHAIN
#   total_units(n, params) = U(n)               closed formula of 04 §4.5.7
#   payee_digest_nodes(n, pds, params)          (Y, {(k, i): Y(k, i)})   native computation
#   payee_digest(n, pds, params) = Y            statement element of 04 §4.5.4
#   check_payee_list(n, pds, params)            P(n) canonical digests, else DecodeError
#   encode_payee_part / decode_payee_part(r)    EpochProof part: n_leaves ‖ P(n) × pd (05 §5.10)
#   encode_claims / decode_claims(r)            coinbase part: n_claims u8 ‖ n_leaves varints (03 §3.6)
#   n_payee_outputs(cb, params) = Σ P(n_i)      leading payee outputs of a coinbase
#   payee_section_size(cb, params)              05 §5.8 (n_claims byte always included, B13)
#   split_payout(payout, units), split_for(n, payout, params)          05 §5.7, D81
#   check_payee_groups(cb, row, proofs, params, leaf_counts)           payee part of body rule 5

MAX_DEPTH = 24  # I_2 … I_24 (04 §4.5.3)
MAX_LEAF_COUNT = 2 ** (MAX_DEPTH - 1)  # I_24 covers 2^23 leaves; 1 <= n_leaves <= 2^23 (05 §5.10)


def check_leaf_count(n):
    """A leaf count (EpochProof n_leaves, coinbase claim) is a u64 varint with 1 <= n <= 2^23
    (05 §5.10; 03 §3.6 writes `< 2^23`, D65_AMBIGUITIES B19); outside: a decoding failure."""
    if not (isinstance(n, int) and not isinstance(n, bool) and 1 <= n <= MAX_LEAF_COUNT):
        raise DecodeError("leaf count out of bounds")
    return n


def _ceil_div_pow2(n, e):
    return (n + (1 << e) - 1) >> e


def tree_depth(n):
    """d(n) = max(2, 1 + ceil(log2 n)) (04 §4.5.3, 05 §5.10)."""
    if not (isinstance(n, int) and n >= 1):
        raise ValueError("n >= 1")
    return max(2, 1 + (n - 1).bit_length())


def task_level(n, params=MAIN):
    """K = max(1, d - PAYEE_DEPTH) (04 §4.5.7)."""
    return max(1, tree_depth(n) - params.payee_depth)


def level_count(n, k):
    """Number of positions of level k (1 <= k <= d(n)): ceil(n / 2^(k-1))."""
    return _ceil_div_pow2(n, k - 1)


def position_exists(n, k, i):
    """(k, i) exists iff 1 <= k <= d(n) and i · 2^(k-1) < n (04 §4.5.3; levels above the root do
    not exist, B20)."""
    return 1 <= k <= tree_depth(n) and 0 <= i and (i << (k - 1)) < n


def is_padded(n, k, i):
    """A position (k, i), k >= 2, whose right child (k-1, 2i+1) does not exist."""
    if not (k >= 2 and position_exists(n, k, i)):
        raise ValueError("no such inner position")
    return not position_exists(n, k - 1, 2 * i + 1)


def payee_positions(n, params=MAIN):
    """The payee positions in level-major order: (K, 0) … (K, S-1), then level K+1 left to
    right, …, up to the root (d, 0) (index P(n) - 1). The chain step is not a payee position
    (D145)."""
    d = tree_depth(n)
    K = task_level(n, params)
    return [(k, i) for k in range(K, d + 1) for i in range(level_count(n, k))]


def payee_count(n, params=MAIN):
    """P(n) = Σ_{k=K}^{d} ceil(n / 2^(k-1)) (04 §4.5.7, D145)."""
    d = tree_depth(n)
    return sum(level_count(n, k) for k in range(task_level(n, params), d + 1))


def position_index(n, k, i, params=MAIN):
    """Index of payee position (k, i): Σ_{k'=K}^{k-1} ceil(n / 2^(k'-1)) + i (04 §4.5.7)."""
    K = task_level(n, params)
    if not (K <= k and position_exists(n, k, i)):
        raise ValueError("not a payee position")
    return sum(level_count(n, kk) for kk in range(K, k)) + i


def task_leaf_count(n, K, i):
    """c_i = min(2^(K-1), n - i · 2^(K-1))."""
    return min(1 << (K - 1), n - (i << (K - 1)))


def task_units(c, K, params=MAIN):
    """U_LEAF · c + U_INNER · Σ_{j=1}^{K-1} ceil(c / 2^j) (04 §4.5.7)."""
    return params.u_leaf * c + params.u_inner * sum(_ceil_div_pow2(c, j) for j in range(1, K))


def position_units(n, params=MAIN):
    """Units of every payee position in positional order: tasks their subtree, upper
    positions U_INNER, the root (last) U_INNER + U_CHAIN, the chain step (D145)."""
    K = task_level(n, params)
    out = []
    for k, i in payee_positions(n, params):
        out.append(task_units(task_leaf_count(n, K, i), K, params) if k == K else params.u_inner)
    out[-1] += params.u_chain
    return out


def total_units(n, params=MAIN):
    """U(n) = U_LEAF · n + U_INNER · Σ_{k=2}^{d} ceil(n / 2^(k-1)) + U_CHAIN (04 §4.5.7)."""
    d = tree_depth(n)
    return params.u_leaf * n + params.u_inner * sum(level_count(n, k) for k in range(2, d + 1)) + params.u_chain


def check_payee_list(n, pds, params=MAIN):
    """A positional list: exactly P(n) canonical 11-element wide digests (entries may repeat).
    Violations make the EpochProof malformed (DecodeError, 05 §5.10)."""
    check_leaf_count(n)
    want = payee_count(n, params)
    if want > params.max_epoch_payees:  # derived check, never fails with v1 constants (D79)
        raise DecodeError("P(n) > MAX_EPOCH_PAYEES")
    if len(pds) != want:
        raise DecodeError("positional list length != P(n)")
    for pd in pds:
        if len(pd) != 13 or any(not (isinstance(x, int) and 0 <= x < P) for x in pd):
            raise DecodeError("pd is not a canonical digest")
    return want


def payee_digest_nodes(n, pds, params=MAIN):
    """Native computation of 04 §4.5.7. Returns (Y, {(k, i): Y(k, i)} for every payee
    position); the chain statement's Y = S12(DS_PAYEE, pd(d, 0) ‖ Y(d, 0)) reuses the root's pd
    (D145)."""
    check_payee_list(n, pds, params)
    d = tree_depth(n)
    K = task_level(n, params)
    Y = {}
    idx = 0
    for k in range(K, d + 1):
        for i in range(level_count(n, k)):
            pd = list(pds[idx])
            idx += 1
            if k == K:
                Y[(k, i)] = S12(DS_PAYEE, pd)
            elif position_exists(n, k - 1, 2 * i + 1):
                Y[(k, i)] = S12(DS_PAYEE, pd + list(Y[(k - 1, 2 * i)]) + list(Y[(k - 1, 2 * i + 1)]))
            else:
                Y[(k, i)] = S12(DS_PAYEE, pd + list(Y[(k - 1, 2 * i)]))
    assert idx == len(pds)
    return S12(DS_PAYEE, list(pds[-1]) + list(Y[(d, 0)])), Y


def payee_digest(n, pds, params=MAIN):
    return payee_digest_nodes(n, pds, params)[0]


def encode_payee_part(n, pds):
    """EpochProof part n_leaves ‖ P(n_leaves) × pd (05 §5.10)."""
    return write_varint(n) + b"".join(felts_to_bytes(pd) for pd in pds)


def decode_payee_part(r, params=MAIN):
    """n_leaves: u64 varint, then 1 <= n <= 2^23; then P(n) canonical digests (DecodeError)."""
    n = check_leaf_count(r.varint(64))
    pds = [r.digest() for _ in range(payee_count(n, params))]
    check_payee_list(n, pds, params)
    return n, pds


def encode_claims(claims):
    """n_claims: u8 ‖ one n_leaves varint per claim (03 §3.6)."""
    return bytes([len(claims)]) + b"".join(write_varint(n) for n in claims)


def decode_claims(r, params=MAIN):
    """03 §3.6 (D82, D83): n_claims <= MAX_EPOCH_PROOFS_PER_BLOCK; every n a u64 varint with
    1 <= n <= 2^23 (B19). A violation makes the coinbase malformed (DecodeError).
    n_claims = k_h is a body rule."""
    n_claims = r.u8()
    if n_claims > params.max_epoch_proofs_per_block:
        raise DecodeError("n_claims")
    return [check_leaf_count(r.varint(64)) for _ in range(n_claims)]


def n_payee_outputs(cb, params=MAIN):
    """n_pay = Σ_i P(n_i): the number of leading payee outputs the claims call for."""
    return sum(payee_count(n, params) for n in cb["claims"])


def payee_section_size(cb, params=MAIN):
    """n_claims byte + leaf-count varints + payee outputs (05 §5.8); the n_claims byte counts
    also when k_h = 0 (D82 B13). Where n_out < n_pay (a body-rule-5 failure) only the outputs
    present are counted (B21)."""
    size = len(encode_claims(cb["claims"]))
    for _, v in cb["outputs"][:n_payee_outputs(cb, params)]:
        size += 52 + varint_len(v)
    return size


def split_payout(payout, units):
    """05 §5.7, D81: v_p = floor(payout · u_p / U); the remainder r (0 <= r < P) goes to the
    smallest p with the maximal units."""
    n = len(units)
    if n < 1 or any(not (isinstance(u, int) and u >= 1) for u in units):
        raise ValueError("units")
    U = sum(units)
    vals = [payout * u // U for u in units]
    r = payout - sum(vals)
    if not 0 <= r < n:
        raise AssertionError("remainder out of range")
    vals[units.index(max(units))] += r  # list.index: the smallest such p
    return vals


def split_for(n, payout, params=MAIN):
    """The payee-output values of a claim with leaf count n and payout `payout`."""
    return split_payout(payout, position_units(n, params))


def check_payee_groups(cb, row, proofs=None, params=MAIN, leaf_counts=None):
    """Payee part of body rule 5 (05 §5.4, §5.7). `row` is the economics row of the block
    (k_h, claims[i].payout). proofs[i]: the decoded epoch proof i ({n_leaves, payees}) or None
    where it is not available (sync exception / history replay: the equalities with the proof
    are skipped). leaf_counts[i]: n(E_i) computed from the bodies of E_i, or None where the node
    lacks them. Returns a list of errors."""
    k = row["k_h"]
    if len(cb["claims"]) != k:
        return ["n_claims != k_h"]
    errs = []
    pos = 0
    for i, n_i in enumerate(cb["claims"]):
        if leaf_counts is not None and leaf_counts[i] is not None and n_i != leaf_counts[i]:
            errs.append("claim %d: n_i != n(E_i)" % i)
        ep = proofs[i] if proofs else None
        if ep is not None and ep["n_leaves"] != n_i:
            errs.append("claim %d: n_i != n_leaves of epoch proof %d" % (i, i))
        P_i = payee_count(n_i, params)
        grp = cb["outputs"][pos:pos + P_i]
        if len(grp) < P_i:
            errs.append("n_out < Σ P_i")
            return errs
        if [v for _, v in grp] != split_for(n_i, row["claims"][i]["payout"], params):
            errs.append("claim %d split mismatch" % i)
        if ep is not None and [tuple(pd) for pd, _ in grp] != [tuple(pd) for pd in ep["payees"]]:
            errs.append("claim %d payee pd != positional list of epoch proof %d" % (i, i))
        pos += P_i
    return errs


# ================================================================ end of PAYEE MECHANISM

# ---------------------------------------------------------------- canonical packing, packing v1 (04 §4.5.3, D83)
#
# Input: the blocks h = s(E) … last(E) of an epoch in order, each {n_matured: m_h, shapes: [2|8 …]
# (n_in of the transactions in block order), n_out: o_h} (height optional, informational).

TEMPLATES = {
    "L2": ("B", "B", "T2", "B", "T2", "B"),
    "L8": ("B", "B", "T8", "B", "B"),
    "BL": ("B",) * 32,
    "CL": ("C",) * 64,
}


def epoch_start(E, params=MAIN):
    """s(0) = 1 (block 0 is not a transition), else s(E) = first(E) (04 §4.5.2)."""
    return 1 if E == 0 else first_of(E, params)


def epoch_block_data(E, n_out_of, shapes_of, params=MAIN):
    """Per-block packing input of epoch E from chain data: n_out_of(h) = n_out(h),
    shapes_of(h) = transaction shapes of block h in block order. m_h = n_out(h - COINBASE_MATURITY),
    0 if h < COINBASE_MATURITY (05 §5.10 "Leaf count")."""
    out = []
    for h in range(epoch_start(E, params), last_of(E, params) + 1):
        m = n_out_of(h - params.coinbase_maturity) if h >= params.coinbase_maturity else 0
        out.append({"height": h, "n_matured": m, "shapes": list(shapes_of(h)), "n_out": n_out_of(h)})
    return out


def packing_units(blocks):
    """Unit sequence: B, then per block C × max(0, m_h - 2), its transactions (T2 / T8) in block
    order, C × max(0, o_h - 2), B."""
    units = ["B"]
    for b in blocks:
        m, o = int(b["n_matured"]), int(b["n_out"])
        if m < 0 or o < 0:
            raise ValueError("negative count")
        units += ["C"] * max(0, m - 2)
        for s in b["shapes"]:
            if s not in (2, 8):
                raise ValueError("shape must be 2 or 8")
            units.append("T2" if s == 2 else "T8")
        units += ["C"] * max(0, o - 2)
        units.append("B")
    return units


def pack_units(units):
    """Greedy rule: returns the leaves [(template, first_unit, n_units)]."""
    leaves = []
    pos, n = 0, len(units)
    while pos < n:
        r = 0
        while pos + r < n and units[pos + r] == "B":
            r += 1
        v = units[pos + r] if pos + r < n else None
        if r >= 3:
            t = "BL"
        elif v == "T2":
            t = "L2"
        elif v == "T8":
            t = "L8"
        elif r >= 1:
            t = "BL"
        else:
            t = "CL"
        start = pos
        for kind in TEMPLATES[t]:
            if pos < n and units[pos] == kind:
                pos += 1
        if pos == start:
            raise AssertionError("leaf without a unit")  # cannot happen (every leaf gets >= 1 unit)
        leaves.append((t, start, pos - start))
    return leaves


def packing_v1(blocks):
    """-> (units, leaves, n(E))."""
    units = packing_units(blocks)
    leaves = pack_units(units)
    return units, leaves, len(leaves)


def canonical_leaf_count(blocks):
    """n(E) (05 §5.10 "Leaf count")."""
    return packing_v1(blocks)[2]

# ---------------------------------------------------------------- coinbase (03 §3.6) and EpochProof (05 §5.10)


def encode_epoch_proof(ep):
    """EpochProof (05 §5.10): epoch ‖ n_leaves ‖ P(n_leaves) × pd ‖ (system_id, len, bytes)."""
    out = bytearray(write_varint(ep["epoch"]))
    out += encode_payee_part(ep["n_leaves"], ep["payees"])
    out += bytes([ep["system_id"]]) + write_varint(len(ep["proof"])) + bytes(ep["proof"])
    return bytes(out)


def decode_epoch_proof(b, params=MAIN):
    r = Reader(b)
    ep = {"epoch": r.varint(64)}
    ep["n_leaves"], ep["payees"] = decode_payee_part(r, params)
    ep["system_id"] = r.u8()
    ln = r.varint(64)
    if ln > params.max_epoch_proof_bytes:
        raise DecodeError("proof too long")
    ep["proof"] = r.take(ln)
    r.end()
    return ep


def epoch_proof_id(b):
    return sha3_labeled(b"epoch", b)


def encode_coinbase(cb):
    """cb: {height, outputs: [(pd, v)], claims: [n_leaves …], extra_nonce: bytes}."""
    out = bytearray([1])
    out += write_varint(cb["height"])
    out += write_varint(len(cb["outputs"]))
    for pd, v in cb["outputs"]:
        out += felts_to_bytes(pd) + write_varint(_u(v, 64))
    out += encode_claims(cb["claims"])
    en = bytes(cb["extra_nonce"])
    if len(en) > 64:
        raise ValueError("extra_nonce")
    out.append(len(en))
    out += en
    return bytes(out)


def decode_coinbase(b, params=MAIN):
    r = Reader(b)
    if r.u8() != 1:
        raise DecodeError("coinbase version")
    cb = {"height": r.varint(64)}
    n_out = r.varint(64)
    if n_out > params.max_coinbase_outputs:
        raise DecodeError("n_out")
    cb["outputs"] = [(r.digest(), r.varint(64)) for _ in range(n_out)]
    cb["claims"] = decode_claims(r, params)
    ln = r.u8()
    if ln > params.max_extra_nonce:
        raise DecodeError("extra_nonce length")
    cb["extra_nonce"] = r.take(ln)
    r.end()
    return cb


def coinbase_body_weight_part(cb, params=MAIN):
    """PERM_MULT · (varint_len(n_out) + Σ_miner (52 + varint_len(v)) + |extra_nonce|) (05 §5.8)."""
    miner = cb["outputs"][n_payee_outputs(cb, params):]
    return params.perm_mult * (varint_len(len(cb["outputs"])) + sum(52 + varint_len(v) for _, v in miner)
                               + len(cb["extra_nonce"]))


def nominal_weight(perm_tx_bytes, shape_idx, params=MAIN):
    """05 §5.8 (D132): PERM_MULT · |Tx| + ceil(WITNESS_MAX(shape) / WITNESS_DISCOUNT)."""
    return (params.perm_mult * perm_tx_bytes
            + -(-params.witness_max[shape_idx] // params.witness_discount))


def block_weight(header_size, cb, tx_nominal_weights, k_h, params=MAIN):
    cb_bytes = len(encode_coinbase(cb))
    return (params.perm_mult * (header_size + cb_bytes - payee_section_size(cb, params)) + sum(tx_nominal_weights)
            + k_h * params.epoch_proof_weight)


def nullifier_from_bytes(b):
    """A 36-byte nullifier enters the tree as its 9 canonical elements (05 §5.3, D82 B14)."""
    return felts_from_bytes(bytes(b), 9)


# ---------------------------------------------------------------- notes, coinbase commitments (03 §3.1, §3.6)


def coinbase_cm(pd, v, h, k):
    rho = H(DS_CBRHO, limbs16_u64(h) + [k], 9)
    rcm = H(DS_CBRCM, limbs16_u64(h) + [k], 9)
    return H(DS_CM, list(pd) + limbs16_u64(v) + list(rho) + list(rcm), 13)


# ---------------------------------------------------------------- Merkle trees


class SparseMerkle:
    """Fixed-depth binary Merkle tree with a default leaf; nodes stored sparsely.
    Path 1 for every tree root (incremental, cached)."""

    def __init__(self, depth, node_fn, empty_leaf):
        self.depth = depth
        self.node_fn = node_fn
        self.empty = [tuple(empty_leaf)]
        for _ in range(depth):
            self.empty.append(node_fn(self.empty[-1], self.empty[-1]))
        self.nodes = {}

    def get(self, level, idx):
        return self.nodes.get((level, idx), self.empty[level])

    def set(self, idx, leaf):
        if not 0 <= idx < 2**self.depth:
            raise ValueError("index out of range")
        self.nodes[(0, idx)] = tuple(leaf)
        for level in range(self.depth):
            idx >>= 1
            self.nodes[(level + 1, idx)] = self.node_fn(self.get(level, 2 * idx), self.get(level, 2 * idx + 1))

    def leaf(self, idx):
        return self.get(0, idx)

    def root(self):
        return self.get(self.depth, 0)

    def path(self, idx):
        return [self.get(level, (idx >> level) ^ 1) for level in range(self.depth)]


def root_from_path(leaf, idx, path, node_fn):
    cur = tuple(leaf)
    for sib in path:
        cur = node_fn(cur, sib) if idx & 1 == 0 else node_fn(sib, cur)
        idx >>= 1
    return cur


def dense_root(leaves, depth, node_fn, empty_leaf):
    """Path 2: root of leaves[0..n] (rest empty), level by level, empty subtrees computed here."""
    empty = tuple(empty_leaf)
    level = [tuple(x) for x in leaves]
    if len(level) > 2**depth:
        raise ValueError("too many leaves")
    for _ in range(depth):
        if len(level) % 2:
            level.append(empty)
        level = [node_fn(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        empty = node_fn(empty, empty)
    return level[0] if level else empty


def cbq_node(left, right):
    return S12(DS_CBQNODE, list(left) + list(right))


def prec_node(left, right):
    return S12(DS_PRECNODE, list(left) + list(right))


# ---------------------------------------------------------------- note tree (05 §5.3)


class NoteTree:
    def __init__(self, params=MAIN):
        self.t = SparseMerkle(params.note_tree_depth, H2, ZERO10)
        self.count = 0
        self.params = params

    def append(self, cm):
        if len(cm) != 13:
            raise ValueError("cm is a wide digest")
        if self.count >= 2**self.params.note_tree_depth:
            raise ValueError("note tree full")
        self.t.set(self.count, cm)
        self.count += 1

    def root(self):
        return self.t.root()


def empty_roots(depth):
    e = [ZERO10]
    for _ in range(depth):
        e.append(H2(e[-1], e[-1]))
    return e


# ---------------------------------------------------------------- nullifier tree (05 §5.3, D69)


def nf_leaf(v, u):
    return F(list(v) + [DS_NFLEAF] + list(u) + [0] * 5)


class NullifierTree:
    """Indexed Merkle tree: leaves (value, next) in insertion order."""

    def __init__(self, params=MAIN):
        self.depth = params.nf_tree_depth
        self.t = SparseMerkle(self.depth, H2, ZERO10)
        self.leaves = [(ZERO8, ZERO8)]  # sentinel
        self.sorted = [(digest_key(ZERO8), 0)]  # (key, index) sorted by key
        self.t.set(0, nf_leaf(ZERO8, ZERO8))

    @property
    def count(self):
        return len(self.leaves)

    def root(self):
        return self.t.root()

    def contains(self, v):
        k = digest_key(tuple(v))
        i = bisect.bisect_left(self.sorted, (k, -1))
        return i < len(self.sorted) and self.sorted[i][0] == k and self.sorted[i][1] != 0

    def low_leaf(self, v):
        """The leaf (lv, lu) at i < n with lv < v and (lu = 0 or v < lu), or None."""
        v = tuple(v)
        k = digest_key(v)
        i = bisect.bisect_left(self.sorted, (k, -1)) - 1  # last key strictly below k
        if i < 0:
            return None
        idx = self.sorted[i][1]
        lv, lu = self.leaves[idx]
        if digest_lt(lv, v) and (lu == ZERO8 or digest_lt(v, lu)):
            return idx
        return None

    def non_membership_proof(self, v):
        idx = self.low_leaf(v)
        if idx is None:
            raise ValueError("no low leaf (member or zero)")
        lv, lu = self.leaves[idx]
        return {"low_index": idx, "low_value": lv, "low_next": lu, "low_path": self.t.path(idx),
                "root": self.root()}

    def insert(self, v):
        v = tuple(v)
        check_felts(v)
        if len(v) != 9:
            raise ValueError("nullifier is a digest")
        n = self.count
        if n >= 2**self.depth:
            raise ValueError("nullifier tree full")
        proof = self.non_membership_proof(v)
        idx = proof["low_index"]
        lv, lu = self.leaves[idx]
        self.leaves[idx] = (lv, v)
        self.t.set(idx, nf_leaf(lv, v))
        proof["new_index"] = n
        proof["new_path"] = self.t.path(n)
        self.leaves.append((v, lu))
        self.t.set(n, nf_leaf(v, lu))
        bisect.insort(self.sorted, (digest_key(v), n))
        proof["new_root"] = self.root()
        return proof


def verify_nf_insertion(root_before, count_before, v, proof):
    """Circuit-style check of an insertion from the proof alone; returns root_after."""
    lv, lu, i = tuple(proof["low_value"]), tuple(proof["low_next"]), proof["low_index"]
    if not 0 <= i < count_before:
        raise ValueError("low index")
    if root_from_path(nf_leaf(lv, lu), i, proof["low_path"], H2) != tuple(root_before):
        raise ValueError("low leaf not in tree")
    if not (digest_lt(lv, v) and (lu == ZERO8 or digest_lt(v, lu))):
        raise ValueError("not a low leaf of v")
    mid = root_from_path(nf_leaf(lv, v), i, proof["low_path"], H2)
    n = count_before
    if proof["new_index"] != n:
        raise ValueError("new index")
    if root_from_path(ZERO10, n, proof["new_path"], H2) != mid:
        raise ValueError("slot n not empty")
    return root_from_path(nf_leaf(v, lu), n, proof["new_path"], H2)


def nf_root_from_set(values_in_insertion_order, depth=40):
    """Path 2: the leaves follow from the set and the insertion order (05 §5.3)."""
    vals = [ZERO8] + [tuple(v) for v in values_in_insertion_order]
    if len({digest_key(v) for v in vals}) != len(vals):
        raise ValueError("duplicate value")
    order = sorted(range(len(vals)), key=lambda i: digest_key(vals[i]))
    nxt = {}
    for a, b in zip(order, order[1:]):
        nxt[a] = vals[b]
    nxt[order[-1]] = ZERO8
    leaves = [nf_leaf(vals[i], nxt[i]) for i in range(len(vals))]
    return dense_root(leaves, depth, H2, ZERO10)


# ---------------------------------------------------------------- coinbase-maturity queue (05 §5.3, D68)


def cbq_digest(j, cms):
    q = S12(DS_CBQ, limbs16_u64(j) + [len(cms)])
    for cm in cms:
        q = S12(DS_CBQSTEP, list(q) + list(cm))
    return q


def maturing_height(h, params=MAIN):
    """The block whose coinbase matures in block h (05 §5.3 order item 1), or None."""
    return h - params.coinbase_maturity if h >= params.coinbase_maturity else None


def cbq_slot_of(j, params=MAIN):
    return j % params.cbq_slots


def cbq_stale_and_pending(h, params=MAIN):
    """Heights whose digests the slots hold at the end of block h (05 §5.3):
    stale h − CBQ_SLOTS + 1 … h − COINBASE_MATURITY, pending h − COINBASE_MATURITY + 1 … h
    (heights < 0 are empty slots)."""
    stale = [x for x in range(h - params.cbq_slots + 1, h - params.coinbase_maturity + 1) if x >= 0]
    pending = [x for x in range(h - params.coinbase_maturity + 1, h + 1) if x >= 0]
    return stale, pending


class CoinbaseQueue:
    def __init__(self, params=MAIN):
        self.slots = params.cbq_slots
        self.t = SparseMerkle(self.slots.bit_length() - 1, cbq_node, ZERO12)

    def write(self, j, q):
        self.t.set(j % self.slots, q)  # slot j mod CBQ_SLOTS

    def slot(self, j):
        return self.t.leaf(j % self.slots)

    def root(self):
        return self.t.root()


# ---------------------------------------------------------------- state (05 §5.3)


SIGMA_LEN = 47  # elements (D132; 13-element digests, D369, D370)
SIGMA_LIMBS = list(range(13, 17)) + list(range(30, 34))


def sigma_vector(note_root, note_count, nf_root, nf_count, cbq_root):
    s = list(note_root) + limbs16_u64(note_count) + list(nf_root) + limbs16_u64(nf_count) + list(cbq_root)
    assert len(s) == SIGMA_LEN
    return s


def state_root(h, sigma):
    if len(sigma) != SIGMA_LEN:
        raise ValueError("σ has 47 elements")
    return S12(DS_STATE, limbs16_u64(h) + list(sigma))


def sigma_to_bytes(sigma):
    return felts_to_bytes(sigma)


def sigma_from_bytes(b):
    """188 bytes: 47 canonical elements, every limb < 2^16 (05 §5.3)."""
    s = felts_from_bytes(b, SIGMA_LEN)
    for i in SIGMA_LIMBS:
        if s[i] >= 2**16:
            raise ValueError("limb >= 2^16")
    return s


class State:
    """Proven state σ with the per-block update order of 05 §5.3."""

    def __init__(self, params=MAIN):
        self.params = params
        self.notes = NoteTree(params)
        self.nfs = NullifierTree(params)
        self.cbq = CoinbaseQueue(params)
        self.cb_cms = {}  # height -> coinbase commitments (kept until maturity)
        self.height = None

    @classmethod
    def genesis(cls, params=MAIN):
        s = cls(params)
        s.cb_cms[0] = []
        s.cbq.write(0, cbq_digest(0, []))
        s.height = 0
        return s

    def sigma(self):
        return sigma_vector(self.notes.root(), self.notes.count, self.nfs.root(), self.nfs.count, self.cbq.root())

    def root(self):
        return state_root(self.height, self.sigma())

    def check_block(self, txs):
        """Raise ValueError (before any change) if a nullifier of the block cannot be
        inserted: already in the tree, repeated within the block, or zero."""
        seen_nf = set()
        for tx in txs:
            if len(tx) != 2:
                raise ValueError("a transaction is (nfs, (cm0, cm1))")
            for nf in tx[0]:
                v = tuple(nf)
                if v == ZERO8 or v in seen_nf or self.nfs.contains(v):
                    raise ValueError("nullifier already in the set, repeated, or zero")
                seen_nf.add(v)
        if self.nfs.count + len(seen_nf) > 2**self.nfs.depth:
            raise ValueError("nullifier tree full")

    def apply_block(self, h, txs, coinbase_outputs):
        """txs: [(nfs, (cm0, cm1))]; coinbase_outputs: [(pd, v)] in output order. Order of
        05 §5.3: matured coinbase commitments; per transaction its nullifiers, then its two
        output commitments; the coinbase digest. A block whose nullifiers cannot be inserted
        raises ValueError and leaves the state unchanged."""
        if h != self.height + 1:
            raise ValueError("height")
        self.check_block(txs)
        j = maturing_height(h, self.params)  # h − COINBASE_MATURITY (D82 B2)
        if j is not None:
            cms = self.cb_cms.pop(j)
            if cbq_digest(j, cms) != self.cbq.slot(j):
                raise AssertionError("matured commitments do not re-hash to their slot")
            for cm in cms:
                self.notes.append(cm)
        for tx in txs:
            nfs, cm_out = tx[0], tx[1]
            for nf in nfs:
                self.nfs.insert(nf)
            for cm in cm_out:
                self.notes.append(cm)
        cms = [coinbase_cm(pd, v, h, k) for k, (pd, v) in enumerate(coinbase_outputs)]
        self.cb_cms[h] = cms
        self.cbq.write(h, cbq_digest(h, cms))
        self.height = h
        return self.root()


def genesis_constants(params=MAIN):
    s = State.genesis(params)
    return {"note_root": s.notes.root(), "nf_root": s.nfs.root(), "q_0": cbq_digest(0, []),
            "cbq_root": s.cbq.root(), "sigma": s.sigma(), "R_0": s.root()}


# ---------------------------------------------------------------- header-derived economics (05 §5.7-5.8)


def padded_median(values, pad, pad_value):
    """median of `values` plus `pad` copies of `pad_value` (sorted `values` required)."""
    n = len(values) + pad
    lo = bisect.bisect_left(values, pad_value)

    def kth(k):
        if k < lo:
            return values[k]
        if k < lo + pad:
            return pad_value
        return values[k - pad]

    if n % 2:
        return kth(n // 2)
    return (kth(n // 2 - 1) + kth(n // 2)) // 2


def median(xs):
    s = sorted(xs)
    n = len(s)
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) // 2


def penalty(R, W, M):
    if W > M:
        return R * (2 * M * W - W * W) // (M * M)
    return R


def epoch_of(h, params=MAIN):
    return h // params.epoch_len


def first_of(E, params=MAIN):
    return E * params.epoch_len


def last_of(E, params=MAIN):
    return (E + 1) * params.epoch_len - 1


class Economics:
    """Header-derived quantities for a chain of headers (05 §5.7-5.8).

    `add(header_bytes)` appends the next header (height 0 first) and returns the
    derived record of that height; header rules 2-5 are checked (rule_errors)."""

    def __init__(self, params=MAIN):
        self.p = params
        self.headers = []
        self.rows = []
        self.weights_sorted_long = []  # LTW values of the last long_window blocks, sorted
        self.ltw = []
        self.agg = []  # agg(h)
        self.AGG = {}  # E -> running sum over h >= 1

    def M_L(self, h):
        p = self.p
        lo = max(0, h - p.long_window)
        pad = p.long_window - (h - lo)
        return max(p.z, padded_median(self.weights_sorted_long, pad, p.z))

    def M_S(self, h, M_L):
        p = self.p
        lo = max(0, h - p.short_window)
        ws = sorted(hd["weight"] for hd in self.headers[lo:h])
        pad = p.short_window - (h - lo)
        return min(max(p.z, padded_median(ws, pad, p.z)), p.short_term_cap * M_L)

    def peek(self, header_bytes):
        """Derived record of the next height, without appending the header.

        Header rules 2-5 (05 §5.4) are evaluated in the order listed and the first
        failure is reported (row["errors"] has at most one entry, row["rule"] its
        number). The genesis header is exempt (5.11); its derived quantities use
        G(0) = 0, epochs_proven_{-1} = 0, k_0 = 0 (D82 B3). Python integers are
        unbounded, so the rules are evaluated without overflow on arbitrary field
        values, as 05 §5.4 requires."""
        p = self.p
        hd = decode_header(header_bytes)
        h = len(self.headers)
        prev = self.headers[h - 1] if h else None
        G = prev["generated"] if prev else 0  # G(h) = generated_{h-1}; G(0) = 0
        ep_prev = prev["epochs_proven"] if prev else 0  # epochs_proven_{-1} = 0
        raw = (p.money_supply - min(G, p.money_supply)) >> p.emission_speed_factor
        base_full = max(p.tail_reward, raw)
        base = base_full * min(h, p.slow_start) // p.slow_start
        M_L = self.M_L(h)
        M_S = self.M_S(h, M_L)
        W = hd["weight"]
        fees = hd["fees"]
        F_min = max(1, -(-(p.fee_num * base_full * p.z) // (p.fee_den * M_L * M_L)))
        # base' is only defined for W <= 2·M_S (rule 2 comes before any reward); base(0) = 0.
        base_p = penalty(base, W, M_S) if (W <= 2 * M_S or h == 0) else None
        agg = (3 * base_p // 100 + fees // 2) if base_p is not None else None  # 05 §5.7 (D367)
        if h == 0:
            agg = 0
        k_h = hd["epochs_proven"] - ep_prev if h else 0  # k_0 = 0
        claims = []
        if 0 <= k_h <= p.max_epoch_proofs_per_block:
            for i in range(k_h):
                E = ep_prev + i
                A = self.AGG.get(E, 0)
                incl = min(A, F_min * p.epoch_proof_weight)
                claims.append({"epoch": E, "AGG": A, "incl": incl, "payout": A - incl})
        claimed = sum(c["AGG"] for c in claims)
        generated = hd["generated"]
        cb_total = generated - G + fees - agg + claimed if (h and agg is not None) else (0 if h == 0 else None)
        miner_cap = (base_p + fees - agg + sum(c["incl"] for c in claims)) if agg is not None else None
        Wp = W - p.perm_mult * (len(header_bytes) + 2 + varint_len(h)) - k_h * p.epoch_proof_weight
        errors, rule = [], None
        if h:
            for rule, msg in self._rules(h, hd, prev, W, M_S, k_h, claims, fees, G, cb_total, miner_cap, Wp):
                if msg:
                    errors.append(msg)
                    break
            else:
                rule = None
        row = {"height": h, "G": G, "raw": raw, "base_full": base_full, "base": base, "M_L": M_L,
               "M_S": M_S, "base_p": base_p, "fees": fees, "agg": agg, "F_min": F_min, "k_h": k_h,
               "claims": claims, "claimed": claimed, "miner_cap": miner_cap, "cb_total": cb_total,
               "W_prime": Wp, "header_size": len(header_bytes), "block_id": block_id(header_bytes),
               "state_root": hd["state_root"], "errors": errors, "rule": rule}
        return hd, row

    def _rules(self, h, hd, prev, W, M_S, k_h, claims, fees, G, cb_total, miner_cap, Wp):
        """Yields (rule number, error or None) lazily, in the order of 05 §5.4."""
        p = self.p
        # Rule 1 (only the parts that need no other data: height; prev_id, time and PoW are out of scope).
        yield 1, ("rule 1: height" if hd["height"] != h else None)
        yield 2, ("rule 2: weight > 2·M_S" if W > 2 * M_S else None)
        yield 2, ("rule 2: weight > Z in slow start" if h < p.slow_start and W > p.z else None)
        yield 3, ("rule 3: epochs_proven decreases" if k_h < 0 else None)
        yield 3, ("rule 3: k_h > MAX_EPOCH_PROOFS_PER_BLOCK" if k_h > p.max_epoch_proofs_per_block else None)
        for c in claims:
            if last_of(c["epoch"], p) + p.epoch_min_depth > h:
                yield 3, "rule 3: epoch %d claimed too early" % c["epoch"]
        yield 4, ("rule 4: fees_h > G(h)" if fees > G else None)  # D82 B1
        for c in claims:
            if c["payout"] >= 2**64:
                yield 4, "rule 4: payout >= 2^64"
        sum_pay = sum(c["payout"] for c in claims)
        yield 4, (None if sum_pay <= cb_total <= sum_pay + miner_cap
                  else "rule 4: cb_total out of [Σpayout, Σpayout + miner_cap]")
        yield 5, ("rule 5: W' < 0" if Wp < 0 else None)

    def add(self, header_bytes):
        hd, row = self.peek(header_bytes)
        p = self.p
        h = row["height"]
        W = hd["weight"]
        M_L = row["M_L"]
        agg = row["agg"]
        # Book-keeping for later heights.
        self.headers.append(hd)
        self.rows.append(row)
        ltw = min(W, 14 * M_L // 10)
        self.ltw.append(ltw)
        bisect.insort(self.weights_sorted_long, ltw)
        if len(self.ltw) > p.long_window:
            old = self.ltw[len(self.ltw) - p.long_window - 1]
            del self.weights_sorted_long[bisect.bisect_left(self.weights_sorted_long, old)]
        if h >= 1 and agg is not None:  # agg is undefined only on a header failing rule 2
            E = epoch_of(h, p)
            self.AGG[E] = self.AGG.get(E, 0) + agg
        return row


def economics_naive(header_list, params=MAIN):
    """Path 2 for medians, F_min, G and AGG: direct formulas over explicit padded windows."""
    p = params
    out = []
    ltws = []
    for h, hd in enumerate(header_list):
        win_l = [p.z] * max(0, p.long_window - h) + ltws[max(0, h - p.long_window):h]
        M_L = max(p.z, median(win_l))
        win_s = [p.z] * max(0, p.short_window - h) + [x["weight"] for x in header_list[max(0, h - p.short_window):h]]
        M_S = min(max(p.z, median(win_s)), p.short_term_cap * M_L)
        G = header_list[h - 1]["generated"] if h else 0
        base_full = max(p.tail_reward, (p.money_supply - min(G, p.money_supply)) >> p.emission_speed_factor)
        num = p.fee_num * base_full * p.z
        den = p.fee_den * M_L * M_L
        F_min = max(1, (num + den - 1) // den)
        ltws.append(min(hd["weight"], (14 * M_L) // 10))
        out.append({"M_L": M_L, "M_S": M_S, "F_min": F_min, "G": G})
    return out


# ---------------------------------------------------------------- header records, P_E, A_E (04 §4.5.1)


def header_record(h, bid, R_h, F_min, W_prime, fees, cb_total, k_h, payouts):
    """rec_h (78 elements absorbed)."""
    if k_h > 4 or len(payouts) != k_h:
        raise ValueError("k_h / payouts")
    pay = list(payouts) + [0] * (4 - k_h)
    x = (limbs16_u64(h) + pack_fixed(bid) + list(R_h) + limbs16_u128(F_min) + limbs16_u64(W_prime)
         + limbs16_u128(fees) + limbs16_u128(cb_total) + [k_h])
    for v in pay:
        x += limbs16_u64(v)
    assert len(x) == 78
    return S12(DS_PREC, x)


def record_of_row(row):
    return header_record(row["height"], row["block_id"], row["state_root"], row["F_min"], row["W_prime"],
                         row["fees"], row["cb_total"], row["k_h"], [c["payout"] for c in row["claims"]])


def rec_slots_of_epoch(E, params=MAIN):
    """[(slot j, height h(j))] for the occupied slots of P_E."""
    out = []
    for j in range(params.rec_slots):
        hj = first_of(E, params) - params.anchor_window + j
        if 0 <= hj <= last_of(E, params):
            out.append((j, hj))
    return out


def p_e_root(E, recs, params=MAIN):
    """recs: height -> rec_h. Path 1 (sparse, cached zero subtrees)."""
    t = SparseMerkle(params.rec_slots.bit_length() - 1, prec_node, ZERO12)
    for j, hj in rec_slots_of_epoch(E, params):
        t.set(j, recs[hj])
    return t.root()


def p_e_root_naive(E, recs, params=MAIN):
    """Path 2: every one of the REC_SLOTS slots hashed explicitly."""
    level = []
    for j in range(params.rec_slots):
        hj = first_of(E, params) - params.anchor_window + j
        level.append(recs[hj] if 0 <= hj <= last_of(E, params) else ZERO12)
    while len(level) > 1:
        level = [prec_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def accumulator(prev_A, P_E, E):
    return S12(DS_HIST, list(prev_A) + list(P_E) + limbs16_u64(E))


def accumulators(recs, last_epoch, params=MAIN):
    A = ZERO12
    out = []
    for E in range(last_epoch + 1):
        A = accumulator(A, p_e_root(E, recs, params), E)
        out.append(A)
    return out


def chain_statement(E, R, A, vk, Y, n):
    """limbs16_u64(E) ‖ R ‖ A ‖ vk ‖ Y ‖ [n] ‖ [d(n)] (04 §4.5.4, 05 §5.10; 58 elements, D372)."""
    check_leaf_count(n)
    st = limbs16_u64(E) + list(R) + list(A) + list(vk) + list(Y) + [n, tree_depth(n)]
    if len(st) != 58:
        raise ValueError("chain statement layout")
    check_felts(st)
    return st


def node_statement(D_in, D_out, P_root, E, Y, c, d):
    """D_in ‖ D_out ‖ P ‖ limbs16_u64(E) ‖ Y ‖ [c] ‖ [d] (04 §4.5.3; 58 elements, D372, D376):
    c leaves under the node,
    d the level of its tree's root (2 <= d <= MAX_DEPTH, 1 <= c <= 2^(d-1))."""
    if not (2 <= d <= MAX_DEPTH and 1 <= c <= 2 ** (d - 1)):
        raise ValueError("c / d")
    st = list(D_in) + list(D_out) + list(P_root) + limbs16_u64(E) + list(Y) + [c, d]
    if len(st) != 58:
        raise ValueError("node statement layout")
    check_felts(st)
    return st


def running_state_digest(h, sigma, acc=None):
    """D(ρ) (04 §4.5.3): R_h when closed (acc None), else S12(DS_RUNSTATE, …) over the
    106 elements with the 47-element σ (D132, D369; own domain constant since D82 B5)."""
    if acc is None:
        return state_root(h, sigma)
    a = (limbs16_u128(acc["fees_acc"]) + limbs16_u64(acc["weight_acc"]) + limbs16_u128(acc["cb_acc"])
         + [acc["out_index"], acc["phase"]] + list(acc["q_new"]) + list(acc["q_mat"])
         + [acc["matured_left"], acc["grp"], acc["grp_n"]] + limbs16_u64(acc["grp_acc"]))
    assert len(a) == 55
    if len(sigma) != SIGMA_LEN:
        raise ValueError("σ has 47 elements")
    x = limbs16_u64(h) + list(sigma) + a
    assert len(x) == 106
    return S12(DS_RUNSTATE, x)


# ---------------------------------------------------------------- leaves limit (05 §5.10, D75)


def epoch_leaves(shapes):
    """shapes: iterable of 2 or 8 (n_in) for the transactions of one epoch."""
    return sum(1 if s == 2 else 2 for s in shapes)


class LeavesLimit:
    def __init__(self, params=MAIN):
        self.p = params
        self.used = {}

    def add_block(self, h, shapes):
        E = epoch_of(h, self.p)
        n = self.used.get(E, 0) + epoch_leaves(shapes)
        if n > self.p.max_epoch_leaves:
            return False
        self.used[E] = n
        return True


# ---------------------------------------------------------------- body rule 5 (05 §5.4, §5.7)


def check_coinbase_against_header(cb, row, proofs=None, params=MAIN, leaf_counts=None):
    """Body rule 5 for the coinbase `cb` of the block whose economics row is `row`.
    The payee groups are checked by the PAYEE MECHANISM section (check_payee_groups)."""
    errs = check_payee_groups(cb, row, proofs, params, leaf_counts)
    if "n_claims != k_h" in errs or "n_out < Σ P_i" in errs:
        return errs
    for _, v in cb["outputs"][n_payee_outputs(cb, params):]:
        if v < params.min_coinbase_output:
            errs.append("miner output below MIN_COINBASE_OUTPUT")
    if sum(v for _, v in cb["outputs"]) != row["cb_total"]:
        errs.append("coinbase sum != cb_total")
    return errs


# ================================================================ self-tests

RESULTS = []


def report(section, cases):
    fails = [(n, d) for (n, ok, d) in cases if not ok]
    RESULTS.append((section, len(cases) - len(fails), len(cases), fails))


def raises(fn, *a):
    try:
        fn(*a)
    except (ValueError, KeyError):
        return True
    return False


def rand_digest(rng, n=9):
    return tuple(rng.randrange(P) for _ in range(n))


def test_primitives_vs_m1b():
    """H, H2, E_k and the coinbase cm against the Rust-generated m1b vectors."""
    cases = []
    if not os.path.exists(M1B):
        report("m1b_primitives", [("m1b.json present", False, M1B)])
        return
    with open(M1B) as f:
        m1b = json.load(f)
    for i, e in enumerate(m1b.get("h2", [])):
        cases.append(("h2[%d]" % i, list(H2(e["a"], e["b"])) == e["out"], ""))
    er = empty_roots(32)
    for k, hx in enumerate(m1b.get("empty_roots", [])):
        cases.append(("E_%d" % k, felts_to_bytes(er[k]).hex() == hx, ""))
    for i, e in enumerate(m1b.get("coinbase", [])):
        cm = coinbase_cm(tuple(e["pd"]), int(e["v"]), int(e["height"]), int(e["k"]))
        cases.append(("coinbase cm[%d]" % i, list(cm) == e["cm"], ""))
    for i, e in enumerate(m1b.get("sponge", [])):
        try:
            out = H(e["ds"], e["input"], len(e["output"]))
            cases.append(("H[%d]" % i, list(out) == e["output"], ""))
        except (KeyError, TypeError):
            break
    report("m1b_primitives", cases)


def test_varint_and_header():
    cases = []
    rng = random.Random(1)
    # Varint bounds (05 §5.2): u64 ≤ 10 bytes, u128 ≤ 19 bytes, canonical only.
    cases.append(("u64 max is 10 bytes", varint_len(2**64 - 1) == 10, ""))
    cases.append(("u128 max is 19 bytes", varint_len(2**128 - 1) == 19, ""))
    cases.append(("overlong rejected", raises(read_varint, b"\x80\x00", 0), ""))
    cases.append(("2^64 rejected as u64", raises(read_varint, write_varint(2**64), 0, 64), ""))
    cases.append(("2^128 rejected as u128", raises(read_varint, write_varint(2**128), 0, 128), ""))
    cases.append(("11-byte u64 rejected", raises(read_varint, b"\xff" * 10 + b"\x00", 0, 64), ""))
    hmax = {"version": 1, "height": 2**64 - 1, "timestamp": 2**64 - 1, "prev_id": b"\xff" * 48,
            "tx_root": b"\x11" * 48, "witness_root": b"\x22" * 48, "state_root": (P - 1,) * 13,
            "epoch_root": b"\x33" * 48, "weight": 2**64 - 1, "fees": 2**128 - 1, "generated": 2**128 - 1,
            "epochs_proven": 2**64 - 1, "nonce": 2**64 - 1}
    b = encode_header(hmax)
    cases.append(("max header 331 bytes", len(b) == 331, "got %d" % len(b)))
    cases.append(("max header round trip", decode_header(b) == hmax, ""))
    cases.append(("nonce is last 8 bytes", b[-8:] == b"\xff" * 8, ""))
    for _ in range(20):
        hd = {"version": 1, "height": rng.randrange(2**20), "timestamp": rng.randrange(2**40),
              "prev_id": rng.randbytes(48), "tx_root": rng.randbytes(48), "witness_root": rng.randbytes(48),
              "state_root": rand_digest(rng, 13), "epoch_root": rng.randbytes(48), "weight": rng.randrange(2**30),
              "fees": rng.randrange(2**70), "generated": rng.randrange(2**64), "epochs_proven": rng.randrange(1000),
              "nonce": rng.randrange(2**64)}
        enc = encode_header(hd)
        if decode_header(enc) != hd:
            cases.append(("random header round trip", False, ""))
            break
    else:
        cases.append(("random header round trips", True, ""))
    # Field offsets: state_root at 1 + |height| + |timestamp| + 144.
    hmin = dict(hmax, height=0, timestamp=0, weight=0, fees=0, generated=0, epochs_proven=0, nonce=0)
    bmin = encode_header(hmin)
    cases.append(("min header 259 bytes", len(bmin) == 1 + 1 + 1 + 144 + 52 + 48 + 4 + 8, ""))
    cases.append(("state_root offset", bmin[147:199] == felts_to_bytes(hmax["state_root"]), ""))
    # Invalid encodings.
    bad_sr = bytearray(bmin)
    bad_sr[147:151] = P.to_bytes(4, "little")
    cases.append(("non-canonical state_root element rejected", raises(decode_header, bytes(bad_sr)), ""))
    cases.append(("trailing byte rejected", raises(decode_header, bmin + b"\0"), ""))
    cases.append(("truncated rejected", raises(decode_header, bmin[:-1]), ""))
    cases.append(("version 2 rejected", raises(decode_header, b"\x02" + bmin[1:]), ""))
    overlong = bmin[:1] + b"\x80\x00" + bmin[2:]
    cases.append(("overlong height rejected", raises(decode_header, overlong), ""))
    i_fees = len(bmin) - 8 - 1 - 1 - 1  # weight, fees, generated, epochs_proven are 1 byte each here
    big_fees = bmin[:i_fees] + write_varint(2**128) + bmin[i_fees + 1:]
    cases.append(("fees >= 2^128 rejected", raises(decode_header, big_fees), ""))
    cases.append(("block_id = SHA3(label ‖ header)",
                  block_id(bmin) == hashlib.sha3_384(b"krado/v1/block" + bmin).digest(), ""))
    report("header", cases)


def test_note_tree():
    cases = []
    rng = random.Random(2)
    t = NoteTree()
    cms = []
    ok = True
    for i in range(37):
        cm = rand_digest(rng, 13)
        cms.append(cm)
        t.append(cm)
        if i in (0, 1, 2, 7, 15, 16, 36) and t.root() != dense_root(cms, 32, H2, ZERO10):
            ok = False
    cases.append(("incremental == dense", ok, ""))
    cases.append(("empty tree root = E_32", NoteTree().root() == empty_roots(32)[32], ""))
    path = t.t.path(5)
    cases.append(("path verifies", root_from_path(cms[5], 5, path, H2) == t.root(), ""))
    report("note_tree", cases)


def test_nullifier_tree():
    cases = []
    rng = random.Random(3)
    t = NullifierTree()
    cases.append(("initial count 1", t.count == 1, ""))
    r0 = dense_root([nf_leaf(ZERO8, ZERO8)], 40, H2, ZERO10)
    cases.append(("initial root = sentinel only", t.root() == r0, ""))
    vals = []
    ok_inc = ok_proof = True
    # Values chosen to exercise the order: equal high elements, differing low ones.
    crafted = [(5, 0, 0, 0, 0, 0, 0, 0, 1), (1, 0, 0, 0, 0, 0, 0, 0, 2), (9, 0, 0, 0, 0, 0, 0, 0, 1),
               (0, 0, 0, 0, 0, 0, 0, 0, 1), (P - 1, 0, 0, 0, 0, 0, 0, 0, 0), (1,) + (0,) * 8]
    stream = crafted + [rand_digest(rng) for _ in range(24)]
    for v in stream:
        before, cnt = t.root(), t.count
        proof = t.insert(v)
        vals.append(v)
        try:
            after = verify_nf_insertion(before, cnt, v, proof)
            ok_proof &= after == t.root() == proof["new_root"]
        except ValueError:
            ok_proof = False
        if len(vals) in (1, 2, 6, 17) and t.root() != nf_root_from_set(vals):
            ok_inc = False
    cases.append(("incremental root == root from set and insertion order", ok_inc and t.root() == nf_root_from_set(vals), ""))
    cases.append(("every insertion proof verifies (old root -> new root)", ok_proof, ""))
    # Linked list sorted with element 8 most significant.
    by_key = sorted([ZERO8] + vals, key=digest_key)
    nxt = {by_key[i]: by_key[i + 1] for i in range(len(by_key) - 1)}
    nxt[by_key[-1]] = ZERO8
    cases.append(("leaf next = successor in digest order", all(u == nxt[v] for v, u in t.leaves), ""))
    cases.append(("order: (5,..,1) < (9,..,1) < (1,..,2)",
                  digest_lt(crafted[0], crafted[2]) and digest_lt(crafted[2], crafted[1]), ""))
    cases.append(("order: (P-1,0..0) < (0,..,0,1)", digest_lt(crafted[4], crafted[3]), ""))
    # Failures: duplicate, zero.
    cases.append(("duplicate rejected", raises(t.insert, vals[3]), ""))
    cases.append(("0^9 rejected", raises(t.insert, ZERO8), ""))
    cases.append(("failed insertions leave the tree unchanged", t.count == len(vals) + 1 and t.root() == nf_root_from_set(vals), ""))
    # A forged proof (wrong low leaf) is rejected.
    v_new = rand_digest(rng)
    pr = t.non_membership_proof(v_new)
    fake = dict(pr, low_index=(pr["low_index"] + 1) % t.count, new_index=t.count, new_path=[ZERO10] * 40)
    cases.append(("proof with a wrong low leaf rejected", raises(verify_nf_insertion, t.root(), t.count, v_new, fake), ""))
    member = vals[7]
    cases.append(("contains", t.contains(member) and not t.contains(v_new) and not t.contains(ZERO8), ""))
    # nf_leaf structure: f(v ‖ [20] ‖ u ‖ 0^5) (D371).
    v, u = rand_digest(rng), rand_digest(rng)
    cases.append(("nf_leaf tag", nf_leaf(v, u) == F(list(v) + [20] + list(u) + [0] * 5) != F(list(v) + [0] + list(u) + [0] * 5), ""))
    report("nullifier_tree", cases)


def test_cbq():
    cases = []
    rng = random.Random(4)
    outs = [(rand_digest(rng, 13), rng.randrange(2**40)) for _ in range(3)]
    cms = [coinbase_cm(pd, v, 77, k) for k, (pd, v) in enumerate(outs)]
    q = S12(21, limbs16_u64(77) + [3])
    for cm in cms:
        q = S12(26, list(q) + list(cm))
    cases.append(("q_j chaining", cbq_digest(77, cms) == q, ""))
    cases.append(("q_j with n = 0 is the head only", cbq_digest(5, []) == S12(21, [5, 0, 0, 0, 0]), ""))
    cq = CoinbaseQueue()
    digests = {}
    for j in range(0, 150, 7):
        d = cbq_digest(j, cms[: j % 4])
        cq.write(j, d)
        digests[j % 64] = d
    leaves = [digests.get(s, ZERO12) for s in range(64)]
    cases.append(("cbq_root incremental == dense", cq.root() == dense_root(leaves, 6, cbq_node, ZERO12), ""))
    level = list(leaves)
    while len(level) > 1:
        level = [S12(27, list(level[i]) + list(level[i + 1])) for i in range(0, len(level), 2)]
    cases.append(("cbq_root explicit node hashing", cq.root() == level[0], ""))
    report("cbq", cases)


def test_state_and_genesis():
    cases = []
    g = genesis_constants()
    q0 = S12(DS_CBQ, [0, 0, 0, 0, 0])
    cbq0 = dense_root([q0], 6, cbq_node, ZERO12)
    nf0 = dense_root([nf_leaf(ZERO8, ZERO8)], 40, H2, ZERO10)
    e32 = empty_roots(32)[32]
    sig = list(e32) + [0, 0, 0, 0] + list(nf0) + [1, 0, 0, 0] + list(cbq0)
    R0 = S12(DS_STATE, [0, 0, 0, 0] + sig)
    cases.append(("σ_0 by hand (47 elements, D132, D369)", len(sig) == 47 and g["sigma"] == sig, ""))
    cases.append(("genesis constants have no registry fields (D132)", "reg_root" not in g and "reg_count" not in g, ""))
    cases.append(("R_0 by hand (51 absorbed elements, 6 permutations)", g["R_0"] == R0
                  and -(-(2 + 4 + len(sig)) // 11) + 1 == 6, ""))
    cases.append(("σ byte round trip (188 B)", len(sigma_to_bytes(sig)) == 188
                  and sigma_from_bytes(sigma_to_bytes(sig)) == tuple(sig), ""))
    lim_ok = True
    for i in (13, 16, 30, 33):
        bad = list(sig)
        bad[i] = 2**16
        lim_ok &= raises(sigma_from_bytes, sigma_to_bytes(bad))
    bad = list(sig)
    bad[36] = 2**16  # cbq_root element: not a limb
    cases.append(("σ limb >= 2^16 rejected (note, nf counts); root elements are not limbs",
                  lim_ok and sigma_from_bytes(sigma_to_bytes(bad)) == tuple(bad), ""))
    old = sig + [0] * 14  # the former 54-element σ of D105 (216 B)
    cases.append(("σ of 54 elements / 216 B (pre-D132 layout) rejected", raises(sigma_from_bytes, sigma_to_bytes(old))
                  and raises(state_root, 0, old) and raises(sigma_from_bytes, sigma_to_bytes(sig[:39])), ""))
    # Small-parameter chain: maturity 3 (queue still 64 slots).
    p = Params.make(coinbase_maturity=3, epoch_len=8, epoch_min_depth=2, anchor_window=4, prune_depth=16)
    rng = random.Random(5)
    st = State.genesis(p)
    all_nfs, appended = [], []
    pending = {0: []}
    for h in range(1, 12):
        if h >= 3:
            appended += pending.pop(h - 3)
        txs = []
        for t in range(h % 3):
            nfs = [rand_digest(rng) for _ in range(2 if h % 2 else 8)]
            cmo = (rand_digest(rng, 13), rand_digest(rng, 13))
            txs.append((nfs, cmo))
            all_nfs += nfs
            appended += list(cmo)
        outs = [(rand_digest(rng, 13), rng.randrange(10**6, 10**9)) for _ in range(h % 4)]
        pending[h] = [coinbase_cm(pd, v, h, k) for k, (pd, v) in enumerate(outs)]
        R = st.apply_block(h, txs, outs)
    exp_sigma = (list(dense_root(appended, 32, H2, ZERO10)) + limbs16_u64(len(appended))
                 + list(nf_root_from_set(all_nfs)) + limbs16_u64(len(all_nfs) + 1))
    slots = {}
    for j in range(0, 12):
        slots[j % 64] = cbq_digest(j, pending[j]) if j in pending else None
    cases.append(("chain σ notes and nullifiers (independent path)", st.sigma()[:34] == exp_sigma, ""))
    cases.append(("chain R_h = S12(DS_STATE, limbs(h) ‖ σ)", R == state_root(11, st.sigma()), ""))
    # Duplicate nullifier within a block makes apply fail.
    st2 = State.genesis(p)
    nf = rand_digest(rng)
    cases.append(("duplicate nullifier in a block rejected",
                  raises(st2.apply_block, 1, [([nf, nf], (ZERO10, ZERO10))], []), ""))
    cases.append(("a transaction tuple with a third (registry) element rejected (D132)",
                  raises(st2.apply_block, 1, [([rand_digest(rng)], (ZERO10, ZERO10), None)], []), ""))
    report("state", cases)


def small_params(**over):
    """Test parameters: short epochs and windows, a small epoch-proof weight."""
    kw = dict(epoch_len=8, epoch_min_depth=2, anchor_window=4, slow_start=10, long_window=40, short_window=6,
              z=20_000, prune_depth=16, coinbase_maturity=3, epoch_proof_weight=1000, max_epoch_proof_bytes=500)
    kw.update(over)
    return Params.make(**kw)


def make_chain(params, n_blocks, claim_plan, rng, weights=None):
    """Build a header chain whose coinbases take everything (cb_total = Σ payout + miner_cap,
    hence G(h + 1) = G(h) + base'(h), 05 §5.7). claim_plan: height -> number of epochs
    claimed. weights: fixed header weights (else the block weight of 05 §5.8 without
    transactions, found as a fixed point). Returns (header bytes, Economics, coinbases)."""
    eco = Economics(params)
    hdrs, cbs = [], []
    ep = 0
    for h in range(n_blocks):
        k = claim_plan.get(h, 0) if h else 0
        G = eco.headers[h - 1]["generated"] if h else 0
        hd = {"version": 1, "height": h, "timestamp": 1000 + 120 * h,
              "prev_id": block_id(hdrs[-1]) if h else bytes(48),
              "tx_root": rng.randbytes(48), "witness_root": rng.randbytes(48), "state_root": rand_digest(rng, 13),
              "epoch_root": rng.randbytes(48), "weight": weights[h] if weights else 0,
              "fees": rng.randrange(0, min(G, 10**9) + 1) if h else 0,  # header rule 4: fees_h <= G(h)
              "generated": G, "epochs_proven": ep + k,
              "nonce": rng.randrange(2**64)}
        pay_lists = None
        for _ in range(10):
            _, row = eco.peek(encode_header(hd))
            hd["generated"] = G + row["base_p"] if h else 0
            _, row = eco.peek(encode_header(hd))
            if pay_lists is None:
                pay_lists = []
                for _c in row["claims"]:
                    n = rng.choice([1, 2, 3, 7, rng.randrange(1, 400)])
                    pool = [rand_digest(rng, 13) for _ in range(3)]  # positions may share a pd
                    pay_lists.append((n, [rng.choice(pool) for _ in range(payee_count(n, params))]))
            outputs = []
            for c, (n, pds) in zip(row["claims"], pay_lists):
                outputs += list(zip(pds, split_for(n, c["payout"], params)))
            miner_total = row["cb_total"] - sum(v for _, v in outputs)
            if miner_total:
                outputs.append((rand_digest(rng, 13), miner_total))
            cb = {"height": h, "outputs": outputs, "claims": [n for n, _ in pay_lists],
                  "extra_nonce": bytes(8)}
            proofs = [{"n_leaves": n, "payees": pds} for n, pds in pay_lists]
            if weights:
                break
            w = block_weight(len(encode_header(hd)), cb, [], k, params)
            if w == hd["weight"]:
                break
            hd["weight"] = w
        else:
            raise AssertionError("no weight fixed point")
        hb = encode_header(hd)
        eco.add(hb)
        hdrs.append(hb)
        cbs.append(dict(cb, proofs=proofs))
        ep += k
    return hdrs, eco, cbs


def test_economics():
    cases = []
    rng = random.Random(6)
    p = small_params()
    plan = {12: 1, 19: 1, 34: 2}
    # Weights: mostly Z-ish, a few above the short median to exercise the penalty.
    hb, eco, cbs = make_chain(p, 37, plan, rng)
    ok_rules = all(not r["errors"] for r in eco.rows)
    cases.append(("built chain satisfies header rules 2-5",
                  ok_rules, "; ".join("%d:%s" % (r["height"], r["errors"]) for r in eco.rows if r["errors"])))
    naive = economics_naive(eco.headers, p)
    cases.append(("M_L, M_S, F_min, G: padded-median path == naive path",
                  all(all(eco.rows[h][k] == naive[h][k] for k in ("M_L", "M_S", "F_min", "G")) for h in range(len(hb))), ""))
    # Supply identity G(h+1) = G(h) + Σ coinbase v − fees + agg − claimed.
    ok = True
    for h in range(1, len(hb)):
        r = eco.rows[h]
        lhs = eco.headers[h]["generated"]
        rhs = r["G"] + sum(v for _, v in cbs[h]["outputs"]) - r["fees"] + r["agg"] - r["claimed"]
        ok &= lhs == rhs
    cases.append(("supply identity", ok, ""))
    # AGG[E] = Σ agg over the epoch's heights >= 1.
    ok = True
    for h, k in plan.items():
        for c in eco.rows[h]["claims"]:
            E = c["epoch"]
            ok &= c["AGG"] == sum(eco.rows[x]["agg"] for x in range(max(1, first_of(E, p)), last_of(E, p) + 1))
            ok &= c["incl"] == min(c["AGG"], eco.rows[h]["F_min"] * p.epoch_proof_weight)
    cases.append(("AGG[E], incl_i", ok, ""))
    cases.append(("claimed epochs in order 0, 1, 2, 3",
                  [c["epoch"] for h in sorted(plan) for c in eco.rows[h]["claims"]] == [0, 1, 2, 3], ""))
    # Body rule 5 on every coinbase.
    errs = [(h, check_coinbase_against_header(cbs[h], eco.rows[h], cbs[h]["proofs"], p)) for h in range(1, len(hb))]
    cases.append(("body rule 5 (coinbase vs header, with proofs)", all(not e for _, e in errs), str([e for e in errs if e[1]][:2])))
    errs = [(h, check_coinbase_against_header(cbs[h], eco.rows[h], None, p)) for h in range(1, len(hb))]
    cases.append(("body rule 5 (coinbase vs header, no proofs)", all(not e for _, e in errs), str([e for e in errs if e[1]][:2])))
    # W'_h equals the coinbase's body-dependent weight (no transactions).
    cases.append(("W'_h = coinbase body weight part",
                  all(eco.rows[h]["W_prime"] == coinbase_body_weight_part(cbs[h], p) for h in range(1, len(hb))), ""))
    # Negative cases on header rules.
    hd = decode_header(hb[12])
    early = dict(eco.headers[11])
    t = Economics(p)
    for x in hb[:4]:
        t.add(x)
    bad = dict(decode_header(hb[4]), epochs_proven=1)  # epoch 0 = 0..7 cannot be claimed at 4
    r = t.add(encode_header(bad))
    cases.append(("claim before last(E)+EPOCH_MIN_DEPTH rejected", any("rule 3" in e for e in r["errors"]), str(r["errors"])))
    t = Economics(p)
    for x in hb[:5]:
        t.add(x)
    bad = dict(decode_header(hb[5]), generated=decode_header(hb[5])["generated"] + 1)
    r = t.add(encode_header(bad))
    cases.append(("generated one too high rejected (rule 4)", any("rule 4" in e for e in r["errors"]), str(r["errors"])))
    t = Economics(p)
    for x in hb[:5]:
        t.add(x)
    bad = dict(decode_header(hb[5]), weight=p.z + 1)
    r = t.add(encode_header(bad))
    cases.append(("weight > Z during slow start rejected", any("rule 2" in e for e in r["errors"]), ""))
    t = Economics(p)
    for x in hb[:5]:
        t.add(x)
    bad = dict(decode_header(hb[5]), weight=10)
    r = t.add(encode_header(bad))
    cases.append(("W' < 0 rejected (rule 5)", any("rule 5" in e for e in r["errors"]), ""))
    del hd, early
    # Penalty: chain after slow start with heavier blocks.
    p2 = small_params(slow_start=2)
    weights = [None] + [30_000 if h % 3 == 0 else 15_000 for h in range(1, 20)]
    hb2, eco2, cbs2 = make_chain(p2, 20, {}, rng, weights=[w if w is not None else 0 for w in weights])
    pen = [r for r in eco2.rows[1:] if r["base_p"] is not None and r["base_p"] < r["base"]]
    cases.append(("penalty applied above M_S", len(pen) > 0 and all(not r["errors"] or r["height"] == 0 for r in eco2.rows[1:]),
                  str([(r["height"], r["errors"]) for r in eco2.rows if r["errors"]][:3])))
    ok = all(r["base_p"] == penalty(r["base"], eco2.headers[r["height"]]["weight"], r["M_S"]) for r in eco2.rows[1:])
    cases.append(("penalty formula", ok, ""))
    cases.append(("penalty(R, 2M, M) = 0 and penalty(R, M, M) = R",
                  penalty(10**12, 2 * p.z, p.z) == 0 and penalty(10**12, p.z, p.z) == 10**12, ""))
    # Mainnet constants at G = 0: base_full = (2^64-1) >> 19, F_min(0) with M_L = Z and
    # FEE_NUM/FEE_DEN = 10/1000 (D148).
    e = Economics(MAIN)
    g = {"version": 1, "height": 0, "timestamp": 0, "prev_id": bytes(48), "tx_root": bytes(48),
         "witness_root": bytes(48), "state_root": ZERO12, "epoch_root": bytes(48), "weight": 4000,
         "fees": 0, "generated": 0, "epochs_proven": 0, "nonce": 0}
    r = e.add(encode_header(g))
    bf = (2**64 - 1) >> 19
    cases.append(("genesis base_full, F_min(0)", r["base_full"] == bf and r["F_min"] == -(-(10 * bf * 4_000_000) // (1000 * 4_000_000**2)), ""))
    cases.append(("genesis agg = cb_total = k = 0", r["agg"] == 0 and r["cb_total"] == 0 and r["k_h"] == 0, ""))
    # D82 B1: the old overflow chain (fees 2^128 - 1 per block, generated = G + base') passed
    # header rules 2-5 before D82 and pushed AGG[0] beyond 2^128. Rule 4 now starts with
    # fees_h <= G(h), so the chain is rejected at its first block.
    eco3 = Economics(small_params())
    for h in range(9):
        hd = {"version": 1, "height": h, "timestamp": h, "prev_id": bytes(48), "tx_root": bytes(48),
              "witness_root": bytes(48), "state_root": ZERO12, "epoch_root": bytes(48), "weight": 5000,
              "fees": 2**128 - 1 if h else 0, "generated": 0, "epochs_proven": 0, "nonce": 0}
        G = eco3.headers[h - 1]["generated"] if h else 0
        _, r = eco3.peek(encode_header(hd))
        hd["generated"] = G + r["base_p"] if h else 0
        eco3.add(encode_header(hd))
    cases.append(("B1: old overflow chain rejected by rule 4 (fees_h > G(h)) at every block >= 1",
                  not eco3.rows[0]["errors"]
                  and all(r["errors"] == ["rule 4: fees_h > G(h)"] for r in eco3.rows[1:]), str(eco3.rows[1]["errors"])))
    # fees_h = G(h) is accepted, G(h) + 1 rejected; a chain paying the maximum fees every
    # block stays within the D82 bounds (G(h + 1) <= G(h) + base'(h), 0 <= cb_total < 2^128).
    p4 = small_params(slow_start=2)
    eco4 = Economics(p4)
    ok_edge = True
    for h in range(40):
        G = eco4.headers[h - 1]["generated"] if h else 0
        hd = {"version": 1, "height": h, "timestamp": h, "prev_id": bytes(48), "tx_root": bytes(48),
              "witness_root": bytes(48), "state_root": ZERO12, "epoch_root": bytes(48), "weight": 5000,
              "fees": G, "generated": G, "epochs_proven": 0, "nonce": 0}
        _, r = eco4.peek(encode_header(hd))
        hd["generated"] = G + r["base_p"] if h else 0
        if h:
            _, r_over = eco4.peek(encode_header(dict(hd, fees=G + 1)))
            ok_edge &= r_over["errors"] == ["rule 4: fees_h > G(h)"]
        eco4.add(encode_header(hd))
    rows4 = eco4.rows
    cases.append(("fees_h = G(h) accepted, G(h) + 1 rejected", ok_edge and all(not r["errors"] for r in rows4),
                  str([(r["height"], r["errors"]) for r in rows4 if r["errors"]][:3])))
    cases.append(("max-fee chain: G(h+1) <= G(h) + base'(h), 0 <= cb_total < 2^128, AGG < 2^119",
                  all(eco4.headers[h]["generated"] <= rows4[h]["G"] + rows4[h]["base_p"] for h in range(1, 40))
                  and all(0 <= r["cb_total"] < 2**128 for r in rows4) and all(a < 2**119 for a in eco4.AGG.values()), ""))
    # Rules are evaluated in the order listed: a header failing rules 2 and 4 reports rule 2.
    t = Economics(p)
    for x in hb[:6]:
        t.add(x)
    _, r = t.peek(encode_header(dict(decode_header(hb[6]), weight=10**9, fees=2**100)))
    cases.append(("first failing rule reported (2 before 4)", r["rule"] == 2 and len(r["errors"]) == 1, str(r["errors"])))
    # The genesis header is exempt from the header rules; k_0 = 0 (D82 B3).
    e5 = Economics(p)
    r = e5.add(encode_header(dict(decode_header(hb[0]), weight=0, epochs_proven=3)))
    cases.append(("genesis exempt, k_0 = 0, cb_total(0) = 0", not r["errors"] and r["k_h"] == 0 and r["cb_total"] == 0, ""))
    report("economics", cases)
    return p, hb, eco, cbs


def brute_tree(n):
    """Canonical tree of n leaves built top-down by the I_k shape rule of 04 §4.5.3 (a node of
    level k >= 2 over c leaves is unpadded iff c > 2^(k-2), its left child then complete), from
    the root (d(n), 0); independent of the position formula. -> {(k, i): (c, padded, children)}."""
    nodes = {}

    def build(k, lo, c):
        i = lo >> (k - 1)
        assert lo == i << (k - 1) and c >= 1
        if k == 1:
            assert c == 1
            nodes[(k, i)] = (1, False, [])
            return
        half = 1 << (k - 2)
        if c > half:
            build(k - 1, lo, half)
            build(k - 1, lo + half, c - half)
            nodes[(k, i)] = (c, False, [(k - 1, 2 * i), (k - 1, 2 * i + 1)])
        else:
            build(k - 1, lo, c)
            nodes[(k, i)] = (c, True, [(k - 1, 2 * i)])

    build(tree_depth(n), 0, n)
    return nodes


def node_class(k, d, params=MAIN):
    """Class of a node of level k in a tree of root level d, by the statement rule of 04 §4.5.7
    ("Payee digest"): 'task', 'upper' or 'below'."""
    pd_ = params.payee_depth
    if k == 1:
        return "task" if d <= pd_ + 1 else "below"
    if k <= d <= k + pd_ - 1:
        return "upper"
    if d == k + pd_:
        return "task"
    return "below"


def brute_payee_digest(n, pds, params=MAIN):
    """Y as the circuit computes it: every node of the brute-force tree exports its Y by its class
    (below: 0^12; task: S12(pd); upper: S12(pd ‖ L.Y [‖ R.Y])); chain: S12(pd_chain ‖ root.Y)."""
    nodes = brute_tree(n)
    d = tree_depth(n)
    memo = {}

    def y(k, i):
        if (k, i) in memo:
            return memo[(k, i)]
        cls = node_class(k, d, params)
        if cls == "below":
            out = ZERO12
        else:
            pd = list(pds[position_index(n, k, i, params)])
            if cls == "task":
                out = S12(DS_PAYEE, pd)
            else:
                x = pd
                for ch in nodes[(k, i)][2]:
                    x += list(y(*ch))
                out = S12(DS_PAYEE, x)
        memo[(k, i)] = out
        return out

    return S12(DS_PAYEE, list(pds[-1]) + list(y(d, 0))), memo


def sample_leaf_counts(rng):
    ns = set(range(1, 600))
    for e in range(0, 24):
        for dlt in (-1, 0, 1):
            if 1 <= 2**e + dlt <= MAX_LEAF_COUNT:
                ns.add(2**e + dlt)
    for _ in range(3000):
        ns.add(rng.randrange(1, MAX_LEAF_COUNT + 1))
    for k in range(1, 24):  # around every multiple of a task size, both sides
        for m in (1, 2, 31, 32, 33, 63, 64):
            for dlt in (-1, 0, 1):
                v = m * 2**k + dlt
                if 1 <= v <= MAX_LEAF_COUNT:
                    ns.add(v)
    return sorted(ns)


def test_payee_positions():
    cases = []
    rng = random.Random(83)
    p = MAIN
    # d(n), K
    cases.append(("d(n) at 1, 2, 3, 4, 5, 2^22, 2^22+1, 2^23",
                  [tree_depth(n) for n in (1, 2, 3, 4, 5, 2**22, 2**22 + 1, 2**23)] == [2, 2, 3, 3, 4, 23, 24, 24], ""))
    cases.append(("K at n = 1, 64, 65, 2^23", [task_level(n) for n in (1, 64, 65, 2**23)] == [1, 1, 2, 18], ""))
    # Hand-checked small trees.
    # D145: no chain position; the root (last) carries U_INNER + U_CHAIN.
    cases.append(("n=1: positions (1,0), (2,0) padded; units [2, 10]; P 2; U 12",
                  payee_positions(1) == [(1, 0), (2, 0)] and is_padded(1, 2, 0) and position_units(1) == [2, 10]
                  and payee_count(1) == 2 and total_units(1) == 12, str(position_units(1))))
    cases.append(("n=3: 6 positions, (2,1) padded, (3,0) not; units [2,2,2,5,5,10]; U 26",
                  payee_positions(3) == [(1, 0), (1, 1), (1, 2), (2, 0), (2, 1), (3, 0)] and is_padded(3, 2, 1)
                  and not is_padded(3, 3, 0) and not is_padded(3, 2, 0)
                  and position_units(3) == [2, 2, 2, 5, 5, 10] and total_units(3) == 26, ""))
    u65 = position_units(65)
    cases.append(("n=65: K 2, 33 tasks (32 × 9, last c=1: 7), 37 upper (root 10), P 70",
                  task_level(65) == 2 and payee_count(65) == 70 and u65[:32] == [9] * 32 and u65[32] == 7
                  and u65[33:] == [5] * 36 + [10] and sum(u65) == total_units(65), str(u65[30:36])))
    u_max = position_units(2**23)
    cases.append(("n=2^23: P 127, 64 full tasks of 7·2^17 - 5, U(n) < 2^26",
                  payee_count(2**23) == 127 and u_max[:64] == [7 * 2**17 - 5] * 64 and u_max[64:] == [5] * 62 + [10]
                  and total_units(2**23) == sum(u_max) < 2**26, ""))
    cases.append(("index of root = P(n) - 1 (n = 1000)",
                  position_index(1000, tree_depth(1000), 0) == payee_count(1000) - 1
                  and payee_positions(1000)[position_index(1000, 7, 3)] == (7, 3), ""))
    # Dense sample of n up to 2^23.
    ns = sample_leaf_counts(rng)
    bad_p, bad_u, bad_idx, bad_full, bad_S = [], [], [], [], []
    for n in ns:
        Pn = payee_count(n)
        K, d = task_level(n), tree_depth(n)
        pos = payee_positions(n)
        u = position_units(n)
        if not (Pn < p.max_epoch_payees and len(pos) == Pn and len(u) == Pn and pos[-1] == (d, 0)):
            bad_p.append(n)
        if sum(u) != total_units(n) or total_units(n) >= 2**26:
            bad_u.append(n)
        if level_count(n, K) > 2**p.payee_depth or d - K > p.payee_depth:
            bad_S.append(n)
        if n % 97 == 0 or n < 600:
            if any(position_index(n, k, i) != j for j, (k, i) in enumerate(pos)):
                bad_idx.append(n)
        full = 7 * 2 ** (K - 1) - 5 if K > 1 else 2
        if task_units(1 << (K - 1), K) != full or u[0] != full:
            bad_full.append(n)
    cases.append(("P(n) <= 127 < MAX_EPOCH_PAYEES, |positions| = P(n), root last (%d n up to 2^23)" % len(ns), not bad_p, str(bad_p[:5])))
    cases.append(("Σ position units = U(n) < 2^26", not bad_u, str(bad_u[:5])))
    cases.append(("S <= 2^PAYEE_DEPTH, at most PAYEE_DEPTH + 1 payee levels", not bad_S, str(bad_S[:5])))
    cases.append(("position_index = level-major list index", not bad_idx, str(bad_idx[:5])))
    cases.append(("full task 7·2^(K-1) - 5 (U_LEAF for K = 1)", not bad_full, str(bad_full[:5])))
    cases.append(("P(n) = 127 exactly at n = 64·2^(K-1) (K = 1 … 18)",
                  all(payee_count(64 * 2**(K - 1)) == 127 for K in range(1, 19)) and payee_count(65) == 70, ""))
    # Brute-force canonical tree: shape, padding, classes, credit of every node exactly once.
    bad_shape, bad_credit, bad_class = [], [], []
    for n in list(range(1, 300)) + [511, 512, 513, 1000, 1023, 1024, 1025, 2047, 2048, 4097]:
        nodes = brute_tree(n)
        d, K = tree_depth(n), task_level(n)
        exist = {(k, i) for k in range(1, d + 1) for i in range(level_count(n, k))}
        if set(nodes) != exist or any(position_exists(n, k, i) != ((k, i) in nodes)
                                      for k in range(1, d + 2) for i in range(level_count(n, k) + 1)):
            bad_shape.append(n)
        for (k, i), (c, padded, _) in nodes.items():
            if c != min((i + 1) << (k - 1), n) - (i << (k - 1)) or (k >= 2 and padded != is_padded(n, k, i)):
                bad_shape.append(n)
                break
        credit = [0] * payee_count(n)
        hits = [0] * payee_count(n)
        for (k, i) in nodes:
            owner = position_index(n, K, i >> (K - k)) if k <= K else position_index(n, k, i)
            credit[owner] += p.u_leaf if k == 1 else p.u_inner
            if k >= K:
                hits[position_index(n, k, i)] += 1
        credit[-1] += p.u_chain  # the chain step, credited to the root (D145)
        if credit != position_units(n) or sum(credit) != total_units(n) or hits != [1] * len(hits):
            bad_credit.append(n)
        cls = {(k, i): node_class(k, d) for (k, i) in nodes}
        want = {(k, i): ("task" if k == K else "upper" if k > K else "below") for (k, i) in nodes}
        if cls != want:
            bad_class.append(n)
    cases.append(("brute-force tree == positions (existence, c, padding)", not bad_shape, str(bad_shape[:5])))
    cases.append(("every node credited once; per-position credit == units", not bad_credit, str(bad_credit[:5])))
    cases.append(("node classes of the statement rule == K split", not bad_class, str(bad_class[:5])))
    report("payee_positions", cases)


def test_payee_digest():
    cases = []
    rng = random.Random(84)
    global H_LOG
    for n in (1, 2, 3, 5, 8, 33, 64, 65, 100, 129, 300, 2**12 + 3):
        pds = [rand_digest(rng, 13) for _ in range(payee_count(n))]
        Y, nodes = payee_digest_nodes(n, pds)
        Yb, memo = brute_payee_digest(n, pds)
        K = task_level(n)
        ok = Y == Yb and set(nodes) == {(k, i) for (k, i) in memo if k >= K} \
            and all(nodes[x] == memo[x] for x in nodes) and all(memo[x] == ZERO12 for x in memo if x[0] < K)
        cases.append(("n=%d: native Y == circuit-rule Y over the brute-force tree" % n, ok, ""))
    # Hand computation, n = 3: tasks (1,0..2), (2,0) = pd ‖ Y10 ‖ Y11, (2,1) padded = pd ‖ Y12, root.
    # The chain statement reuses the root's pd (D145).
    pds = [rand_digest(rng, 13) for _ in range(6)]
    y10, y11, y12 = (S12(24, list(pds[j])) for j in range(3))
    y20 = S12(24, list(pds[3]) + list(y10) + list(y11))
    y21 = S12(24, list(pds[4]) + list(y12))
    y30 = S12(24, list(pds[5]) + list(y20) + list(y21))
    cases.append(("n=3 by hand", payee_digest(3, pds) == S12(24, list(pds[5]) + list(y30)), ""))
    pds1 = [rand_digest(rng, 13) for _ in range(2)]
    cases.append(("n=1 by hand (root padded)", payee_digest(1, pds1)
                  == S12(24, list(pds1[1]) + list(S12(24, list(pds1[1]) + list(S12(24, list(pds1[0])))))), ""))
    other = rand_digest(rng, 13)
    cases.append(("a chain step under another pd than the root's matches no list (D145)",
                  all(payee_digest(1, [pds1[0], q]) != S12(24, list(other) + list(S12(24, list(pds1[1]) + list(S12(24, list(pds1[0]))))))
                      for q in (pds1[1], other)) and decode_error(payee_digest, 1, pds1 + [other]), ""))
    # Sensitivity: any pd change, a swap, the leaf count.
    bad = []
    for n in (1, 3, 6, 9, 17, 64, 65, 100):
        pds = [rand_digest(rng, 13) for _ in range(payee_count(n))]
        Y = payee_digest(n, pds)
        P_n = len(pds)
        S = level_count(n, task_level(n))
        idx = range(P_n) if n < 20 else sorted({0, 1, S - 1, S, S + 1, P_n - 3, P_n - 2, P_n - 1}
                                               | {rng.randrange(P_n) for _ in range(6)})
        for j in idx:
            q = list(pds)
            q[j] = (q[j][0] ^ 1,) + q[j][1:]
            if payee_digest(n, q) == Y:
                bad.append((n, j))
        q = list(pds)
        q[0], q[-1] = q[-1], q[0]
        if payee_digest(n, q) == Y:
            bad.append((n, "swap"))
    big = [rand_digest(rng, 13) for _ in range(127)]
    Ybig = payee_digest(2**23, big)
    for j in (0, 1, 63, 64, 100, 125, 126):
        q = list(big)
        q[j] = rand_digest(rng, 13)
        if payee_digest(2**23, q) == Ybig:
            bad.append((2**23, j))
    cases.append(("Y changes when any pd changes, or entries are swapped", not bad, str(bad[:5])))
    # Y depends on n only through the position structure above the task level: n = 65 and 66
    # have the same positions and padding, so the same list gives the same Y; n is bound by the
    # statement's [n] (B22).
    pl = [rand_digest(rng, 13) for _ in range(payee_count(65))]
    cases.append(("n=65 / 66: same positions, same Y; chain statements differ in [n]",
                  payee_positions(65) == payee_positions(66) and payee_digest(65, pl) == payee_digest(66, pl)
                  and chain_statement(1, ZERO12, ZERO12, ZERO12, ZERO12, 65) != chain_statement(1, ZERO12, ZERO12, ZERO12, ZERO12, 66), ""))
    cases.append(("repeated pd allowed", payee_digest(5, [big[0]] * payee_count(5)) is not None, ""))
    cases.append(("list of P(n) ± 1 entries is a decoding failure",
                  decode_error(payee_digest, 5, big[:payee_count(5) - 1]) and decode_error(payee_digest, 5, big[:payee_count(5) + 1]), ""))
    # Sponge calls: P(n) calls, input lengths 11 / 23 / 35 only; at most 128 calls and 383 permutations.
    H_LOG = []
    try:
        payee_digest(2**23, big)
        log = list(H_LOG)
    finally:
        H_LOG = None
    perms = sum(-(-(2 + ln) // 11) + (w > 11) for _, ln, w in log)
    cases.append(("n=2^23: 128 sponge calls, 511 permutations, lengths {13, 26, 39}",
                  len(log) == 128 and perms == 511 and {ln for _, ln, _ in log} <= {13, 26, 39}
                  and {ds for ds, _, _ in log} == {DS_PAYEE}, "%d calls, %d perms" % (len(log), perms)))
    report("payee_digest", cases)


def test_split_and_codecs():
    cases = []
    rng = random.Random(85)
    # Split (05 §5.7, D81 as amended).
    v = split_payout(1000, [2, 5, 5, 7, 2])
    cases.append(("split: floor shares, remainder to max units (index 3)", v == [95, 238, 238, 334, 95], str(v)))
    v = split_payout(10, [3, 3, 1])
    cases.append(("split tie: lowest index gets remainder", v == [5, 4, 1], str(v)))
    cases.append(("split of 0", split_payout(0, [1, 2]) == [0, 0], ""))
    cases.append(("n=1, payout 100: [16, 84] (the root carries the chain step, D145)",
                  split_for(1, 100) == [16, 84], str(split_for(1, 100))))
    v = split_for(65, 10**9)
    cases.append(("n=65: remainder to the root (10 units > 9 of a full task)",
                  sum(v) == 10**9 and v[-1] - 10**9 * 10 // total_units(65) == 10**9 - sum(10**9 * u // total_units(65) for u in position_units(65)), ""))
    ok = True
    for _ in range(400):
        n = rng.choice([1, 2, 3, 63, 64, 65, rng.randrange(1, 5000), rng.randrange(1, MAX_LEAF_COUNT + 1)])
        units = position_units(n)
        pay = rng.choice([0, 1, rng.randrange(2**64)])
        vals = split_for(n, pay)
        U = total_units(n)
        ok &= sum(vals) == pay and len(vals) == payee_count(n)
        ps = min(j for j in range(len(units)) if units[j] == max(units))
        ok &= all(vals[j] == pay * units[j] // U for j in range(len(units)) if j != ps)
        ok &= 0 <= vals[ps] - pay * units[ps] // U < len(units)
    cases.append(("random splits: exact sum, floor shares, remainder < P(n)", ok, ""))
    # EpochProof codec (05 §5.10).
    pds = [rand_digest(rng, 13) for _ in range(payee_count(5))]
    ep = {"epoch": 3, "n_leaves": 5, "payees": pds, "system_id": 2, "proof": rng.randbytes(50)}
    b = encode_epoch_proof(ep)
    cases.append(("EpochProof round trip; layout epoch ‖ n ‖ P(n)·52 ‖ sid ‖ len ‖ proof",
                  decode_epoch_proof(b) == ep and b[:2] == b"\x03\x05" and len(b) == 2 + 52 * payee_count(5) + 1 + 1 + 50, ""))
    cases.append(("EpochProof trailing byte / truncated rejected",
                  decode_error(decode_epoch_proof, b + b"\0") and decode_error(decode_epoch_proof, b[:-1]), ""))
    big = [rand_digest(rng, 13) for _ in range(127)]
    worst = {"epoch": 2**64 - 1, "n_leaves": 2**23, "payees": big, "system_id": 2, "proof": bytes(MAIN.max_epoch_proof_bytes)}
    wb = encode_epoch_proof(worst)
    cases.append(("EpochProof maximum 3 962 540 B (n = 2^23, 127 pd of 52 B; D126, D145, D338, D372)",
                  len(wb) == 3_962_540 == epoch_proof_bound() and decode_epoch_proof(wb)["n_leaves"] == 2**23, str(len(wb))))
    cases.append(("proof length MAX+1 rejected", decode_error(decode_epoch_proof, encode_epoch_proof(dict(ep, proof=bytes(MAIN.max_epoch_proof_bytes + 1)))), ""))
    for n_bad in (0, 2**23 + 1, 2**63):
        raw = write_varint(3) + write_varint(n_bad) + b"".join(felts_to_bytes(pd) for pd in pds) + b"\x02\x00"
        cases.append(("EpochProof n_leaves %d is a decoding failure" % n_bad, decode_error(decode_epoch_proof, raw), ""))
    raw = bytearray(b)
    raw[2 + 32 * 4:2 + 32 * 4 + 4] = P.to_bytes(4, "little")
    cases.append(("EpochProof non-canonical pd is a decoding failure", decode_error(decode_epoch_proof, bytes(raw)), ""))
    short = write_varint(3) + write_varint(6) + b"".join(felts_to_bytes(pd) for pd in pds) + b"\x02\x00"
    cases.append(("EpochProof list shorter than P(n) (n 5 -> 6) is a decoding failure",
                  payee_count(6) > payee_count(5) and decode_error(decode_epoch_proof, short), ""))
    # Coinbase claims section (03 §3.6).
    n_a, n_b = 1, 65
    outs = list(zip([rand_digest(rng, 13) for _ in range(payee_count(n_a) + payee_count(n_b))], range(1000, 1100)))
    cb = {"height": 9, "outputs": outs + [(pds[0], 10**6)], "claims": [n_a, n_b], "extra_nonce": b"xy"}
    enc = encode_coinbase(cb)
    cases.append(("coinbase round trip, claims section n_claims ‖ varints",
                  decode_coinbase(enc) == cb and enc[-4 - 1 - 1:-3] == b"\x02\x01\x41", enc[-8:].hex()))
    cases.append(("n_payee_outputs = P(1) + P(65) = 72 (D145)", n_payee_outputs(cb) == 72, ""))
    cases.append(("payee section size = 1 + 1 + 1 + 72 · (52 + 2)", payee_section_size(cb) == 3 + 72 * 54, str(payee_section_size(cb))))
    cases.append(("coinbase n_claims 5 rejected", decode_error(decode_coinbase, encode_coinbase(dict(cb, claims=[1] * 5))), ""))
    for n_bad in (0, 2**23 + 1, 2**64 - 1):
        cases.append(("coinbase leaf count %d rejected" % n_bad,
                      decode_error(decode_coinbase, enc[:-4] + write_varint(n_bad) + enc[-3:]), ""))
    cases.append(("coinbase leaf count 2^23 accepted", decode_coinbase(enc[:-4] + write_varint(2**23) + enc[-3:])["claims"] == [1, 2**23], ""))
    cases.append(("coinbase leaf count 2^64 (11-byte varint) rejected",
                  decode_error(decode_coinbase, enc[:-4] + write_varint(2**64) + enc[-3:]), ""))
    cb_bound = 1 + 10 + 2 + 1024 * 62 + 1 + 4 * 4 + 1 + 64
    cases.append(("coinbase decoding bound 63 583", cb_bound == 63_583, str(cb_bound)))
    sec_max = 4 + 127 * 62
    cases.append(("max payee section per claim 7 878 (+ n_claims byte 7 879; D145, D372); EPOCH_PROOF_WEIGHT covers it",
                  sec_max == 7_878 and -(-MAIN.max_epoch_proof_bytes // MAIN.witness_discount) + MAIN.perm_mult * (1 + sec_max)
                  <= MAIN.epoch_proof_weight, ""))  # D363: proof bytes weighed like witness bytes
    # Body rule 5, payee part.
    row = {"k_h": 2, "claims": [{"payout": 777}, {"payout": 10**9 + 7}], "cb_total": 777 + 10**9 + 7 + 10**6}
    pay = list(zip([o[0] for o in outs[:2]], split_for(n_a, 777))) + \
        list(zip([o[0] for o in outs[2:72]], split_for(n_b, 10**9 + 7)))
    cbg = {"height": 9, "outputs": pay + [(pds[0], 10**6)], "claims": [n_a, n_b], "extra_nonce": b""}
    proofs = [{"n_leaves": n_a, "payees": [o[0] for o in outs[:2]]}, {"n_leaves": n_b, "payees": [o[0] for o in outs[2:72]]}]
    cases.append(("body rule 5: valid coinbase (with proofs and n(E))",
                  check_coinbase_against_header(cbg, row, proofs, MAIN, [n_a, n_b]) == [], ""))
    cases.append(("body rule 5: valid without proofs (sync / replay)", check_coinbase_against_header(cbg, row) == [], ""))
    sw = list(cbg["outputs"])
    sw[0], sw[1] = (sw[0][0], sw[1][1]), (sw[1][0], sw[0][1])
    errs = {
        "n_claims != k_h": check_coinbase_against_header(dict(cbg, claims=[n_a]), row),
        "n_i != n(E_i)": check_coinbase_against_header(cbg, row, None, MAIN, [n_a, n_b + 1]),
        "n_i != n_leaves": check_coinbase_against_header(cbg, row, [dict(proofs[0], n_leaves=2), proofs[1]]),
        "pd mismatch": check_coinbase_against_header(cbg, row, [dict(proofs[0], payees=proofs[0]["payees"][::-1]), proofs[1]]),
        "split mismatch": check_coinbase_against_header(dict(cbg, outputs=sw), row),
        "n_out < Σ P_i": check_coinbase_against_header(dict(cbg, outputs=pay[:68]), row),
        "miner output too small": check_coinbase_against_header(dict(cbg, outputs=pay + [(pds[0], 10**6 - 1)]),
                                                               dict(row, cb_total=row["cb_total"] - 1)),
        "sum != cb_total": check_coinbase_against_header(cbg, dict(row, cb_total=row["cb_total"] + 1)),
    }
    cases.append(("body rule 5 failures detected", all(errs.values()), str({k: v for k, v in errs.items() if not v})))
    cases.append(("payee outputs exempt from MIN_COINBASE_OUTPUT (v = 0 allowed)",
                  check_coinbase_against_header(dict(cbg, outputs=list(zip([o[0] for o in outs[:72]], split_for(n_a, 0) + split_for(n_b, 0)))),
                                                dict(row, claims=[{"payout": 0}, {"payout": 0}], cb_total=0)) == [], ""))
    report("payee_codecs", cases)


def pack_units_regex(units):
    """Second path for the greedy rule: units as a string, each template a regex of optional
    slots (greedy optional matching = 'a slot takes the next unit if it has the slot's kind')."""
    code = {"B": "B", "C": "C", "T2": "2", "T8": "8"}
    s = "".join(code[u] for u in units)
    rx = {"L2": re.compile("B?B?2?B?2?B?"), "L8": re.compile("B?B?8?B?B?"),
          "BL": re.compile("B{0,32}"), "CL": re.compile("C{0,64}")}
    out, pos = [], 0
    while pos < len(s):
        r = len(re.match("B*", s[pos:]).group(0))
        v = s[pos + r] if pos + r < len(s) else ""
        t = "BL" if r >= 3 else "L2" if v == "2" else "L8" if v == "8" else "BL" if r >= 1 else "CL"
        ln = len(rx[t].match(s, pos).group(0))
        out.append((t, pos, ln))
        pos += ln
    return out


def is_subsequence(seq, template):
    it = iter(template)
    return all(any(x == y for y in it) for x in seq)


def rand_blocks(rng, nb, big=False):
    out = []
    for h in range(nb):
        pick = rng.random()
        shapes = [] if pick < 0.2 else [rng.choice([2, 2, 8]) for _ in range(rng.randrange(0, 12))]
        if pick > 0.9:
            shapes = [2, 8] * rng.randrange(1, 6)
        m = rng.choice([0, 1, 2, 3, 5, 70] + ([1024] if big else []))
        o = rng.choice([0, 1, 2, 3, 4, 66, 130] + ([1024] if big else []))
        out.append({"height": h + 1, "n_matured": m, "shapes": shapes, "n_out": o})
    return out


def test_packing():
    cases = []
    rng = random.Random(86)

    def blk(m, shapes, o):
        return {"n_matured": m, "shapes": shapes, "n_out": o}

    hand = [
        ("one empty block", [blk(0, [], 0)], ["B", "B"], [("BL", 0, 2)]),
        ("one 2->2", [blk(0, [2], 1)], ["B", "T2", "B"], [("L2", 0, 3)]),
        ("one 8->2", [blk(0, [8], 1)], ["B", "T8", "B"], [("L8", 0, 3)]),
        ("three 2->2, o = 3", [blk(0, [2, 2, 2], 3)], ["B", "T2", "T2", "T2", "C", "B"],
         [("L2", 0, 3), ("L2", 3, 1), ("CL", 4, 1), ("BL", 5, 1)]),
        ("three empty blocks", [blk(0, [], 0)] * 3, ["B"] * 4, [("BL", 0, 4)]),
        ("m = 5, no transactions", [blk(5, [], 0)], ["B", "C", "C", "C", "B"], [("BL", 0, 1), ("CL", 1, 3), ("BL", 4, 1)]),
        ("o = 70", [blk(0, [], 70)], ["B"] + ["C"] * 68 + ["B"], [("BL", 0, 1), ("CL", 1, 64), ("CL", 65, 4), ("BL", 69, 1)]),
        ("2->2 then 8->2, then an empty block", [blk(0, [2, 8], 1), blk(0, [], 0)], ["B", "T2", "T8", "B", "B"],
         [("L2", 0, 2), ("L8", 2, 3)]),
        ("2->2 pairs over block boundaries", [blk(1, [2], 2), blk(2, [2, 2], 0)], ["B", "T2", "B", "T2", "T2", "B"],
         [("L2", 0, 4), ("L2", 4, 2)]),
        ("empty block, then a 2->2: r = 2 gives L2", [blk(0, [], 0), blk(0, [2], 0)], ["B", "B", "T2", "B"],
         [("L2", 0, 4)]),
        ("empty block, then o = 3 (r = 2, v = C): BL", [blk(0, [], 0), blk(0, [], 3)], ["B", "B", "C", "B"],
         [("BL", 0, 2), ("CL", 2, 1), ("BL", 3, 1)]),
        ("40 empty blocks: BL of 32 B, then 9", [blk(0, [], 0)] * 40, ["B"] * 41, [("BL", 0, 32), ("BL", 32, 9)]),
        ("B B B then T2: BL takes 3", [blk(0, [], 0), blk(0, [], 0), blk(0, [2], 0)], ["B", "B", "B", "T2", "B"],
         [("BL", 0, 3), ("L2", 3, 2)]),
    ]
    for name, blocks, units, leaves in hand:
        u, lv, n = packing_v1(blocks)
        cases.append(("hand: " + name, u == units and lv == leaves and n == len(leaves), "%s %s" % (u, lv)))
    # Random epochs: invariants, second path, the 05 §5.10 bound with the epoch's block count.
    bad = {"partition": 0, "template": 0, "regex": 0, "bound": 0, "B count": 0, "first unit": 0}
    for t in range(400):
        nb = rng.randrange(1, 40)
        blocks = rand_blocks(rng, nb, big=t % 10 == 0)
        units, leaves, n = packing_v1(blocks)
        pos = 0
        for (tpl, first, cnt) in leaves:
            if first != pos or cnt < 1:
                bad["partition"] += 1
            if not is_subsequence(units[first:first + cnt], TEMPLATES[tpl]):
                bad["template"] += 1
            pos = first + cnt
        if pos != len(units):
            bad["partition"] += 1
        if pack_units_regex(units) != leaves:
            bad["regex"] += 1
        lv = epoch_leaves([s for b in blocks for s in b["shapes"]])
        if n > (2 * lv) // 3 + 34 * nb + 2:
            bad["bound"] += 1
        if units.count("B") != nb + 1:
            bad["B count"] += 1
        if any(cnt and TEMPLATES[tpl].count(units[first]) == 0 for tpl, first, cnt in leaves):
            bad["first unit"] += 1
    cases.append(("random epochs: units partitioned, each leaf >= 1 unit", bad["partition"] == 0, str(bad)))
    cases.append(("random epochs: active units follow the template's slot order", bad["template"] == 0, str(bad)))
    cases.append(("random epochs: greedy == regex second path", bad["regex"] == 0, str(bad)))
    cases.append(("random epochs: n <= floor(2·leaves/3) + 34·blocks + 2, one more B than blocks",
                  bad["bound"] == 0 and bad["B count"] == 0, str(bad)))
    # Worst case of the bound: alternating 2->2 / 8->2 gives one leaf per transaction.
    blocks = [blk(0, [2, 8] * 50, 0)]
    _, lv, n = packing_v1(blocks)
    cases.append(("alternating 2->2 / 8->2: one leaf per transaction (≈ 2/3 · leaves)", n == 100 and lv[0] == ("L2", 0, 2), str(n)))
    blocks = [blk(0, [2] * 100, 0)]
    cases.append(("100 × 2->2 in a block: 50 leaves", canonical_leaf_count(blocks) == 50, str(canonical_leaf_count(blocks))))
    # 05 §5.1 / D84: MAX_EPOCH_LEAVES gives n(E) <= 8 024 482 < 2^23.
    cases.append(("D84 bound: floor(2·12 000 000/3) + 34·720 + 2 = 8 024 482 < 2^23",
                  (2 * MAIN.max_epoch_leaves) // 3 + 34 * MAIN.epoch_len + 2 == 8_024_482 < 2**23, ""))
    # Epoch block data: s(0) = 1, m_h = n_out(h - COINBASE_MATURITY).
    p = small_params()  # epoch_len 8, maturity 3
    n_out = {h: (h * 7) % 5 for h in range(40)}
    d0 = epoch_block_data(0, n_out.get, lambda h: [2] * (h % 3), p)
    d2 = epoch_block_data(2, n_out.get, lambda h: [], p)
    cases.append(("epoch 0 starts at 1, epoch 2 at first(2); m_h = n_out(h - 3), 0 below maturity",
                  [b["height"] for b in d0] == list(range(1, 8)) and [b["n_matured"] for b in d0[:3]] == [0, 0, n_out[0]]
                  and d0[3]["n_matured"] == n_out[1] and [b["height"] for b in d2] == list(range(16, 24))
                  and all(b["n_matured"] == n_out[b["height"] - 3] and b["n_out"] == n_out[b["height"]] for b in d2), ""))
    cases.append(("mainnet: s(0) = 1, s(1) = 720", epoch_start(0) == 1 and epoch_start(1) == 720, ""))
    cases.append(("shape other than 2 / 8 rejected", raises(packing_units, [blk(0, [3], 0)]), ""))
    report("packing", cases)


def test_leaves_limit():
    cases = []
    p = MAIN
    ll = LeavesLimit(p)
    cases.append(("2->2 counts 1, 8->2 counts 2", epoch_leaves([2, 8, 8, 2, 2]) == 7, ""))
    cases.append(("MAX_EPOCH_LEAVES = 12 000 000 (D84)", p.max_epoch_leaves == 12_000_000, ""))
    cases.append(("fill to the limit", ll.add_block(1, [8] * 6_000_000), ""))
    cases.append(("one more 2->2 in the same epoch rejected", not ll.add_block(2, [2]), ""))
    cases.append(("next epoch starts at 0", ll.add_block(p.epoch_len, [2]), ""))
    cases.append(("n(E) bound at the limit < 2^23 = MAX_LEAF_COUNT, d <= MAX_DEPTH",
                  (2 * p.max_epoch_leaves) // 3 + 34 * p.epoch_len + 2 < MAX_LEAF_COUNT
                  and tree_depth((2 * p.max_epoch_leaves) // 3 + 34 * p.epoch_len + 2) <= MAX_DEPTH, ""))
    report("leaves_limit", cases)


def test_records_and_statements(econ):
    p, hb, eco, cbs = econ
    cases = []
    recs = {r["height"]: record_of_row(r) for r in eco.rows}
    # rec_h layout by hand for one height with claims.
    r = eco.rows[34]
    x = (limbs16_u64(34) + pack_fixed(r["block_id"]) + list(r["state_root"]) + limbs16_u128(r["F_min"])
         + limbs16_u64(r["W_prime"]) + limbs16_u128(r["fees"]) + limbs16_u128(r["cb_total"]) + [2])
    for c in r["claims"]:
        x += limbs16_u64(c["payout"])
    x += [0] * 8
    cases.append(("rec_h layout (78 elements)", len(x) == 78 and recs[34] == S12(22, x), ""))
    cases.append(("pack_fixed(block_id) is 16 elements", len(pack_fixed(r["block_id"])) == 16, ""))
    # P_E: slot mapping and two root paths.
    sl = rec_slots_of_epoch(0, p)
    cases.append(("P_0 slots: j = 4..11 hold h = 0..7", sl == [(j, j - 4) for j in range(4, 12)], str(sl[:3])))
    sl1 = rec_slots_of_epoch(1, p)
    cases.append(("P_1 slots: j = 0..11 hold h = 4..15", sl1 == [(j, j + 4) for j in range(12)], ""))
    small = small_params(rec_slots=16)
    cases.append(("P_E sparse == naive (16 slots)", all(p_e_root(E, recs, small) == p_e_root_naive(E, recs, small) for E in range(3)), ""))
    cases.append(("P_E sparse == naive (1024 slots)", p_e_root(1, recs, p) == p_e_root_naive(1, recs, p), ""))
    # A_E chain.
    A = accumulators(recs, 2, p)
    a0 = S12(23, [0] * 13 + list(p_e_root(0, recs, p)) + [0, 0, 0, 0])
    a1 = S12(23, list(a0) + list(p_e_root(1, recs, p)) + [1, 0, 0, 0])
    cases.append(("A_0, A_1 by hand", A[0] == a0 and A[1] == a1, ""))
    # Chain statement of the claim of epoch 1 at block 19.
    rng9 = random.Random(9)
    lst = [rand_digest(rng9, 13) for _ in range(payee_count(5))]
    vk = tuple(range(13))
    R = eco.rows[last_of(1, p)]["state_root"]
    Y = payee_digest(5, lst)
    st = chain_statement(1, R, A[1], vk, Y, 5)
    cases.append(("chain statement layout E ‖ R ‖ A ‖ vk ‖ Y ‖ [n] ‖ [d(n)] ‖ 0^2",
                  len(st) == 58 and st[:4] == [1, 0, 0, 0] and st[4:17] == list(R)
                  and st[17:30] == list(A[1]) and st[30:43] == list(vk) and st[43:56] == list(Y) and st[56:] == [5, 4], ""))
    cases.append(("chain statement n = 2^23: d = 24; n = 1: d = 2; n = 0 / 2^23 + 1 rejected",
                  chain_statement(0, R, A[0], vk, Y, 2**23)[56:58] == [2**23, 24]
                  and chain_statement(0, R, A[0], vk, Y, 1)[56:58] == [1, 2]
                  and raises(chain_statement, 0, R, A[0], vk, Y, 0) and raises(chain_statement, 0, R, A[0], vk, Y, 2**23 + 1), ""))
    ns = node_statement(R, R, p_e_root(1, recs, p), 1, ZERO12, 3, 9)
    cases.append(("node statement layout D_in ‖ D_out ‖ P ‖ E ‖ Y ‖ [c] ‖ [d] (58, D372)",
                  len(ns) == 58 and ns[39:43] == [1, 0, 0, 0] and ns[56:] == [3, 9]
                  and raises(node_statement, R, R, R, 1, ZERO12, 5, 3) and raises(node_statement, R, R, R, 1, ZERO12, 1, 25), ""))
    acc = {"fees_acc": 5, "weight_acc": 6, "cb_acc": 7, "out_index": 1, "phase": 3, "q_new": ZERO12,
           "q_mat": ZERO12, "matured_left": 0, "grp": 0, "grp_n": 0, "grp_acc": 0}
    sig = genesis_constants()["sigma"]
    cases.append(("D(ρ): closed = R_h, open differs", running_state_digest(0, sig) == genesis_constants()["R_0"]
                  != running_state_digest(0, sig, acc), ""))
    # Negative values cannot be encoded.
    cases.append(("negative W' / cb_total not encodable", raises(header_record, 1, bytes(48), ZERO12, 1, -1, 0, 0, 0, []), ""))
    report("records", cases)


def decode_error(fn, *a):
    """True iff fn raises DecodeError (a decoding failure, D82), not another error."""
    try:
        fn(*a)
    except DecodeError:
        return True
    except (ValueError, KeyError):
        return False
    return False


# 01 §1.2 "Every use" rows for the hashes of this file: ds -> (allowed len(x), width). DS_PAYEE
# takes 8, 20 or 32 elements (01 §1.2 constants table, 04 §4.5.7; its "Every use" row is stale, B23).
# ds 30 (DS_REGLEAF) is retired by D132 and must not occur.
H_USES = {5: ({35}, 13), 8: ({5}, 9), 9: ({5}, 9), 19: ({51}, 13), 21: ({5}, 13), 22: ({78}, 13), 23: ({30}, 13),
          24: ({13, 26, 39}, 13), 26: ({26}, 13), 27: ({26}, 13), 28: ({26}, 13), 29: ({106}, 13)}


def test_d82(econ):
    """The D82 spec fixes (B1 is in test_economics)."""
    p, hb, eco, cbs = econ
    cases = []
    rng = random.Random(82)
    # B5: D(ρ) uses DS_RUNSTATE = 29, never DS_STATE.
    sig = genesis_constants()["sigma"]
    acc = {"fees_acc": 1, "weight_acc": 2, "cb_acc": 3, "out_index": 4, "phase": 2, "q_new": rand_digest(rng, 13),
           "q_mat": rand_digest(rng, 13), "matured_left": 1, "grp": 0, "grp_n": 0, "grp_acc": 0}
    x = (limbs16_u64(7) + list(sig) + limbs16_u128(1) + limbs16_u64(2) + limbs16_u128(3) + [4, 2]
         + list(acc["q_new"]) + list(acc["q_mat"]) + [1, 0, 0] + limbs16_u64(0))
    d = running_state_digest(7, sig, acc)
    cases.append(("B5: D(ρ) open = S12(DS_RUNSTATE = 29, 106 elements)", DS_RUNSTATE == 29 and len(x) == 106
                  and d == S12(29, x) and d != S12(DS_STATE, x), ""))
    # B4: every H use of the D65 code matches the 01 §1.2 table (ds, len(x), width), and each
    # ds has one width.
    global H_LOG
    H_LOG = []
    try:
        recs = {r["height"]: record_of_row(r) for r in eco.rows[:20]}
        accumulators(recs, 1, p)
        st = State.genesis(p)
        for h in range(1, 6):
            st.apply_block(h, [([rand_digest(rng)], (rand_digest(rng, 13), rand_digest(rng, 13)))],
                           [(rand_digest(rng, 13), 10**6)] * (h % 3))
        payee_digest(3, [rand_digest(rng, 13)] * payee_count(3))
        running_state_digest(1, sig, acc)
        log = list(H_LOG)
    finally:
        H_LOG = None
    bad = sorted({(ds, n, w) for ds, n, w in log if ds not in H_USES or H_USES[ds][1] != w or n not in H_USES[ds][0]})
    cases.append(("B4: every H use matches the 01 §1.2 table", not bad and {ds for ds, _, _ in log} >= set(H_USES), str(bad)))
    # B2: COINBASE_MATURITY / CBQ_SLOTS, not literals; v1 stale and pending slots.
    stale, pending = cbq_stale_and_pending(1000)
    cases.append(("B2: v1 slots at end of h: stale h-63..h-60, pending h-59..h",
                  COINBASE_MATURITY == 60 and CBQ_SLOTS == 64 and stale == list(range(937, 941))
                  and pending == list(range(941, 1001)), ""))
    p7 = Params.make(coinbase_maturity=7, cbq_slots=16, epoch_len=8, epoch_min_depth=2, anchor_window=4, prune_depth=16)
    stale, pending = cbq_stale_and_pending(30, p7)
    cases.append(("B2: maturity 7, 16 slots", maturing_height(30, p7) == 23 and cbq_slot_of(23, p7) == 7
                  and stale == list(range(15, 24)) and pending == list(range(24, 31)), ""))
    st = State.genesis(p7)
    for h in range(1, 30):
        st.apply_block(h, [], [(rand_digest(rng, 13), 10**6 + h)])
    cases.append(("B2: maturity 7 chain keeps exactly the pending coinbases", sorted(st.cb_cms) == list(range(23, 30)), ""))
    # B6: element order (element 8 most significant), not the byte order of the encoding.
    a = (1,) + (0,) * 7 + (1,)
    b = (0,) * 8 + (2,)
    ab, bb = felts_to_bytes(a), felts_to_bytes(b)
    cases.append(("B6: element order differs from byte order", digest_lt(a, b) and not ab < bb, ""))
    ok = True
    for _ in range(2000):
        u, v = rand_digest(rng), rand_digest(rng)
        if rng.randrange(2):
            v = u[:8] + (rng.randrange(P),)
        ok &= digest_lt(u, v) == (felts_to_bytes(u)[::-1] < felts_to_bytes(v)[::-1])
    cases.append(("B16: element order == order of the reversed 36-byte encoding (288-bit LE integer)", ok, ""))
    # (The B6 payee-list order check is obsolete: positional lists are not sorted, D83.)
    by_elem = [(rand_digest(rng, 13), 2) for _ in range(6)]
    # B7/B8/B12: malformed objects are decoding failures (DecodeError).
    hmin = encode_header({"version": 1, "height": 0, "timestamp": 0, "prev_id": bytes(48), "tx_root": bytes(48),
                          "witness_root": bytes(48), "state_root": ZERO12, "epoch_root": bytes(48), "weight": 0,
                          "fees": 0, "generated": 0, "epochs_proven": 0, "nonce": 0})
    cases.append(("B12: header version 0 / 2 is a decoding failure",
                  decode_error(decode_header, b"\x00" + hmin[1:]) and decode_error(decode_header, b"\x02" + hmin[1:]), ""))
    pd0, pd1 = by_elem[0][0], by_elem[1][0]
    cb = {"height": 9, "outputs": [(pd0, 5)] * 3 + [(pd1, 10**6)], "claims": [1], "extra_nonce": b""}
    bad_cbs = {"n 0": dict(cb, claims=[0]), "n 2^23 + 1": dict(cb, claims=[2**23 + 1]),
               "n 2^63": dict(cb, claims=[2**63]), "n_claims 5": dict(cb, claims=[1] * 5)}
    cases.append(("B8/B19: malformed claims sections are decoding failures; n = 2^23 accepted",
                  all(decode_error(decode_coinbase, encode_coinbase(c)) for c in bad_cbs.values())
                  and decode_coinbase(encode_coinbase(cb))["claims"] == [1]
                  and decode_coinbase(encode_coinbase(dict(cb, claims=[2**23])))["claims"] == [2**23], ""))
    tail = encode_coinbase(cb)
    # Tail of the encoding: n_claims ‖ n_0 ‖ extra_nonce length.
    cases.append(("B7: leaf counts read as u64 varints, then bounded (all DecodeError)",
                  all(decode_error(decode_coinbase, tail[:-2] + write_varint(n) + tail[-1:]) for n in (2**64, 2**63, 2**23 + 1))
                  and decode_coinbase(tail[:-2] + write_varint(2**23) + tail[-1:])["claims"] == [2**23], ""))
    pl = [pd0] * payee_count(2)
    ep = {"epoch": 1, "n_leaves": 2, "payees": pl, "system_id": 2, "proof": b"\x01"}
    ep_bad = {"n_leaves 0": encode_epoch_proof(dict(ep, n_leaves=0, payees=[])),
              "n_leaves 2^23 + 1": write_varint(1) + write_varint(2**23 + 1) + felts_to_bytes(pd0) * 128 + b"\x02\x00",
              "list one short": encode_epoch_proof(dict(ep, payees=pl[:-1])),
              "list one long": encode_epoch_proof(dict(ep, payees=pl + [pd1]))}
    cases.append(("B8: leaf count out of bounds / list length != P(n) make the EpochProof a decoding failure",
                  all(decode_error(decode_epoch_proof, b) for b in ep_bad.values())
                  and decode_epoch_proof(encode_epoch_proof(ep)) == ep, ""))
    raw_ep = bytearray(encode_epoch_proof(ep))
    raw_ep[2:6] = P.to_bytes(4, "little")
    cases.append(("B8: non-canonical pd element in EpochProof is a decoding failure", decode_error(decode_epoch_proof, bytes(raw_ep)), ""))
    # B13: the n_claims byte is in the payee section also for k_h = 0.
    cb0 = {"height": 9, "outputs": [(pd0, 10**6)], "claims": [], "extra_nonce": b"ab"}
    cases.append(("B13: n_claims byte in the payee section with k_h = 0",
                  payee_section_size(cb0) == 1 and len(encode_coinbase(cb0)) - payee_section_size(cb0)
                  == 1 + 1 + coinbase_body_weight_part(cb0) // MAIN.perm_mult + 1, ""))
    # B14: nullifiers enter the tree as their canonical elements.
    nf9 = tuple(by_elem[2][0][:9])  # a 9-element nullifier (D337)
    nb = felts_to_bytes(nf9)
    cases.append(("B14: nullifier bytes -> canonical elements; p rejected",
                  nullifier_from_bytes(nb) == nf9 and decode_error(nullifier_from_bytes, P.to_bytes(4, "little") + nb[4:]), ""))
    # B15: VK_C placeholder in the chain statement.
    st = chain_statement(1, ZERO12, ZERO12, VK_C_PLACEHOLDER, ZERO12, 1)
    cases.append(("B15: VK_C placeholder 0^13 at statement[30:43]", st[30:43] == [0] * 13, ""))
    # B10: leaves counted in transaction slots.
    cases.append(("B10: leaves counted in slots (2->2: 1, 8->2: 2)", epoch_leaves([2, 2, 8]) == 4, ""))
    # B11: empty Merkle slots are zero only at the leaf level.
    cases.append(("B11: node(0^12, 0^12) != 0^12", cbq_node(ZERO12, ZERO12) != ZERO12 and prec_node(ZERO12, ZERO12) != ZERO12, ""))
    report("d82", cases)


def epoch_proof_bound(params=MAIN):
    """Largest EpochProof (05 §5.10): epoch (10) ‖ n_leaves (varint of 2^23: 4) ‖ P(2^23) = 127 pd
    (D145) ‖ system_id ‖ len ‖ proof bytes."""
    return (10 + varint_len(MAX_LEAF_COUNT) + payee_count(MAX_LEAF_COUNT, params) * 52 + 1
            + varint_len(params.max_epoch_proof_bytes) + params.max_epoch_proof_bytes)


def compact_block_bound(params=MAIN, max_txs=10**6, max_ep=16):
    """06 §6.7 structural bound of a CompactBlock payload (type byte included, as in the
    other examples of 06 §6.7: EpochProof 2 005 607 = 1 + 2 005 606, Ping 9 = 1 + 8)."""
    header, coinbase = 331, 63_583  # D372
    return 1 + header + coinbase + 1 + max_ep * epoch_proof_bound(params) + 8 + varint_len(max_txs) + 6 * max_txs


NOTES = []


def note_spec_values():
    """Spec numbers that the reference derives differently (reported, not failures)."""
    ep = epoch_proof_bound()
    if ep != 3_962_540:
        NOTES.append("05 §5.10 / 06 §6.7 EpochProof bound: spec 3 962 540 B, derived %d B" % ep)
    # 06 §6.7 (D126, D145, D363): the CompactBlock structural bound (69 464 566 B of body) is
    # above MAX_FRAME_LEN, so CompactBlock is bounded by the frame limit alone; a valid block's
    # CompactBlock (<= 4 epoch proofs) is at most 21 914 086 B of body.
    if compact_block_bound() - 1 != 69_464_566 or compact_block_bound() <= 2**25:
        NOTES.append("06 §6.7 CompactBlock structural bound: spec 69 464 566 B above 32 MiB, derived %d B"
                     % (compact_block_bound() - 1))
    if compact_block_bound(max_ep=MAIN.max_epoch_proofs_per_block) - 1 != 21_914_086:
        NOTES.append("06 §6.7 CompactBlock of a valid block: spec 21 914 086 B, derived %d B"
                     % (compact_block_bound(max_ep=MAIN.max_epoch_proofs_per_block) - 1))


def run_self_tests():
    test_primitives_vs_m1b()
    test_varint_and_header()
    test_note_tree()
    test_nullifier_tree()
    test_cbq()
    test_state_and_genesis()
    econ = test_economics()
    test_payee_positions()
    test_payee_digest()
    test_split_and_codecs()
    test_packing()
    test_leaves_limit()
    test_records_and_statements(econ)
    test_d82(econ)
    note_spec_values()
    bad = 0
    for section, passed, total, fails in RESULTS:
        print("%s %-16s %d/%d" % ("PASS" if not fails else "FAIL", section, passed, total))
        for name, detail in fails:
            print("     mismatch: %s %s" % (name, detail))
        bad += len(fails)
    for n in NOTES:
        print("NOTE %s" % n)
    print("d65_ref: %s" % ("all self-tests passed" if not bad else "%d failure(s)" % bad))
    return 1 if bad else 0


def print_constants():
    g = genesis_constants()
    out = {k: (felts_to_bytes(v).hex() if isinstance(v, (tuple, list)) else v) for k, v in g.items()}
    out["sigma_elements"] = list(g["sigma"])
    out["R_0_elements"] = list(g["R_0"])
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    if "--constants" in sys.argv[1:]:
        print_constants()
        sys.exit(0)
    sys.exit(run_self_tests())
