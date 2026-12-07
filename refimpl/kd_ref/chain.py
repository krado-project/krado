"""Chain-level structures and native consensus rules (spec 03 §3.4-3.6, 05 §5.2-5.11, 06 §6.7).

Written from the specification only. Contents:

- canonical encoders / decoders: Tx, Witness, Coinbase, Header, EpochProof, permanent
  block body, witness body (decoders reject every non-canonical encoding and trailing
  bytes, and enforce the decoding bounds of 06 §6.7);
- ids and SHA3 roots (05 §5.2), implied fee / nominal weight (05 §5.8), anchor
  resolution (03 §3.5), genesis (05 §5.11), MTP and the timestamp rule (05 §5.6),
  the PoW target comparison (05 §5.5), RandomX seed height (05 §5.5), reward split and
  supply update (05 §5.7);
- the depth-32 H2 note tree (05 §5.3) with an incremental frontier and authentication
  paths;
- the FIPS 203 ML-KEM-768 encapsulation-key check of X-Wing public keys (01 §1.4, §1.6;
  an address-decoder rule, no longer a consensus rule since the registry was removed, D132);
- `ChainState`: a native block-by-block checker for 05 §5.3-5.10 (everything except
  proof verification and RandomX). Since D65 its proven-state and header-economics parts
  come from the independent D65 reference `refimpl/independent/d65_ref.py` (state σ and
  `state_root`, nullifier tree, coinbase queue, header-derived economics); this module
  adds the encodings, the block structure, the per-transaction rules and, with
  `kd_ref.epoch`, the positional payees (D76 amended, D83): body rule 5 and the split,
  the canonical leaf count n(E) (packing v1), the header records / accumulator and the
  chain statement of every epoch proof.

Standard library only.
"""

import bisect
import os
import sys
from dataclasses import dataclass, field
from typing import List, Optional

from . import poseidon1_fast as pf
from .encoding import U64_MAX, u64_to_limbs, varint_decode, varint_encode
from .errors import RefError, VarintError
from .kdf import sha3_labeled
from .merkle import leaf as sha3_leaf
from .merkle import merkle_root
from .poseidon1 import DS_CBRCM, DS_CBRHO, DS_CM, P
from . import epoch as epo

try:  # refimpl/consensus_math.py lives one directory up
    import consensus_math as cmath_  # noqa: F401
except ImportError:  # pragma: no cover
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    import consensus_math as cmath_  # noqa: F401


class DecodeError(RefError):
    """Non-canonical or out-of-bound encoding (rejected by a decoder)."""


class ValidityError(RefError):
    """Canonically encoded but violates a consensus rule."""


# ---------------------------------------------------------------- 05 §5.1 parameters (mainnet)

PERM_MULT = 16
WITNESS_DISCOUNT = 4
WITNESS_MAX = (540_672, 653_312)      # indexed by shape bit (0 = 2->2, 1 = 8->2); Q128 proofs, D351, D392
Z = 4_000_000
FEE_NUM = 10                              # D148 (was 4)
FEE_DEN = 1000
FEE_TIERS = (1, 5, 25, 1000)
ANCHOR_WINDOW = 100
COINBASE_MATURITY = 60
MIN_COINBASE_OUTPUT = 1_000_000
MAX_COINBASE_OUTPUTS = 1024
MAX_EPOCH_PROOFS_PER_BLOCK = 4
EPOCH_LEN = 720
EPOCH_MIN_DEPTH = 60
SLOW_START = 10_080
NOTE_TREE_DEPTH = 32
MTP_WINDOW = 11
RX_EPOCH = 2048
RX_LAG = 64
MAX_TARGET = (1 << 256) - 1
TIMESTAMP_LIMIT = 1 << 40
LONG_WINDOW = 100_000
SHORT_WINDOW = 100
SHORT_TERM_CAP = 10                       # D149 (was 50)

MAINNET_PARAMS = {
    "perm_mult": PERM_MULT,
    "witness_discount": WITNESS_DISCOUNT,
    "witness_max": list(WITNESS_MAX),
    "z": Z,
    "fee_num": FEE_NUM,
    "fee_den": FEE_DEN,
    "fee_tiers": list(FEE_TIERS),
    "short_term_cap": SHORT_TERM_CAP,
    "anchor_window": ANCHOR_WINDOW,
    "coinbase_maturity": COINBASE_MATURITY,
    "min_coinbase_output": MIN_COINBASE_OUTPUT,
    "max_coinbase_outputs": MAX_COINBASE_OUTPUTS,
    "max_epoch_proofs_per_block": MAX_EPOCH_PROOFS_PER_BLOCK,
    "max_epoch_payees": 128,
    "max_epoch_proof_bytes": 3_955_917,
    "epoch_proof_weight": 1_200_000,
    "max_epoch_leaves": 12_000_000,
    "epoch_len": EPOCH_LEN,
    "epoch_min_depth": EPOCH_MIN_DEPTH,
    "slow_start": SLOW_START,
    "note_tree_depth": NOTE_TREE_DEPTH,
    "mtp_window": MTP_WINDOW,
}

# ---------------------------------------------------------------- decoding bounds (06 §6.7)

MAX_TXS = 10 ** 6                 # transactions per block
MAX_EP_DECODE = 16                # epoch proofs per body / compact block (decoding bound)
MAX_WITNESS_PROOFS = 4
MAX_PROOF_BYTES = 1024 * 1024     # 04 §4.1 decoding bound (D385; 4 MiB before)
MAX_EPOCH_PROOF_BYTES = 3_955_917   # 05 §5.1 (D71, D126, D363, D395)
MAX_EPOCH_PAYEES = 128              # 05 §5.1 (D79): P(n) <= 127 by construction (D83, D145)
MAX_LEAF_COUNT = 1 << 23            # 1 <= n_leaves <= 2^23 (05 §5.10, 03 §3.6)
MAX_EPOCH_PROOF_OBJECT = 3_962_540  # 06 §6.7: largest encoded EpochProof (P(2^23) = 127 wide pd of 52 B; D145, D344, D372)
MAX_COINBASE_CLAIMS = MAX_EPOCH_PROOFS_PER_BLOCK
MAX_EXTRA_NONCE = 64

TX_VERSION = 1
HEADER_VERSION = 1
COINBASE_VERSION = 1

SHAPE_2TO2 = 0
SHAPE_8TO2 = 1
SHAPE_NAMES = ("2to2", "8to2")
N_IN = (2, 8)

CM_LEN = 52  # wide digest, 13 elements (D337, D369)
NF_LEN = 36  # digest, 9 elements (D337)
PD_LEN = 52  # wide digest (D338, D369)
ID_LEN = 48  # SHA3-384 ids and roots (D340)
TAG_LEN = 8
ENC_V_LEN = 8
KEM_CT_LEN = 1120
XWING_PK_LEN = 1216
MLKEM768_EK_LEN = 1184
MLKEM_Q = 3329

ZERO32 = b"\x00" * ID_LEN  # the zero id (name kept)


def shape_from_name(s):
    if s not in SHAPE_NAMES:
        raise ValueError("unknown shape %r" % (s,))
    return SHAPE_NAMES.index(s)


# ---------------------------------------------------------------- byte reader

class Reader:
    """A cursor over bytes; every read checks for truncation."""

    def __init__(self, buf, pos=0):
        self.buf = bytes(buf)
        self.pos = pos

    def remaining(self):
        return len(self.buf) - self.pos

    def take(self, n):
        if n < 0 or self.pos + n > len(self.buf):
            raise DecodeError("truncated (need %d bytes at offset %d, have %d)"
                              % (n, self.pos, len(self.buf) - self.pos))
        out = self.buf[self.pos:self.pos + n]
        self.pos += n
        return out

    def u8(self):
        return self.take(1)[0]

    def u16le(self):
        return int.from_bytes(self.take(2), "little")

    def u32le(self):
        return int.from_bytes(self.take(4), "little")

    def u64le(self):
        return int.from_bytes(self.take(8), "little")

    def varint(self):
        try:
            v, end = varint_decode(self.buf, self.pos)
        except VarintError as e:
            raise DecodeError("varint: %s" % e)
        self.pos = end
        return v

    def digest(self, n_bytes):
        """A canonical digest of n_bytes (9 or 13 field elements)."""
        b = self.take(n_bytes)
        if not is_canonical_digest(b):
            raise DecodeError("non-canonical digest at offset %d" % (self.pos - n_bytes))
        return b

    def done(self):
        if self.pos != len(self.buf):
            raise DecodeError("%d trailing bytes" % (len(self.buf) - self.pos))


def is_canonical_digest(b):
    b = bytes(b)
    if len(b) % 4:
        return False
    return all(int.from_bytes(b[k:k + 4], "little") < P for k in range(0, len(b), 4))


def digest_felts(b):
    """Canonical digest bytes -> list of field elements."""
    b = bytes(b)
    if not is_canonical_digest(b):
        raise DecodeError("non-canonical digest")
    return [int.from_bytes(b[k:k + 4], "little") for k in range(0, len(b), 4)]


def felts_bytes(xs):
    return b"".join(int(x).to_bytes(4, "little") for x in xs)


def _u8(x):
    if not isinstance(x, int) or not 0 <= x < 256:
        raise ValueError("u8 out of range: %r" % (x,))
    return bytes([x])


def _u64le(x):
    if not isinstance(x, int) or not 0 <= x <= U64_MAX:
        raise ValueError("u64 out of range: %r" % (x,))
    return x.to_bytes(8, "little")


def _fixed(b, n, what):
    b = bytes(b)
    if len(b) != n:
        raise ValueError("%s must be %d bytes, got %d" % (what, n, len(b)))
    return b


# ---------------------------------------------------------------- FIPS 203 (01 §1.4, §1.6)

def mlkem768_ek_check(ek):
    """FIPS 203 §7.2 encapsulation-key modulus check for ML-KEM-768 (1184-byte ek).

    ByteEncode12(ByteDecode12(ek[0:1152])) == ek[0:1152], i.e. every 12-bit
    coefficient is < q = 3329 (ByteDecode12 reduces mod q).
    """
    ek = bytes(ek)
    if len(ek) != MLKEM768_EK_LEN:
        return False
    t = ek[:1152]
    for k in range(0, 1152, 3):
        b0, b1, b2 = t[k], t[k + 1], t[k + 2]
        c0 = b0 | ((b1 & 0x0F) << 8)
        c1 = (b1 >> 4) | (b2 << 4)
        if c0 >= MLKEM_Q or c1 >= MLKEM_Q:
            return False
    return True


def xwing_pk_check(pk):
    """X-Wing pk = ML-KEM-768 ek (1184 B) || X25519 public key (32 B)."""
    pk = bytes(pk)
    return len(pk) == XWING_PK_LEN and mlkem768_ek_check(pk[:MLKEM768_EK_LEN])




# ---------------------------------------------------------------- 03 §3.4-3.5 transaction

@dataclass
class Output:
    cm: bytes
    tag: bytes
    enc_v: bytes
    kem_ct: Optional[bytes] = None


@dataclass
class Tx:
    kind: int
    anchor: int
    nullifiers: List[bytes]
    outputs: List[Output]
    version: int = TX_VERSION

    @property
    def shape(self):
        return self.kind & 1

    @property
    def first_contact(self):
        return [bool(self.kind & 2), bool(self.kind & 4)]

    @property
    def fee_tier(self):
        return (self.kind >> 4) & 3


# Reserved kind bits (03 §3.5): bit 3 (the former registry bit, D132) and bits 6-7.
KIND_RESERVED = 0xC8


def make_kind(shape, first_contact, fee_tier):
    if shape not in (0, 1) or not 0 <= fee_tier <= 3 or len(first_contact) != 2:
        raise ValueError("bad kind components")
    return shape | (2 if first_contact[0] else 0) | (4 if first_contact[1] else 0) | (fee_tier << 4)


def tx_size(shape, first_contact):
    """|Tx(kind)|: 3 + 36 n_in + 2 x 68 (+1120 per first contact)."""
    return (3 + NF_LEN * N_IN[shape] + 2 * (CM_LEN + TAG_LEN + ENC_V_LEN)
            + KEM_CT_LEN * sum(1 for f in first_contact if f))


MAX_TX_LEN = tx_size(1, [True, True])  # 2 667 B (03 §3.5, D372)


def kind_size(kind):
    return tx_size(kind & 1, [bool(kind & 2), bool(kind & 4)])


def encode_tx(tx):
    if tx.version != TX_VERSION:
        raise ValueError("tx version must be 1")
    if not 0 <= tx.kind < 256 or tx.kind & KIND_RESERVED:
        raise ValueError("reserved kind bits set")
    if len(tx.nullifiers) != N_IN[tx.shape] or len(tx.outputs) != 2:
        raise ValueError("wrong number of nullifiers / outputs for the shape")
    out = bytearray([tx.version, tx.kind]) + _u8(tx.anchor)
    for nf in tx.nullifiers:
        out += _fixed(nf, NF_LEN, "nullifier")
    for j, o in enumerate(tx.outputs):
        out += _fixed(o.cm, CM_LEN, "cm") + _fixed(o.tag, TAG_LEN, "tag") + _fixed(o.enc_v, ENC_V_LEN, "enc_v")
        if tx.first_contact[j]:
            if o.kem_ct is None:
                raise ValueError("first-contact output needs kem_ct")
            out += _fixed(o.kem_ct, KEM_CT_LEN, "kem_ct")
        elif o.kem_ct is not None:
            raise ValueError("plain output must not carry kem_ct")
    return bytes(out)


def read_tx(r):
    version = r.u8()
    if version != TX_VERSION:
        raise DecodeError("tx version %d != 1" % version)
    kind = r.u8()
    if kind & KIND_RESERVED:
        raise DecodeError("reserved kind bits (3, 6-7) set")
    anchor = r.u8()
    shape = kind & 1
    nfs = [r.digest(NF_LEN) for _ in range(N_IN[shape])]
    outs = []
    for j in range(2):
        cm = r.digest(CM_LEN)
        tag = r.take(TAG_LEN)
        enc_v = r.take(ENC_V_LEN)
        ct = r.take(KEM_CT_LEN) if kind & (2 << j) else None
        outs.append(Output(cm, tag, enc_v, ct))
    return Tx(kind=kind, anchor=anchor, nullifiers=nfs, outputs=outs, version=version)


def decode_tx(b):
    r = Reader(b)
    tx = read_tx(r)
    r.done()
    return tx


def check_tx_format_v1(tx):
    """05 §5.4 tx rules 1 and 4 that need no chain context. Both hold for every decoded
    transaction (reserved kind bits and ciphertext lengths are decoding rules here)."""
    if tx.kind & KIND_RESERVED:
        raise ValidityError("reserved kind bits set")


def txid(tx_bytes):
    return sha3_labeled("txid", tx_bytes)


def wtxid(tx_bytes, witness_bytes):
    return sha3_labeled("wtxid", bytes(tx_bytes) + bytes(witness_bytes))


# ---------------------------------------------------------------- witness

@dataclass
class Witness:
    proofs: List[tuple]  # [(system_id, bytes)]


def encode_witness(w):
    if len(w.proofs) > MAX_WITNESS_PROOFS:
        raise ValueError("too many proofs")
    out = bytearray([len(w.proofs)])
    for sid, pb in w.proofs:
        pb = bytes(pb)
        if len(pb) > MAX_PROOF_BYTES:
            raise ValueError("proof too long")
        out += _u8(sid) + varint_encode(len(pb)) + pb
    return bytes(out)


def read_witness(r):
    n = r.u8()
    if n > MAX_WITNESS_PROOFS:
        raise DecodeError("witness has %d proofs > %d" % (n, MAX_WITNESS_PROOFS))
    proofs = []
    for _ in range(n):
        sid = r.u8()
        ln = r.varint()
        if ln > MAX_PROOF_BYTES:
            raise DecodeError("proof length %d > %d" % (ln, MAX_PROOF_BYTES))
        proofs.append((sid, r.take(ln)))
    return Witness(proofs)


def decode_witness(b):
    r = Reader(b)
    w = read_witness(r)
    r.done()
    return w


def witness_v1_format(w):
    return len(w.proofs) == 1 and w.proofs[0][0] == 1


def check_witness_v1(w, witness_len, shape, witness_max=WITNESS_MAX):
    """05 §5.4 tx rule 5 (format and size part): n_proofs = 1, system_id = 1,
    serialized size <= WITNESS_MAX(shape)."""
    if not witness_v1_format(w):
        raise ValidityError("witness is not v1 format (n_proofs = 1, system_id = 1)")
    if witness_len > witness_max[shape]:
        raise ValidityError("witness size %d > WITNESS_MAX %d" % (witness_len, witness_max[shape]))


# ---------------------------------------------------------------- 03 §3.6 coinbase

@dataclass
class Coinbase:
    height: int
    outputs: List[tuple]  # [(pd bytes, v)]
    extra_nonce: bytes = b""
    version: int = COINBASE_VERSION
    claims: List[int] = field(default_factory=list)  # n_leaves, one per claim (D76, D83)


def check_leaf_count(n):
    """03 §3.6 / 05 §5.10 (D83): a leaf count is a u64 varint with 1 <= n <= 2^23; outside,
    the object is malformed (a decoding failure)."""
    if not 1 <= n <= MAX_LEAF_COUNT:
        raise DecodeError("leaf count %d outside 1..2^23" % n)
    return n


def encode_coinbase(cb):
    if cb.version != COINBASE_VERSION:
        raise ValueError("coinbase version must be 1")
    if len(cb.outputs) > MAX_COINBASE_OUTPUTS:
        raise ValueError("too many coinbase outputs")
    en = bytes(cb.extra_nonce)
    if len(en) > MAX_EXTRA_NONCE:
        raise ValueError("extra_nonce too long")
    out = bytearray([cb.version]) + varint_encode(cb.height) + varint_encode(len(cb.outputs))
    for pd, v in cb.outputs:
        out += _fixed(pd, PD_LEN, "pd") + varint_encode(v)
    out += _u8(len(cb.claims))
    for n in cb.claims:
        out += varint_encode(n)
    out += bytes([len(en)]) + en
    return bytes(out)


def read_coinbase(r):
    version = r.u8()
    if version != COINBASE_VERSION:
        raise DecodeError("coinbase version %d != 1" % version)
    height = r.varint()
    n_out = r.varint()
    if n_out > MAX_COINBASE_OUTPUTS:
        raise DecodeError("coinbase n_out %d > %d" % (n_out, MAX_COINBASE_OUTPUTS))
    outs = []
    for _ in range(n_out):
        pd = r.digest(PD_LEN)
        v = r.varint()
        outs.append((pd, v))
    n_claims = r.u8()
    if n_claims > MAX_COINBASE_CLAIMS:
        raise DecodeError("n_claims %d > %d" % (n_claims, MAX_COINBASE_CLAIMS))
    claims = [check_leaf_count(r.varint()) for _ in range(n_claims)]
    ln = r.u8()
    if ln > MAX_EXTRA_NONCE:
        raise DecodeError("extra_nonce length %d > %d" % (ln, MAX_EXTRA_NONCE))
    en = r.take(ln)
    return Coinbase(height=height, outputs=outs, extra_nonce=en, version=version, claims=claims)


def n_payee_outputs(cb):
    """sum_i P(n_i): the number of payee outputs the claims section calls for (05 §5.7)."""
    return sum(epo.payee_count(n) for n in cb.claims)


def payee_section_size(cb):
    """05 §5.8: the n_claims byte (also for k_h = 0), the leaf-count varints and the payee
    outputs (the first sum_i P(n_i) outputs, or all outputs if there are fewer)."""
    size = 1 + sum(len(varint_encode(n)) for n in cb.claims)
    return size + sum(PD_LEN + len(varint_encode(v)) for _, v in cb.outputs[:n_payee_outputs(cb)])


def decode_coinbase(b):
    r = Reader(b)
    cb = read_coinbase(r)
    r.done()
    return cb


def coinbase_hash(cb_bytes):
    return sha3_labeled("coinbase", cb_bytes)


def coinbase_rho(h, k):
    return pf.sponge(DS_CBRHO, u64_to_limbs(h) + [k], 9)


def coinbase_rcm(h, k):
    return pf.sponge(DS_CBRCM, u64_to_limbs(h) + [k], 9)


def note_cm(pd, v, rho, rcm):
    return pf.sponge(DS_CM, list(pd) + u64_to_limbs(v) + list(rho) + list(rcm), 13)


def coinbase_cm(pd_bytes, v, h, k):
    """03 §3.6 / 05 §5.3: cm of coinbase output k of the coinbase at height h (felts)."""
    return note_cm(digest_felts(pd_bytes), v, coinbase_rho(h, k), coinbase_rcm(h, k))


# ---------------------------------------------------------------- 05 §5.2 header

U128_MAX = (1 << 128) - 1


def varint_encode_u128(v):
    """Canonical LEB128 of a u128 (at most 19 bytes)."""
    if not isinstance(v, int) or not 0 <= v <= U128_MAX:
        raise ValueError("u128 out of range: %r" % (v,))
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def read_varint_u128(r):
    """Canonical LEB128 of a u128: <= 19 bytes, value < 2^128, no overlong form."""
    v = 0
    for i in range(19):
        b = r.u8()
        v |= (b & 0x7F) << (7 * i)
        if not b & 0x80:
            if i and b == 0:
                raise DecodeError("overlong u128 varint")
            if v > U128_MAX:
                raise DecodeError("u128 varint above 2^128 - 1")
            return v
    raise DecodeError("u128 varint longer than 19 bytes")


@dataclass
class Header:
    height: int
    timestamp: int
    prev_id: bytes
    tx_root: bytes
    witness_root: bytes
    state_root: bytes
    epoch_root: bytes
    weight: int
    fees: int
    generated: int
    epochs_proven: int
    nonce: int
    version: int = HEADER_VERSION


def encode_header(h):
    if h.version != HEADER_VERSION:
        raise ValueError("header version must be 1")
    if not is_canonical_digest(h.state_root) or len(h.state_root) != 52:
        raise ValueError("state_root must be 13 canonical field elements")
    return (bytes([h.version]) + varint_encode(h.height) + varint_encode(h.timestamp)
            + _fixed(h.prev_id, ID_LEN, "prev_id") + _fixed(h.tx_root, ID_LEN, "tx_root")
            + _fixed(h.witness_root, ID_LEN, "witness_root") + _fixed(h.state_root, 52, "state_root")
            + _fixed(h.epoch_root, ID_LEN, "epoch_root") + varint_encode(h.weight)
            + varint_encode_u128(h.fees) + varint_encode_u128(h.generated)
            + varint_encode(h.epochs_proven) + _u64le(h.nonce))


def read_header(r):
    version = r.u8()
    if version != HEADER_VERSION:
        raise DecodeError("header version %d != 1" % version)
    height = r.varint()
    ts = r.varint()
    prev_id = r.take(ID_LEN)
    tx_root = r.take(ID_LEN)
    witness_root = r.take(ID_LEN)
    state_root = r.digest(52)
    epoch_root = r.take(ID_LEN)
    weight = r.varint()
    fees = read_varint_u128(r)
    generated = read_varint_u128(r)
    epochs_proven = r.varint()
    nonce = r.u64le()
    return Header(height=height, timestamp=ts, prev_id=prev_id, tx_root=tx_root,
                  witness_root=witness_root, state_root=state_root, epoch_root=epoch_root,
                  weight=weight, fees=fees, generated=generated, epochs_proven=epochs_proven,
                  nonce=nonce, version=version)


def decode_header(b):
    r = Reader(b)
    h = read_header(r)
    r.done()
    return h


def block_id(header_bytes):
    return sha3_labeled("block", header_bytes)


# ---------------------------------------------------------------- 05 §5.10 epoch proof

@dataclass
class EpochProof:
    epoch: int
    n_leaves: int
    payees: List[bytes]  # the positional payee list: P(n_leaves) pd digests (05 §5.10, D83)
    system_id: int
    proof: bytes


def digest_order_key(pd):
    """05 §5.3 digest order: by field elements, the last element most significant (not byte order)."""
    return tuple(reversed(digest_felts(pd)))


def encode_epoch_proof(ep):
    pb = bytes(ep.proof)
    if len(pb) > MAX_EPOCH_PROOF_BYTES:
        raise ValueError("epoch proof too long")
    if len(ep.payees) != epo.payee_count(ep.n_leaves):
        raise ValueError("positional list of %d entries for n_leaves = %d" % (len(ep.payees), ep.n_leaves))
    out = bytearray(varint_encode(ep.epoch) + varint_encode(ep.n_leaves))
    for pd in ep.payees:
        out += _fixed(pd, PD_LEN, "pd")
    return bytes(out) + _u8(ep.system_id) + varint_encode(len(pb)) + pb


def read_epoch_proof(r):
    """05 §5.10: epoch, n_leaves (1..2^23), P(n_leaves) canonical pd, system_id, len, bytes."""
    epoch = r.varint()
    n = check_leaf_count(r.varint())
    payees = [r.digest(PD_LEN) for _ in range(epo.payee_count(n))]
    sid = r.u8()
    ln = r.varint()
    if ln > MAX_EPOCH_PROOF_BYTES:
        raise DecodeError("epoch proof length %d > %d" % (ln, MAX_EPOCH_PROOF_BYTES))
    return EpochProof(epoch=epoch, n_leaves=n, payees=payees, system_id=sid, proof=r.take(ln))


def epoch_proof_payee_digest(ep):
    """Y of the proof's positional list (04 §4.5.7)."""
    return epo.payee_digest(ep.n_leaves, [digest_felts(pd) for pd in ep.payees])


def decode_epoch_proof(b):
    r = Reader(b)
    ep = read_epoch_proof(r)
    r.done()
    return ep


def epoch_proof_id(ep_bytes):
    return sha3_labeled("epoch", ep_bytes)


# ---------------------------------------------------------------- permanent body / witness body

@dataclass
class Body:
    coinbase: Coinbase
    coinbase_bytes: bytes
    txs: List[Tx]
    tx_bytes: List[bytes]
    epoch_proofs: List[EpochProof]
    epoch_proof_bytes: List[bytes]


def read_body(r):
    s = r.pos
    cb = read_coinbase(r)
    cb_bytes = r.buf[s:r.pos]
    n_tx = r.varint()
    if n_tx > MAX_TXS:
        raise DecodeError("n_tx %d > MAX_TXS" % n_tx)
    txs, tx_bytes = [], []
    for _ in range(n_tx):
        s = r.pos
        txs.append(read_tx(r))
        tx_bytes.append(r.buf[s:r.pos])
    n_ep = r.u8()
    if n_ep > MAX_EP_DECODE:
        raise DecodeError("n_ep %d > %d" % (n_ep, MAX_EP_DECODE))
    eps, ep_bytes = [], []
    for _ in range(n_ep):
        s = r.pos
        eps.append(read_epoch_proof(r))
        ep_bytes.append(r.buf[s:r.pos])
    return Body(cb, cb_bytes, txs, tx_bytes, eps, ep_bytes)


def decode_body(b):
    r = Reader(b)
    body = read_body(r)
    r.done()
    return body


def check_body_v1(body):
    """05 §5.2: n_ep <= MAX_EPOCH_PROOFS_PER_BLOCK."""
    if len(body.epoch_proofs) > MAX_EPOCH_PROOFS_PER_BLOCK:
        raise ValidityError("n_ep %d > MAX_EPOCH_PROOFS_PER_BLOCK" % len(body.epoch_proofs))


def encode_body(coinbase_bytes, tx_bytes_list, ep_bytes_list):
    if len(ep_bytes_list) > 255:
        raise ValueError("n_ep does not fit u8")
    return (bytes(coinbase_bytes) + varint_encode(len(tx_bytes_list)) + b"".join(tx_bytes_list)
            + bytes([len(ep_bytes_list)]) + b"".join(ep_bytes_list))


def decode_witness_body(b, n_tx):
    """The witness body of a block with n_tx transactions -> ([Witness], [bytes])."""
    r = Reader(b)
    ws, wb = [], []
    for _ in range(n_tx):
        s = r.pos
        ws.append(read_witness(r))
        wb.append(r.buf[s:r.pos])
    r.done()
    return ws, wb


# ---------------------------------------------------------------- 05 §5.2 roots

def tx_root(cb_hash, txids):
    return merkle_root([sha3_leaf(cb_hash)] + [sha3_leaf(t) for t in txids])


def witness_root(wtxids):
    return merkle_root([sha3_leaf(w) for w in wtxids])


def epoch_root(ep_ids):
    return merkle_root([sha3_leaf(e) for e in ep_ids])


@dataclass
class BlockData:
    header: Header
    header_bytes: bytes
    body: Body
    witnesses: List[Witness]
    witness_bytes: List[bytes]
    coinbase_hash: bytes
    txids: List[bytes]
    wtxids: List[bytes]
    epoch_proof_ids: List[bytes]
    tx_root: bytes
    witness_root: bytes
    epoch_root: bytes
    block_id: bytes


def parse_block(header_bytes, body_bytes, witness_body_bytes):
    """Decode header, permanent body and witness body; compute ids and roots.

    Raises DecodeError on any decoding failure and ValidityError if the header roots
    do not match the body (05 §5.4 block rule 2)."""
    hdr = decode_header(header_bytes)
    body = decode_body(body_bytes)
    ws, wb = decode_witness_body(witness_body_bytes, len(body.txs))
    cbh = coinbase_hash(body.coinbase_bytes)
    tids = [txid(t) for t in body.tx_bytes]
    wids = [wtxid(t, w) for t, w in zip(body.tx_bytes, wb)]
    eids = [epoch_proof_id(e) for e in body.epoch_proof_bytes]
    bd = BlockData(hdr, bytes(header_bytes), body, ws, wb, cbh, tids, wids, eids,
                   tx_root(cbh, tids), witness_root(wids), epoch_root(eids),
                   block_id(header_bytes))
    return bd


def check_block_roots(bd):
    if bd.header.tx_root != bd.tx_root:
        raise ValidityError("tx_root mismatch")
    if bd.header.witness_root != bd.witness_root:
        raise ValidityError("witness_root mismatch")
    if bd.header.epoch_root != bd.epoch_root:
        raise ValidityError("epoch_root mismatch")


# ---------------------------------------------------------------- 05 §5.8 weights and fees

def ceil_div(a, b):
    return -((-a) // b)


def nominal_weight(kind, perm_mult=PERM_MULT, witness_discount=WITNESS_DISCOUNT,
                   witness_max=WITNESS_MAX):
    """05 §5.8 (D132): PERM_MULT · |Tx(kind)| + ceil(WITNESS_MAX(shape) / WITNESS_DISCOUNT)."""
    if kind & KIND_RESERVED:
        raise ValueError("reserved kind bits set")
    return perm_mult * kind_size(kind) + ceil_div(witness_max[kind & 1], witness_discount)


def block_weight(header_len, coinbase, coinbase_len, nominals, k_h, perm_mult=PERM_MULT,
                 epoch_proof_weight=1_200_000):
    """05 §5.8: PERM_MULT · (|Header| + |Coinbase| − |payee section|) + Σ nominal + k_h · EPW."""
    return (perm_mult * (header_len + coinbase_len - payee_section_size(coinbase)) + sum(nominals)
            + k_h * epoch_proof_weight)


def w_prime(weight, header_len, h, k_h, perm_mult=PERM_MULT, epoch_proof_weight=1_200_000):
    """05 §5.8: W'_h = weight_h − PERM_MULT · (|Header_h| + 2 + varint_len(h)) − k_h · EPW (signed)."""
    return weight - perm_mult * (header_len + 2 + len(varint_encode(h))) - k_h * epoch_proof_weight


def implied_fee(kind, f_min_anchor, fee_tiers=FEE_TIERS, **kw):
    return fee_tiers[(kind >> 4) & 3] * f_min_anchor * nominal_weight(kind, **kw)


def f_min(generated, m_l, z=Z, fee_num=FEE_NUM, fee_den=FEE_DEN):
    return max(1, ceil_div(fee_num * cmath_.base_full(generated) * z, fee_den * m_l * m_l))


def padded_median(values, window, fill):
    """median of the last `window` values, padded at the front with `fill` (05 §5.8),
    without materialising the padding."""
    tail = sorted(values[-window:]) if values else []
    k = window - len(tail)
    idx = bisect.bisect_left(tail, fill)

    def at(i):
        if i < idx:
            return tail[i]
        if i < idx + k:
            return fill
        return tail[i - k]

    n = window
    if n % 2 == 1:
        return at(n // 2)
    return (at(n // 2 - 1) + at(n // 2)) // 2


# ---------------------------------------------------------------- 03 §3.5 anchors

def resolve_anchor(h, anchor, window=ANCHOR_WINDOW):
    """The unique h' in [max(0, h - W), h - 1] with h' = anchor (mod 256), or None."""
    if not 0 <= anchor < 256 or not 0 < window < 256:
        raise ValueError("bad anchor or window")
    lo = max(0, h - window)
    hi = h - 1
    if hi < lo:
        return None
    cand = hi - ((hi - anchor) % 256)
    return cand if cand >= lo else None


# ---------------------------------------------------------------- 05 §5.6 time

def mtp(timestamps, window=MTP_WINDOW):
    """MTP(h) for the timestamps of blocks 0..h-1 (h >= 1)."""
    if not timestamps:
        raise ValueError("MTP needs h >= 1")
    n = min(len(timestamps), window)
    s = sorted(timestamps[-n:])
    return s[n // 2]


def timestamp_valid(timestamps, ts, window=MTP_WINDOW):
    """Consensus part of the timestamp rule for a block at height len(timestamps)."""
    return mtp(timestamps, window) < ts < TIMESTAMP_LIMIT


# ---------------------------------------------------------------- 05 §5.5 PoW

def pow_valid(hash_bytes, target):
    hb = bytes(hash_bytes)
    if len(hb) != 32:
        raise ValueError("hash must be 32 bytes")
    return int.from_bytes(hb, "little") <= target


def seed_height(h, rx_epoch=RX_EPOCH, rx_lag=RX_LAG):
    if h <= rx_epoch + rx_lag:
        return 0
    return (h - rx_lag - 1) & ~(rx_epoch - 1)


# ---------------------------------------------------------------- 05 §5.7 reward and supply

def reward_split(height, generated, fees, incl, weight, m_s, slow_start=SLOW_START):
    bf = cmath_.base_full(generated)
    b = bf * min(height, slow_start) // slow_start
    if weight > 2 * m_s:
        raise ValidityError("block weight above 2 M_S: penalty undefined")
    bp = cmath_.penalty(b, weight, m_s)
    agg = 3 * bp // 100 + fees // 2  # 05 §5.7: floor(3 · base' / 100) + floor(fees / 2) (D367)
    miner = bp + fees - agg + incl
    return {"base_full": bf, "base": b, "base_after_penalty": bp, "agg": agg, "miner": miner}


def supply_next(generated, coinbase_total, fees, agg, claimed_agg):
    nxt = generated + coinbase_total - fees + agg - claimed_agg
    return None if nxt < 0 else nxt


# ---------------------------------------------------------------- 05 §5.3 note tree

ZERO_WIDE = [0] * 13
_EMPTY = {}


def empty_roots(depth=NOTE_TREE_DEPTH):
    """[E_0, ..., E_depth] as lists of field elements."""
    if depth not in _EMPTY:
        out = [list(ZERO_WIDE)]
        for _ in range(depth):
            out.append(pf.h2(out[-1], out[-1]))
        _EMPTY[depth] = out
    return _EMPTY[depth]


class NoteTree:
    """Append-only H2 tree of the given depth, with a frontier (O(depth) per root)."""

    def __init__(self, depth=NOTE_TREE_DEPTH):
        self.depth = depth
        self.size = 0
        self.frontier = [None] * depth
        self.E = empty_roots(depth)

    def append(self, cm):
        cm = list(cm)
        if len(cm) != 13:
            raise ValueError("leaf must be a wide digest")
        if self.size >= 1 << self.depth:
            raise ValidityError("note tree full")
        n = self.size
        cur = cm
        k = 0
        while n >> k & 1:
            cur = pf.h2(self.frontier[k], cur)
            k += 1
        if k < self.depth:
            self.frontier[k] = cur
        else:  # tree became full: keep the root
            self._full_root = cur
        self.size += 1

    def root(self):
        n = self.size
        if n == 1 << self.depth:
            return list(self._full_root)
        acc = None  # None: the subtree containing position n is still empty (= E_k)
        for k in range(self.depth):
            if n >> k & 1:
                acc = pf.h2(self.frontier[k], self.E[k] if acc is None else acc)
            elif acc is not None:
                acc = pf.h2(acc, self.E[k])
        return list(self.E[self.depth]) if acc is None else acc


def tree_levels(leaves, depth=NOTE_TREE_DEPTH):
    """Levels 0..depth of the tree holding `leaves` at positions 0..n-1 (only the
    non-empty prefix of each level is materialised)."""
    E = empty_roots(depth)
    levels = [[list(x) for x in leaves]]
    for k in range(depth):
        cur = levels[-1]
        nxt = []
        for i in range(0, len(cur), 2):
            right = cur[i + 1] if i + 1 < len(cur) else E[k]
            nxt.append(pf.h2(cur[i], right))
        levels.append(nxt)
    return levels


def tree_root_from_levels(levels, depth=NOTE_TREE_DEPTH):
    top = levels[depth]
    return top[0] if top else list(empty_roots(depth)[depth])


def auth_path(levels, pos, depth=NOTE_TREE_DEPTH):
    E = empty_roots(depth)
    path = []
    for k in range(depth):
        sib = (pos >> k) ^ 1
        lvl = levels[k]
        path.append(lvl[sib] if sib < len(lvl) else E[k])
    return path


def root_from_path(leaf_felts, pos, path):
    cur = list(leaf_felts)
    for k, sib in enumerate(path):
        cur = pf.h2(sib, cur) if pos >> k & 1 else pf.h2(cur, sib)
    return cur


# ---------------------------------------------------------------- the independent D65 reference

_D65 = None


def d65():
    """The independent D65 reference `refimpl/independent/d65_ref.py` (loaded once)."""
    global _D65
    if _D65 is None:
        import importlib.util
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "independent", "d65_ref.py")
        spec = importlib.util.spec_from_file_location("kd_ref_d65", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _D65 = mod
    return _D65


# ---------------------------------------------------------------- 05 §5.11 genesis

def build_genesis(genesis_time, bitcoin_hash):
    """-> dict(header, body, block_id, state_root, weight, coinbase) for the deterministic
    genesis: state_root = R_0 (05 §5.3), weight the smallest fixed point of block_weight."""
    bh = _fixed(bitcoin_hash, 32, "bitcoin hash")
    cbo = Coinbase(height=0, outputs=[], extra_nonce=bh)
    cb = encode_coinbase(cbo)
    body = encode_body(cb, [], [])
    state_root = felts_bytes(d65().genesis_constants()["R_0"])
    hdr = Header(height=0, timestamp=genesis_time, prev_id=ZERO32,
                 tx_root=tx_root(coinbase_hash(cb), []), witness_root=witness_root([]),
                 state_root=state_root, epoch_root=epoch_root([]), weight=0, fees=0,
                 generated=0, epochs_proven=0, nonce=0)
    for _ in range(16):
        w = PERM_MULT * (len(encode_header(hdr)) + len(cb) - payee_section_size(cbo))
        if w == hdr.weight:
            break
        hdr.weight = w
    else:
        raise AssertionError("no genesis weight fixed point")
    hb = encode_header(hdr)
    return {"header": hb, "body": body, "witnesses": b"", "block_id": block_id(hb),
            "state_root": state_root, "weight": hdr.weight, "coinbase": cb}


# ---------------------------------------------------------------- 05 §5.4 body rule 5, §5.7 split

def check_coinbase_payees(cb, k_h, payouts, cb_total, epoch_proofs=None, leaf_counts=None,
                          min_coinbase_output=MIN_COINBASE_OUTPUT):
    """Body rule 5 (05 §5.4, D76, D83) for the coinbase `cb` of a block claiming k_h epochs
    with header-derived `payouts` and `cb_total`. `epoch_proofs` (the block's EpochProof
    objects) and `leaf_counts` (n(E_i) from the bodies) may be None where they are not
    available (sync exception / history replay, 05 §5.10); the section's form and split are
    always checked. Raises ValidityError."""
    if len(cb.claims) != k_h:
        raise ValidityError("n_claims %d != k_h %d" % (len(cb.claims), k_h))
    pos = 0
    for i, n in enumerate(cb.claims):
        if leaf_counts is not None and n != leaf_counts[i]:
            raise ValidityError("claim %d: leaf count %d != n(E_i) = %d" % (i, n, leaf_counts[i]))
        if epoch_proofs is not None and n != epoch_proofs[i].n_leaves:
            raise ValidityError("claim %d: leaf count %d != the proof's n_leaves %d"
                                % (i, n, epoch_proofs[i].n_leaves))
        p_i = epo.payee_count(n)
        grp = cb.outputs[pos:pos + p_i]
        if len(grp) < p_i:
            raise ValidityError("n_out %d < sum of P(n_i)" % len(cb.outputs))
        if [v for _, v in grp] != epo.payee_split(payouts[i], n):
            raise ValidityError("claim %d: payee values differ from the split of payout_i" % i)
        if epoch_proofs is not None and [bytes(pd) for pd, _ in grp] != [bytes(x) for x in epoch_proofs[i].payees]:
            raise ValidityError("claim %d: payee pd differ from the proof's positional list" % i)
        pos += p_i
    for _, v in cb.outputs[pos:]:
        if v < min_coinbase_output:
            raise ValidityError("miner output %d below MIN_COINBASE_OUTPUT" % v)
    if sum(v for _, v in cb.outputs) != cb_total:
        raise ValidityError("coinbase sum != cb_total %d" % cb_total)


# ---------------------------------------------------------------- native chain checker

class ChainState:
    """Applies blocks in order and checks every natively computable rule of 05 §5.3-5.10.

    Not checked: transaction proof verification, PoW (RandomX), FTL. Epoch proofs are
    checked natively (epoch, system id, n_leaves = n(E) by packing v1, the payee section of
    the coinbase) and their 58-element chain statement is computed (R, A_E from the header
    records, Y from the positional list, n, d(n)); the proof itself is passed to the optional
    `epoch_proof_verifier(ep, statement) -> bool` (None: not verified). The proven state σ
    and the header economics are those of the independent D65 reference (`d65()`);
    `fees_h ≤ G(h)` (D82) is checked here.
    `params` uses the keys of MAINNET_PARAMS; `d65_params` are the overrides of the D65
    reference's parameters (lower-case 05 §5.1 names).
    """

    def __init__(self, params, genesis_time, bitcoin_hash, d65_params, epoch_proof_verifier=None):
        p = dict(MAINNET_PARAMS)
        p.update(params or {})
        self.p = p
        self.genesis_time = genesis_time
        self.bitcoin_hash = bytes(bitcoin_hash)
        self.wmax = tuple(int(x) for x in p["witness_max"])
        self.fee_tiers = tuple(int(x) for x in p["fee_tiers"])
        self.verifier = epoch_proof_verifier
        D = d65()
        self.D = D
        self.dp = D.Params.make(**(d65_params or {}))
        self.eco = D.Economics(self.dp)
        self.state = D.State.genesis(self.dp)
        self.ids, self.timestamps = [], []
        self.state_roots = []          # header state_root per height (felts)
        self.n_out = []                # coinbase n_out per height
        self.shapes = []               # transaction shapes (2 / 8 inputs) per height
        self.recs = {}                 # height -> rec_h (04 §4.5.1)
        self.accs = {}                 # E -> A_E, once last(E) is applied
        self.leaf_counts = {}          # E -> n(E), once last(E) is applied
        self.leaves_used = {}          # E -> leaves(E) (05 §5.10 epoch limit)
        self.n_nullifiers = 0
        self.statements = []           # (height, E, statement) of every epoch proof checked

    @property
    def height(self):
        return len(self.ids)

    def _nominal(self, kind):
        return nominal_weight(kind, perm_mult=self.p["perm_mult"],
                              witness_discount=self.p["witness_discount"], witness_max=self.wmax)

    def epoch_of(self, h):
        return h // self.p["epoch_len"]

    def last_of(self, E):
        return (E + 1) * self.p["epoch_len"] - 1

    def epoch_leaf_count(self, E):
        """n(E) by packing v1 from the stored per-block summaries (05 §5.10 *Leaf count*)."""
        blocks = epo.epoch_blocks(E, self.p["epoch_len"], self.p["coinbase_maturity"], self.n_out, self.shapes)
        return epo.leaf_count(blocks)

    def chain_statement(self, ep):
        """The 58-element statement an epoch proof of epoch ep.epoch is verified against
        (05 §5.10), with its own n_leaves."""
        E = ep.epoch
        if E not in self.accs:
            raise ValidityError("epoch %d is not complete" % E)
        return epo.chain_statement(E, self.state_roots[self.last_of(E)], self.accs[E],
                                   epoch_proof_payee_digest(ep), ep.n_leaves)

    def _record(self, h, bd, row, k):
        hdr = bd.header
        wp = w_prime(hdr.weight, len(bd.header_bytes), h, k, self.p["perm_mult"], self.p["epoch_proof_weight"])
        self.recs[h] = epo.header_record(h, bd.block_id, digest_felts(hdr.state_root), row["F_min"], wp,
                                         hdr.fees, row["cb_total"], k, [c["payout"] for c in row["claims"]])
        E = self.epoch_of(h)
        if h == self.last_of(E):
            P_E = epo.record_tree_root(E, self.recs, self.p["epoch_len"], self.p["anchor_window"])
            self.accs[E] = epo.accumulator(self.accs.get(E - 1, epo.ZERO12), P_E, E)
            self.leaf_counts[E] = self.epoch_leaf_count(E)

    def _push(self, h, bd, row, k, shapes):
        self.ids.append(bd.block_id)
        self.timestamps.append(bd.header.timestamp)
        self.state_roots.append(tuple(digest_felts(bd.header.state_root)))
        self.n_out.append(len(bd.body.coinbase.outputs))
        self.shapes.append(tuple(shapes))
        self._record(h, bd, row, k)

    def apply(self, header_bytes, body_bytes, witness_body_bytes):
        """Validate and apply the next block; return the computed per-block values.

        Raises DecodeError / ValidityError (or ValueError from the D65 reference) if the
        block is invalid (the object must then be discarded)."""
        p = self.p
        h = self.height
        bd = parse_block(header_bytes, body_bytes, witness_body_bytes)
        hdr, body = bd.header, bd.body
        hb = bytes(header_bytes)

        if h == 0:
            g = build_genesis(self.genesis_time, self.bitcoin_hash)
            if hb != g["header"] or bytes(body_bytes) != g["body"] or bytes(witness_body_bytes) != b"":
                raise ValidityError("block 0 differs from the genesis built from the parameters")
            row = self.eco.add(hb)
            if felts_bytes(self.state.root()) != hdr.state_root:
                raise ValidityError("genesis state_root is not R_0")
            self._push(0, bd, row, 0, [])
            return self._result(bd, row, 0, 0, [])

        # Header rules (05 §5.4): 1 here, 2-5 by the D65 reference, plus fees_h <= G(h) (D82).
        if hdr.height != h:
            raise ValidityError("header height %d != %d" % (hdr.height, h))
        if hdr.prev_id != self.ids[-1]:
            raise ValidityError("prev_id does not match the parent's block_id")
        if not timestamp_valid(self.timestamps, hdr.timestamp, p["mtp_window"]):
            raise ValidityError("timestamp rule violated (MTP or 2^40)")
        row = self.eco.peek(hb)[1]
        if row["errors"]:
            raise ValidityError("header rules: %s" % "; ".join(row["errors"]))
        if hdr.fees > row["G"]:
            raise ValidityError("fees_h > G(h)")

        # Body rule 1: roots and the number of epoch proofs.
        check_block_roots(bd)
        k = row["k_h"]
        if len(body.epoch_proofs) != k:
            raise ValidityError("%d epoch proofs for k_h = %d" % (len(body.epoch_proofs), k))
        # Body rule 4: the epoch proofs are valid (05 §5.10).
        n_claimed = []
        stmts = []
        for i, ep in enumerate(body.epoch_proofs):
            E = row["claims"][i]["epoch"]
            if ep.epoch != E:
                raise ValidityError("epoch proof %d is for epoch %d, not the claimed %d" % (i, ep.epoch, E))
            if ep.system_id != 2:
                raise ValidityError("epoch proof %d: system id %d" % (i, ep.system_id))
            if E not in self.leaf_counts:
                raise ValidityError("epoch %d claimed before its last block" % E)
            n_claimed.append(self.leaf_counts[E])
            if ep.n_leaves != self.leaf_counts[E]:
                raise ValidityError("epoch proof %d: n_leaves %d != n(E) = %d"
                                    % (i, ep.n_leaves, self.leaf_counts[E]))
            st = self.chain_statement(ep)
            if self.verifier is not None and not self.verifier(ep, st):
                raise ValidityError("epoch proof %d does not verify against its chain statement" % i)
            stmts.append((h, E, st))

        # Transactions: anchors, formats, implied fees (05 §5.4, §5.8).
        fees = 0
        nominals = []
        shapes = []
        txs = []
        for i, (tx, w, wb) in enumerate(zip(body.txs, bd.witnesses, bd.witness_bytes)):
            ah = resolve_anchor(h, tx.anchor, p["anchor_window"])
            if ah is None:
                raise ValidityError("tx %d: anchor %d does not resolve at height %d" % (i, tx.anchor, h))
            check_tx_format_v1(tx)
            check_witness_v1(w, len(wb), tx.shape, self.wmax)
            nw = self._nominal(tx.kind)
            fees += self.fee_tiers[tx.fee_tier] * self.eco.rows[ah]["F_min"] * nw
            nominals.append(nw)
            shapes.append(8 if tx.shape == SHAPE_8TO2 else 2)
            txs.append(([tuple(digest_felts(nf)) for nf in tx.nullifiers],
                        tuple(tuple(digest_felts(o.cm)) for o in tx.outputs)))
        if fees != hdr.fees:
            raise ValidityError("fees %d != header fees %d" % (fees, hdr.fees))

        # Coinbase (body rule 5) and weight (body rule 6).
        cb = body.coinbase
        if cb.height != h:
            raise ValidityError("coinbase height %d != block height %d" % (cb.height, h))
        check_coinbase_payees(cb, k, [c["payout"] for c in row["claims"]], row["cb_total"],
                              epoch_proofs=body.epoch_proofs, leaf_counts=n_claimed,
                              min_coinbase_output=p["min_coinbase_output"])
        weight = block_weight(len(hb), cb, len(body.coinbase_bytes), nominals, k, p["perm_mult"],
                              p["epoch_proof_weight"])
        if weight != hdr.weight:
            raise ValidityError("block weight %d != header weight %d" % (weight, hdr.weight))
        # Epoch limit (body rule 3): leaves(E) = n_2->2 + 2 n_8->2 <= MAX_EPOCH_LEAVES.
        E = self.epoch_of(h)
        used = self.leaves_used.get(E, 0) + sum(1 if s == 2 else 2 for s in shapes)
        if used > p["max_epoch_leaves"]:
            raise ValidityError("MAX_EPOCH_LEAVES exceeded")
        # State (body rule 7).
        try:
            root = self.state.apply_block(h, txs, [(tuple(digest_felts(pd)), v) for pd, v in cb.outputs])
        except ValueError as ex:
            raise ValidityError("state update failed: %s" % ex)
        if felts_bytes(root) != hdr.state_root:
            raise ValidityError("state_root mismatch")
        self.eco.add(hb)
        self.leaves_used[E] = used
        self.n_nullifiers += sum(len(t[0]) for t in txs)
        self.statements.extend(stmts)
        self._push(h, bd, row, k, shapes)
        return self._result(bd, row, fees, len(body.txs), [ep.n_leaves for ep in body.epoch_proofs])

    def _result(self, bd, row, fees, n_tx, n_leaves):
        return {
            "height": row["height"], "block_id": bd.block_id, "state_root": bd.header.state_root,
            "sigma": felts_bytes(self.state.sigma()), "generated": row["G"], "f_min": row["F_min"],
            "fees": fees, "weight": bd.header.weight, "cb_total": row["cb_total"], "k": row["k_h"],
            "n_tx": n_tx, "n_leaves": n_leaves,
        }


def check_body_v1_params(body, max_ep):
    if len(body.epoch_proofs) > max_ep:
        raise ValidityError("n_ep %d > MAX_EPOCH_PROOFS_PER_BLOCK %d" % (len(body.epoch_proofs), max_ep))


__all__ = [n for n in dir() if not n.startswith("_")]
