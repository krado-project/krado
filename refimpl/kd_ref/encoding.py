"""Canonical encodings (spec 01 §1.1, README notation, brief).

- unsigned LEB128 varint, u64 range, shortest form only
- variable- and fixed-length byte packing into 24-bit field elements
- u64 -> four 16-bit limbs
- canonical digest check
"""

from .errors import VarintError, PackingError

U64_MAX = (1 << 64) - 1
MAX_VARINT_LEN = 10
PACK_LEN_LIMIT = 1 << 24  # byte length must be < 2^24 to fit one 24-bit element


# ---------------------------------------------------------------- varint

def varint_encode(value):
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= U64_MAX:
        raise VarintError("varint value out of u64 range")
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def varint_decode(buf, offset=0):
    """Decode one canonical varint starting at `offset`.

    Returns (value, new_offset). Rejects truncated input, encodings longer than
    10 bytes, values > u64::MAX and non-shortest (overlong) encodings.
    """
    buf = bytes(buf)
    value = 0
    shift = 0
    pos = offset
    for k in range(MAX_VARINT_LEN):
        if pos >= len(buf):
            raise VarintError("truncated varint")
        b = buf[pos]
        pos += 1
        payload = b & 0x7F
        if k == MAX_VARINT_LEN - 1:
            # 10th byte carries only bit 63: it may be 0x01 only
            # (0x00 would be overlong, >1 overflows, 0x80 bit means an 11th byte).
            if b & 0x80:
                raise VarintError("varint longer than 10 bytes")
            if payload > 1:
                raise VarintError("varint exceeds u64::MAX")
        value |= payload << shift
        shift += 7
        if not b & 0x80:
            if payload == 0 and k > 0:
                raise VarintError("non-canonical (overlong) varint")
            return value, pos
    raise VarintError("varint longer than 10 bytes")  # pragma: no cover


def varint_decode_exact(buf):
    """Decode a buffer that must contain exactly one canonical varint."""
    value, end = varint_decode(buf, 0)
    if end != len(buf):
        raise VarintError("trailing bytes after varint")
    return value


# ---------------------------------------------------------------- packing

def _chunks24(data):
    data = bytes(data)
    out = []
    for k in range(0, len(data), 3):
        chunk = data[k:k + 3]
        chunk = chunk + b"\x00" * (3 - len(chunk))
        out.append(int.from_bytes(chunk, "little"))
    return out


def pack_var(data):
    """Variable-length packing: [byte length] ++ 3-byte LE chunks (last zero-padded)."""
    data = bytes(data)
    if len(data) >= PACK_LEN_LIMIT:
        raise PackingError("byte string too long for variable-length packing")
    return [len(data)] + _chunks24(data)


def pack_fixed(data):
    """Fixed-length packing: 3-byte LE chunks, no length prefix (32 B -> 11 elems)."""
    return _chunks24(data)


def u64_to_limbs(value):
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= U64_MAX:
        raise PackingError("u64 out of range")
    return [(value >> (16 * k)) & 0xFFFF for k in range(4)]


def limbs_to_u64(limbs):
    if len(limbs) != 4 or any((not isinstance(x, int)) or not 0 <= x < 1 << 16 for x in limbs):
        raise PackingError("limbs must be four integers < 2^16")
    return sum(x << (16 * k) for k, x in enumerate(limbs))


# ---------------------------------------------------------------- field elements

def is_canonical(data, p):
    """True iff every 4-byte LE chunk of a 36- or 52-byte digest is < p (D337, D369).

    Raises PackingError for any other length (not a digest).
    """
    data = bytes(data)
    if len(data) not in (36, 52):
        raise PackingError("digest must be 36 or 52 bytes")
    return all(int.from_bytes(data[k:k + 4], "little") < p for k in range(0, len(data), 4))


def felt_to_bytes(x, p):
    if not 0 <= x < p:
        raise PackingError("non-canonical field element")
    return x.to_bytes(4, "little")


def felt_from_bytes(b, p):
    b = bytes(b)
    if len(b) != 4:
        raise PackingError("field element must be 4 bytes")
    x = int.from_bytes(b, "little")
    if x >= p:
        raise PackingError("non-canonical field element")
    return x
