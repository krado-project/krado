"""KDF / KDF_F (spec 01 §1.3, brief) and the labelled SHA3-256 helper."""

import hashlib

from .errors import KdfError

DOMAIN_PREFIX = b"krado/v1/"

KOALABEAR_P = 2130706433  # 2^31 - 2^24 + 1
M31_P = 2147483647  # 2^31 - 1


def u32le(x):
    """Encode an integer KDF input (account, index, counter) as 4-byte LE u32."""
    if not isinstance(x, int) or isinstance(x, bool) or not 0 <= x < 1 << 32:
        raise KdfError("u32 out of range: %r" % (x,))
    return x.to_bytes(4, "little")


def u64le(x):
    if not isinstance(x, int) or isinstance(x, bool) or not 0 <= x < 1 << 64:
        raise KdfError("u64 out of range: %r" % (x,))
    return x.to_bytes(8, "little")


def _label_bytes(label):
    if isinstance(label, (bytes, bytearray)):
        b = bytes(label)
    elif isinstance(label, str):
        try:
            b = label.encode("ascii")
        except UnicodeEncodeError:
            raise KdfError("label must be ASCII")
    else:
        raise KdfError("label must be str or bytes")
    if any(c >= 0x80 for c in b):
        raise KdfError("label must be ASCII")
    return b


def _enc(inputs):
    out = bytearray()
    for x in inputs:
        if not isinstance(x, (bytes, bytearray)):
            raise KdfError("KDF inputs must be bytes (encode integers with u32le)")
        if len(x) >= 1 << 32:
            raise KdfError("KDF input too long")
        out += len(x).to_bytes(4, "little")
        out += x
    return bytes(out)


def kdf_input_string(label, inputs):
    """The exact SHAKE256 input: "krado/v1/" || label || 0x00 || enc(inputs)."""
    lb = _label_bytes(label)
    if b"\x00" in lb:
        # A NUL in the label would make the 0x00 separator ambiguous.
        raise KdfError("label must not contain NUL")
    return DOMAIN_PREFIX + lb + b"\x00" + _enc(inputs)


def kdf(label, inputs, outlen):
    """KDF(label, inputs..., outlen) -> bytes of length outlen."""
    if not isinstance(outlen, int) or outlen < 0:
        raise KdfError("bad output length")
    return hashlib.shake_256(kdf_input_string(label, inputs)).digest(outlen)


def kdf_field(label, inputs, n, p):
    """KDF_F: n field elements, each a u64 LE chunk of the KDF output reduced mod p."""
    if not isinstance(n, int) or n < 0:
        raise KdfError("bad element count")
    if not isinstance(p, int) or p < 2:
        raise KdfError("bad modulus")
    out = kdf(label, inputs, 8 * n)
    return [int.from_bytes(out[8 * k: 8 * k + 8], "little") % p for k in range(n)]


def sha3_256(data):
    return hashlib.sha3_256(data).digest()


# The complete label table of 01 §1.3 (D108: prefix-free; `epoch-key` renamed `vkey`).
SHA3_LABELS = ("txid", "wtxid", "block", "epoch", "coinbase", "seed-checksum",
               "addr-checksum", "leaf", "node", "root", "shortid", "vkey")
# Retired and reserved labels: MUST NOT be used (D108, D109, D132).
SHA3_LABELS_RETIRED = ("bucket-offset", "epoch-key", "registry")


def labels_prefix_free(labels):
    """True iff no label is a prefix of another (01 §1.6)."""
    ls = list(labels)
    return not any(a != b and b.startswith(a) for a in ls for b in ls)


def sha3_labeled(label, data):
    """SHA3-384("krado/v1/" || label || data) -- no separator, no length; 48 bytes (D340)."""
    return hashlib.sha3_384(DOMAIN_PREFIX + _label_bytes(label) + bytes(data)).digest()
