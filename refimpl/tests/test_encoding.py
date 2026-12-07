import hashlib
import itertools

from _path import raises
from kd_ref import encoding
from kd_ref.errors import PackingError, VarintError
from kd_ref.kdf import KOALABEAR_P, M31_P


def _oracle_leb128(v):
    """Second, bit-string based LEB128 encoder used as an oracle."""
    bits = bin(v)[2:]
    groups = [bits[max(0, k - 7):k] for k in range(len(bits), 0, -7)]
    out = []
    for k, g in enumerate(groups):
        b = int(g, 2)
        if k != len(groups) - 1:
            b |= 0x80
        out.append(b)
    return bytes(out)


def test_varint_known():
    assert encoding.varint_encode(0) == b"\x00"
    assert encoding.varint_encode(127) == b"\x7f"
    assert encoding.varint_encode(128) == b"\x80\x01"
    assert encoding.varint_encode(300) == bytes.fromhex("ac02")
    assert encoding.varint_encode(2 ** 64 - 1) == bytes.fromhex("ffffffffffffffffff01")


def test_varint_oracle_and_roundtrip():
    vals = set(range(0, 70000, 7))
    for k in range(65):
        vals |= {2 ** k - 1, 2 ** k, 2 ** k + 1}
    vals = [v for v in vals if v < 2 ** 64]
    for v in vals:
        e = encoding.varint_encode(v)
        assert e == _oracle_leb128(v), v
        assert encoding.varint_decode_exact(e) == v
        assert encoding.varint_decode(e + b"\x55", 0) == (v, len(e))


def test_varint_exhaustive_short_buffers():
    # A buffer is accepted iff it is the canonical encoding of its value.
    for n in (1, 2):
        for buf in itertools.product(range(256), repeat=n):
            buf = bytes(buf)
            try:
                v = encoding.varint_decode_exact(buf)
            except VarintError:
                ok = False
            else:
                ok = True
                assert encoding.varint_encode(v) == buf
            terminated = not buf[-1] & 0x80 and all(b & 0x80 for b in buf[:-1])
            canonical = terminated and (n == 1 or buf[-1] != 0)
            assert ok == canonical, buf.hex()


def test_varint_pseudorandom_10_byte_buffers():
    for k in range(5000):
        buf = hashlib.shake_256(b"v%d" % k).digest(10)
        buf = bytes(b | 0x80 for b in buf[:9]) + bytes([buf[9] & 0x7F])
        try:
            v = encoding.varint_decode_exact(buf)
        except VarintError:
            assert buf[9] != 1
        else:
            assert buf[9] == 1 and encoding.varint_encode(v) == buf


def test_varint_invalid():
    for h in ("", "80", "8000", "ff00", "ffffffffffffffffff02", "ffffffffffffffffff7f",
              "ffffffffffffffffffff01", "80808080808080808000", "ffffffffffffffffff81"):
        raises(VarintError, encoding.varint_decode_exact, bytes.fromhex(h))
    raises(VarintError, encoding.varint_decode_exact, b"\x00\x00")  # trailing byte
    raises(VarintError, encoding.varint_encode, -1)
    raises(VarintError, encoding.varint_encode, 2 ** 64)


def test_pack_var():
    assert encoding.pack_var(b"") == [0]
    assert encoding.pack_var(b"\x01") == [1, 1]
    assert encoding.pack_var(b"\x01\x02\x03") == [3, 0x030201]
    assert encoding.pack_var(b"\x01\x02\x03\x04") == [4, 0x030201, 4]
    assert encoding.pack_var(b"\xff" * 3) == [3, 2 ** 24 - 1]
    assert len(encoding.pack_var(b"\x00" * 32)) == 12
    assert len(encoding.pack_var(b"\x00" * (2 ** 24 - 1))) == 1 + (2 ** 24 - 1 + 2) // 3
    raises(PackingError, encoding.pack_var, b"\x00" * (2 ** 24))


def test_pack_fixed():
    assert encoding.pack_fixed(b"") == []
    assert len(encoding.pack_fixed(b"\x00" * 32)) == 11
    assert encoding.pack_fixed(bytes(range(32)))[-1] == 0x1F1E  # 30,31 then zero pad
    for n in range(0, 40):
        elems = encoding.pack_fixed(bytes(range(n)))
        assert len(elems) == (n + 2) // 3
        assert all(0 <= x < 2 ** 24 < KOALABEAR_P for x in elems)


def test_limbs():
    assert encoding.u64_to_limbs(0) == [0, 0, 0, 0]
    assert encoding.u64_to_limbs(2 ** 64 - 1) == [65535] * 4
    assert encoding.u64_to_limbs(0x0123456789ABCDEF) == [0xCDEF, 0x89AB, 0x4567, 0x0123]
    assert encoding.limbs_to_u64([0xCDEF, 0x89AB, 0x4567, 0x0123]) == 0x0123456789ABCDEF
    raises(PackingError, encoding.u64_to_limbs, 2 ** 64)
    raises(PackingError, encoding.limbs_to_u64, [65536, 0, 0, 0])


def test_is_canonical():
    for p in (KOALABEAR_P, M31_P):
        # digest 36 B, wide digest 52 B (D337, D369)
        assert encoding.is_canonical(b"\x00" * 36, p)
        assert encoding.is_canonical(b"\x00" * 52, p)
        assert encoding.is_canonical((p - 1).to_bytes(4, "little") * 13, p)
        assert not encoding.is_canonical((p).to_bytes(4, "little") * 9, p)
        assert not encoding.is_canonical(b"\x00" * 48 + p.to_bytes(4, "little"), p)
        assert not encoding.is_canonical(b"\xff" * 36, p)
        raises(PackingError, encoding.is_canonical, b"\x00" * 35, p)
        raises(PackingError, encoding.is_canonical, b"\x00" * 32, p)
        raises(PackingError, encoding.is_canonical, b"\x00" * 40, p)
    # between the primes: canonical for M31 but not KoalaBear
    x = KOALABEAR_P.to_bytes(4, "little") * 9
    assert encoding.is_canonical(x, M31_P) and not encoding.is_canonical(x, KOALABEAR_P)
