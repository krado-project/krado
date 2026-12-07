import hashlib

from _path import raises
from kd_ref.errors import KdfError
from kd_ref.kdf import KOALABEAR_P, M31_P, kdf, kdf_field, sha3_labeled, u32le


def test_kdf_layout_by_hand():
    msg = b"krado/v1/" + b"view" + b"\x00" + b"\x03\x00\x00\x00abc" + b"\x04\x00\x00\x00" + b"\x07\x00\x00\x00"
    assert kdf("view", [b"abc", u32le(7)], 32) == hashlib.shake_256(msg).digest(32)


def test_kdf_no_inputs_and_empty_input_differ():
    a = kdf("x", [], 32)
    b = kdf("x", [b""], 32)
    c = kdf("x", [b"", b""], 32)
    assert len({a, b, c}) == 3
    assert a == hashlib.shake_256(b"krado/v1/x\x00").digest(32)
    assert b == hashlib.shake_256(b"krado/v1/x\x00\x00\x00\x00\x00").digest(32)


def test_kdf_input_boundaries_are_unambiguous():
    assert kdf("x", [b"ab", b"c"], 32) != kdf("x", [b"a", b"bc"], 32)


def test_kdf_outlen_is_prefix():
    # outlen is not hashed: shorter outputs are prefixes of longer ones (SHAKE property).
    long = kdf("x", [b"1"], 200)
    assert kdf("x", [b"1"], 32) == long[:32]
    assert kdf("x", [b"1"], 0) == b""


def test_kdf_rejects_bad_input():
    raises(KdfError, kdf, "x", [5], 32)
    raises(KdfError, kdf, "é", [], 32)
    raises(KdfError, kdf, "a\x00b", [], 32)
    raises(KdfError, u32le, -1)
    raises(KdfError, u32le, 1 << 32)


def test_kdf_field():
    for p in (KOALABEAR_P, M31_P):
        out = kdf_field("spend", [b"m" * 64, u32le(0)], 8, p)
        raw = kdf("spend", [b"m" * 64, u32le(0)], 64)
        assert out == [int.from_bytes(raw[8 * k:8 * k + 8], "little") % p for k in range(8)]
        assert all(0 <= x < p for x in out)
    assert kdf_field("x", [], 0, M31_P) == []
    # the two primes give different reductions of the same bytes
    assert kdf_field("x", [], 16, KOALABEAR_P) != kdf_field("x", [], 16, M31_P)


def test_sha3_labeled():
    # every labelled hash is SHA3-384 (D340)
    assert sha3_labeled("txid", b"abc") == hashlib.sha3_384(b"krado/v1/txidabc").digest()
    assert sha3_labeled("seed-checksum", b"") == hashlib.sha3_384(b"krado/v1/seed-checksum").digest()
    assert len(sha3_labeled("block", b"")) == 48


def test_hashlib_known_answers():
    # sanity of the underlying primitives (FIPS 202 empty-message values)
    assert hashlib.sha3_256(b"").hexdigest() == \
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    assert hashlib.shake_256(b"").hexdigest(32) == \
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
