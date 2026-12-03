import hashlib
import json
import os

from _path import DATA_DIR, raises
from kd_ref.errors import F4JumbleError
from kd_ref.f4jumble import MAX_LEN, MIN_LEN, f4jumble, f4jumble_inv


def test_zip316_vectors():
    with open(os.path.join(DATA_DIR, "zip316_f4jumble.json")) as f:
        rows = json.load(f)[2:]
    assert len(rows) == 8
    for normal, jumbled in rows:
        m, j = bytes.fromhex(normal), bytes.fromhex(jumbled)
        assert f4jumble(m) == j, len(m)
        assert f4jumble_inv(j) == m, len(m)


def test_zip316_long_vectors():
    # 3246395 bytes and the maximum length 4194368; input byte k = k mod 256,
    # published value is BLAKE2b-512 of the jumbled output.
    with open(os.path.join(DATA_DIR, "zip316_f4jumble_long.json")) as f:
        rows = json.load(f)[2:]
    for n, h in rows:
        m = bytes(k & 0xFF for k in range(256)) * (n // 256) + bytes(range(n % 256))
        j = f4jumble(m)
        assert hashlib.blake2b(j).hexdigest() == h, n
        assert f4jumble_inv(j) == m


def test_roundtrip_and_lengths():
    for n in list(range(38, 300)) + [1248, 4096, 16448, 16449]:
        m = hashlib.shake_256(b"f%d" % n).digest(n)
        j = f4jumble(m)
        assert len(j) == n and j != m
        assert f4jumble_inv(j) == m
    assert MIN_LEN == 38 and MAX_LEN == 4194368
    raises(F4JumbleError, f4jumble, b"\x00" * 37)
    raises(F4JumbleError, f4jumble_inv, b"\x00" * 37)
    raises(F4JumbleError, f4jumble, b"")
    raises(F4JumbleError, f4jumble, b"\x00" * (MAX_LEN + 1))


def test_diffusion():
    m = bytearray(hashlib.shake_256(b"d").digest(1248))
    j1 = f4jumble(bytes(m))
    m[700] ^= 1
    j2 = f4jumble(bytes(m))
    same = sum(a == b for a, b in zip(j1, j2))
    assert same < 30  # a one-bit change randomises the whole output
