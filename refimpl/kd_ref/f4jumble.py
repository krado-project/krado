"""F4Jumble and its inverse, implemented from ZIP 316 ("Solution" section).

  l_H = 64, l_L = min(l_H, floor(l_M / 2)), l_R = l_M - l_L
  M = a || b  (|a| = l_L, |b| = l_R)
  x = b XOR G_0(a);  y = a XOR H_0(x);  d = x XOR G_1(y);  c = y XOR H_1(d)
  F4Jumble(M) = c || d

  H_i(u) = BLAKE2b-(8 l_L)(personal = "UA_F4Jumble_H" || [i, 0, 0], u)
  G_i(u) = first l_R bytes of
           BLAKE2b-512("UA_F4Jumble_G" || [i] || I2LEOSP_16(j), u), j = 0 .. ceil(l_R / l_H) - 1

Defined for 38 <= l_M <= (2^16 + 1) * 64 = 4194368.
"""

import hashlib

from .errors import F4JumbleError

L_H = 64
MIN_LEN = 38
MAX_LEN = (2 ** 16 + 1) * L_H  # 4194368


def _xor(a, b):
    assert len(a) == len(b)
    n = len(a)
    return (int.from_bytes(a, "little") ^ int.from_bytes(b, "little")).to_bytes(n, "little")


def _h(i, u, out_len):
    person = b"UA_F4Jumble_H" + bytes([i, 0, 0])
    return hashlib.blake2b(u, digest_size=out_len, person=person).digest()


def _g(i, u, out_len):
    blocks = []
    nblocks = -(-out_len // L_H)
    for j in range(nblocks):
        person = b"UA_F4Jumble_G" + bytes([i]) + j.to_bytes(2, "little")
        blocks.append(hashlib.blake2b(u, digest_size=64, person=person).digest())
    return b"".join(blocks)[:out_len]


def _split(m):
    lm = len(m)
    if not MIN_LEN <= lm <= MAX_LEN:
        raise F4JumbleError("F4Jumble input length %d outside [%d, %d]" % (lm, MIN_LEN, MAX_LEN))
    ll = min(L_H, lm // 2)
    return ll, lm - ll


def f4jumble(m):
    m = bytes(m)
    ll, lr = _split(m)
    a, b = m[:ll], m[ll:]
    x = _xor(b, _g(0, a, lr))
    y = _xor(a, _h(0, x, ll))
    d = _xor(x, _g(1, y, lr))
    c = _xor(y, _h(1, d, ll))
    return c + d


def f4jumble_inv(m):
    m = bytes(m)
    ll, lr = _split(m)
    c, d = m[:ll], m[ll:]
    y = _xor(c, _h(1, d, ll))
    x = _xor(d, _g(1, y, lr))
    a = _xor(y, _h(0, x, ll))
    b = _xor(x, _g(0, a, lr))
    return a + b
