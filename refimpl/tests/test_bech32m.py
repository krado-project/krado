from _path import raises
from kd_ref import bech32m
from kd_ref.errors import Bech32Error

# BIP 350 "Test vectors for Bech32m" (valid strings).
BIP350_VALID = [
    "A1LQFN3A",
    "a1lqfn3a",
    "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
    "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
    "11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
    "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
    "?1v759aa",
]

# BIP 350 invalid strings, minus "overall max length exceeded" (we have no limit).
BIP350_INVALID = [
    "\x201xj0phk",
    "\x7f1g6xzxy",
    "\x801vctc34",
    "qyrz8wqd2c9m",
    "1qyrz8wqd2c9m",
    "y1b0jsk6g",
    "lt1igcx5c0",
    "in1muywd",
    "mm1crxm3i",
    "au1s5cgom",
    "M1VUXWEZ",
    "16plkw9",
    "1p2gdwpf",
]

# BIP 173 valid bech32 strings: must be rejected by bech32m (different constant).
BIP173_VALID = [
    "A12UEL5L",
    "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
    "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
]


def test_bip350_valid():
    for s in BIP350_VALID:
        hrp, data = bech32m.decode5(s)
        assert bech32m.encode5(hrp, data) == s.lower()


def test_bip350_invalid():
    for s in BIP350_INVALID:
        raises(Bech32Error, bech32m.decode5, s)
    for s in BIP173_VALID:
        raises(Bech32Error, bech32m.decode5, s)
        # ...while they do carry a valid BIP 173 (constant 1) checksum
        low = s.lower()
        pos = low.rfind("1")
        data = [bech32m.CHARSET.find(c) for c in low[pos + 1:]]
        assert bech32m._polymod(bech32m._hrp_expand(low[:pos]) + data) == 1


def test_bip350_long_hrp_accepted():
    # BIP 350 rejects this only because it is 91 characters long; we have no length limit.
    s = "an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4"
    assert len(s) == 91
    bech32m.decode5(s)


def test_bip350_segwit_payloads():
    # The 5-bit data of a BIP 350 v1 address = [witness version] ++ program bits.
    s = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
    hrp, data5 = bech32m.decode5(s)
    assert hrp == "bc" and data5[0] == 1
    prog = bytes(bech32m.convertbits(data5[1:], 5, 8, False))
    assert prog.hex() == "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"


def test_bytes_roundtrip_long():
    for n in (0, 1, 2, 3, 4, 5, 32, 64, 1248, 5000):
        data = bytes((k * 7 + 3) & 0xFF for k in range(n))
        s = bech32m.encode("kdf", data)
        assert len(s) == 3 + 1 + (8 * n + 4) // 5 + 6
        assert bech32m.decode(s) == ("kdf", data)


def test_padding_rules():
    # 1 byte -> 2 symbols with 2 zero padding bits; non-zero padding must be rejected
    good = bech32m.encode5("x", [31, 28])
    assert bech32m.decode(good) == ("x", b"\xff")
    raises(Bech32Error, bech32m.decode, bech32m.encode5("x", [31, 29]))
    # 5 or more padding bits (a whole extra symbol) must be rejected
    raises(Bech32Error, bech32m.decode, bech32m.encode5("x", [31, 28, 0]))
