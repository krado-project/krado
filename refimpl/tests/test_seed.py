import hashlib

from _path import raises
from kd_ref import seed, wordlist
from kd_ref.errors import SeedError, UnsupportedVersion


def test_wordlist_hash():
    ws = wordlist.words()
    assert len(ws) == 2048 and len(set(ws)) == 2048
    assert ws[0] == "abandon" and ws[1] == "ability" and ws[2047] == "zoo"
    blob = ("\n".join(ws) + "\n").encode()
    assert hashlib.sha256(blob).hexdigest() == \
        "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
    assert list(ws) == sorted(ws)


def _oracle_words(entropy, birthday, features):
    """Bit-string implementation of the brief's layout, used as an oracle."""
    bits = "".join(format(b, "08b") for b in entropy) + format(birthday, "010b") + format(features, "03b")
    assert len(bits) == 269  # D341
    pb = int(bits + "000", 2).to_bytes(34, "big")
    h = hashlib.sha3_384(b"krado/v1/seed-checksum" + pb).digest()  # D340: SHA3-384, a prefix
    cs = "".join(format(b, "08b") for b in h)[:17]
    allbits = bits + cs
    assert len(allbits) == 286
    ws = wordlist.words()
    return [ws[int(allbits[11 * k:11 * k + 11], 2)] for k in range(26)]


def test_against_oracle():
    for k in range(200):
        ent = hashlib.shake_256(b"e%d" % k).digest(32)
        bday = (k * 37) % 1024
        feats = k % 8
        w = seed.to_words(ent, bday, feats)
        assert w == _oracle_words(ent, bday, feats)
        assert seed.from_words(w, allow_features=True) == (ent, bday, feats)
        if feats:
            raises(UnsupportedVersion, seed.from_words, w)
        else:
            assert seed.from_words(w) == (ent, bday, 0)
            assert seed.from_words(" ".join(w)) == (ent, bday, 0)


def test_edges():
    z = b"\x00" * 32
    w = seed.to_words(z, 0, 0)
    assert len(w) == 26
    assert w[:24] == ["abandon"] * 24  # 264 zero bits of the 269 payload bits
    assert seed.from_words(seed.to_words(b"\xff" * 32, 1023, 0)) == (b"\xff" * 32, 1023, 0)
    raises(SeedError, seed.to_words, z, 1024, 0)
    raises(SeedError, seed.to_words, z, -1, 0)
    raises(SeedError, seed.to_words, z, 0, 8)
    raises(SeedError, seed.to_words, b"\x00" * 31, 0, 0)
    raises(SeedError, seed.to_words, b"\x00" * 30, 0, 0)  # the pre-D341 size


def test_decode_errors():
    w = seed.to_words(hashlib.shake_256(b"x").digest(32), 9, 0)
    raises(SeedError, seed.from_words, w[:25])
    raises(SeedError, seed.from_words, w[:24])
    raises(SeedError, seed.from_words, w + ["abandon"])
    raises(SeedError, seed.from_words, ["Abandon"] + w[1:])
    raises(SeedError, seed.from_words, ["xyzzy"] + w[1:])
    ws = wordlist.words()
    bad = 0
    for pos in range(26):
        for delta in (1, 2, 1000):
            w2 = list(w)
            w2[pos] = ws[(ws.index(w2[pos]) + delta) % 2048]
            try:
                seed.from_words(w2)
            except SeedError:
                bad += 1
    assert bad == 78  # fixed inputs: every mutation fails the checksum (as in the Rust test)


def test_master():
    ent = bytes(range(32))
    m = seed.master(ent)
    msg = b"krado/v1/master\x00" + b"\x20\x00\x00\x00" + ent + b"\x00\x00\x00\x00"
    assert m == hashlib.shake_256(msg).digest(64)
    pp = "päss"  # NFKD: 'a' + U+0308 (3 bytes) → 6 bytes
    nfkd = "pa\u0308ss".encode()
    msg = b"krado/v1/master\x00" + b"\x20\x00\x00\x00" + ent + b"\x06\x00\x00\x00" + nfkd
    assert seed.master(ent, pp) == hashlib.shake_256(msg).digest(64)
    assert seed.master(ent, "") == seed.master(ent, b"")


def test_birthday_from_time():
    g = 1_800_000_000
    assert seed.birthday_from_time(g, g) == 0
    assert seed.birthday_from_time(g + 2629745, g) == 0
    assert seed.birthday_from_time(g + 2629746, g) == 1
    assert seed.birthday_from_time(g + 1024 * 2629746 - 1, g) == 1023
    raises(SeedError, seed.birthday_from_time, g + 1024 * 2629746, g)
    raises(SeedError, seed.birthday_from_time, g - 1, g)
