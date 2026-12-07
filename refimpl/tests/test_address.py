import hashlib
import json
import os

from _path import DATA_DIR, raises
from kd_ref import address, bech32m
from kd_ref.errors import AddressError
from kd_ref.f4jumble import f4jumble, f4jumble_inv


def test_roundtrip_all_kinds():
    for kind, (base, n) in address.KINDS.items():
        for net in address.NETWORKS:
            for size in ([n] if n else [32, 64, 160]):
                p = hashlib.shake_256(("%s%s%d" % (kind, net, size)).encode()).digest(size)
                s = address.encode(kind, net, p)
                hrp = base + ("t" if net == "testnet" else "")
                assert s.startswith(hrp + "1")
                assert address.decode(kind, net, s) == p
                assert address.parse(s) == (kind, net, p)
                assert address.decode(kind, net, s.upper()) == p


def test_jumbling_rule():
    p84 = bytes(range(84))
    s = address.encode("deposit", "mainnet", p84)
    chk = hashlib.sha3_384(b"krado/v1/addr-checksum" + b"\x03kdd" + p84).digest()[:8]  # D340
    assert bech32m.decode(s) == ("kdd", f4jumble(p84 + chk))
    p48 = bytes(range(48))
    assert bech32m.decode(address.encode_raw("kdv", p48))[1] == p48  # 48: not jumbled
    p49 = bytes(range(49))
    assert bech32m.decode(address.encode_raw("kdv", p49))[1] == f4jumble(p49 + address.addr_checksum("kdv", p49))
    assert bech32m.decode(address.encode_raw("kdv", p49, checksum=False))[1] == f4jumble(p49)


def test_lengths_hrps():
    # 01 §1.6 table: 2 052 / 158 / 158 / 242 (FVK: D172) / 158 characters on mainnet, +1 on
    # testnet (D342, D372 widths).
    want = {"full": 2052, "deposit": 158, "ivk": 158, "fvk": 242, "mining": 158}
    for kind, n in address.KINDS.items():
        for net in address.NETWORKS:
            s = address.encode(kind, net, b"\x00" * n[1])
            exp = want[kind] + (1 if net == "testnet" else 0)
            assert len(s) == exp == address.encoded_length(kind, net), (kind, net, len(s))


def test_addr_checksum_definition():
    x = bytes(range(128))
    for hrp in ("kdx", "kdxt", "kdd"):
        h = hrp.encode()
        want = hashlib.sha3_384(b"krado/v1/addr-checksum" + bytes([len(h)]) + h + x).digest()[:8]
        assert address.addr_checksum(hrp, x) == want
    assert address.addr_checksum("kdd", x[:64]) != address.addr_checksum("kdv", x[:64])
    assert address.addr_checksum("kdd", x[:64]) != address.addr_checksum("kddt", x[:64])


def _long_cases():
    for kind in ("full", "deposit", "ivk", "fvk"):
        n = address.KINDS[kind][1]
        for net in address.NETWORKS:
            yield kind, net, address.hrp_for(kind, net), hashlib.shake_256(("c" + kind + net).encode()).digest(n)


def test_checksum_every_payload_byte_corruption_rejected():
    """Every single-byte corruption of x (before jumbling, chk kept, bech32m checksum recomputed)
    is rejected by chk; so is every corruption of chk itself."""
    for kind, net, hrp, x in _long_cases():
        chk = address.addr_checksum(hrp, x)
        assert address.decode(kind, net, bech32m.encode(hrp, f4jumble(x + chk))) == x
        step = 1 if kind != "full" else 97  # full address: every byte in the next test
        for i in list(range(0, len(x), step)) + [len(x) - 1]:
            for delta in (0x01, 0x80):
                y = bytearray(x)
                y[i] ^= delta
                s = bech32m.encode(hrp, f4jumble(bytes(y) + chk))
                raises(AddressError, address.decode, kind, net, s)
        for i in range(8):
            c2 = bytearray(chk)
            c2[i] ^= 0x10
            raises(AddressError, address.decode, kind, net, bech32m.encode(hrp, f4jumble(x + bytes(c2))))


def test_checksum_full_address_all_bytes():
    kind, net, hrp, x = next(c for c in _long_cases() if c[0] == "full")
    chk = address.addr_checksum(hrp, x)
    for i in range(len(x)):
        y = bytearray(x)
        y[i] ^= 0x01 << (i % 8)
        s = bech32m.encode(hrp, f4jumble(bytes(y) + chk))
        raises(AddressError, address.decode, kind, net, s)


def test_checksum_wrong_hrp_and_lengths():
    for kind, net, hrp, x in _long_cases():
        chk = address.addr_checksum(hrp, x)
        # a valid string of the other network / type, decoded as this one
        other_net = "testnet" if net == "mainnet" else "mainnet"
        raises(AddressError, address.decode, kind, other_net, address.encode(kind, net, x))
        # the right HRP in bech32m, but chk computed over another HRP
        for other in (address.hrp_for(kind, other_net), "bcq", hrp + "x"):
            s = bech32m.encode(hrp, f4jumble(x + address.addr_checksum(other, x)))
            raises(AddressError, address.decode, kind, net, s)
        # the encoded bytes under another HRP (bech32m recomputed)
        for k2 in ("full", "deposit", "ivk", "fvk"):
            if address.KINDS[k2][1] == len(x) and k2 != kind:
                raises(AddressError, address.decode, k2, net,
                       bech32m.encode(address.hrp_for(k2, net), f4jumble(x + chk)))
        # truncated / extended payload, each with a correct chk of its own
        for y in (x[:-1], x + b"\x00", x[1:]):
            s = bech32m.encode(hrp, f4jumble(y + address.addr_checksum(hrp, y)))
            raises(AddressError, address.decode, kind, net, s)
        # without chk, a truncated or an extended chk, not jumbled
        for data in (f4jumble(x), f4jumble(x + chk[:7]), f4jumble(x + chk + b"\x00"), x + chk):
            raises(AddressError, address.decode, kind, net, bech32m.encode(hrp, data))


def test_short_address_removed():
    # D132: no short address; kds / kdst are unknown HRPs and "short" is no kind.
    k = bytes(range(32))
    assert "short" not in address.KINDS
    raises(AddressError, address.parse, bech32m.encode("kds", k))
    raises(AddressError, address.parse, bech32m.encode("kdst", k))
    raises(AddressError, address.encode, "short", "mainnet", k)
    assert not hasattr(address, "reg_key") and not hasattr(address, "short_address")


def test_sha3_label_table():
    from kd_ref.kdf import SHA3_LABELS, SHA3_LABELS_RETIRED, labels_prefix_free
    assert labels_prefix_free(SHA3_LABELS + ("bucket-offset", "registry"))
    assert "addr-checksum" in SHA3_LABELS and "vkey" in SHA3_LABELS
    for retired in ("bucket-offset", "epoch-key", "registry"):
        assert retired not in SHA3_LABELS
    assert not labels_prefix_free(SHA3_LABELS + ("epoch-key",))
    assert set(SHA3_LABELS_RETIRED) == {"bucket-offset", "epoch-key", "registry"}


def test_decode_errors():
    p = bytes(range(84))
    s = address.encode("deposit", "mainnet", p)
    raises(AddressError, address.decode, "deposit", "testnet", s)
    raises(AddressError, address.decode, "full", "mainnet", s)
    raises(AddressError, address.decode, "deposit", "mainnet", s[:-1] + ("q" if s[-1] != "q" else "p"))
    raises(AddressError, address.decode, "deposit", "mainnet", bech32m.encode("kdd", p[:83]))
    raises(AddressError, address.decode, "deposit", "mainnet", bech32m.encode("kdd", p + b"\x00"))
    raises(AddressError, address.encode, "deposit", "mainnet", p[:83])
    raises(AddressError, address.encode, "full", "regtest", b"\x00" * 1268)
    raises(AddressError, address.parse, bech32m.encode("bcq", p))


def _compact_size(buf, pos):
    b = buf[pos]
    if b < 0xFD:
        return b, pos + 1
    n = {0xFD: 2, 0xFE: 4, 0xFF: 8}[b]
    return int.from_bytes(buf[pos + 1:pos + 1 + n], "little"), pos + 1 + n


def test_zip316_unified_address_vectors():
    """Cross-check long bech32m (no 90-char limit) + F4Jumble^-1 on Zcash UA vectors.

    A Zcash UA is bech32m("u", F4Jumble(items || pad16("u"))); we decode it with
    our primitives, check the HRP padding, and find every receiver among the items.
    """
    with open(os.path.join(DATA_DIR, "zip316_unified_address.json")) as f:
        rows = json.load(f)
    cols = rows[1][0].split(", ")
    n = 0
    for row in rows[2:]:
        r = dict(zip(cols, row))
        hrp, data = bech32m.decode(r["unified_addr"])
        assert hrp == "u"
        padded = f4jumble_inv(data)
        assert padded[-16:] == b"u" + b"\x00" * 15
        raw = padded[:-16]
        items, pos = {}, 0
        while pos < len(raw):
            tc, pos = _compact_size(raw, pos)
            ln, pos = _compact_size(raw, pos)
            items[tc] = raw[pos:pos + ln]
            pos += ln
        assert pos == len(raw)
        for key, tc in (("p2pkh_bytes", 0), ("p2sh_bytes", 1), ("sapling_raw_addr", 2),
                        ("orchard_raw_addr", 3)):
            if r.get(key) is not None:
                assert items[tc].hex() == r[key]
        if r.get("unknown_typecode") is not None:
            assert items[r["unknown_typecode"]].hex() == r["unknown_bytes"]
        # and re-encode with our forward direction
        assert bech32m.encode("u", f4jumble(padded)) == r["unified_addr"]
        n += 1
    assert n >= 10
