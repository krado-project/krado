#!/usr/bin/env python3
"""Generate independent M1a test vectors with kd_ref.

Writes
  refimpl/vectors/m1a_ref.json        -- exactly the m1a.json format of docs/m1a-brief.md
  refimpl/vectors/m1a_ref_extra.json  -- extra sections (not in the brief's format):
                                         labelled hashes, canonical checks, negative cases

Usage: python3 -I refimpl/gen_vectors.py [--check]
  --check  do not write; exit 1 if the files on disk differ from a fresh generation.
"""

import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from kd_ref import address, encoding, merkle, seed  # noqa: E402
from kd_ref.errors import RefError  # noqa: E402
from kd_ref.f4jumble import f4jumble  # noqa: E402
from kd_ref.kdf import KOALABEAR_P, M31_P, SHA3_LABELS, kdf, kdf_field, sha3_labeled, u32le  # noqa: E402

OUT_MAIN = os.path.join(HERE, "vectors", "m1a_ref.json")
OUT_EXTRA = os.path.join(HERE, "vectors", "m1a_ref_extra.json")
ZIP316_F4 = os.path.join(HERE, "tests", "data", "zip316_f4jumble.json")
PRIMES = (KOALABEAR_P, M31_P)


def rnd(tag, n):
    """Deterministic test bytes."""
    return hashlib.shake_256(b"kd_ref/gen_vectors/" + tag.encode()).digest(n)


# ------------------------------------------------------------------ main file

def gen_kdf():
    out = []

    def add(label, inputs, outlen):
        out.append({"label": label, "inputs_hex": [x.hex() for x in inputs], "outlen": outlen,
                    "out_hex": kdf(label, inputs, outlen).hex()})

    add("x", [], 64)
    add("x", [b""], 64)
    add("x", [b"", b""], 64)
    add("x", [bytes([0x00, 0xFF])], 64)
    add("", [], 32)  # empty label
    for outlen in (0, 1, 31, 32, 33, 64, 135, 136, 137, 272, 1000):
        add("out", [rnd("kdf-out", 32)], outlen)
    # total SHAKE input lengths around the 136-byte rate: prefix(14)+"pad"(3)+0x00(1)+4+len
    for total in (135, 136, 137, 271, 272, 273):
        add("pad", [rnd("kdf-pad-%d" % total, total - 22)], 64)
    m = rnd("master", 64)
    add("master", [rnd("entropy", 30), b""], 64)
    add("master", [rnd("entropy", 30), "TREZOR".encode()], 64)
    for a in (0, 1, 0xFFFFFFFF):
        add("view", [m, u32le(a)], 32)
        add("out", [m, u32le(a)], 32)
    view = rnd("view", 32)
    for i in (0, 1, 2 ** 31):
        add("kem", [view, u32le(i)], 32)
        add("deposit", [view, u32le(i)], 32)
    add("self", [rnd("out_a", 32)], 32)
    add("seed-checksum", [rnd("long-input", 3000)], 48)
    return out


def gen_kdf_field():
    out = []

    def add(label, inputs, n, p):
        out.append({"label": label, "inputs_hex": [x.hex() for x in inputs], "n": n, "p": p,
                    "out": kdf_field(label, inputs, n, p)})

    m = rnd("master", 64)
    view = rnd("view", 32)
    for p in PRIMES:
        add("x", [], 8, p)
        add("x", [], 0, p)
        add("x", [b""], 1, p)
        add("x", [bytes([0x00, 0xFF])], 2, p)
        for a in (0, 1, 7, 0xFFFFFFFF):
            add("spend", [m, u32le(a)], 8, p)
        for i in (0, 1, 1000):
            add("div", [view, u32le(i)], 4, p)
            add("deposit-div", [view, u32le(i)], 4, p)
        add("internal-div", [rnd("out_a", 32)], 4, p)
        add("many", [rnd("many", 17)], 64, p)
    return out


def gen_varint():
    vals = set([0, 1, 2, 127, 128, 129, 255, 256, 300, 16383, 16384, 65535, 65536,
                2 ** 32 - 1, 2 ** 32, 0x0123456789ABCDEF, 2 ** 63 - 1, 2 ** 63, 2 ** 64 - 2,
                2 ** 64 - 1])
    for k in range(1, 10):
        vals.add(2 ** (7 * k) - 1)
        vals.add(2 ** (7 * k))
    return [{"value": str(v), "hex": encoding.varint_encode(v).hex()} for v in sorted(vals)]


VARINT_INVALID = [
    "",                        # empty / truncated
    "80",                      # truncated
    "ff",                      # truncated
    "8180",                    # truncated
    "ffffffffffffffffff",      # 9 bytes, all continuation: truncated
    "8000",                    # overlong 0
    "ff00",                    # overlong 127
    "808000",                  # overlong 0, 3 bytes
    "ac8200",                  # overlong 300
    "80808080808080808000",    # 10 bytes, overlong 0
    "ffffffffffffffffff00",    # 10 bytes, overlong 2^63-1
    "ffffffffffffffffff02",    # > u64::MAX
    "ffffffffffffffffff7f",    # > u64::MAX
    "80808080808080808002",    # 2^64: > u64::MAX
    "ffffffffffffffffff81",    # 10th byte has continuation bit, truncated 11-byte form
    "ffffffffffffffffffff01",  # 11 bytes
    "8080808080808080808001",  # 11 bytes
    "8080808080808080808000",  # 11 bytes, overlong
]


def gen_pack_var():
    out = []
    for n in (0, 1, 2, 3, 4, 5, 6, 7, 29, 30, 31, 32, 33, 40, 64, 100):
        d = rnd("pack-var-%d" % n, n)
        out.append({"hex": d.hex(), "elems": encoding.pack_var(d)})
    for d in (b"\xff" * 3, b"\xff" * 4, b"\x00" * 5, bytes([1, 2, 3, 4])):
        out.append({"hex": d.hex(), "elems": encoding.pack_var(d)})
    return out


def gen_pack_fixed():
    out = []
    for n in (0, 1, 2, 3, 4, 5, 6, 31, 32, 33, 40, 47, 48, 49, 64):  # 48: a SHA3-384 id (D340)
        d = rnd("pack-fixed-%d" % n, n)
        out.append({"hex": d.hex(), "elems": encoding.pack_fixed(d)})
    for d in (b"\xff" * 48, b"\x00" * 48, bytes(range(48))):
        out.append({"hex": d.hex(), "elems": encoding.pack_fixed(d)})
    return out


def gen_limbs():
    vals = [0, 1, 0xFFFF, 0x10000, 2 ** 32 - 1, 2 ** 32, 2 ** 48 - 1, 2 ** 48,
            0x0123456789ABCDEF, 10 ** 12, 2 ** 63, 2 ** 64 - 1]
    return [{"value": str(v), "limbs": encoding.u64_to_limbs(v)} for v in vals]


def gen_merkle():
    out = []
    for n in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 16, 17):
        leaves = [merkle.leaf(u32le(k)) for k in range(n)]
        out.append({"leaves_hex": [x.hex() for x in leaves], "root_hex": merkle.merkle_root(leaves).hex()})
    for leaves in ([b"\x00" * 48], [b"\x00" * 48] * 2, [b"\xff" * 48] * 3):  # 48-byte leaves, D340
        out.append({"leaves_hex": [x.hex() for x in leaves], "root_hex": merkle.merkle_root(leaves).hex()})
    return out


def gen_seed():
    out = []

    def add(ent, bday, passphrase):
        out.append({"entropy_hex": ent.hex(), "birthday": bday, "features": 0,
                    "words": seed.to_words(ent, bday, 0), "passphrase": passphrase,
                    "master_hex": seed.master(ent, passphrase).hex()})

    E = seed.ENTROPY_BYTES  # 32 (D341)
    add(b"\x00" * E, 0, "")
    add(b"\x00" * E, 1023, "")
    add(b"\xff" * E, 0, "")
    add(b"\xff" * E, 1023, "")
    for bday in (0, 1, 5, 511, 512, 1022, 1023):
        add(rnd("seed-%d" % bday, E), bday, "")
    add(rnd("seed-pp", E), 5, "TREZOR")
    add(rnd("seed-pp", E), 5, "correct horse battery staple")
    add(rnd("seed-pp", E), 5, "pässwörd ☃")
    add(bytes(range(E)), 42, "")
    return out


def gen_f4jumble():
    out = []
    for n in (48, 49, 50, 63, 64, 65, 84, 127, 128, 129, 130, 145, 192, 193, 1248, 1268):
        d = rnd("f4-%d" % n, n)
        out.append({"in_hex": d.hex(), "out_hex": f4jumble(d).hex()})
    for d in (b"\x00" * 84, b"\x00" * 1268):  # deposit / full address + chk (D342)
        out.append({"in_hex": d.hex(), "out_hex": f4jumble(d).hex()})
    # ZIP 316 published vectors (zcash-test-vectors f4jumble.json), copied verbatim.
    with open(ZIP316_F4, "r", encoding="utf-8") as f:
        rows = json.load(f)[2:]
    for normal, jumbled in rows:
        out.append({"in_hex": normal, "out_hex": jumbled})
    return out


def gen_address():
    out = []

    def add(kind, net, payload):
        out.append({"kind": kind, "network": net, "payload_hex": payload.hex(),
                    "encoded": address.encode(kind, net, payload)})

    for net in ("mainnet", "testnet"):
        full = rnd("full-" + net, 1268)  # D342, D372 sizes
        add("full", net, full)
        add("deposit", net, rnd("deposit-" + net, 84))
        add("full", net, b"\x00" * 1268)
        add("deposit", net, b"\x00" * 84)
        add("deposit", net, b"\xff" * 84)
        add("ivk", net, rnd("ivk-" + net, 84))
        add("fvk", net, rnd("fvk-" + net, 137))
        add("fvk", net, b"\xff" * 137)
        add("mining", net, rnd("mining-" + net, 84))
    return out


def gen_main():
    return {
        "kdf": gen_kdf(),
        "kdf_field": gen_kdf_field(),
        "varint": gen_varint(),
        "varint_invalid_hex": VARINT_INVALID,
        "pack_var": gen_pack_var(),
        "pack_fixed": gen_pack_fixed(),
        "limbs": gen_limbs(),
        "merkle": gen_merkle(),
        "seed": gen_seed(),
        "f4jumble": gen_f4jumble(),
        "address": gen_address(),
        "addr_checksum": gen_addr_checksum(),
        "address_invalid": gen_address_invalid(),
        "sha3_labeled": gen_sha3_labeled(),
    }


def gen_addr_checksum():
    out = []
    for kind in ("full", "deposit", "ivk", "fvk"):
        for net in ("mainnet", "testnet"):
            hrp = address.hrp_for(kind, net)
            for payload in (rnd("chk-%s-%s" % (kind, net), address.KINDS[kind][1]),
                            b"\x00" * address.KINDS[kind][1]):
                out.append({"hrp": hrp, "payload_hex": payload.hex(),
                            "chk_hex": address.addr_checksum(hrp, payload).hex()})
    # the HRP binds type and network: same 84-byte payload under kdd / kdv / kddt
    p = rnd("chk-shared", 84)
    for hrp in ("kdd", "kdv", "kddt", "kdvt"):
        out.append({"hrp": hrp, "payload_hex": p.hex(), "chk_hex": address.addr_checksum(hrp, p).hex()})
    return out


def gen_sha3_labeled():
    out = []
    for label in SHA3_LABELS:
        for d in (b"", rnd("lbl-" + label, 77)):
            out.append({"label": label, "data_hex": d.hex(), "out_hex": sha3_labeled(label, d).hex()})
    return out


def gen_address_invalid():
    out = []
    dep = address.encode("deposit", "mainnet", rnd("deposit-mainnet", 84))
    b = address.bech32m

    def bad(kind, net, s, name):
        out.append({"name": name, "kind": kind, "network": net, "encoded": s})

    bad("deposit", "testnet", dep, "wrong network HRP")
    bad("full", "mainnet", dep, "wrong kind HRP")
    flipped = dep[:-1] + ("q" if dep[-1] != "q" else "p")
    bad("deposit", "mainnet", flipped, "bad bech32m checksum")
    bad("deposit", "mainnet", dep[:10] + dep[10:].upper(), "mixed case")
    bad("deposit", "mainnet", b.encode("kdd", rnd("x", 83)), "83-byte data")
    bad("deposit", "mainnet", b.encode("kdd", rnd("x", 85)), "85-byte data")
    bad("deposit", "mainnet", b.encode("kdd", rnd("x", 72)), "72-byte data (pre-D342 size)")
    bad("deposit", "testnet", b.encode("kdst", rnd("x", 32)), "retired short-address HRP (D132)")
    bad("full", "mainnet", b.encode("kdf", rnd("x", 1267)), "1267-byte data")
    xd = rnd("classic-dep", 84)
    bad("deposit", "testnet", _bech32_classic("kddt", f4jumble(xd + address.addr_checksum("kddt", xd))),
        "bech32 (not bech32m) checksum")
    for kind in ("full", "deposit", "ivk", "fvk"):
        n = address.KINDS[kind][1]
        for net in ("mainnet", "testnet"):
            hrp = address.hrp_for(kind, net)
            x = rnd("inv-%s-%s" % (kind, net), n)
            chk = address.addr_checksum(hrp, x)
            wrong = bytes([chk[0] ^ 1]) + chk[1:]
            bad(kind, net, b.encode(hrp, f4jumble(x + wrong)), "chk wrong (first bit flipped)")
            x2 = bytes([x[0] ^ 0x80]) + x[1:]
            bad(kind, net, b.encode(hrp, f4jumble(x2 + chk)), "payload byte 0 changed, old chk")
            other = address.hrp_for(kind, "testnet" if net == "mainnet" else "mainnet")
            bad(kind, net, b.encode(hrp, f4jumble(x + address.addr_checksum(other, x))),
                "chk of the other network's HRP")
            bad(kind, net, b.encode(hrp, f4jumble(x)), "payload without checksum")
            bad(kind, net, b.encode(hrp, f4jumble(x + chk[:7])), "checksum truncated to 7 bytes")
            bad(kind, net, b.encode(hrp, f4jumble(x + chk + b"\x00")), "encoded payload + 1 byte")
            x3 = x[:-1]
            bad(kind, net, b.encode(hrp, f4jumble(x3 + address.addr_checksum(hrp, x3))),
                "payload - 1 byte with its own chk")
            x4 = x + b"\x00"
            bad(kind, net, b.encode(hrp, f4jumble(x4 + address.addr_checksum(hrp, x4))),
                "payload + 1 byte with its own chk")
            bad(kind, net, b.encode(hrp, x + chk), "not jumbled")
    # deposit and IVK have equal lengths: the HRP in chk tells them apart
    p = rnd("inv-dep-ivk", 84)
    bad("ivk", "mainnet", b.encode("kdv", f4jumble(p + address.addr_checksum("kdd", p))),
        "IVK string carrying a deposit-address chk")
    for e in out:
        assert _err_name(lambda: address.decode(e["kind"], e["network"], e["encoded"])), e["name"]
    return out


# ------------------------------------------------------------------ extra file

def _err_name(fn):
    try:
        fn()
    except RefError as e:
        return type(e).__name__
    return None


def gen_extra():
    ex = {}
    ex["canonical"] = []
    cases = [b"\x00" * 36, b"\x00" * 52, b"\xff" * 36,  # digest 36 B, wide 52 B (D337, D369)
             (KOALABEAR_P - 1).to_bytes(4, "little") * 9,
             (KOALABEAR_P).to_bytes(4, "little") * 9,
             (M31_P - 1).to_bytes(4, "little") * 13,
             (M31_P).to_bytes(4, "little") + b"\x00" * 48,
             b"\x00" * 48 + (KOALABEAR_P).to_bytes(4, "little"),
             (KOALABEAR_P + 1).to_bytes(4, "little") * 9]
    for c in cases:
        for p in PRIMES:
            ex["canonical"].append({"hex": c.hex(), "p": p, "canonical": encoding.is_canonical(c, p)})

    # Invalid only when the whole buffer must be exactly one varint.
    ex["varint_invalid_exact_hex"] = ["0000", "0100", "ac0200", "ffffffffffffffffff0100"]

    ex["seed_features"] = []
    for f in range(1, 8):
        ent = rnd("feat-%d" % f, seed.ENTROPY_BYTES)
        ex["seed_features"].append({"entropy_hex": ent.hex(), "birthday": 3, "features": f,
                                    "words": seed.to_words(ent, 3, f),
                                    "decode_error": "UnsupportedVersion"})

    ex["seed_invalid"] = []
    good = seed.to_words(rnd("seed-inv", seed.ENTROPY_BYTES), 7, 0)
    bad_cs = list(good)
    wl = seed.wordlist.words()
    bad_cs[-1] = wl[(wl.index(bad_cs[-1]) + 1) % 2048]  # flips checksum bits only
    ex["seed_invalid"].append({"words": bad_cs, "reason": "checksum"})
    bad_mid = list(good)
    bad_mid[3] = wl[(wl.index(bad_mid[3]) + 1) % 2048]
    ex["seed_invalid"].append({"words": bad_mid, "reason": "checksum"})
    ex["seed_invalid"].append({"words": good[:25], "reason": "25 words"})
    ex["seed_invalid"].append({"words": good + [good[0]], "reason": "27 words"})
    ex["seed_invalid"].append({"words": good[:24], "reason": "24 words (pre-D341 length)"})
    ex["seed_invalid"].append({"words": [good[0].upper()] + good[1:], "reason": "upper-case word"})
    ex["seed_invalid"].append({"words": [good[0][:4]] + good[1:], "reason": "abbreviated word"
                               if seed.wordlist.index_of(good[0][:4]) is None else "skip"})
    ex["seed_invalid"].append({"words": ["notaword"] + good[1:], "reason": "unknown word"})
    ex["seed_invalid"] = [x for x in ex["seed_invalid"] if x["reason"] != "skip"]

    ex["f4jumble_below_address_threshold"] = []
    for n in (38, 39, 47):
        d = rnd("f4-%d" % n, n)
        ex["f4jumble_below_address_threshold"].append({"in_hex": d.hex(), "out_hex": f4jumble(d).hex()})
    ex["f4jumble_invalid_len"] = [0, 1, 37]

    dep = address.encode("deposit", "testnet", b"\x11" * 84)
    ex["address_valid_uppercase"] = [{"kind": "deposit", "network": "testnet", "encoded": dep.upper(),
                                      "payload_hex": (b"\x11" * 84).hex()}]
    return ex


def _bech32_classic(hrp, payload):
    from kd_ref import bech32m as b
    data5 = b.convertbits(payload, 8, 5, True)
    pm = b._polymod(b._hrp_expand(hrp) + data5 + [0] * 6) ^ 1
    cs = [(pm >> (5 * (5 - k))) & 31 for k in range(6)]
    return hrp + "1" + "".join(b.CHARSET[d] for d in data5 + cs)


def dumps(doc):
    return json.dumps(doc, indent=1, ensure_ascii=False) + "\n"


def main(argv):
    main_doc, extra_doc = dumps(gen_main()), dumps(gen_extra())
    if "--check" in argv:
        ok = True
        for path, text in ((OUT_MAIN, main_doc), (OUT_EXTRA, extra_doc)):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    same = f.read() == text
            except OSError:
                same = False
            print("%s: %s" % (path, "up to date" if same else "DIFFERS"))
            ok = ok and same
        return 0 if ok else 1
    os.makedirs(os.path.dirname(OUT_MAIN), exist_ok=True)
    for path, text in ((OUT_MAIN, main_doc), (OUT_EXTRA, extra_doc)):
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        print("wrote %s (%d bytes)" % (path, len(text)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
