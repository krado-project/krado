"""bech32m (BIP 173 format, BIP 350 checksum constant) without the 90-character limit.

The data part is the payload bytes regrouped 8 -> 5 bits (MSB-first, zero
padding), as for Zcash unified addresses: there is no witness-version symbol.
"""

from .errors import Bech32Error

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32M_CONST = 0x2BC830A3
_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


def _polymod(values):
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for k in range(5):
            if (top >> k) & 1:
                chk ^= _GEN[k]
    return chk


def _hrp_expand(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _create_checksum(hrp, data5):
    pm = _polymod(_hrp_expand(hrp) + list(data5) + [0] * 6) ^ BECH32M_CONST
    return [(pm >> (5 * (5 - k))) & 31 for k in range(6)]


def _check_hrp(hrp):
    if not hrp:
        raise Bech32Error("empty HRP")
    for c in hrp:
        if not 33 <= ord(c) <= 126:
            raise Bech32Error("HRP character out of range")


def convertbits(data, frombits, tobits, pad):
    acc = 0
    bits = 0
    out = []
    maxv = (1 << tobits) - 1
    for v in data:
        if v < 0 or v >> frombits:
            raise Bech32Error("invalid value for bit conversion")
        acc = (acc << frombits) | v
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maxv)
    if pad:
        if bits:
            out.append((acc << (tobits - bits)) & maxv)
    else:
        if bits >= frombits:
            raise Bech32Error("excess padding")
        if (acc << (tobits - bits)) & maxv:
            raise Bech32Error("non-zero padding")
    return out


def encode5(hrp, data5):
    _check_hrp(hrp)
    if hrp.lower() != hrp and hrp.upper() != hrp:
        raise Bech32Error("mixed-case HRP")
    hrp = hrp.lower()
    combined = list(data5) + _create_checksum(hrp, data5)
    return hrp + "1" + "".join(CHARSET[d] for d in combined)


def decode5(s):
    """Decode a bech32m string -> (hrp, data5). No length limit."""
    if not isinstance(s, str):
        raise Bech32Error("not a string")
    for c in s:
        if not 33 <= ord(c) <= 126:
            raise Bech32Error("character out of range")
    if s.lower() != s and s.upper() != s:
        raise Bech32Error("mixed case")
    s = s.lower()
    pos = s.rfind("1")
    if pos < 1:
        raise Bech32Error("missing separator or empty HRP")
    if pos + 7 > len(s):
        raise Bech32Error("checksum too short")
    hrp = s[:pos]
    data = []
    for c in s[pos + 1:]:
        d = CHARSET.find(c)
        if d < 0:
            raise Bech32Error("invalid data character")
        data.append(d)
    if _polymod(_hrp_expand(hrp) + data) != BECH32M_CONST:
        raise Bech32Error("invalid checksum")
    return hrp, data[:-6]


def encode(hrp, payload):
    return encode5(hrp, convertbits(bytes(payload), 8, 5, True))


def decode(s):
    hrp, data5 = decode5(s)
    return hrp, bytes(convertbits(data5, 5, 8, False))
