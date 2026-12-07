"""Address / key string encoding (spec 01 §1.6, 02 §2.4-2.5; D103, D108, D132).

Every kind is a long encoding (payload > 48 bytes: full address, deposit address, IVK, FVK):
    chk     = SHA3-384("krado/v1/addr-checksum" || u8(len(hrp)) || hrp || x)[0..8]
    encoded = bech32m(hrp, F4Jumble(x || chk))
(The jumble threshold is kept: the rule of 01 §1.6 is stated for payloads > 48 bytes.)
The short address (HRP kds/kdst) was removed by D132; those HRPs are unknown.

decode: bech32m checksum and HRP -> exact encoded length (payload + 8)
        -> F4Jumble^-1 -> recompute chk and compare with the last 8 bytes.
The checksum exists only in the string encoding.
"""

from . import bech32m
from .errors import AddressError, Bech32Error, F4JumbleError
from .f4jumble import f4jumble, f4jumble_inv
from .kdf import sha3_labeled

JUMBLE_THRESHOLD = 48  # payloads strictly longer than this get chk and are jumbled
CHECKSUM_LEN = 8

MAINNET = "mainnet"
TESTNET = "testnet"
NETWORKS = (MAINNET, TESTNET)

# kind -> (base HRP, exact payload length)
KINDS = {
    "full": ("kdf", 1268),  # pd (52, wide, D338, D369) || X-Wing pk (1216)
    "deposit": ("kdd", 84),  # pd' (52) || dep (32)
    "ivk": ("kdv", 84),  # view (32) || ok (52)
    "fvk": ("kdx", 137),  # [t] || view (32) || out (32) || X (36) || nk (36), D172, D337
    "mining": ("kdm", 84),  # ok (52) || mine (32)
}


def hrp_for(kind, network):
    if kind not in KINDS:
        raise AddressError("unknown kind %r" % (kind,))
    if network not in NETWORKS:
        raise AddressError("unknown network %r" % (network,))
    base = KINDS[kind][0]
    return base + "t" if network == TESTNET else base


def is_long(n):
    return n > JUMBLE_THRESHOLD


def addr_checksum(hrp, payload):
    """chk = SHA3-384("krado/v1/addr-checksum" || u8(len(hrp)) || hrp || x)[0..8]."""
    if isinstance(hrp, str):
        try:
            hb = hrp.encode("ascii")
        except UnicodeEncodeError:
            raise AddressError("HRP must be ASCII")
    else:
        hb = bytes(hrp)
    if not 1 <= len(hb) <= 255:
        raise AddressError("HRP length must fit in one byte")
    return sha3_labeled("addr-checksum", bytes([len(hb)]) + hb + bytes(payload))[:CHECKSUM_LEN]


def _check_len(kind, payload):
    expected = KINDS[kind][1]
    if len(payload) != expected:
        raise AddressError("%s payload must be %d bytes, got %d" % (kind, expected, len(payload)))


def encoded_payload(hrp, payload, checksum=True):
    """The bech32m data bytes: F4Jumble(x || chk) for long payloads, x otherwise.
    checksum=False omits chk (only to build invalid test strings)."""
    payload = bytes(payload)
    if not is_long(len(payload)):
        return payload
    data = payload + addr_checksum(hrp, payload) if checksum else payload
    return f4jumble(data)


def encode_raw(hrp, payload, checksum=True):
    """Checksum + jumble rule + bech32m without a payload-length check (tests only)."""
    return bech32m.encode(hrp, encoded_payload(hrp, payload, checksum))


def encode(kind, network, payload):
    payload = bytes(payload)
    hrp = hrp_for(kind, network)
    _check_len(kind, payload)
    return bech32m.encode(hrp, encoded_payload(hrp, payload))


def decode(kind, network, s):
    hrp_expected = hrp_for(kind, network)
    try:
        hrp, data = bech32m.decode(s)
    except Bech32Error as e:
        raise AddressError("bech32m: %s" % e)
    if hrp != hrp_expected:
        raise AddressError("wrong HRP %r, expected %r" % (hrp, hrp_expected))
    n = KINDS[kind][1]
    if not is_long(n):
        _check_len(kind, data)
        return data
    if len(data) != n + CHECKSUM_LEN:
        raise AddressError("%s encoded payload must be %d bytes (payload + checksum), got %d"
                           % (kind, n + CHECKSUM_LEN, len(data)))
    try:
        raw = f4jumble_inv(data)
    except F4JumbleError as e:
        raise AddressError(str(e))
    x, chk = raw[:n], raw[n:]
    if addr_checksum(hrp, x) != chk:
        raise AddressError("payload checksum mismatch")
    return x


def parse(s):
    """Decode any known string, inferring (kind, network) from the HRP."""
    try:
        hrp, _ = bech32m.decode(s)
    except Bech32Error as e:
        raise AddressError("bech32m: %s" % e)
    for kind in KINDS:
        for net in NETWORKS:
            if hrp_for(kind, net) == hrp:
                return kind, net, decode(kind, net, s)
    raise AddressError("unknown HRP %r" % (hrp,))


def encoded_length(kind, network):
    """Character count = len(hrp) + 1 + ceil(8 * len(encoded payload) / 5) + 6 (01 §1.6)."""
    n = KINDS[kind][1]
    m = n + CHECKSUM_LEN if is_long(n) else n
    return len(hrp_for(kind, network)) + 1 + -(-8 * m // 5) + 6

