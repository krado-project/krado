"""26-word seed (spec 02 §2.1, D341) and master derivation."""

from .errors import SeedError, UnsupportedVersion
from .kdf import kdf, sha3_labeled
from . import wordlist

ENTROPY_BYTES = 32
BIRTHDAY_BITS = 10
FEATURE_BITS = 3
PAYLOAD_BITS = 8 * ENTROPY_BYTES + BIRTHDAY_BITS + FEATURE_BITS  # 269
PAYLOAD_BYTES = (PAYLOAD_BITS + 7) // 8  # 34
CHECKSUM_BITS = 17
TOTAL_BITS = PAYLOAD_BITS + CHECKSUM_BITS  # 286
N_WORDS = 26
assert TOTAL_BITS == 11 * N_WORDS
SECONDS_PER_MONTH = 2629746


def birthday_from_time(t, genesis_time):
    """floor((t - GENESIS_TIME) / 2629746); errors outside 0..1023."""
    if t < genesis_time:
        raise SeedError("time before genesis")
    b = (t - genesis_time) // SECONDS_PER_MONTH
    if b >= 1 << BIRTHDAY_BITS:
        raise SeedError("birthday does not fit in 10 bits")
    return b


def _check_fields(entropy, birthday, features):
    entropy = bytes(entropy)
    if len(entropy) != ENTROPY_BYTES:
        raise SeedError("entropy must be 32 bytes")
    if not isinstance(birthday, int) or not 0 <= birthday < 1 << BIRTHDAY_BITS:
        raise SeedError("birthday out of range")
    if not isinstance(features, int) or not 0 <= features < 1 << FEATURE_BITS:
        raise SeedError("features out of range")
    return entropy


def payload_int(entropy, birthday, features):
    """The 269-bit payload as an integer (MSB-first bit string)."""
    entropy = _check_fields(entropy, birthday, features)
    v = int.from_bytes(entropy, "big")
    v = (v << BIRTHDAY_BITS) | birthday
    v = (v << FEATURE_BITS) | features
    return v


def payload_bytes(entropy, birthday, features):
    """269 payload bits packed MSB-first into 34 bytes, last 3 bits zero."""
    v = payload_int(entropy, birthday, features)
    return (v << (8 * PAYLOAD_BYTES - PAYLOAD_BITS)).to_bytes(PAYLOAD_BYTES, "big")


def checksum(entropy, birthday, features):
    h = sha3_labeled("seed-checksum", payload_bytes(entropy, birthday, features))
    return int.from_bytes(h[:3], "big") >> (24 - CHECKSUM_BITS)


def to_words(entropy, birthday, features=0):
    bits = (payload_int(entropy, birthday, features) << CHECKSUM_BITS) | checksum(
        entropy, birthday, features)
    wl = wordlist.words()
    out = []
    for k in range(N_WORDS):
        shift = TOTAL_BITS - 11 * (k + 1)
        out.append(wl[(bits >> shift) & 0x7FF])
    return out


def from_words(words, allow_features=False):
    """Decode 26 words -> (entropy, birthday, features).

    Words must match the list exactly (lower-case, no abbreviations).
    Non-zero features raise UnsupportedVersion unless allow_features is set
    (only used to test the encoder).
    """
    if isinstance(words, str):
        words = words.split(" ")
    words = list(words)
    if len(words) != N_WORDS:
        raise SeedError("seed must have 26 words")
    bits = 0
    for w in words:
        idx = wordlist.index_of(w) if isinstance(w, str) else None
        if idx is None:
            raise SeedError("unknown word: %r" % (w,))
        bits = (bits << 11) | idx
    cs = bits & ((1 << CHECKSUM_BITS) - 1)
    payload = bits >> CHECKSUM_BITS
    features = payload & ((1 << FEATURE_BITS) - 1)
    birthday = (payload >> FEATURE_BITS) & ((1 << BIRTHDAY_BITS) - 1)
    entropy = (payload >> (FEATURE_BITS + BIRTHDAY_BITS)).to_bytes(ENTROPY_BYTES, "big")
    if checksum(entropy, birthday, features) != cs:
        raise SeedError("bad seed checksum")
    if features != 0 and not allow_features:
        raise UnsupportedVersion("unsupported version")
    return entropy, birthday, features


def master(entropy, passphrase=""):
    """master = KDF("master", [entropy, NFKD(passphrase) as UTF-8], 64) (spec 02 §2.1)."""
    entropy = bytes(entropy)
    if len(entropy) != ENTROPY_BYTES:
        raise SeedError("entropy must be 32 bytes")
    if isinstance(passphrase, str):
        import unicodedata
        passphrase = unicodedata.normalize("NFKD", passphrase).encode("utf-8")
    return kdf("master", [entropy, bytes(passphrase)], 64)
