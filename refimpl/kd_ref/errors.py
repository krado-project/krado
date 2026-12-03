"""Typed errors. All are ValueError subclasses so callers may catch broadly."""


class RefError(ValueError):
    """Base class of every error raised on invalid input."""


class VarintError(RefError):
    pass


class PackingError(RefError):
    pass


class KdfError(RefError):
    pass


class SeedError(RefError):
    pass


class UnsupportedVersion(SeedError):
    """Seed decoded correctly but carries non-zero feature bits (v1 requires 0)."""


class F4JumbleError(RefError):
    pass


class Bech32Error(RefError):
    pass


class AddressError(RefError):
    pass
