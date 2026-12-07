"""Key hierarchy, notes, channels, statements and tree roots (spec 02, 03, 04 §4.2/§4.5, 05 §5.3).

Field elements are KoalaBear (poseidon1.P). Digests are lists of ints; their byte
form is 4-byte little-endian per element (spec 01 §1.1). X-Wing is out of scope:
callers pass the X-Wing public key / ciphertext / shared secret as given bytes.
"""

from . import address
from .encoding import pack_fixed, u64_to_limbs
from .kdf import kdf, kdf_field, sha3_256, u32le, u64le
from .poseidon1 import (
    DS_AK, DS_CBRCM, DS_CBRHO, DS_CM, DS_NF, DS_NK, DS_OK, DS_PD, DS_RHO, DS_STMT,
    DS_STMTNODE, DS_STMTROOT, DIGEST, P, PROOF_DIGEST, WIDE, digest_from_bytes, digest_to_bytes,
    h2, sponge,
)

OWNER_TYPE_KEY = 0
TREE_DEPTH = 32
ZERO_WIDE = [0] * WIDE
ZERO_PROOF_DIGEST = [0] * PROOF_DIGEST


def kdf_f(label, inputs, n):
    return kdf_field(label, inputs, n, P)


# ---------------------------------------------------------------- 02 §2.2 key hierarchy

def spend_key(master, a):
    return kdf_f("spend", [master, u32le(a)], DIGEST)


def ak_of(sk):
    return sponge(DS_AK, sk, DIGEST)


def nk_of(sk):
    return sponge(DS_NK, sk, DIGEST)


def ok_of(ak, nk, owner_type=OWNER_TYPE_KEY):
    # ok is a wide digest (D338): a collision of two own key sets would double-spend.
    return sponge(DS_OK, [owner_type] + list(ak) + list(nk), WIDE)


def view_root(master, a):
    return kdf("view", [master, u32le(a)], 32)


def out_root(master, a):
    return kdf("out", [master, u32le(a)], 32)


def diversifier(view, i):
    return kdf_f("div", [view, u32le(i)], 4)


def kem_seed(view, i):
    return kdf("kem", [view, u32le(i)], 32)


def deposit_secret(view, j):
    return kdf("deposit", [view, u32le(j)], 32)


def deposit_diversifier(view, j):
    return kdf_f("deposit-div", [view, u32le(j)], 4)


def self_secret(out):
    return kdf("self", [out], 32)


def internal_diversifier(out):
    return kdf_f("internal-div", [out], 4)


def pd_of(ok, d):
    # pd is a wide digest (D338).
    return sponge(DS_PD, list(ok) + list(d), WIDE)


class Account:
    """All derived values of account a (02 §2.2)."""

    def __init__(self, master, a):
        self.a = a
        self.sk = spend_key(master, a)
        self.ak = ak_of(self.sk)
        self.nk = nk_of(self.sk)
        self.ok = ok_of(self.ak, self.nk)
        self.view = view_root(master, a)
        self.out = out_root(master, a)
        self.self_ = self_secret(self.out)
        self.d_int = internal_diversifier(self.out)
        self.pd_int = pd_of(self.ok, self.d_int)

    def subaddress(self, i):
        d = diversifier(self.view, i)
        return {"d": d, "pd": pd_of(self.ok, d), "kemseed": kem_seed(self.view, i)}

    def deposit(self, j):
        dep = deposit_secret(self.view, j)
        ddiv = deposit_diversifier(self.view, j)
        pd = pd_of(self.ok, ddiv)
        return {"dep": dep, "ddiv": ddiv, "pd": pd, "address_bytes": digest_to_bytes(pd) + dep}

    def ivk_bytes(self):
        """IVK payload (01 §1.6): view_a || ok_a."""
        return self.view + digest_to_bytes(self.ok)

    def fvk_bytes(self):
        """FVK payload (01 §1.6, D172): [0] || view_a || out_a || ak_a || nk_a (owner type 0)."""
        return b"\x00" + self.view + self.out + digest_to_bytes(self.ak) + digest_to_bytes(self.nk)


def full_address_bytes(pd, xwing_pk):
    xwing_pk = bytes(xwing_pk)
    if len(xwing_pk) != 1216:
        raise ValueError("X-Wing public key must be 1216 bytes")
    return digest_to_bytes(pd) + xwing_pk


def encode_full(payload, network=address.MAINNET):
    return address.encode("full", network, payload)


# ---------------------------------------------------------------- 03 §3.1 notes

def note_cm(pd, v, rho, rcm):
    return sponge(DS_CM, list(pd) + u64_to_limbs(v) + list(rho) + list(rcm), WIDE)


def note_nf(nk, rho):
    return sponge(DS_NF, list(nk) + list(rho), DIGEST)


def output_rho(nf0, j):
    return sponge(DS_RHO, list(nf0) + [j], DIGEST)


def coinbase_rho(h, k):
    return sponge(DS_CBRHO, u64_to_limbs(h) + [k], DIGEST)


def coinbase_rcm(h, k):
    return sponge(DS_CBRCM, u64_to_limbs(h) + [k], DIGEST)


def coinbase_cm(pd, v, h, k):
    return note_cm(pd, v, coinbase_rho(h, k), coinbase_rcm(h, k))


# ---------------------------------------------------------------- 03 §3.2-3.3 channels

def channel_tag(K, n):
    return kdf("tag", [K, u32le(n)], 8)


def channel_mask(K, n, rho):
    return kdf("out-mask", [K, u32le(n), digest_to_bytes(rho)], 8)


def channel_rcm(K, n, rho):
    return kdf_f("out-rcm", [K, u32le(n), digest_to_bytes(rho)], DIGEST)


def enc_value(v, mask):
    return bytes(a ^ b for a, b in zip(u64le(v), mask))


def dec_value(enc_v, mask):
    return int.from_bytes(bytes(a ^ b for a, b in zip(enc_v, mask)), "little")


def contact_key(ss):
    return kdf("contact", [ss], 32)


def encaps_seed(out_a, nf0, j, full_address, r):
    return kdf("encaps", [out_a, digest_to_bytes(nf0), u32le(j), sha3_256(full_address), r], 64)


def channel_output(K, n, pd, v, rho):
    """(tag, mask, rcm, enc_v, cm) of a channel output."""
    mask = channel_mask(K, n, rho)
    rcm = channel_rcm(K, n, rho)
    return {
        "tag": channel_tag(K, n),
        "mask": mask,
        "rcm": rcm,
        "enc_v": enc_value(v, mask),
        "cm": note_cm(pd, v, rho, rcm),
    }


# ---------------------------------------------------------------- 04 §4.2 / §4.5 statements

def statement_elements(pool_id, root, nullifiers, cm_out, fee, txid):
    """pool_id || root || nf[0..n_in] || cm_out[0..2] || limbs(fee) || pack_fixed(txid)."""
    txid = bytes(txid)
    if len(txid) != 48:
        raise ValueError("txid must be 48 bytes (SHA3-384, D340)")
    if len(root) != WIDE or any(len(c) != WIDE for c in cm_out) or len(cm_out) != 2:
        raise ValueError("root / cm_out must be wide digests, two outputs")
    if len(nullifiers) not in (2, 8) or any(len(n) != DIGEST for n in nullifiers):
        raise ValueError("n_in must be 2 or 8 digests")
    out = [pool_id] + list(root)
    for nf in nullifiers:
        out += list(nf)
    for c in cm_out:
        out += list(c)
    out += u64_to_limbs(fee)
    out += pack_fixed(txid)
    return out


def statement_hash(elements):
    """s = H(DS_STMT, statement) (04 §4.5, D46, D64)."""
    return sponge(DS_STMT, list(elements), PROOF_DIGEST)


def statement_node(left, right):
    """Statement-tree node H(DS_STMTNODE, left || right) over two proof digests (D64)."""
    if len(left) != PROOF_DIGEST or len(right) != PROOF_DIGEST:
        raise ValueError("statement-tree nodes are 13-element proof digests")
    return sponge(DS_STMTNODE, list(left) + list(right), PROOF_DIGEST)


def statement_merkle_root(leaves):
    """S_E: Merkle root with nodes H(DS_STMTNODE, l || r), leaves padded with the zero 13-element
    digest to a power of two (m = 0: one zero leaf; m = 1: s_1)."""
    layer = [list(x) for x in leaves]
    if any(len(x) != PROOF_DIGEST for x in layer):
        raise ValueError("statement hashes are 13-element proof digests")
    if not layer:
        layer = [list(ZERO_PROOF_DIGEST)]
    size = 1
    while size < len(layer):
        size *= 2
    layer += [list(ZERO_PROOF_DIGEST)] * (size - len(layer))
    while len(layer) > 1:
        layer = [statement_node(layer[k], layer[k + 1]) for k in range(0, len(layer), 2)]
    return layer[0]


def statement_root(stmt_hashes):
    """(S_E, S_E') for the statement hashes s_1..s_m of an epoch;
    S_E' = H(DS_STMTROOT, S_E || [m])."""
    s_e = statement_merkle_root(stmt_hashes)
    return s_e, sponge(DS_STMTROOT, list(s_e) + [len(stmt_hashes)], PROOF_DIGEST)


# ---------------------------------------------------------------- 05 §5.3 note tree

def empty_roots(depth=TREE_DEPTH):
    """E_0 = 0, E_{k+1} = H2(E_k, E_k), for k = 0..depth."""
    out = [list(ZERO_WIDE)]
    for _ in range(depth):
        out.append(h2(out[-1], out[-1]))
    return out


__all__ = [n for n in dir() if not n.startswith("_")] + ["digest_from_bytes"]
