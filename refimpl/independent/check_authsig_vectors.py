#!/usr/bin/env python3
"""Independent check of the authorization-signature vectors (owner type 1, D152).

Recomputes every entry of crates/kd-core/tests/vectors/authsig.json (or the file given
with `--vectors PATH`) from the specification alone; no Rust source was read:

  01 §1.2  "Authorization signature": the compression-mode single permutations F (chain
           step), leaf compression, N (tree node), A (auth root), μ (digest), the signer
           derivations s_k(q) and ρ(q, n) (DS_WSK), the 152-bit encoding of μ (6 × 24
           message bits + 8 checksum bits counting zero message bits; q_e = 127 makes the
           digest non-encodable), the Winternitz (w = 2) one-time signature and the XMSS tree
  02 §2.8  authorized accounts: nsk, nk = H(DS_NK, nsk), ss, A, ok = H(DS_OK, [1] ‖ A ‖ nk),
           pd = H(DS_PD, ok ‖ d)
  07 §7.14 signature encoding q (u32 LE) ‖ h (1 byte) ‖ ρ ‖ σ_0 … σ_151 ‖ path_0 … path_{h−1},
           every element 4 bytes little-endian

Sections of the file (field elements are JSON ints, byte strings hex):
  hashes.chain_step[] {k, x, out}            out = F(k, x)
  hashes.node[]       {l, a, b, out}         out = N(l, a, b)
  hashes.auth_root[]  {h, root, out}         out = A(root, h)
  hashes.leaf         {ends[152], out}       out = leaf(e_0 … e_151)
  hashes.digest[]     {q, rho, txid, mu, bits|null}
  hashes.encode[]     {mu, bits|null}
  keys[]              {seed, h, leaves, root, auth_root,
                       signatures[{txid, q, signature, valid}], malformed[{case, signature}],
                       dummy{txid, signature}}
  accounts[]          {master, account, nsk, sign_seed, nk, h, auth_root, ok, d, pd, fvk}
                      fvk: kdx, payload [1] || view_a || out_a || A || nk (D172, 01 §1.6)

A signature entry is run through the verifier written here and its result compared with
`valid`; an entry with valid = true is also re-signed (deterministically, leaf q) and the
bytes compared; the dummy is re-derived (height-0 key of the seed, q = 0) and compared; every
`malformed` encoding must be rejected by the decoder written here.

Ambiguities: refimpl/independent/AUTHSIG_AMBIGUITIES.md.
Stdlib only; run with `python3 -I`. Exit 0 iff everything matches, 1 on any mismatch,
2 if the vector file is missing.
"""

import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REFIMPL = os.path.dirname(HERE)
ROOT = os.path.dirname(REFIMPL)
sys.path.insert(0, REFIMPL)

from kd_ref import poseidon1_fast as pf  # noqa: E402
from kd_ref.encoding import pack_fixed  # noqa: E402
from kd_ref import address  # noqa: E402
from kd_ref.kdf import kdf, kdf_field, u32le  # noqa: E402

VEC = os.path.join(ROOT, "crates/kd-core/tests/vectors/authsig.json")

P = pf.P
assert P == 2**31 - 2**24 + 1

# 01 §1.2 domain constants
DS_NK = 2
DS_OK = 3
DS_PD = 4
DS_SIGMSG = 40
DS_WCHAIN = 41
DS_WLEAF = 42
DS_XNODE = 43
DS_AUTH = 44
DS_WSK = 45

N_CHAINS = 152  # 144 message bits + 8 checksum bits
N_MSG_BITS = 144
H_MAX = 20  # 02 §2.8
OWNER_TYPE_AUTH = 1
SIG_FIXED = 4 + 1 + 4 * 4 + N_CHAINS * 8 * 4  # 4885 bytes for h = 0


# ---------------------------------------------------------------- primitives (01 §1.2)


def perm(state):
    if len(state) != 24:
        raise ValueError("permutation input of %d elements" % len(state))
    return pf.permute(state)


def felts(x, n):
    x = [int(v) for v in x]
    if len(x) != n:
        raise ValueError("expected %d elements, got %d" % (n, len(x)))
    for v in x:
        if not 0 <= v < P:
            raise ValueError("non-canonical element %d" % v)
    return x


def chain_step(k, x):
    """F(k, x) = first8(π([DS_WCHAIN, k, x, 0^14]))."""
    return perm([DS_WCHAIN, k] + list(x) + [0] * 14)[:8]


def leaf_compress(ends):
    """acc_0 = [DS_WLEAF, 0^7]; acc_{t+1} = first8(π(acc_t ‖ e_2t ‖ e_2t+1)) + acc_t."""
    if len(ends) != N_CHAINS:
        raise ValueError("leaf needs 152 chain ends")
    acc = [DS_WLEAF] + [0] * 7
    for t in range(N_CHAINS // 2):
        out = perm(acc + list(ends[2 * t]) + list(ends[2 * t + 1]))
        acc = [(o + a) % P for o, a in zip(out[:8], acc)]
    return acc


def node(l, a, b):
    """N(l, a, b) = first8(π([DS_XNODE, l, a, b, 0^6]))."""
    return perm([DS_XNODE, l] + list(a) + list(b) + [0] * 6)[:8]


def auth_root(root, h):
    """A(root, h) = first8(π([DS_AUTH, h, root, 0^14]))."""
    return perm([DS_AUTH, h] + list(root) + [0] * 14)[:8]


def digest(q, rho, txid):
    """μ(q, ρ, txid) = first6(π([DS_SIGMSG, q, ρ, pack_fixed(txid), 0^7]))."""
    pk = pack_fixed(txid)
    assert len(pk) == 11
    return perm([DS_SIGMSG, q] + list(rho) + pk + [0] * 7)[:6]


def encode(mu):
    """152 bits β_0 … β_151 of μ, or None if some q_e = 127."""
    bits = []
    for m in mu:
        qe, re = m >> 24, m & ((1 << 24) - 1)
        if qe == 127:
            return None
        bits += [(re >> j) & 1 for j in range(24)]
    c = bits.count(0)
    bits += [(c >> j) & 1 for j in range(8)]
    assert len(bits) == N_CHAINS and c <= N_MSG_BITS
    return bits


def bits_str(bits):
    return None if bits is None else "".join(str(b) for b in bits)


# ---------------------------------------------------------------- signer (01 §1.2)


def chain_start(ss, q, k):
    """s_k(q) = first8(π([DS_WSK, q, k, ss, 0^13]))."""
    return perm([DS_WSK, q, k] + list(ss) + [0] * 13)[:8]


def randomizer(ss, q, n, txid):
    """ρ(q, n) = first4(π([DS_WSK, q, 2^24 + n, ss, pack_fixed(txid), 0^2]))."""
    return perm([DS_WSK, q, (1 << 24) + n] + list(ss) + pack_fixed(txid) + [0] * 2)[:4]


class Key:
    """XMSS key of height h over seed ss; leaf secrets are computed once."""

    def __init__(self, ss, h):
        if not 0 <= h <= H_MAX:
            raise ValueError("height %d" % h)
        self.ss, self.h = list(ss), h
        self.starts, self.ends, self.leaves = [], [], []
        for q in range(1 << h):
            s = [chain_start(ss, q, k) for k in range(N_CHAINS)]
            e = [chain_step(k, s[k]) for k in range(N_CHAINS)]
            self.starts.append(s)
            self.ends.append(e)
            self.leaves.append(leaf_compress(e))
        # levels[l] = the nodes at level l (level 0 = leaves)
        self.levels = [self.leaves]
        for l in range(h):
            below = self.levels[-1]
            self.levels.append([node(l, below[2 * i], below[2 * i + 1]) for i in range(len(below) // 2)])
        self.root = self.levels[h][0]
        self.auth_root = auth_root(self.root, h)

    def sign(self, q, txid):
        n = 0
        while True:
            rho = randomizer(self.ss, q, n, txid)
            bits = encode(digest(q, rho, txid))
            if bits is not None:
                break
            n += 1
        sigma = [self.starts[q][k] if bits[k] == 0 else self.ends[q][k] for k in range(N_CHAINS)]
        path = [self.levels[l][(q >> l) ^ 1] for l in range(self.h)]
        return encode_sig(q, self.h, rho, sigma, path)


# ---------------------------------------------------------------- encoding (07 §7.14)


def le_elems(xs):
    return b"".join(v.to_bytes(4, "little") for v in xs)


def encode_sig(q, h, rho, sigma, path):
    out = q.to_bytes(4, "little") + bytes([h]) + le_elems(rho)
    for s in sigma:
        out += le_elems(s)
    for p in path:
        out += le_elems(p)
    return out


def decode_sig(b):
    """Return (q, h, ρ, σ, path) or raise ValueError (non-canonical / malformed)."""
    if len(b) < SIG_FIXED:
        raise ValueError("signature too short")
    q = int.from_bytes(b[0:4], "little")
    h = b[4]
    if h > H_MAX:
        raise ValueError("height %d > H_MAX" % h)
    if len(b) != SIG_FIXED + 32 * h:
        raise ValueError("signature length %d for h = %d" % (len(b), h))
    if q >= 1 << h:
        raise ValueError("q = %d >= 2^h" % q)
    el = [int.from_bytes(b[i:i + 4], "little") for i in range(5, len(b), 4)]
    if any(v >= P for v in el):
        raise ValueError("non-canonical element")
    rho = el[0:4]
    sigma = [el[4 + 8 * k: 12 + 8 * k] for k in range(N_CHAINS)]
    off = 4 + 8 * N_CHAINS
    path = [el[off + 8 * l: off + 8 + 8 * l] for l in range(h)]
    return q, h, rho, sigma, path


def verify(A, txid, sig):
    try:
        q, h, rho, sigma, path = decode_sig(sig)
    except ValueError:
        return False
    bits = encode(digest(q, rho, txid))
    if bits is None:
        return False
    ends = [chain_step(k, sigma[k]) if bits[k] == 0 else sigma[k] for k in range(N_CHAINS)]
    cur = leaf_compress(ends)
    for l in range(h):
        cur = node(l, cur, path[l]) if (q >> l) & 1 == 0 else node(l, path[l], cur)
    return auth_root(cur, h) == list(A)


# ---------------------------------------------------------------- 02 §2.8


def H(ds, xs):
    return pf.sponge(ds, list(xs), 8)


def account(master, a, h):
    nsk = kdf_field("auth-nsk", [master, u32le(a)], 8, P)
    ss = kdf_field("auth-sign", [master, u32le(a)], 8, P)
    nk = H(DS_NK, nsk)
    A = Key(ss, h).auth_root
    ok = H(DS_OK, [OWNER_TYPE_AUTH] + A + nk)
    return {"nsk": nsk, "sign_seed": ss, "nk": nk, "auth_root": A, "ok": ok}


# ---------------------------------------------------------------- checking


class Report:
    def __init__(self):
        self.sections = []  # (name, [(case, ok, detail)])

    def section(self, name):
        cases = []
        self.sections.append((name, cases))
        return cases


def eq(cases, name, mine, exp):
    ok = mine == exp
    cases.append((name, ok, "" if ok else "mine %s, file %s" % (clip(mine), clip(exp))))


def clip(x, n=200):
    t = str(x)
    return t if len(t) <= n else t[:n] + "…"


def known(cases, name, e, keys):
    extra = sorted(set(e) - set(keys))
    if extra:
        cases.append((name + " keys", False, "unknown key(s) %s (extend the checker)" % extra))


def b32(x):
    b = bytes.fromhex(x)
    if len(b) != 32:
        raise ValueError("txid of %d bytes" % len(b))
    return b


def sec_hashes(hs, rep):
    known(rep.section("hashes"), "hashes", hs, ("chain_step", "node", "auth_root", "leaf", "digest", "encode"))
    cs = rep.section("hashes.chain_step")
    for i, e in enumerate(hs["chain_step"]):
        known(cs, "chain_step[%d]" % i, e, ("k", "x", "out"))
        k = int(e["k"])
        if not 0 <= k < N_CHAINS:
            cs.append(("chain_step[%d] k" % i, False, "k = %d out of range" % k))
        eq(cs, "chain_step[%d]" % i, chain_step(k, felts(e["x"], 8)), e["out"])
    cs = rep.section("hashes.node")
    for i, e in enumerate(hs["node"]):
        known(cs, "node[%d]" % i, e, ("l", "a", "b", "out"))
        eq(cs, "node[%d]" % i, node(int(e["l"]), felts(e["a"], 8), felts(e["b"], 8)), e["out"])
    cs = rep.section("hashes.auth_root")
    for i, e in enumerate(hs["auth_root"]):
        known(cs, "auth_root[%d]" % i, e, ("h", "root", "out"))
        eq(cs, "auth_root[%d]" % i, auth_root(felts(e["root"], 8), int(e["h"])), e["out"])
    cs = rep.section("hashes.leaf")
    e = hs["leaf"]
    known(cs, "leaf", e, ("ends", "out"))
    eq(cs, "leaf", leaf_compress([felts(x, 8) for x in e["ends"]]), e["out"])
    cs = rep.section("hashes.digest")
    for i, e in enumerate(hs["digest"]):
        known(cs, "digest[%d]" % i, e, ("q", "rho", "txid", "mu", "bits"))
        mu = digest(int(e["q"]), felts(e["rho"], 4), b32(e["txid"]))
        eq(cs, "digest[%d] mu" % i, mu, e["mu"])
        eq(cs, "digest[%d] bits" % i, bits_str(encode(mu)), e["bits"])
    cs = rep.section("hashes.encode")
    for i, e in enumerate(hs["encode"]):
        known(cs, "encode[%d]" % i, e, ("mu", "bits"))
        eq(cs, "encode[%d]" % i, bits_str(encode(felts(e["mu"], 6))), e["bits"])


def sec_keys(lst, rep):
    cs = rep.section("keys")
    for i, e in enumerate(lst):
        name = "keys[%d] (h=%s)" % (i, e.get("h"))
        known(cs, name, e, ("seed", "h", "leaves", "root", "auth_root", "signatures", "malformed",
                            "dummy"))
        ss = felts(e["seed"], 8)
        key = Key(ss, int(e["h"]))
        eq(cs, name + " leaves", key.leaves, e["leaves"])
        eq(cs, name + " root", key.root, e["root"])
        eq(cs, name + " auth_root", key.auth_root, e["auth_root"])
        A = felts(e["auth_root"], 8)  # verify against the file's auth root
        for j, s in enumerate(e["signatures"]):
            sname = "%s sig[%d] q=%s valid=%s" % (name, j, s.get("q"), s.get("valid"))
            known(cs, sname, s, ("txid", "q", "signature", "valid"))
            txid, sig = b32(s["txid"]), bytes.fromhex(s["signature"])
            eq(cs, sname + " verify", verify(A, txid, sig), bool(s["valid"]))
            if s["valid"]:
                eq(cs, sname + " re-sign", key.sign(int(s["q"]), txid).hex(), s["signature"].lower())
        # Encodings every decoder rejects (01 §1.2): h > 20, q >= 2^h, wrong length, element >= p.
        for j, mf in enumerate(e["malformed"]):
            mname = "%s malformed[%d] %s" % (name, j, mf.get("case"))
            known(cs, mname, mf, ("case", "signature"))
            try:
                decode_sig(bytes.fromhex(mf["signature"]))
                rejected = False
            except ValueError:
                rejected = True
            eq(cs, mname + " rejected", rejected, True)
        d = e["dummy"]
        known(cs, name + " dummy", d, ("txid", "signature"))
        dtx = b32(d["txid"])
        mine = Key(ss, 0).sign(0, dtx)
        eq(cs, name + " dummy", mine.hex(), d["signature"].lower())
        # The dummy is a valid signature under the height-0 key's own auth root.
        eq(cs, name + " dummy verifies (height-0 key)", verify(Key(ss, 0).auth_root, dtx, bytes.fromhex(d["signature"])), True)


def digest_bytes(d):
    return b"".join(int(x).to_bytes(4, "little") for x in d)


def sec_accounts(lst, rep):
    cs = rep.section("accounts")
    for i, e in enumerate(lst):
        name = "accounts[%d] (a=%s)" % (i, e.get("account"))
        known(cs, name, e, ("master", "account", "nsk", "sign_seed", "nk", "h", "auth_root", "ok", "d", "pd",
                            "fvk"))
        master = bytes.fromhex(e["master"])
        if len(master) != 64:
            cs.append((name + " master", False, "master of %d bytes" % len(master)))
        mine = account(master, int(e["account"]), int(e["h"]))
        for k in ("nsk", "sign_seed", "nk", "auth_root", "ok"):
            eq(cs, "%s %s" % (name, k), mine[k], e[k])
        eq(cs, name + " pd", H(DS_PD, mine["ok"] + felts(e["d"], 4)), e["pd"])
        # D172: kdx payload [t = 1] || view_a || out_a || A || nk (02 §2.3, 01 §1.6).
        a = u32le(int(e["account"]))
        view, out = kdf("view", [master, a], 32), kdf("out", [master, a], 32)
        payload = bytes([1]) + view + out + digest_bytes(mine["auth_root"]) + digest_bytes(mine["nk"])
        eq(cs, name + " fvk", address.encode("fvk", address.MAINNET, payload), e["fvk"])


SECTIONS = {"hashes": sec_hashes, "keys": sec_keys, "accounts": sec_accounts}
META = {"description", "p", "schema", "version"}


def check(path):
    with open(path) as f:
        vec = json.load(f)
    rep = Report()
    for key, val in vec.items():
        if key in META:
            continue
        fn = SECTIONS.get(key)
        if fn is None:
            rep.section(key).append((key, False, "section not understood (extend the checker)"))
            continue
        try:
            fn(val, rep)
        except (KeyError, ValueError, TypeError, IndexError) as ex:
            rep.section(key).append((key, False, "malformed section: %r" % ex))
    for key in SECTIONS:
        if key not in vec:
            rep.section(key).append((key, False, "section missing from the vector file"))
    bad = 0
    for name, cases in rep.sections:
        if not cases:
            continue
        fails = [(n, d) for n, ok, d in cases if not ok]
        print("%s %-20s %d/%d" % ("PASS" if not fails else "FAIL", name, len(cases) - len(fails), len(cases)))
        for n, d in fails[:20]:
            print("     mismatch: %s %s" % (n, d))
        bad += len(fails)
    return bad


def main(argv):
    path = VEC
    if argv[:1] == ["--vectors"] and len(argv) == 2:
        path = argv[1]
    elif argv:
        print("usage: check_authsig_vectors.py [--vectors PATH]", file=sys.stderr)
        return 2
    if not os.path.exists(path):
        print("FAIL %s does not exist" % path)
        return 2
    t0 = time.time()
    pf.self_check()
    bad = check(path)
    print("check_authsig_vectors: %s (%.1f s)" % ("PASS, all entries match" if not bad else "FAIL, %d mismatch(es)" % bad,
                                                 time.time() - t0))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
