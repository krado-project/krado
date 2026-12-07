#!/usr/bin/env python3
"""Independent reference for Sponge12, the protocol sponge H, transaction-statement
hashes, the statement tree and the epoch statement (spec 01 §1.1-1.2, 04 §4.2/§4.5,
05 §5.10, D46/D57/D64).

Written from the spec text only: no Rust source and no other refimpl module
was read or imported (the Poseidon permutation below, Poseidon1 since D191, is re-implemented
from the normative constants file). Stdlib only; run with `python3 -I`.

Checks:
  permutation constants-file test vectors and m1b `permutation`
  sponge12    m1b `sponge12`
  sponge      m1b `sponge`: H(ds, x) = Sponge11_w([ds, len(x)] ‖ x), w ∈ {9, 13} (D368)
  statements  m1b `statements.statements` (field elements and hash s_i)
  roots       m1b `statements.roots` (S_E and S_E' for the first m statements)
  epoch_stmt  46-element epoch statement S_E ‖ limbs16(E) ‖ S_E' ‖ limbs16(pd_agg)
              (structural self-checks)
  epoch_vectors  kd-epoch `epoch_statement.json`: Z_0..Z_24, d(m), and the 44-element
              statement over the first m statement hashes, recomputed from the spec
  epoch_proof m9 `epoch_proof` / `epoch_proof_invalid` (05 §5.10 positional layout
              epoch ‖ n_leaves ‖ P(n_leaves) × pd ‖ proof, D83, and the epoch proof id;
              entries {epoch, n_leaves, payees[pd hex], system_id, proof, id}. An entry in the
              superseded D77 layout (payees as {pd, units}) is reported as a stale vector)

Ambiguities resolved here are listed in refimpl/independent/AMBIGUITIES.md.
Exit status 0 iff every check passes.
"""

import hashlib
import json
import operator
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CONSTS = os.path.join(ROOT, "crates/kd-crypto/tests/vectors/poseidon1_koalabear_w24_constants.json")
M1B = os.path.join(ROOT, "crates/kd-core/tests/vectors/m1b.json")
M9 = os.path.join(ROOT, "crates/kd-consensus/tests/vectors/m9.json")
EPOCH_VECTORS = os.path.join(ROOT, "crates/kd-epoch/tests/vectors/epoch_statement.json")

P = 2**31 - 2**24 + 1  # KoalaBear (01 §1.1)
WIDTH = 24
RATE = 12  # Sponge12 rate / output length (01 §1.2; V1 benchmark hash only since D368)
H_RATE = 11  # rate of H (D368)
PD = 13  # proof digest (D370)
DS_STMT = 16
DS_STMTROOT = 17
DS_STMTNODE = 18  # 01 §1.2 table (D64)
MAX_H_INPUT = 2**24  # len(x) MUST be < 2^24 (01 §1.2)
MAX_EPOCH_PROOF_BYTES = 3_955_917  # 05 §5.1 (D71, D126, D363, D395)
MAX_DEPTH = 24  # 04 §4.5
PAYEE_DEPTH = 6  # 05 §5.1 (D83)
MAX_LEAF_COUNT = 2 ** (MAX_DEPTH - 1)  # 1 <= n_leaves <= 2^23 (05 §5.10)

RESULTS = []  # (section, passed, total, [failures])


def report(section, cases):
    """cases: list of (name, ok, detail)."""
    fails = [(n, d) for (n, ok, d) in cases if not ok]
    RESULTS.append((section, len(cases) - len(fails), len(cases), fails))


# ---------------------------------------------------------------- Poseidon (Poseidon1)


def load_perm():
    """pi from the constants file's textbook description (01 §1.2): every round adds 24
    constants; full rounds (the first and last 4) cube every element, the 23 partial rounds
    only x[0]; then y = M x with the Cauchy matrix M[i][j] = 1/(x_i + y_j)."""
    with open(CONSTS) as f:
        c = json.load(f)
    assert c["width"] == WIDTH and c["field"]["p"] == P
    assert c["sbox_degree"] == 3 and c["full_rounds"] == 8 and c["partial_rounds"] == 23
    rc = c["round_constants"]
    xs, ys = c["mds_matrix"]["x"], c["mds_matrix"]["y"]
    assert len(rc) == 31 and all(len(r) == WIDTH for r in rc) and len(xs) == len(ys) == WIDTH
    assert len(set(xs + ys)) == 2 * WIDTH  # distinct points: every minor is a Cauchy minor
    assert all((x + y) % P for x in xs for y in ys)
    m = [tuple(pow((x + y) % P, P - 2, P) for y in ys) for x in xs]
    full = [r < 4 or r >= 27 for r in range(31)]

    def permute(state):
        assert len(state) == WIDTH and all(0 <= v < P for v in state)
        x = list(state)
        for r in range(31):
            x = [(a + b) % P for a, b in zip(x, rc[r])]
            if full[r]:
                x = [v * v % P * v % P for v in x]
            else:
                x[0] = x[0] * x[0] % P * x[0] % P
            x = [sum(map(operator.mul, mi, x)) % P for mi in m]
        return x

    return permute, c.get("test_vectors", [])


PERMUTE, CONST_VECTORS = load_perm()


# ---------------------------------------------------------------- Sponge12


def sponge12(xs):
    """Plonky3 PaddingFreeSponge<pi, 24, 12, 12> as specified in 01 §1.2."""
    state = [0] * WIDTH
    for start in range(0, len(xs), RATE):
        chunk = xs[start:start + RATE]
        for i, v in enumerate(chunk):
            if not 0 <= v < P:
                raise ValueError("non-canonical field element")
            state[i] = v  # overwrite, not add
        state = PERMUTE(state)  # full or final partial chunk
    return state[:RATE]


# ---------------------------------------------------------------- encodings


def felts_from_bytes(b, n):
    """Canonical 4-byte LE field elements (01 §1.1)."""
    if len(b) != 4 * n:
        raise ValueError("bad length %d for %d elements" % (len(b), n))
    out = [int.from_bytes(b[4 * i:4 * i + 4], "little") for i in range(n)]
    if any(v >= P for v in out):
        raise ValueError("non-canonical field element")
    return out


def felts_to_bytes(xs):
    return b"".join(v.to_bytes(4, "little") for v in xs)


def pack_fixed(b):
    """Fixed-length bytes -> 3-byte LE chunks, last zero-padded (01 §1.1)."""
    out = []
    for i in range(0, len(b), 3):
        out.append(int.from_bytes(b[i:i + 3].ljust(3, b"\0"), "little"))
    return out


def limbs_u64(v):
    if not 0 <= v < 2**64:
        raise ValueError("not a u64")
    return [(v >> (16 * k)) & 0xFFFF for k in range(4)]


def limbs16_bytes(b):
    """16-bit LE limbs of LE bytes (04 §4.5)."""
    if len(b) % 2:
        raise ValueError("odd length")
    return [int.from_bytes(b[i:i + 2], "little") for i in range(0, len(b), 2)]


# ---------------------------------------------------------------- statements


def tx_statement(pool_id, root, nfs, cm_out, fee, txid):
    """04 §4.2 public-input order: pool_id ‖ root ‖ nf[..] ‖ cm_out[0] ‖ cm_out[1]
    ‖ limbs(fee) ‖ pack_fixed(txid)."""
    if len(nfs) not in (2, 8) or len(cm_out) != 2 or len(txid) != 48:
        raise ValueError("bad statement shape")
    if not 0 <= pool_id < P:
        raise ValueError("pool_id")
    el = [pool_id]
    el += felts_from_bytes(root, 13)  # wide digest (D337, D369)
    for nf in nfs:
        el += felts_from_bytes(nf, 9)
    for cm in cm_out:
        el += felts_from_bytes(cm, 13)
    el += limbs_u64(fee)
    t = pack_fixed(txid)
    assert len(t) == 16  # 48-byte SHA3-384 txid (D340)
    el += t
    return el


def H(ds, x, w):
    """01 §1.2 (D368): H(ds, x) = Sponge11_w([ds, len(x)] ‖ x): rate 11, overwrite, the squeeze
    (one more permutation, 2 elements) for w = 13; w is the output width of ds."""
    if w not in (9, 13):  # digest; wide and proof digest (D369, D370)
        raise ValueError("w")
    if not 0 <= ds < P or len(x) >= MAX_H_INPUT or any(not 0 <= v < P for v in x):
        raise ValueError("H input")
    e = [ds, len(x)] + list(x)
    state = [0] * WIDTH
    for start in range(0, len(e), H_RATE):
        for i, v in enumerate(e[start:start + H_RATE]):
            state[i] = v
        state = PERMUTE(state)
    if w <= H_RATE:
        return state[:w]
    return state[:H_RATE] + PERMUTE(state)[:w - H_RATE]


def stmt_hash(elements):
    """s_i = H(DS_STMT, statement(t_i)), 13-element output (04 §4.5, D370)."""
    return H(DS_STMT, elements, PD)


ZERO12 = [0] * PD


def node(left, right):
    """node(l, r) = H(DS_STMTNODE, l ‖ r) (04 §4.5)."""
    return H(DS_STMTNODE, list(left) + list(right), PD)


def empty_subtrees(n):
    z = [ZERO12]
    for _ in range(n):
        z.append(node(z[-1], z[-1]))
    return z


def statement_tree_root(leaves):
    """S_E: Merkle root over [s_1..s_m] padded with Z_0 to a power of two;
    m = 0 -> Z_0, m = 1 -> s_1 (01 §1.2 conventions)."""
    if not leaves:
        return list(ZERO12)
    level = [list(x) for x in leaves]
    size = 1
    while size < len(level):
        size *= 2
    level += [list(ZERO12)] * (size - len(level))
    while len(level) > 1:
        level = [node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def statement_tree_root_recursive(leaves):
    """Same root computed as the D57 recursion tree does it: leaf level pairs
    (or node(s_a, Z_0) for the unpaired last one, or s_1 for m = 1), and
    level k pads a missing right subtree with Z_{k-1}."""
    m = len(leaves)
    if m == 0:
        return list(ZERO12)
    if m == 1:
        return list(leaves[0])
    z = empty_subtrees(25)
    level = [list(x) for x in leaves]
    k = 1
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            right = level[i + 1] if i + 1 < len(level) else z[k - 1]
            nxt.append(node(level[i], right))
        level = nxt
        k += 1
    return level[0]


def statement_root(se, m):
    """S_E' = H(DS_STMTROOT, S_E ‖ [m]) (04 §4.5)."""
    if not 0 <= m < P:
        raise ValueError("m")
    return H(DS_STMTROOT, list(se) + [m], PD)


def epoch_statement(se, epoch, se_prime, pd_agg):
    """D57: S_E ‖ limbs16(E) ‖ S_E' ‖ limbs16(pd_agg), 46 elements (13-element digests, D370)."""
    felts_from_bytes(pd_agg, 8)  # pd_agg must be a canonical digest
    st = list(se) + limbs_u64(epoch) + list(se_prime) + limbs16_bytes(pd_agg)
    assert len(st) == 46
    return st


def depth(m):
    """d(m) = max(1, ceil(log2 m)) for m >= 1."""
    if m < 1:
        raise ValueError("m >= 1")
    return max(1, (m - 1).bit_length())


# ---------------------------------------------------------------- m9 epoch proofs


def read_varint(b, pos):
    """Canonical LEB128 (spec README), at most u64."""
    v = 0
    shift = 0
    start = pos
    while True:
        if pos >= len(b):
            raise ValueError("truncated varint")
        byte = b[pos]
        pos += 1
        v |= (byte & 0x7F) << shift
        if not byte & 0x80:
            break
        shift += 7
        if shift > 63:
            raise ValueError("varint too long")
    if v >= 2**64:
        raise ValueError("varint > u64")
    if pos - start > 1 and b[pos - 1] == 0:
        raise ValueError("overlong varint")
    return v, pos


def write_varint(v):
    out = bytearray()
    while True:
        byte = v & 0x7F
        v >>= 7
        if v:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def payee_count(n):
    """P(n) = Σ_{k=K}^{d} ceil(n / 2^(k-1)) with d = max(2, 1 + ceil(log2 n)) and
    K = max(1, d - PAYEE_DEPTH) (04 §4.5.3, §4.5.7; no chain position, D145)."""
    d = max(2, 1 + (n - 1).bit_length())
    K = max(1, d - PAYEE_DEPTH)
    return sum(-(-n // 2 ** (k - 1)) for k in range(K, d + 1))


def decode_epoch_proof(b):
    """EpochProof (05 §5.10, D83): epoch ‖ n_leaves ‖ P(n_leaves) × pd ‖ system_id ‖ len ‖ proof.
    n_leaves is a u64 varint with 1 <= n_leaves <= 2^23; every pd a canonical digest (entries may
    repeat); anything else is malformed."""
    epoch, pos = read_varint(b, 0)
    n, pos = read_varint(b, pos)
    if not 1 <= n <= MAX_LEAF_COUNT:
        raise ValueError("n_leaves out of bounds")
    payees = []
    for _ in range(payee_count(n)):
        if pos + 52 > len(b):
            raise ValueError("truncated pd")
        pd = b[pos:pos + 52]
        felts_from_bytes(pd, 13)  # pd is a wide digest, 52 B (D338, D344, D369)
        pos += 52
        payees.append(pd)
    if pos >= len(b):
        raise ValueError("truncated system_id")
    system_id = b[pos]
    pos += 1
    ln, pos = read_varint(b, pos)
    if ln > MAX_EPOCH_PROOF_BYTES:
        raise ValueError("proof too long")
    if pos + ln > len(b):
        raise ValueError("truncated proof")
    proof = b[pos:pos + ln]
    pos += ln
    if pos != len(b):
        raise ValueError("trailing bytes")
    return epoch, n, payees, system_id, proof


def encode_epoch_proof(epoch, n, payees, system_id, proof):
    if len(payees) != payee_count(n):
        raise ValueError("list length != P(n)")
    return write_varint(epoch) + write_varint(n) + b"".join(payees) + bytes([system_id]) + write_varint(len(proof)) + proof


# ---------------------------------------------------------------- checks


def check_permutation(m1b):
    cases = []
    for i, tv in enumerate(CONST_VECTORS):
        cases.append(("constants[%d]" % i, PERMUTE(tv["input"]) == tv["output"], ""))
    for tv in m1b.get("permutation", []):
        cases.append((tv.get("name", "?"), PERMUTE(tv["input"]) == tv["output"], ""))
    report("permutation", cases)


def check_sponge12(m1b):
    cases = []
    for i, tv in enumerate(m1b["sponge12"]):
        got = sponge12(tv["input"])
        cases.append(("len=%d" % len(tv["input"]), got == tv["output"],
                      "got %s" % got if got != tv["output"] else ""))
    report("sponge12", cases)


def check_sponge(m1b):
    cases = []
    for tv in m1b["sponge"]:
        got = H(tv["ds"], tv["input"], tv["out_len"])
        cases.append(("ds=%d len=%d w=%d" % (tv["ds"], len(tv["input"]), tv["out_len"]),
                      got == tv["output"], "got %s" % got if got != tv["output"] else ""))
    # Permutation counts of 01 §1.2 (D368): ceil((2 + len) / 11), plus one squeeze for w = 13.
    # (len, w): ak/nk, ok, pd, cm, nf, rho, coinbase rho/rcm, s_i 2->2 / 8->2, statement-tree
    # node, S_E', R_h, rec_h, payee task / padded / unpadded, queue step.
    tab = ((9, 9), (19, 13), (17, 13), (35, 13), (18, 9), (10, 9), (5, 9), (78, 13), (132, 13),
           (26, 13), (14, 13), (51, 13), (78, 13), (13, 13), (26, 13), (39, 13), (26, 13))
    perms = [-(-(2 + n) // 11) + (w > 11) for n, w in tab]
    cases.append(("permutation table", perms == [1, 3, 3, 5, 2, 2, 1, 9, 14, 4, 3, 6, 9,
                                                 3, 4, 5, 4], "got %s" % perms))
    report("sponge", cases)


def statement_from_vector(sv):
    return tx_statement(
        sv["pool_id"],
        bytes.fromhex(sv["root"]),
        [bytes.fromhex(n) for n in sv["nullifiers"]],
        [bytes.fromhex(c) for c in sv["cm_out"]],
        int(sv["fee"]),
        bytes.fromhex(sv["txid"]),
    )


def check_statements(m1b):
    cases = []
    hashes = []
    for i, sv in enumerate(m1b["statements"]["statements"]):
        el = statement_from_vector(sv)
        tag = "stmt[%d] %d->2" % (i, len(sv["nullifiers"]))
        cases.append((tag + " elements", el == sv["elements"], "element mismatch"))
        # Hash from the vector's own elements so a packing bug does not mask a hash bug.
        h = felts_to_bytes(stmt_hash(sv["elements"])).hex()
        cases.append((tag + " hash", h == sv["hash"], "got %s" % h))
        hashes.append(stmt_hash(el))
    report("statements", cases)
    return hashes


def check_roots(m1b, hashes):
    cases = []
    z = empty_subtrees(3)
    # Z_1 = H(DS_STMTNODE, 0^26), written out: chunks [ds, 26, 0^9], 0^11, 0^6 at rate 11, then
    # the squeeze (D368).
    st = [0] * WIDTH
    for chunk in ([DS_STMTNODE, 26] + [0] * 9, [0] * 11, [0] * 6):
        st[:len(chunk)] = chunk
        st = PERMUTE(st)
    z1 = st[:11] + PERMUTE(st)[:2]
    cases.append(("Z_1 = H(DS_STMTNODE, 0^26) written out", z[1] == z1, ""))
    for rv in m1b["statements"]["roots"]:
        m = rv["m"]
        if m > len(hashes):
            cases.append(("m=%d" % m, False, "fewer statements than m"))
            continue
        se = statement_tree_root(hashes[:m])
        se_rec = statement_tree_root_recursive(hashes[:m])
        sep = statement_root(se, m)
        se_hex = felts_to_bytes(se).hex()
        sep_hex = felts_to_bytes(sep).hex()
        cases.append(("m=%d S_E" % m, se_hex == rv["merkle_root"], "got %s" % se_hex))
        cases.append(("m=%d S_E (D57 recursion order)" % m, se_rec == se, ""))
        cases.append(("m=%d S_E'" % m, sep_hex == rv["statement_root"], "got %s" % sep_hex))
    report("roots", cases)


def check_epoch_statement(m1b, hashes):
    cases = []
    pd = bytes(range(32))
    for m in (1, 2, 3, 5):
        se = statement_tree_root(hashes[:m])
        sep = statement_root(se, m)
        st = epoch_statement(se, 7, sep, pd)
        ok = (len(st) == 46 and st[:13] == se and st[13:17] == [7, 0, 0, 0]
              and st[17:30] == sep and all(0 <= v < 2**16 for v in st[30:])
              and b"".join(v.to_bytes(2, "little") for v in st[30:]) == pd)
        cases.append(("m=%d layout" % m, ok, ""))
    cases.append(("d(m)", [depth(m) for m in (1, 2, 3, 4, 5, 2**24)] == [1, 1, 2, 2, 3, 24], ""))
    cases.append(("limbs16(2^64-1)", limbs_u64(2**64 - 1) == [0xFFFF] * 4, ""))
    report("epoch_stmt", cases)


def depth_or_none(m):
    """d(m), or None where no epoch proof exists (m = 0 or m > 2^MAX_DEPTH)."""
    if m < 1:
        return None
    return depth(m)


def check_epoch_vectors(ev):
    """Recompute every output of the epoch-statement vectors from their inputs."""
    cases = []
    cases.append(("p", ev["p"] == P, ""))
    cases.append(("max_depth", ev["max_depth"] == MAX_DEPTH, ""))
    z = empty_subtrees(MAX_DEPTH)
    got = [felts_to_bytes(d).hex() for d in z]
    cases.append(("Z_0..Z_24", got == ev["zero_digests"],
                  "first mismatch at k=%s" % next((k for k, (a, b) in
                                                   enumerate(zip(got, ev["zero_digests"]))
                                                   if a != b), None)))
    for dv in ev["depth"]:
        m = dv["m"]
        cases.append(("d(%d)" % m, depth_or_none(m) == dv["d"], "got %s" % depth_or_none(m)))
    hashes = [felts_from_bytes(bytes.fromhex(h), PD) for h in ev["statement_hashes"]]
    for cv in ev["cases"]:
        m = cv["m"]
        name = "m=%d E=%s" % (m, cv["epoch"])
        if m > len(hashes):
            cases.append((name, False, "fewer hashes than m"))
            continue
        se = statement_tree_root(hashes[:m])
        sep = statement_root(se, m)
        pd = bytes.fromhex(cv["pd_agg"])
        st = epoch_statement(se, int(cv["epoch"]), sep, pd)
        cases.append((name + " S_E", felts_to_bytes(se).hex() == cv["tree_root"], ""))
        cases.append((name + " S_E (D57 recursion order)",
                      statement_tree_root_recursive(hashes[:m]) == se, ""))
        cases.append((name + " S_E'", felts_to_bytes(sep).hex() == cv["statement_root"], ""))
        cases.append((name + " d(m)", depth(m) == cv["depth"], ""))
        cases.append((name + " statement", st == cv["statement"],
                      "first mismatch at %s" % next((i for i, (a, b) in
                                                     enumerate(zip(st, cv["statement"]))
                                                     if a != b), None)))
    report("epoch_vectors", cases)


def check_epoch_proofs(m9):
    cases = []
    # Structural self-checks of the positional layout (spec-derived).
    pd = bytes(range(52))
    for n in (1, 2, 3, 64, 65, 2**23):
        b = encode_epoch_proof(9, n, [pd] * payee_count(n), 2, b"\x01\x02")
        cases.append(("layout n=%d round trip" % n, decode_epoch_proof(b) == (9, n, [pd] * payee_count(n), 2, b"\x01\x02"), ""))
    cases.append(("P(1), P(3), P(64), P(65), P(2^23) = 2, 6, 127, 70, 127",
                  [payee_count(n) for n in (1, 3, 64, 65, 2**23)] == [2, 6, 127, 70, 127], ""))
    for name, raw in (("n_leaves 0", write_varint(9) + write_varint(0) + b"\x02\x00"),
                      ("n_leaves 2^23 + 1", write_varint(9) + write_varint(2**23 + 1) + pd * 128 + b"\x02\x00"),
                      ("list one short", write_varint(9) + write_varint(3) + pd * 5 + b"\x02\x00"),
                      ("non-canonical pd", write_varint(9) + write_varint(1) + b"\xff" * 4 + pd[4:] + pd * 1 + b"\x02\x00")):
        try:
            decode_epoch_proof(raw)
            cases.append(("layout rejects " + name, False, "accepted"))
        except ValueError:
            cases.append(("layout rejects " + name, True, ""))
    for ev in m9.get("epoch_proof", []):
        if "n_leaves" not in ev or any(not isinstance(x, str) for x in ev.get("payees", [])):
            cases.append((ev["name"], False, "stale vector: superseded D77 layout (payees with units, no n_leaves); "
                                             "regenerate the file for the positional layout of 05 §5.10"))
            continue
        b = bytes.fromhex(ev["hex"])
        try:
            epoch, n, payees, sid, proof = decode_epoch_proof(b)
        except ValueError as e:
            cases.append((ev["name"], False, "decode: %s" % e))
            continue
        ok = (epoch == int(ev["epoch"]) and n == int(ev["n_leaves"])
              and [pd.hex() for pd in payees] == [x.lower() for x in ev["payees"]]
              and sid == int(ev["system_id"]) and proof.hex() == ev["proof"]
              and encode_epoch_proof(epoch, n, payees, sid, proof) == b)
        cases.append((ev["name"] + " fields", ok, ""))
        eid = hashlib.sha3_384(b"krado/v1/epoch" + b).hexdigest()  # D340
        cases.append((ev["name"] + " id", eid == ev["id"], "got %s" % eid))
    for ev in m9.get("epoch_proof_invalid", []):
        try:
            decode_epoch_proof(bytes.fromhex(ev["hex"]))
            cases.append(("invalid " + ev["name"], False, "accepted"))
        except ValueError:
            cases.append(("invalid " + ev["name"], True, ""))
    report("epoch_proof", cases)


def main():
    with open(M1B) as f:
        m1b = json.load(f)
    assert m1b["p"] == P
    check_permutation(m1b)
    check_sponge12(m1b)
    check_sponge(m1b)
    hashes = check_statements(m1b)
    check_roots(m1b, hashes)
    check_epoch_statement(m1b, hashes)
    if os.path.exists(M9):
        with open(M9) as f:
            check_epoch_proofs(json.load(f))
    # The D57 epoch-statement vectors were removed with the D57 relations (S4, D65 circuits).
    if os.path.exists(EPOCH_VECTORS):
        with open(EPOCH_VECTORS) as f:
            check_epoch_vectors(json.load(f))
    bad = 0
    for section, passed, total, fails in RESULTS:
        status = "PASS" if not fails else "FAIL"
        print("%s %-12s %d/%d" % (status, section, passed, total))
        for name, detail in fails:
            print("     mismatch: %s %s" % (name, detail))
        bad += len(fails)
    if bad:
        print("sponge12_check: %d mismatch(es)" % bad)
        return 1
    print("sponge12_check: all sections passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
