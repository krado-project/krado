"""Self-tests for kd_ref.chain / kd_ref.p2p (M9), built from the spec text only."""

import copy
import os
import random
import subprocess
import sys

from _path import REFIMPL_DIR, REPO_DIR, raises
import consensus_math as cmath_
from kd_ref import chain as ch
from kd_ref import epoch as epo
from kd_ref import p2p
from kd_ref import poseidon1 as p2
from kd_ref import poseidon1_fast as pf
from kd_ref import protocol as pr
from kd_ref.encoding import varint_encode
from kd_ref.merkle import leaf, merkle_root

P = p2.P
CHECKER = os.path.join(REFIMPL_DIR, "check_m9_vectors.py")
FILES = [
    os.environ.get("KD_M9_JSON") or os.path.join(REPO_DIR, "crates", "kd-consensus", "tests", "vectors", "m9.json"),
    os.environ.get("KD_M9_P2P_JSON") or os.path.join(REPO_DIR, "crates", "kd-p2p", "tests", "vectors", "m9_p2p.json"),
    os.environ.get("KD_M9_POW_JSON") or os.path.join(REPO_DIR, "crates", "kd-pow", "tests", "vectors", "m9_pow.json"),
]
DE = ch.DecodeError


def rnd_digest(rng, n_elems=9):  # digest 9 elements, wide 13 (D337, D369)
    return b"".join(rng.randrange(P).to_bytes(4, "little") for _ in range(n_elems))


def good_record(rng):
    """A full-address payload (pd ‖ X-Wing key) whose key passes the FIPS 203 check
    (canonical pd, every ML-KEM coefficient < q)."""
    coeffs = [rng.randrange(3329) for _ in range(768)]
    t = bytearray()
    for k in range(0, 768, 2):
        a, b = coeffs[k], coeffs[k + 1]
        t += bytes([a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4])
    ek = bytes(t) + bytes(rng.randrange(256) for _ in range(32))  # rho
    return rnd_digest(rng, 13) + ek + bytes(rng.randrange(256) for _ in range(32))


def make_tx(rng, shape=0, fc=(False, False), tier=0, anchor=0, nfs=None):
    kind = ch.make_kind(shape, list(fc), tier)
    outs = [ch.Output(rnd_digest(rng, 13), os.urandom(8), os.urandom(8),
                      os.urandom(1120) if fc[j] else None) for j in range(2)]
    nfs = nfs or [rnd_digest(rng) for _ in range(ch.N_IN[shape])]
    return ch.Tx(kind=kind, anchor=anchor, nullifiers=nfs, outputs=outs)


# ---------------------------------------------------------------- primitives

def test_fast_poseidon1_matches_reference():
    assert pf.self_check() >= 3
    rng = random.Random(3)
    pd = [rng.randrange(P) for _ in range(13)]
    assert ch.coinbase_cm(ch.felts_bytes(pd), 10 ** 6, 61, 2) == pr.coinbase_cm(pd, 10 ** 6, 61, 2)


def test_mlkem_ek_check():
    assert ch.mlkem768_ek_check(bytes(1184))
    bad = bytearray(1184)
    bad[0], bad[1] = 0x01, 0x0D          # coefficient 0 = 0xD01 = 3329 = q
    assert not ch.mlkem768_ek_check(bytes(bad))
    bad = bytearray(1184)
    bad[0], bad[1] = 0x00, 0x0D          # 3328 = q - 1
    assert ch.mlkem768_ek_check(bytes(bad))
    bad = bytearray(1184)
    bad[1150], bad[1151] = 0xF0, 0xFF    # last coefficient (767) = 0xfff
    assert not ch.mlkem768_ek_check(bytes(bad))
    bad = bytearray(1184)
    bad[1152:] = b"\xff" * 32            # rho is not checked
    assert ch.mlkem768_ek_check(bytes(bad))
    rng = random.Random(1)
    rec = good_record(rng)
    assert ch.xwing_pk_check(rec[52:]) and not ch.xwing_pk_check(rec[52:-1])
    assert not hasattr(ch, "registry_record_valid") and not hasattr(ch, "registry_key")  # D132


# ---------------------------------------------------------------- transactions

def test_tx_size_table_and_round_trip():
    rng = random.Random(5)
    # 03 §3.5 (D344, D372): 36-byte nullifiers, 52-byte cm
    cases = [((0, (False, False)), 211), ((0, (True, False)), 1331),
             ((0, (False, True)), 1331), ((1, (False, False)), 427),
             ((0, (True, True)), 2451), ((1, (True, True)), 2667)]
    assert ch.MAX_TX_LEN == 2667
    for (shape, fc), size in cases:
        for tier in range(4):
            tx = make_tx(rng, shape, fc, tier, anchor=rng.randrange(256))
            b = ch.encode_tx(tx)
            assert len(b) == size == ch.tx_size(shape, list(fc)) == ch.kind_size(tx.kind)
            assert ch.decode_tx(b) == tx
            assert tx.fee_tier == tier and tx.shape == shape and tx.first_contact == list(fc)
            assert ch.txid(b) == ch.sha3_labeled("txid", b)


def test_tx_decoder_rejections():
    rng = random.Random(6)
    b = ch.encode_tx(make_tx(rng))
    raises(DE, ch.decode_tx, b"")
    raises(DE, ch.decode_tx, b[:-1])
    raises(DE, ch.decode_tx, b + b"\x00")
    raises(DE, ch.decode_tx, b"\x02" + b[1:])
    raises(DE, ch.decode_tx, b"\x00" + b[1:])
    for bit in (0x08, 0x40, 0x80):   # bit 3: the former registry bit (D132)
        raises(DE, ch.decode_tx, b[:1] + bytes([b[1] | bit]) + b[2:])
    # bit 3 with a former registry record appended is still a decoding failure
    raises(DE, ch.decode_tx, b[:1] + bytes([b[1] | 0x08]) + b[2:] + good_record(rng))
    raises(ValueError, ch.encode_tx, ch.Tx(kind=0x08, anchor=0, nullifiers=make_tx(rng).nullifiers,
                                           outputs=make_tx(rng).outputs))
    # shape bit on a 2->2 body: too short for 8 nullifiers
    raises(DE, ch.decode_tx, b[:1] + bytes([b[1] | 1]) + b[2:])
    # first-contact bit without ciphertext
    raises(DE, ch.decode_tx, b[:1] + bytes([b[1] | 2]) + b[2:])
    # non-canonical nullifier element (= p) and cm element (= 2^31)
    nf_bad = b[:3] + P.to_bytes(4, "little") + b[7:]
    raises(DE, ch.decode_tx, nf_bad)
    cm_off = 3 + 72 + 40   # element 10 of the first cm
    raises(DE, ch.decode_tx, b[:cm_off] + (1 << 31).to_bytes(4, "little") + b[cm_off + 4:])


def test_witness():
    w = ch.Witness([(1, b"\x01\x02\x03")])
    b = ch.encode_witness(w)
    assert b == bytes([1, 1, 3, 1, 2, 3])
    assert ch.decode_witness(b) == w and ch.witness_v1_format(w)
    assert not ch.witness_v1_format(ch.decode_witness(b"\x00"))
    assert not ch.witness_v1_format(ch.decode_witness(bytes([2, 1, 0, 1, 0])))
    assert not ch.witness_v1_format(ch.decode_witness(bytes([1, 2, 0])))
    raises(DE, ch.decode_witness, bytes([5]) + bytes([1, 0]) * 5)        # > 4 proofs
    raises(DE, ch.decode_witness, bytes([1, 1, 0x80, 0x00]))             # overlong varint
    raises(DE, ch.decode_witness, bytes([1, 1]) + varint_encode(1024 * 1024 + 1))
    raises(DE, ch.decode_witness, b + b"\x00")
    raises(DE, ch.decode_witness, b[:-1])
    big = ch.Witness([(1, bytes(1024 * 1024))])
    assert ch.decode_witness(ch.encode_witness(big)) == big
    raises(ch.ValidityError, ch.check_witness_v1, w, 540_673, 0)
    ch.check_witness_v1(w, 540_672, 0)


def test_coinbase():
    rng = random.Random(7)
    cb = ch.Coinbase(height=300, outputs=[(rnd_digest(rng, 13), 10 ** 6), (rnd_digest(rng, 13), 0)],
                     extra_nonce=b"abc")
    b = ch.encode_coinbase(cb)
    assert b[:3] == bytes([1]) + varint_encode(300) and ch.decode_coinbase(b) == cb
    raises(DE, ch.decode_coinbase, b + b"\x00")
    raises(DE, ch.decode_coinbase, b"\x02" + b[1:])
    raises(DE, ch.decode_coinbase, bytes([1, 0x80, 0x00, 0, 0]))         # overlong height
    raises(DE, ch.decode_coinbase, bytes([1, 0]) + varint_encode(1025))
    raises(DE, ch.decode_coinbase, bytes([1, 0, 0, 0, 65]) + bytes(65))
    assert ch.decode_coinbase(bytes([1, 0, 0, 0, 64]) + bytes(64)).extra_nonce == bytes(64)
    raises(DE, ch.decode_coinbase, bytes([1, 0, 1]) + b"\xff" * 52 + bytes([1, 0, 0]))
    # 1024 outputs and no claims
    big = ch.Coinbase(height=ch.U64_MAX, outputs=[(bytes(52), ch.U64_MAX)] * 1024, extra_nonce=bytes(64))
    assert len(ch.encode_coinbase(big)) == 63_567
    # the claims section (03 §3.6, D83): one n_leaves varint per claim, 1 <= n <= 2^23
    outs = [(rnd_digest(rng, 13), 0)] * 2 + [(rnd_digest(rng, 13), 2 ** 20)] * 70 + [(rnd_digest(rng, 13), 7)]
    cc = ch.Coinbase(height=9, outputs=outs, extra_nonce=b"", claims=[1, 65])
    cb_b = ch.encode_coinbase(cc)
    assert ch.decode_coinbase(cb_b) == cc and ch.n_payee_outputs(cc) == 2 + 70     # D145
    assert ch.payee_section_size(cc) == 1 + 1 + 1 + 2 * 53 + 70 * 55
    assert ch.payee_section_size(ch.Coinbase(height=1, outputs=[(bytes(52), 10 ** 6)])) == 1
    for claims in ([0], [2 ** 23 + 1], [1] * 5, [2 ** 64 - 1]):
        raises(DE, ch.decode_coinbase, ch.encode_coinbase(ch.Coinbase(height=1, outputs=[], claims=claims)))
    ok = ch.encode_coinbase(ch.Coinbase(height=1, outputs=[], claims=[2 ** 23]))
    assert ch.decode_coinbase(ok).claims == [2 ** 23]
    raises(DE, ch.decode_coinbase, bytes([1, 1, 0, 1, 0x81, 0x00, 0]))     # overlong n_leaves
    raises(DE, ch.decode_coinbase, bytes([1, 1, 0, 2, 1]))                 # claim list truncated
    assert ch.decode_coinbase(bytes([1, 1, 0, 1, 1, 0])).claims == [1]
    # the largest coinbase of 03 §3.6: 63 583 B (1 024 outputs, 4 claims; D344, D372), within the bounds
    big2 = ch.Coinbase(height=ch.U64_MAX, outputs=[(bytes(52), ch.U64_MAX)] * 1024, extra_nonce=bytes(64),
                       claims=[2 ** 23] * 4)
    assert len(ch.encode_coinbase(big2)) == 63_583 and ch.decode_coinbase(ch.encode_coinbase(big2)) == big2
    # the payee section of one claim is at most 4 + 127 * 62 = 7 878 B (05 §5.8, D145, D344, D372)
    one = ch.Coinbase(height=1, outputs=[(bytes(52), ch.U64_MAX)] * 127, claims=[2 ** 23])
    assert ch.payee_section_size(one) == 1 + 7_878


def test_header_and_epoch_proof():
    rng = random.Random(8)
    m64, m128 = 2 ** 64 - 1, 2 ** 128 - 1
    h = ch.Header(height=m64, timestamp=m64, prev_id=os.urandom(48), tx_root=os.urandom(48),
                  witness_root=os.urandom(48), state_root=rnd_digest(rng, 13), epoch_root=os.urandom(48),
                  weight=m64, fees=m128, generated=m128, epochs_proven=m64, nonce=m64)
    b = ch.encode_header(h)
    assert len(b) == 331 and ch.decode_header(b) == h       # 05 §5.2 (D67, D344, D372): at most 331 B
    raises(DE, ch.decode_header, b"\x00" + b[1:])
    raises(DE, ch.decode_header, b[:-1])
    raises(DE, ch.decode_header, b + b"\x00")
    off = 1 + 10 + 10 + 144
    raises(DE, ch.decode_header, b[:off] + b"\xff\xff\xff\xff" + b[off + 4:])
    fees_at = off + 52 + 48 + 10
    raises(DE, ch.decode_header, b[:fees_at] + b"\xff" * 18 + b"\x04" + b[fees_at + 19:])  # fees > u128
    raises(DE, ch.decode_header, b[:fees_at] + b"\x80\x00" + b[fees_at + 19:])            # overlong
    # EpochProof (05 §5.10, D83): epoch, n_leaves, P(n_leaves) x pd, system_id, len, bytes
    for n in (1, 2, 3, 64, 65, 1000, 2 ** 23):
        pds = [rnd_digest(rng, 13) for _ in range(ch.epo.payee_count(n))]
        ep = ch.EpochProof(epoch=3, n_leaves=n, payees=pds, system_id=2, proof=b"xyz")
        eb = ch.encode_epoch_proof(ep)
        assert ch.decode_epoch_proof(eb) == ep
        assert len(eb) == 1 + len(varint_encode(n)) + 52 * len(pds) + 1 + 1 + 3
        raises(DE, ch.decode_epoch_proof, eb + b"\x00")                      # trailing byte
        head = varint_encode(3) + varint_encode(n)
        tail = b"\x02\x03xyz"
        raises(DE, ch.decode_epoch_proof, head + b"".join(pds[:-1]) + tail)   # one entry short
        # one entry too many: an extra 0xff entry, so that its bytes cannot be read as a valid
        # system_id ‖ len prefix by chance (a random extra pd decodes when its byte 1 equals the
        # remaining length, e.g. n = 2 with 44-byte entries)
        raises(DE, ch.decode_epoch_proof, head + b"".join(pds) + b"\xff" * 52 + tail)
        # a well-formed extra pd (canonical elements) whose bytes read as system_id = 2,
        # len = 5: the list is read to its end and the rest of the input must be refused as
        # trailing data, not by the element or varint checks that stop the 0xff entry
        try:
            ch.decode_epoch_proof(head + b"".join(pds) + b"\x02\x05" + bytes(50) + tail)
            raise AssertionError("one well-formed entry too many decoded")
        except DE as e:
            assert "trailing" in str(e), e
        bad = head + b"".join(pds[:-1]) + b"\x01\x00\x00\x7f" + bytes(48) + tail   # element 0 = p
        raises(DE, ch.decode_epoch_proof, bad)
    for n in (0, 2 ** 23 + 1, 2 ** 64 - 1):
        raises(DE, ch.decode_epoch_proof, varint_encode(1) + varint_encode(n) + bytes(52 * 128) + b"\x02\x00")
    raises(DE, ch.decode_epoch_proof, varint_encode(1) + b"\x81\x00" + bytes(132) + b"\x02\x00")  # overlong n
    raises(ValueError, ch.encode_epoch_proof, ch.EpochProof(1, 1, [bytes(52)] * 1, 2, b""))
    # the former chain position (D145): P(1) = 2, a third entry is not a list of n = 1
    raises(ValueError, ch.encode_epoch_proof, ch.EpochProof(1, 1, [bytes(52)] * 3, 2, b""))
    one = varint_encode(1) + varint_encode(1) + bytes(104)
    assert ch.decode_epoch_proof(one + b"\x02\x00").payees == [bytes(52)] * 2
    raises(DE, ch.decode_epoch_proof, one + b"\x02" + varint_encode(2_000_001))
    # the largest EpochProof object: 3 962 540 B (06 §6.7, D126; P(2^23) = 127, D145; 52-byte pd, D372)
    big = ch.EpochProof(2 ** 64 - 1, 2 ** 23, [bytes(52)] * 127, 2, bytes(3_955_917))
    assert len(ch.encode_epoch_proof(big)) == ch.MAX_EPOCH_PROOF_OBJECT == 3_962_540
    # the digest order is by field elements, the last element first (not byte order, D82)
    lo, hi = bytes(48) + (255).to_bytes(4, "little"), bytes(48) + (256).to_bytes(4, "little")
    assert lo > hi and ch.digest_order_key(lo) < ch.digest_order_key(hi)


def test_body_and_witness_body():
    rng = random.Random(9)
    cb = ch.encode_coinbase(ch.Coinbase(height=5, outputs=[]))
    txs = [ch.encode_tx(make_tx(rng)) for _ in range(3)]
    eps = [ch.encode_epoch_proof(ch.EpochProof(i, 1, [bytes(52)] * 2, 1, b"p")) for i in range(5)]
    body = ch.encode_body(cb, txs, eps)
    d = ch.decode_body(body)
    assert d.tx_bytes == txs and d.epoch_proof_bytes == eps and d.coinbase_bytes == cb
    raises(ch.ValidityError, ch.check_body_v1, d)          # n_ep 5 > 4
    ch.check_body_v1(ch.decode_body(ch.encode_body(cb, txs, eps[:4])))
    raises(DE, ch.decode_body, ch.encode_body(cb, [], [eps[0]] * 17))
    assert len(ch.decode_body(ch.encode_body(cb, [], [eps[0]] * 16)).epoch_proofs) == 16
    raises(DE, ch.decode_body, cb + varint_encode(10 ** 6 + 1))
    raises(DE, ch.decode_body, body + b"\x00")
    raises(DE, ch.decode_body, cb + b"\x80\x00\x00")       # overlong n_tx
    w = ch.encode_witness(ch.Witness([(1, b"ab")]))
    ws, wb = ch.decode_witness_body(w * 3, 3)
    assert wb == [w] * 3
    raises(DE, ch.decode_witness_body, w * 3, 2)
    raises(DE, ch.decode_witness_body, w * 2, 3)
    assert ch.decode_witness_body(b"", 0) == ([], [])


def test_roots_and_genesis():
    assert merkle_root([]) == ch.sha3_labeled("root", bytes(8) + bytes(48))
    g = ch.build_genesis(1_800_000_000, bytes(range(32)))
    hdr = ch.decode_header(g["header"])
    body = ch.decode_body(g["body"])
    assert hdr.height == 0 and hdr.timestamp == 1_800_000_000 and hdr.prev_id == bytes(48) and hdr.nonce == 0
    assert body.coinbase.extra_nonce == bytes(range(32)) and body.coinbase.outputs == [] and body.txs == []
    assert hdr.tx_root == merkle_root([leaf(ch.coinbase_hash(body.coinbase_bytes))])
    assert hdr.witness_root == merkle_root([]) == hdr.epoch_root
    assert hdr.state_root == ch.felts_bytes(ch.d65().genesis_constants()["R_0"])
    assert hdr.fees == hdr.generated == hdr.epochs_proven == 0
    assert g["block_id"] == ch.sha3_labeled("block", g["header"])
    assert len(g["header"]) == 1 + 1 + 5 + 48 * 4 + 52 + 2 + 1 + 1 + 1 + 8
    # weight is the smallest fixed point of block_weight (05 §5.11)
    assert hdr.weight == 16 * (len(g["header"]) + len(g["coinbase"]) - 1)


def test_anchor_resolution():
    W = 100
    assert ch.resolve_anchor(0, 0, W) is None
    assert ch.resolve_anchor(1, 0, W) == 0
    assert ch.resolve_anchor(1, 1, W) is None
    assert ch.resolve_anchor(100, 0, W) == 0          # window [0, 99]
    assert ch.resolve_anchor(101, 0, W) is None       # window [1, 100]
    assert ch.resolve_anchor(101, 100, W) == 100
    assert ch.resolve_anchor(300, 200, W) == 200      # window [200, 299]
    assert ch.resolve_anchor(300, 199, W) is None
    assert ch.resolve_anchor(300, 43, W) == 299       # 299 mod 256 = 43
    assert ch.resolve_anchor(257, 0, W) == 256
    for h in range(0, 700, 7):
        for a in range(256):
            lo = max(0, h - W)
            naive = [x for x in range(lo, h) if x % 256 == a]
            assert len(naive) <= 1
            assert ch.resolve_anchor(h, a, W) == (naive[0] if naive else None), (h, a)


def test_anchor_resolution_window_edge():
    # h' = h - W is inside the window; h - W - 1 is not.
    assert ch.resolve_anchor(1000, (1000 - 100) % 256, 100) == 900
    assert ch.resolve_anchor(1000, (1000 - 101) % 256, 100) is None


def test_mtp_and_timestamps():
    gt = 1_800_000_000
    assert ch.mtp([gt]) == gt
    assert not ch.timestamp_valid([gt], gt) and ch.timestamp_valid([gt], gt + 1)
    assert not ch.timestamp_valid([gt], 2 ** 40) and ch.timestamp_valid([gt], 2 ** 40 - 1)
    ts = [gt + 120 * i for i in range(30)]
    assert ch.mtp(ts) == sorted(ts[-11:])[5]
    assert ch.mtp([5, 1]) == 5                  # n = 2 -> index 1 of [1, 5]
    assert ch.mtp([3, 9, 1, 7]) == 7            # sorted [1,3,7,9], index 2


def test_pow_and_seed_height():
    assert ch.pow_valid(bytes(32), 0)
    assert ch.pow_valid(b"\x01" + bytes(31), 1) and not ch.pow_valid(b"\x02" + bytes(31), 1)
    assert not ch.pow_valid(bytes(31) + b"\x01", 1 << 247) and ch.pow_valid(bytes(31) + b"\x01", 1 << 248)
    assert ch.seed_height(0) == 0 and ch.seed_height(2112) == 0
    assert ch.seed_height(2113) == 2048 and ch.seed_height(4160) == 2048 and ch.seed_height(4161) == 4096


def test_weights_fees_reward_supply():
    k = ch.make_kind(0, [False, False], 0)
    assert ch.nominal_weight(k) == 16 * 211 + -(-540_672 // 4)
    k8 = ch.make_kind(1, [False, False], 3)
    assert ch.nominal_weight(k8) == 16 * 427 + -(-653_312 // 4)
    assert ch.implied_fee(k8, 7) == 1000 * 7 * ch.nominal_weight(k8)
    rs = ch.reward_split(5, 0, 1000, 3, 4_000_001, 4_000_000, slow_start=10)
    b = cmath_.base(5, 0, slow_start=10)
    bp = cmath_.penalty(b, 4_000_001, 4_000_000)
    assert rs["base"] == b and rs["base_after_penalty"] == bp < b
    assert rs["agg"] == 3 * bp // 100 + 500 and rs["miner"] == bp + 1000 - rs["agg"] + 3
    raises(ch.ValidityError, ch.reward_split, 5, 0, 0, 0, 8_000_001, 4_000_000)
    assert ch.supply_next(10, 5, 20, 2, 0) is None and ch.supply_next(10, 5, 3, 2, 1) == 13
    rng = random.Random(4)
    for _ in range(200):
        vals = [rng.randrange(10 ** 7) for _ in range(rng.randrange(0, 30))]
        w = rng.choice([1, 2, 5, 11, 100])
        assert ch.padded_median(vals, w, 4_000_000) == cmath_.padded_median(vals, w, 4_000_000)


# ---------------------------------------------------------------- note tree

def _naive_root(leaves, depth):
    level = [list(x) for x in leaves] + [[0] * 13] * ((1 << depth) - len(leaves))
    for _ in range(depth):
        level = [p2.h2(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def test_note_tree_small_against_naive():
    rng = random.Random(11)
    depth = 4
    leaves = [[rng.randrange(P) for _ in range(13)] for _ in range(11)]
    t = ch.NoteTree(depth)
    assert t.root() == _naive_root([], depth) == ch.empty_roots(depth)[depth]
    for n in range(1, 12):
        t.append(leaves[n - 1])
        assert t.root() == _naive_root(leaves[:n], depth), n
    levels = ch.tree_levels(leaves, depth)
    assert ch.tree_root_from_levels(levels, depth) == t.root()
    for pos in range(11):
        path = ch.auth_path(levels, pos, depth)
        assert ch.root_from_path(leaves[pos], pos, path) == t.root()
    full = ch.NoteTree(2)
    for x in leaves[:4]:
        full.append(x)
    assert full.root() == _naive_root(leaves[:4], 2)
    raises(ch.ValidityError, full.append, leaves[4])


def test_note_tree_depth32():
    E = ch.empty_roots(32)
    assert E == [list(x) for x in pr.empty_roots(32)]
    t = ch.NoteTree()
    assert t.root() == E[32]
    rng = random.Random(12)
    leaves = [[rng.randrange(P) for _ in range(13)] for _ in range(5)]
    for x in leaves:
        t.append(x)
    expect = p2.h2(p2.h2(p2.h2(leaves[0], leaves[1]), p2.h2(leaves[2], leaves[3])),
                   p2.h2(p2.h2(leaves[4], E[0]), E[1]))
    for k in range(3, 32):
        expect = p2.h2(expect, E[k])
    assert t.root() == expect


# ---------------------------------------------------------------- chain state

DEV = dict(ch.MAINNET_PARAMS, slow_start=10, epoch_len=5, coinbase_maturity=3, epoch_min_depth=2)
DEV_D65 = {"slow_start": 10, "epoch_len": 5, "coinbase_maturity": 3, "epoch_min_depth": 2}
GT = 1_800_000_000
BH = bytes(range(32, 64))  # a Bitcoin block hash: 32 B (not a krado id)


def mock_verifier(ep, statement):
    """Mock epoch-proof verification: the proof bytes are the encoded chain statement."""
    return bytes(ep.proof) == epo.statement_bytes(statement)


class Builder:
    """Builds valid blocks with the same rules (internal consistency only): header fields
    from the D65 reference's economics (weight fixed point, full claim), state_root from a
    copy of the reference state, epoch proofs as mock chain statements with random
    positional payee lists."""

    def __init__(self, rng):
        self.rng = rng
        self.st = ch.ChainState(DEV, GT, BH, DEV_D65, epoch_proof_verifier=mock_verifier)
        g = ch.build_genesis(GT, BH)
        self.st.apply(g["header"], g["body"], b"")

    def block(self, n_tx=0, ts=None, mutate=None, cb_delta=0, cb_v=None, nfs=None, claim=0, tamper=None):
        st, rng = self.st, self.rng
        h = st.height
        txs = [make_tx(rng, anchor=(h - 1) % 256, nfs=nfs) for _ in range(n_tx)]
        tbs = [ch.encode_tx(t) for t in txs]
        wbs = [ch.encode_witness(ch.Witness([(1, b"proof")])) for _ in txs]
        nominals = [st._nominal(t.kind) for t in txs]
        fees = sum(st.fee_tiers[t.fee_tier] * st.eco.rows[ch.resolve_anchor(h, t.anchor)]["F_min"] * nw
                   for t, nw in zip(txs, nominals))
        G = st.eco.headers[-1]["generated"]
        ep_prev = st.eco.headers[-1]["epochs_proven"]
        pd = rnd_digest(rng, 13)
        tids = [ch.txid(t) for t in tbs]
        wids = [ch.wtxid(t, w) for t, w in zip(tbs, wbs)]
        # epoch proofs: n = n(E), a random positional list, the mock proof = the chain statement
        eps = []
        for i in range(claim):
            E = ep_prev + i
            n = st.leaf_counts[E]
            ep = ch.EpochProof(E, n, [rnd_digest(rng, 13) for _ in range(epo.payee_count(n))], 2, b"")
            ep.proof = epo.statement_bytes(st.chain_statement(ep))
            eps.append(ep)
        hdr = ch.Header(height=h, timestamp=ts if ts is not None else GT + 120 * h, prev_id=st.ids[-1],
                        tx_root=b"", witness_root=ch.witness_root(wids), state_root=bytes(52),
                        epoch_root=b"", weight=0, fees=fees, generated=G,
                        epochs_proven=ep_prev + claim, nonce=h)
        for _ in range(16):
            _, row = st.eco.peek(ch.encode_header(dict_free(hdr)))
            v = cb_v if cb_v is not None else row["miner_cap"] + cb_delta
            outs = []
            for i, ep in enumerate(eps):
                outs += list(zip(ep.payees, epo.payee_split(row["claims"][i]["payout"], ep.n_leaves)))
            outs.append((pd, v))
            cb = ch.Coinbase(height=h, outputs=outs, extra_nonce=b"x", claims=[ep.n_leaves for ep in eps])
            teps = copy.deepcopy(eps)
            if tamper:
                tamper(teps, cb)
            hdr.generated = G + sum(x for _, x in cb.outputs) - fees + row["agg"] - row["claimed"]
            ebs = [ch.encode_epoch_proof(e) for e in teps]
            hdr.epoch_root = ch.epoch_root([ch.epoch_proof_id(e) for e in ebs])
            cbb = ch.encode_coinbase(cb)
            w = ch.block_weight(len(ch.encode_header(dict_free(hdr))), cb, len(cbb), nominals, claim,
                                DEV["perm_mult"], DEV["epoch_proof_weight"])
            if w == hdr.weight:
                break
            hdr.weight = w
        hdr.tx_root = ch.tx_root(ch.coinbase_hash(cbb), tids)
        s2 = copy.deepcopy(st.state)
        try:
            root = s2.apply_block(h, [([tuple(ch.digest_felts(x)) for x in t.nullifiers],
                                       tuple(tuple(ch.digest_felts(o.cm)) for o in t.outputs))
                                      for t in txs],
                                  [(tuple(ch.digest_felts(a)), b) for a, b in cb.outputs])
            hdr.state_root = ch.felts_bytes(root)
        except ValueError:
            pass  # an invalid transaction set: the block is rejected anyway
        parts = [ch.encode_header(hdr), ch.encode_body(cbb, tbs, ebs), b"".join(wbs)]
        if mutate:
            parts = mutate(parts)
        return parts

    def commit(self, n_tx=0, **kw):
        return self.st.apply(*self.block(n_tx, **kw))


def dict_free(hdr):
    """A header with placeholder roots (48 bytes) for sizing and economics."""
    return ch.Header(**dict(hdr.__dict__, tx_root=hdr.tx_root or bytes(48),
                            epoch_root=hdr.epoch_root or bytes(48)))


def test_chain_state_valid_chain():
    b = Builder(random.Random(21))
    outs = [b.commit(n_tx=(i % 3)) for i in range(12)]
    st = b.st
    assert st.height == 13
    # 9 matured coinbases (h = 4..12) and two outputs per transaction
    assert st.state.notes.count == sum(o["n_tx"] for o in outs) * 2 + 9
    assert st.state.nfs.count == 1 + 2 * sum(o["n_tx"] for o in outs)
    for o in outs:
        assert o["f_min"] >= 1 and o["k"] == 0
    # full claims: G grows by base' per block (05 §5.7)
    assert st.eco.headers[-1]["generated"] == sum(r["base_p"] for r in st.eco.rows[1:])


def _expected_leaf_count(st, E):
    """n(E) from the blocks as stored by the chain state, assembled here (05 §5.10)."""
    L, cm = DEV["epoch_len"], DEV["coinbase_maturity"]
    blocks = []
    for h in range(1 if E == 0 else E * L, (E + 1) * L):
        m = st.n_out[h - cm] if h >= cm else 0
        blocks.append((m, st.shapes[h], st.n_out[h]))
    return epo.leaf_count(blocks)


def test_chain_state_with_claims():
    b = Builder(random.Random(24))
    b.commit(n_tx=0)
    for i in range(5):                                   # heights 2..6
        b.commit(n_tx=(i % 3))
    r = b.commit(n_tx=1, claim=1)                        # h = 7 claims epoch 0 (last(0) = 4, +2)
    assert r["k"] == 1 and r["n_leaves"] == [b.st.leaf_counts[0]]
    for i in range(9):                                   # heights 8..16 (coinbase of 7 matures at 10)
        b.commit(n_tx=1 + i % 2)
    r = b.commit(n_tx=2, claim=2)                        # h = 17 claims epochs 1 and 2 (last(2) = 14)
    assert r["k"] == 2 and r["n_leaves"] == [b.st.leaf_counts[1], b.st.leaf_counts[2]]
    st = b.st
    assert [E for _, E, _ in st.statements] == [0, 1, 2]
    for _, E, s in st.statements:
        assert st.leaf_counts[E] == _expected_leaf_count(st, E)
        assert s[56] == st.leaf_counts[E] and s[57] == epo.tree_depth(s[56]) and len(s) == 58
        assert tuple(s[30:43]) == epo.VK_C and s[:4] == epo.limbs16_u64(E)
    # a block's coinbase pays one output per payee position, then the miner
    body = ch.decode_body(b.block(claim=0)[1])
    assert body.coinbase.claims == []


def test_chain_state_claim_rejections():
    def fresh():
        bb = Builder(random.Random(25))
        bb.commit(n_tx=0)
        for i in range(5):
            bb.commit(n_tx=1)
        return bb

    def expect_invalid(tamper=None, **kw):
        bb = fresh()
        parts = bb.block(n_tx=1, claim=1, tamper=tamper, **kw)
        raises((ch.ValidityError, ch.DecodeError, ValueError), bb.st.apply, *parts)

    bb = fresh()
    bb.st.apply(*bb.block(n_tx=1, claim=1))               # the untampered block is valid

    def wrong_n(eps, cb):                                 # n_leaves = n(E) + 1 everywhere, consistent
        n = eps[0].n_leaves + 1
        eps[0].n_leaves = n
        eps[0].payees = [bytes(52)] * epo.payee_count(n)
        cb.claims = [n]
        cb.outputs = [(bytes(52), 0)] * epo.payee_count(n) + cb.outputs[-1:]
    expect_invalid(wrong_n)

    def coinbase_n(eps, cb):                              # coinbase leaf count != the proof's
        cb.claims = [eps[0].n_leaves + 1]
    expect_invalid(coinbase_n)

    def swap_pd(eps, cb):                                 # payee outputs not in positional order
        o = cb.outputs
        o[0], o[1] = (o[1][0], o[0][1]), (o[0][0], o[1][1])
    expect_invalid(swap_pd)

    def split(eps, cb):                                   # one unit moved between two positions
        o = cb.outputs
        if o[0][1] == 0:
            o[0], o[1] = (o[0][0], 1), (o[1][0], o[1][1] - 1)
        else:
            o[0], o[1] = (o[0][0], o[0][1] - 1), (o[1][0], o[1][1] + 1)
    expect_invalid(split)

    def short(eps, cb):                                   # n_out < P(n): last payee folded into the miner
        o = cb.outputs
        p = epo.payee_count(eps[0].n_leaves)
        cb.outputs = o[:p - 1] + [(o[-1][0], o[-1][1] + o[p - 1][1])]
    expect_invalid(short)

    def proof(eps, cb):                                   # mock proof != chain statement
        eps[0].proof = eps[0].proof[:-1] + b"\x01"
    expect_invalid(proof)

    def pd_list(eps, cb):                                 # the proof's list differs from the outputs
        eps[0].payees = eps[0].payees[1:] + eps[0].payees[:1]
    expect_invalid(pd_list)

    def epoch(eps, cb):
        eps[0].epoch = 1
    expect_invalid(epoch)

    def sid(eps, cb):
        eps[0].system_id = 1
    expect_invalid(sid)


def test_body_rule_5_direct():
    """check_coinbase_payees on hand-made coinbases (05 §5.4 rule 5, §5.7)."""
    rng = random.Random(26)
    VE = ch.ValidityError
    pds1 = [rnd_digest(rng, 13) for _ in range(2)]    # P(1) = 2 (D145)
    pds2 = [rnd_digest(rng, 13) for _ in range(6)]    # P(3) = 6
    ep1 = ch.EpochProof(4, 1, pds1, 2, b"")
    ep2 = ch.EpochProof(5, 3, pds2, 2, b"")
    miner = (rnd_digest(rng, 13), 10 ** 6)
    assert epo.payee_split(13, 1) == [2, 11]
    outs = list(zip(pds1, [2, 11])) + list(zip(pds2, epo.payee_split(1000, 3))) + [miner]
    cb = ch.Coinbase(height=9, outputs=outs, claims=[1, 3])
    total = 13 + 1000 + 10 ** 6
    ch.check_coinbase_payees(cb, 2, [13, 1000], total, [ep1, ep2], [1, 3])
    ch.check_coinbase_payees(cb, 2, [13, 1000], total)          # sync exception: no proofs, no n(E)
    raises(VE, ch.check_coinbase_payees, cb, 1, [13], total)     # n_claims != k_h
    raises(VE, ch.check_coinbase_payees, cb, 2, [13, 1000], total + 1)
    raises(VE, ch.check_coinbase_payees, cb, 2, [13, 1000], total, None, [1, 4])
    raises(VE, ch.check_coinbase_payees, cb, 2, [13, 1000], total, [ep1, ch.EpochProof(5, 2, pds2[:3], 2, b"")])
    raises(VE, ch.check_coinbase_payees, cb, 2, [14, 999], total)  # split of other payouts
    # no miner output is fine; a payee output of value 0 is fine; a short coinbase is not
    cb0 = ch.Coinbase(height=9, outputs=list(zip(pds1, [0, 0])), claims=[1])
    ch.check_coinbase_payees(cb0, 1, [0], 0, [ep1], [1])
    raises(VE, ch.check_coinbase_payees, ch.Coinbase(height=9, outputs=outs[:1], claims=[1]), 1, [13], 2)
    raises(VE, ch.check_coinbase_payees, ch.Coinbase(height=9, outputs=outs[:2] + [(miner[0], 10 ** 6 - 1)],
                                                     claims=[1]), 1, [13], 13 + 10 ** 6 - 1)
    # the former chain position (D145): the old split [2, 6, 5] of n = 1 with a third payee
    # output is not the split of P(1) = 2 positions
    old = ch.Coinbase(height=9, outputs=list(zip(pds1 + [pds1[1]], [2, 6, 5])) + [miner], claims=[1])
    raises(VE, ch.check_coinbase_payees, old, 1, [13], 13 + 10 ** 6, [ep1], [1])
    # one output per position also where positions share a pd
    same = ch.Coinbase(height=9, outputs=[(pds1[0], v) for v in (2, 11)], claims=[1])
    ch.check_coinbase_payees(same, 1, [13], 13, [ch.EpochProof(4, 1, [pds1[0]] * 2, 2, b"")], [1])
    # block weight: the payee section (n_claims byte, leaf counts, payee outputs) is not weighed
    cbb = ch.encode_coinbase(cb)
    w = ch.block_weight(100, cb, len(cbb), [7], 2)
    assert w == 16 * (100 + 1 + 1 + 1 + 52 + 3 + 1) + 7 + 2 * 1_200_000
    assert ch.payee_section_size(cb) == len(cbb) - (1 + 1 + 1 + 52 + 3 + 1)


def test_chain_state_rejections():
    def fresh():
        bb = Builder(random.Random(22))
        bb.commit(n_tx=0)  # block 1 cannot pay fees: fees_h <= G(h) = 0 (D82)
        for _ in range(3):
            bb.commit(n_tx=1)
        return bb

    def expect_invalid(fn_kwargs, mutate=None):
        bb = fresh()
        parts = bb.block(**fn_kwargs, mutate=mutate)
        raises((ch.ValidityError, ch.DecodeError, ValueError), bb.st.apply, *parts)

    expect_invalid({"ts": GT})                                           # timestamp <= MTP
    expect_invalid({"ts": 2 ** 40})
    expect_invalid({"cb_v": 10 ** 6 - 1})                                # below MIN_COINBASE_OUTPUT
    expect_invalid({"cb_delta": 1})                                      # above miner_cap (rule 4)
    expect_invalid({"n_tx": 2, "nfs": [rnd_digest(random.Random(5))] * 2})  # duplicate nullifiers
    expect_invalid({}, mutate=lambda p: [p[0][:-9] + b"\x05" + p[0][-8:], p[1], p[2]])  # epochs_proven
    expect_invalid({"n_tx": 1}, mutate=lambda p: [p[0], p[1], p[2] + b"\x00"])          # witness trailing
    # fees_h <= G(h) (D82): block 1 has G(1) = 0
    b1 = Builder(random.Random(23))
    raises(ch.ValidityError, b1.st.apply, *b1.block(n_tx=1))
    bb = fresh()
    parts = bb.block()
    hdr = ch.decode_header(parts[0])
    hdr.prev_id = bytes(48)
    raises(ch.ValidityError, bb.st.apply, ch.encode_header(hdr), parts[1], parts[2])
    bb = fresh()
    parts = bb.block()
    hdr = ch.decode_header(parts[0])
    hdr.state_root = bytes(52)
    raises(ch.ValidityError, bb.st.apply, ch.encode_header(hdr), parts[1], parts[2])
    # a nullifier spent in an earlier block
    bb = fresh()
    spent = ch.felts_bytes(bb.st.state.nfs.leaves[1][0])
    parts = bb.block(n_tx=1, nfs=[spent, rnd_digest(random.Random(6))])
    raises((ch.ValidityError, ValueError), bb.st.apply, *parts)


def test_nominal_weight_without_registry():
    # 05 §5.8 (D132): PERM_MULT · |Tx(kind)| + ceil(WITNESS_MAX / WITNESS_DISCOUNT); kind bit 3 reserved.
    plain = ch.make_kind(0, [False, False], 0)
    assert "registry_mult" not in ch.MAINNET_PARAMS
    assert ch.nominal_weight(plain) == 138_544  # 16 * 211 + 135 168 (D392)
    k8 = ch.make_kind(1, [True, False], 3)
    assert ch.nominal_weight(k8) == 16 * (427 + 1120) + -(-653_312 // 4)
    assert ch.implied_fee(k8, 3) == 1000 * 3 * ch.nominal_weight(k8)
    raises(ValueError, ch.nominal_weight, plain | 8)
    D = ch.d65()
    assert D.nominal_weight(211, 0) == 138_544 and D.nominal_weight(427 + 1120, 1) == ch.nominal_weight(k8)
    # baseline capacity floor(Z / nominal_weight): 23 / 21 / 21 (Q128 proofs, D352, D385; D374: 13 / 12 / 12;
    # V1: 48 / 40 / 43)
    fc1 = ch.make_kind(0, [True, False], 0)
    k82 = ch.make_kind(1, [False, False], 0)
    assert [ch.Z // ch.nominal_weight(k) for k in (plain, fc1, k82)] == [28, 25, 23]


# ---------------------------------------------------------------- p2p

def _rt(name, fields):
    payload = p2p.encode_message(name, fields)
    got_name, got = p2p.decode_message(payload)
    assert got_name == name and got == fields, (name, got, fields)
    return payload


def test_p2p_round_trips():
    rng = random.Random(31)
    tx = ch.encode_tx(make_tx(rng)).hex()
    w = ch.encode_witness(ch.Witness([(1, b"pp")])).hex()
    g = ch.build_genesis(GT, BH)
    hdr, body, cb = g["header"].hex(), g["body"].hex(), g["coinbase"].hex()
    ep = ch.encode_epoch_proof(ch.EpochProof(7, 2, [rnd_digest(rng, 13) for _ in range(3)], 1, b"e")).hex()
    i32 = os.urandom(32).hex()   # RPC key fingerprint (06 §6.11): 32 B
    i48 = os.urandom(48).hex()   # txid / wtxid / block_id / epoch_proof_id: 48 B (D340)
    assert _rt("Ping", {"nonce": 2 ** 64 - 1}) == b"\x01" + b"\xff" * 8
    _rt("Pong", {"nonce": 5})
    assert _rt("GetPeers", {}) == b"\x03"
    _rt("Peers", {"addrs": [{"kind": 4, "ip": "1.2.3.4", "port": 8333},
                            {"kind": 6, "ip": "20010db8000000000000000000000001", "port": 1},
                            {"kind": 16, "address": "abcdefghij234567.onion:18080"},
                            {"kind": 16, "address": "x-y.onion"}]})
    _rt("Peers", {"addrs": []})
    # D136 (protocol version 2): the own public RPC endpoint and gossiped endpoints with ages;
    # D162: each with the 32-byte fingerprint of the RPC key that serves it
    assert _rt("RpcEndpoint", {"addr": {"kind": 16, "address": "abcdefghij234567.onion:18481"},
                               "fp": i32})[:3] == b"\x05\x10\x1c"
    _rt("RpcEndpoint", {"addr": {"kind": 4, "ip": "1.2.3.4", "port": 18481}, "fp": "00" * 32})
    _rt("PublicNodes", {"nodes": []})
    _rt("PublicNodes", {"nodes": [{"addr": {"kind": 16, "address": "abcdefghij234567.onion:18481"},
                                   "fp": i32, "age": 0},
                                  {"addr": {"kind": 6, "ip": "20010db8000000000000000000000001", "port": 1},
                                   "fp": "ff" * 32, "age": 23}]})
    _rt("GetHeaders", {"locator": [i48] * 64, "stop": "00" * 48})
    _rt("Headers", {"headers": [hdr, hdr]})
    _rt("GetBlockData", {"ids": [i48]})
    _rt("BlockData", {"header": hdr, "body": body})
    _rt("GetWitness", {"block_id": i48, "start": 999_999})
    _rt("Witness", {"block_id": i48, "start": 3, "witnesses": [w, w]})
    _rt("CompactBlock", {"header": hdr, "coinbase": cb, "epoch_proofs": [ep], "nonce": 9,
                         "short_ids": ["010203040506", "010203040507"]})
    _rt("GetBlockTxs", {"block_id": i48, "indexes": [0, 1, 300, 999_999]})
    _rt("BlockTxs", {"block_id": i48, "txs": [{"tx": tx, "witness": w}]})
    _rt("InvTx", {"items": [{"txid": i48, "wtxid": i48}]})
    _rt("GetTx", {"wtxids": [i48] * 3})
    _rt("Tx", {"tx": tx, "witness": w})
    _rt("StemTx", {"tx": tx, "witness": w})
    _rt("InvEpochProof", {"items": [{"epoch": 300, "id": i48}]})
    _rt("GetEpochProof", {"items": []})
    _rt("EpochProof", {"epoch_proof": ep})
    w44, w48 = "01000000" * 13, "02000000" * 13  # names kept: wide / proof digests, 52 B (D369, D370)
    # snapshot sync (0x50-0x57)
    sigma = "03000000" * 47
    state = {"sigma": sigma, "frontier": [w44, w44], "stale": [w48] * 4,
             "queue": [[w44] * (i % 2) for i in range(60)]}
    assert _rt("GetSnapshotManifest", {"epoch": 5, "start": 2 ** 24 - 1}) == b"\x50\x05\xff\xff\xff\x07"
    _rt("SnapshotManifest", {"epoch": 5, "block_id": i48, "start": 0, "n_chunks": 3, "state": state,
                             "chunk_roots": [w44, w44]})
    _rt("SnapshotManifest", {"epoch": 5, "block_id": i48, "start": 1, "n_chunks": 3, "state": None,
                             "chunk_roots": [w44, w44]})
    assert _rt("SnapshotManifest", {"epoch": 5, "block_id": "00" * 48, "start": 9, "n_chunks": 0,
                                    "state": None, "chunk_roots": []}) == b"\x51\x05" + bytes(48) + b"\x09\x00"
    _rt("GetSnapshotChunk", {"epoch": 0, "index": 7})
    _rt("SnapshotChunk", {"epoch": 0, "index": 7, "leaves": [{"value": "00" * 36, "next": "04000000" * 9}]})
    _rt("SnapshotChunk", {"epoch": 0, "index": 7, "leaves": []})
    _rt("GetChainProof", {"epoch": 300})
    ep83 = (varint_encode(300) + varint_encode(3) + bytes(52) * 5 + bytes(48) + b"\x01\x00\x00\x00"
            + b"\x02" + varint_encode(3) + b"abc")                     # n_leaves 3: P(3) = 6 entries
    assert ch.decode_epoch_proof(ep83).payees[-1] == bytes(48) + b"\x01\x00\x00\x00"
    _rt("ChainProof", {"epoch": 300, "epoch_proofs": [ep83.hex()]})
    assert len(p2p.encode_message("EpochProof", {"epoch_proof": ch.encode_epoch_proof(
        ch.EpochProof(2 ** 64 - 1, 2 ** 23, [bytes(52)] * 127, 2, bytes(3_955_917))).hex()})) == 3_962_541
    _rt("ChainProof", {"epoch": 300, "epoch_proofs": []})
    _rt("GetStateFields", {"block_id": i48, "n": 2000})
    _rt("StateFields", {"block_id": i48, "sigmas": [sigma, sigma]})
    # BlockNotFound (0x19, D116): 1 <= n <= 128 block ids
    assert _rt("BlockNotFound", {"ids": [i48, i48]}) == b"\x19\x02" + bytes.fromhex(i48) * 2
    _rt("BlockNotFound", {"ids": [i48] * 128})
    for bad in (b"\x19\x00", b"\x19\x81\x01" + bytes(48) * 129, b"\x19\x01" + bytes(47),
                b"\x19\x01" + bytes(32)):
        try:
            p2p.decode_message(bad)
        except p2p.DecodeError:
            pass
        else:
            raise AssertionError("accepted %r" % bad[:3])
    assert len(p2p.TYPE_NAMES) == 31  # 35 before D132 removed six registry messages; D136 added two


def test_p2p_bounds():
    # 06 §6.7 size limits computed by kd_ref.p2p (D344, D372: σ of 188 B, transactions ≤ 2 667 B, ids 48 B)
    want = {"Tx": 4_196_989, "StemTx": 4_196_989, "StateFields": 376_051, "SnapshotManifest": 6_605_000,
            "RpcEndpoint": 290, "PublicNodes": 72_503}
    for name, n in want.items():
        assert p2p.max_payload(name) == n, (name, p2p.max_payload(name), n)
    # the retired registry message types (0x40, 0x41, 0x58-0x5B) are unknown types
    for t in p2p.RETIRED_TYPES:
        assert t not in p2p.TYPE_NAMES
        raises(DE, p2p.decode_message, bytes([t]) + b"\x00\x00\x00")
    for name in ("GetRegistryBucket", "RegistryBucket", "GetRegistryRoots", "RegistryRoots",
                 "GetRegistryChunk", "RegistryChunk"):
        assert name not in p2p.TYPE_CODES


def test_p2p_rejections():
    rng = random.Random(32)
    i32 = bytes(32)   # RPC key fingerprint (06 §6.11)
    i48 = bytes(48)   # ids (D340)
    tx = ch.encode_tx(make_tx(rng))
    w = ch.encode_witness(ch.Witness([(1, b"pp")]))
    bad = [
        b"", b"\x00", b"\x05", b"\xff",
        b"\x01" + bytes(7), b"\x01" + bytes(9), b"\x03\x00",
        b"\x04" + varint_encode(1001),
        b"\x04\x01\x04\x01\x02\x03\x04\x00\x00",                               # port 0
        b"\x04\x01\x06" + bytes(10) + b"\xff\xff\x01\x02\x03\x04\x01\x00",     # IPv4-mapped
        b"\x04\x01\x07" + bytes(6),                                             # unknown kind
        b"\x04\x01\x10\x06ab.i2p",                                              # a former .i2p host
        b"\x04\x01\x11\x07ab.onion",                                             # former I2P kind 0x11
        b"\x07",                                                                 # unknown type
        b"\x05\x04\x01\x02\x03\x04\x01\x00" + i32 + b"\x00",                  # RpcEndpoint + trailing byte
        b"\x05\x04\x01\x02\x03\x04\x01\x00" + bytes(31),                       # fingerprint too short (D162)
        b"\x06" + varint_encode(251),                                            # > 250 endpoints
        b"\x06\x01\x04\x01\x02\x03\x04\x01\x00" + i32 + b"\x18",              # age 24
        b"\x06\x01\x04\x01\x02\x03\x04\x01\x00" + i32,                        # missing age
        b"\x06\x01\x04\x01\x02\x03\x04\x01\x00\x00",                          # missing fingerprint (D162)
        b"\x10" + varint_encode(65) + i48 * 66,
        b"\x10\x80\x00" + i48,                                                  # overlong count
        b"\x14" + i48 + varint_encode(10 ** 6),
        b"\x14" + i32 + varint_encode(5),                                     # a 32-byte block id
        b"\x15" + i48 + varint_encode(10 ** 6) + varint_encode(1) + w,
        b"\x17" + i48 + varint_encode(2) + varint_encode(5) + varint_encode(5),
        b"\x17" + i48 + varint_encode(2) + varint_encode(5) + varint_encode(4),
        b"\x17" + i48 + varint_encode(1) + varint_encode(10 ** 6),
        b"\x17" + i48 + varint_encode(100_001),
        b"\x20" + varint_encode(1001),
        b"\x22" + tx + w + b"\x00",
        b"\x22" + tx,
        b"\x30" + varint_encode(17),
        b"\x50\x00" + varint_encode(2 ** 24),                                  # start >= 2^24
        b"\x51\x00" + b"\x01" * 48 + b"\x00\x00",                              # unavailable with id
        b"\x51\x00" + i48 + b"\x04\x03\x00",                                  # start > n_chunks
        b"\x51\x00" + i48 + b"\x01" + varint_encode(2 ** 24 + 1) + b"\x00",     # n_chunks > 2^24
        b"\x51\x00" + i48 + b"\x00\x01" + bytes(168) + b"\x21",               # n_f = 33
        b"\x53\x00\x00" + varint_encode(65537),
        b"\x55\x01\x02",                                                       # n > 1
        b"\x55\x01\x01\x02\x01" + bytes(88) + b"\x02\x00",                    # epoch 2 != 1
        b"\x55\x01\x01\x01\x00\x02\x00",                                       # n_leaves 0
        b"\x55\x01\x01\x01\x01" + bytes(52) + b"\x02\x00",                    # 1 of P(1) = 2 payees
        b"\x55\x01\x01\x01" + varint_encode(2 ** 23 + 1) + bytes(4096) + b"\x02\x00",  # n > 2^23
        b"\x32\x01\x01" + bytes(88) + b"\x02\x00\x00",                        # EpochProof trailing
        b"\x32\x01\x00\x02\x00",                                               # EpochProof n_leaves 0
        b"\x56" + i48 + varint_encode(2001),
        b"\x57" + i48 + b"\x01" + bytes(52) + b"\x00\x00\x01\x00" + bytes(120),  # note_count limb 2^16
        b"\x57" + i48 + b"\x01" + bytes(104) + b"\x00\x00\x01\x00" + bytes(60),  # nf_count limb 2^16
        b"\x57" + i48 + b"\x01" + bytes(216),                                  # a 216-byte σ (D105, pre-D132)
        b"\x57" + i48 + b"\x01" + bytes(160),                                  # a 160-byte σ (pre-D344)
        b"\x57" + i48 + b"\x01" + bytes(164),                                  # a 164-byte σ
    ]
    for b in bad:
        raises(DE, p2p.decode_message, b)
    assert p2p.decode_message(b"\x04\x01\x10\x08ab.onion")[1]["addrs"][0]["address"] == "ab.onion"
    # duplicate short ids: decodable, invalid as data (semantic check)
    g = ch.build_genesis(GT, BH)
    cbm = p2p.encode_message("CompactBlock", {"header": g["header"].hex(), "coinbase": g["coinbase"].hex(),
                                              "epoch_proofs": [], "nonce": 1, "short_ids": ["00" * 6] * 2})
    _, f = p2p.decode_message(cbm)
    raises(ch.ValidityError, p2p.check_short_ids_distinct, f)


def test_snapshot_checks():
    from kd_ref import snapshot as snap
    from kd_ref import poseidon1_fast as p2
    # empty roots and trees
    assert snap.E(1) == p2.h2([0] * 13, [0] * 13)
    assert snap.subtree_root([], 16, 0) == snap.E(16)
    assert snap.nf_root_from_chunk_roots([]) == snap.E(40)
    # frontier of 1..6 notes gives the note root of the full-depth tree
    for n in range(7):
        cms = [[(7 * i + j) % snap.P for j in range(13)] for i in range(n)]
        fr = snap.frontier_from_leaves(cms)
        assert len(fr) == bin(n).count("1")
        assert snap.frontier_note_root(n, fr) == snap.subtree_root(cms, 32, 0)
    # a chunk of an indexed tree: chunk root under E_16..E_39 = depth-40 root
    leaves = [([0] * 9, [5] + [0] * 8), ([5] + [0] * 8, [0] * 9)]
    assert snap.sorted_list_ok(leaves)
    assert not snap.sorted_list_ok([leaves[0], ([5] + [0] * 8, [1] + [0] * 8)])
    r = snap.chunk_root(leaves)
    assert snap.nf_root_from_chunk_roots([r]) == snap.nf_root_from_leaves(leaves)
    # queue: all slots stale + recomputed, slot rotation
    stale = [[i] * 13 for i in range(4)]
    lists = [[] for _ in range(60)]
    q = snap.queue_root(719, stale, lists)
    assert q != snap.queue_root(720, stale, lists)
    assert snap.queue_digest(3, []) == p2.sponge(snap.DS_CBQ, [3, 0, 0, 0, 0], 13)
    sig = bytes(120) + b"\x05\x00\x00\x00" + bytes(64)   # nf_count limb 0 = element 30 (D344, D369)
    f = p2p.sigma_fields(sig)
    assert f["nf_count"] == 5 and f["note_count"] == 0 and "reg_root" not in f and "reg_count" not in f
    assert snap.state_root(1, [0] * 47) == p2.sponge(snap.DS_STATE, [1, 0, 0, 0] + [0] * 47, 13)
    raises(ValueError, snap.state_root, 1, [0] * 54)
    raises(ValueError, snap.state_root, 1, [0] * 40)  # the pre-D344 σ


def test_anon_address_rules():
    ok = [b"a.onion", b"abc.onion:1", b"x.i2p.onion:65535", b"a-b.c.onion", b"..onion"]
    bad = [b"", b".onion", b".i2p:1", b"A.onion", b"a.onion:0", b"a.onion:01", b"a.onion:65536", b"a.onion:",
           b"a.onion:1:2", b"a.com", b"a_b.onion", b"a.onion:+1", b"x" * 250 + b".onion",
           b"x.i2p:65535", b"a-b.c.i2p", b"x.onion.i2p"]                  # .i2p removed by D139
    for s in ok:
        p2p.check_anon_address(s)
        p2p.check_anon_address(s, p2p.ADDR_ONION)
    for s in bad:
        raises(DE, p2p.check_anon_address, s)
    raises(DE, p2p.check_anon_address, b"a.onion", 0x11)


def test_hello():
    from kd_ref.kdf import kdf
    g = bytes(range(48))   # genesis block_id: 48 B (D340); network_id stays a 32-byte KDF output
    nid = p2p.network_id("mainnet", g)
    assert nid == kdf("network", [b"mainnet", g], 32) != p2p.network_id("testnet", g)
    assert nid != kdf("network", [b"mainnet" + g], 32) and nid != p2p.network_id("mainnet", g[::-1])
    f = {"network_id": nid.hex(), "protocol_version": 1, "best_height": 12, "services": 2 ** 64 - 1,
         "address": "abc.onion:9000"}
    b = p2p.encode_hello(f)
    assert len(b) == 53 + 14 and p2p.decode_hello(b) == f
    f0 = dict(f, address=None)
    b0 = p2p.encode_hello(f0)
    assert len(b0) == 53 and p2p.decode_hello(b0) == f0
    raises(DE, p2p.decode_hello, b0 + b"\x00")
    raises(DE, p2p.decode_hello, b0[:-1])
    raises(DE, p2p.decode_hello, b[:-1])
    raises(DE, p2p.decode_hello, b0[:-1] + b"\x05" + b"a.com")
    raises(DE, p2p.decode_hello, b0[:-1] + b"\x07" + b"a.onion" + b"x")


def test_short_id():
    from kd_ref.kdf import sha3_labeled
    wt = bytes(range(48))
    assert p2p.short_id(7, wt) == sha3_labeled("shortid", (7).to_bytes(8, "little") + wt)[:6]


def test_m9_vectors_if_present():
    present = [f for f in FILES if os.path.isfile(f)]
    if len(present) < len(FILES):
        print("    (%d of 3 M9 vector files present; checker run skipped)" % len(present))
        return
    r = subprocess.run([sys.executable, "-I", CHECKER] + FILES, capture_output=True, text=True)
    if r.returncode == 0:
        return
    assert r.returncode == 1, r.stdout + r.stderr
    # Only the mismatches analysed in M9_AMBIGUITIES.md are tolerated.
    fails = [ln.strip() for ln in r.stdout.splitlines() if ln.strip().startswith("entry ")]
    sections = [ln for ln in r.stdout.splitlines() if "[FAIL]" in ln]
    unknown = [f for f in fails if f not in KNOWN_MISMATCHES]
    assert fails and not unknown and len(sections) == 1, r.stdout
    print("    known mismatch(es) (M9_AMBIGUITIES.md): %s" % "; ".join(fails))


# Entries where the Rust vectors and the literal spec reading differ (M9_AMBIGUITIES.md item 4).
KNOWN_MISMATCHES = set()
