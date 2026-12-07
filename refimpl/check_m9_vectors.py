#!/usr/bin/env python3
"""Check the Rust-generated M9 conformance vectors with the independent kd_ref code.

Usage: python3 -I refimpl/check_m9_vectors.py [m9.json [m9_p2p.json [m9_pow.json]]]
Defaults (relative to the repo root):
  crates/kd-consensus/tests/vectors/m9.json
  crates/kd-p2p/tests/vectors/m9_p2p.json
  crates/kd-pow/tests/vectors/m9_pow.json
or the environment variables KD_M9_JSON, KD_M9_P2P_JSON, KD_M9_POW_JSON (command-line
paths take precedence).
The `chain` section's epoch proofs are mocks: their proof bytes must equal the 224-byte
encoding (56 elements, 4 bytes little-endian each) of the chain statement the reference
computes (05 §5.10: R, A_E from the headers, Y from the positional list, n_leaves = n(E)
by packing v1, d(n)).
Exit status: 0 all pass, 1 any mismatch (or unknown / missing section), 2 a file is
missing or unreadable.

Written from the specification (spec 01-07) and the M9 vector schema only.
"""

import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from kd_ref import chain as ch  # noqa: E402
from kd_ref import p2p  # noqa: E402
from kd_ref import epoch as epo  # noqa: E402
from kd_ref import snapshot as snap  # noqa: E402
from kd_ref.kdf import sha3_labeled  # noqa: E402

REPO = os.path.dirname(HERE)
DEFAULTS = [
    os.path.join(REPO, "crates", "kd-consensus", "tests", "vectors", "m9.json"),
    os.path.join(REPO, "crates", "kd-p2p", "tests", "vectors", "m9_p2p.json"),
    os.path.join(REPO, "crates", "kd-pow", "tests", "vectors", "m9_pow.json"),
]
ENV_VARS = ["KD_M9_JSON", "KD_M9_P2P_JSON", "KD_M9_POW_JSON"]
MAX_MSGS = 8


def ub(s):
    if not isinstance(s, str):
        raise TypeError("expected a hex string, got %r" % (s,))
    return bytes.fromhex(s)


def hx(b):
    return bytes(b).hex()


def num(v):
    if isinstance(v, bool):
        raise TypeError("bool is not an integer")
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        s = v.strip()
        return int(s, 16) if s.lower().startswith("0x") else int(s, 10)
    raise TypeError("expected an integer, got %r" % (v,))


def short(x, n=100):
    s = x if isinstance(x, str) else json.dumps(x)
    return s if len(s) <= n else s[:n] + "...(%d chars)" % len(s)


class Fail(Exception):
    pass


class Ctx:
    """Per-entry field comparisons."""

    def __init__(self):
        self.errs = []
        self.notes = []

    def eq(self, what, expected, got):
        if expected != got:
            self.errs.append("%s: file %s, refimpl %s" % (what, short(_show(expected)), short(_show(got))))

    def ok(self, what, cond):
        if not cond:
            self.errs.append(what)


def _show(x):
    if isinstance(x, (bytes, bytearray)):
        return x.hex()
    if isinstance(x, list):
        return [_show(v) for v in x]
    if isinstance(x, tuple):
        return [_show(v) for v in x]
    return x


def rejects(fn):
    """Return (True, reason) if fn() raises a RefError/ValueError, else (False, None)."""
    try:
        fn()
    except (ch.DecodeError, ch.ValidityError) as e:
        return True, "%s: %s" % (type(e).__name__, e)
    except (ValueError, IndexError, KeyError) as e:
        return True, "%s: %s" % (type(e).__name__, e)
    return False, None


# ====================================================================== file A

def chk_params(d, c):
    for k, v in ch.MAINNET_PARAMS.items():
        got = d.get(k)
        if isinstance(v, list):
            c.eq(k, [num(x) for x in got] if isinstance(got, list) else got, v)
        else:
            c.eq(k, num(got) if got is not None else None, v)
    for k in d:
        if k in FIXED_PARAMS:
            c.eq(k, num(d[k]), FIXED_PARAMS[k])
        elif k not in ch.MAINNET_PARAMS:
            c.errs.append("unknown parameter %r in file" % k)


# Constants of the positional payees (05 §5.1, 04 §4.5) that kd_ref uses as fixed values;
# a file may list them (checked if present, never required).
FIXED_PARAMS = {"payee_depth": epo.PAYEE_DEPTH, "u_leaf": epo.U_LEAF, "u_inner": epo.U_INNER,
                "u_chain": epo.U_CHAIN, "rec_slots": epo.REC_SLOTS, "max_depth": epo.MAX_DEPTH}


def chk_tx(e, c, notes):
    b = ub(e["hex"])
    c.eq("len", num(e["len"]), len(b))
    tx = ch.decode_tx(b)
    c.eq("version", num(e["version"]), tx.version)
    c.eq("kind", num(e["kind"]), tx.kind)
    c.eq("shape", e["shape"], ch.SHAPE_NAMES[tx.shape])
    c.eq("first_contact", list(e["first_contact"]), tx.first_contact)
    _no_registry(e, c)
    c.eq("fee_tier", num(e["fee_tier"]), tx.fee_tier)
    c.eq("anchor", num(e["anchor"]), tx.anchor)
    c.eq("nullifiers", list(e["nullifiers"]), [hx(x) for x in tx.nullifiers])
    outs = [{"cm": hx(o.cm), "tag": hx(o.tag), "enc_v": hx(o.enc_v),
             "kem_ct": None if o.kem_ct is None else hx(o.kem_ct)} for o in tx.outputs]
    c.eq("outputs", e["outputs"], outs)
    # kind consistent with its components
    shape = ch.shape_from_name(e["shape"])
    c.eq("kind from components", num(e["kind"]),
         ch.make_kind(shape, e["first_contact"], num(e["fee_tier"])))
    # encode from the fields
    tx2 = ch.Tx(kind=num(e["kind"]), anchor=num(e["anchor"]),
                nullifiers=[ub(x) for x in e["nullifiers"]],
                outputs=[ch.Output(ub(o["cm"]), ub(o["tag"]), ub(o["enc_v"]),
                                   None if o.get("kem_ct") is None else ub(o["kem_ct"]))
                         for o in e["outputs"]],
                version=num(e["version"]))
    c.eq("encode(fields)", e["hex"], hx(ch.encode_tx(tx2)))
    c.eq("txid", e["txid"], hx(ch.txid(b)))
    # 03 §3.5 size table
    c.eq("size from kind", num(e["len"]), ch.tx_size(shape, e["first_contact"]))
    nfc = sum(1 for f in e["first_contact"] if f)
    table = {(0, 0): 211, (0, 1): 1331, (1, 0): 427, (1, 2): ch.MAX_TX_LEN}
    if (shape, nfc) in table:
        c.eq("03 §3.5 size table", table[(shape, nfc)], len(b))


def _no_registry(e, c):
    """D132: no registry record. A file may still carry `registry: false` /
    `registry_record: null` (tolerated); anything else is stale."""
    if e.get("registry", False) is not False:
        c.errs.append("registry = %r: the registry bit was removed by D132" % (e.get("registry"),))
    if e.get("registry_record") is not None:
        c.errs.append("registry_record present: removed by D132")


def chk_tx_invalid(e, c):
    b = ub(e["hex"])
    layer = e["layer"]
    if layer == "decode":
        rej, why = rejects(lambda: ch.decode_tx(b))
        c.ok("decode accepted an invalid tx (layer decode)", rej)
    elif layer == "validity":
        rej, why = rejects(lambda: ch.check_tx_format_v1(ch.decode_tx(b)))
        c.ok("tx accepted by decoder and the 05 §5.4 format rules (layer validity)", rej)
    else:
        c.errs.append("unknown layer %r" % layer)




def chk_witness(e, c):
    b = ub(e["hex"])
    w = ch.decode_witness(b)
    c.eq("proofs", [{"system_id": num(p["system_id"]), "bytes": p["bytes"]} for p in e["proofs"]],
         [{"system_id": s, "bytes": hx(pb)} for s, pb in w.proofs])
    w2 = ch.Witness([(num(p["system_id"]), ub(p["bytes"])) for p in e["proofs"]])
    c.eq("encode(fields)", e["hex"], hx(ch.encode_witness(w2)))
    c.eq("v1_format", e["v1_format"], ch.witness_v1_format(w))


def chk_witness_invalid(e, c):
    b = ub(e["hex"])
    layer = e["layer"]
    if layer == "decode":
        rej, _ = rejects(lambda: ch.decode_witness(b))
        c.ok("decode accepted an invalid witness", rej)
    elif layer == "v1":
        def f():
            if not ch.witness_v1_format(ch.decode_witness(b)):
                raise ch.ValidityError("not v1")
        rej, _ = rejects(f)
        c.ok("witness accepted by decoder and v1 rule", rej)
    else:
        c.errs.append("unknown layer %r" % layer)


def chk_wtxid(e, c, doc):
    t = doc["tx"][num(e["tx"])]["hex"]
    w = doc["witness"][num(e["witness"])]["hex"]
    c.eq("wtxid", e["wtxid"], hx(ch.wtxid(ub(t), ub(w))))


def _pd_hex(x):
    """A positional-list entry: a hex string (or {"pd": hex})."""
    return x["pd"] if isinstance(x, dict) else x


def _unknown_keys(e, known, c, what):
    extra = sorted(k for k in e if k not in known)
    if extra:
        c.notes.append("%s: unchecked key(s) %s" % (what, ", ".join(extra)))


COINBASE_KEYS = {"name", "hex", "version", "height", "outputs", "extra_nonce", "claims",
                 "payee_section_size", "hash", "leaf", "n_payee_outputs"}


def chk_coinbase(e, c):
    b = ub(e["hex"])
    cb = ch.decode_coinbase(b)
    c.eq("version", num(e["version"]), cb.version)
    c.eq("height", num(e["height"]), cb.height)
    c.eq("outputs", [{"pd": o["pd"], "v": num(o["v"])} for o in e["outputs"]],
         [{"pd": hx(pd), "v": v} for pd, v in cb.outputs])
    c.eq("extra_nonce", e["extra_nonce"], hx(cb.extra_nonce))
    claims = [num(n) for n in e["claims"]]   # one n_leaves per claim (D83)
    c.eq("claims (n_leaves)", claims, cb.claims)
    c.eq("payee_section_size", num(e["payee_section_size"]), ch.payee_section_size(cb))
    if "n_payee_outputs" in e:
        c.eq("n_payee_outputs", num(e["n_payee_outputs"]), ch.n_payee_outputs(cb))
    cb2 = ch.Coinbase(height=num(e["height"]), outputs=[(ub(o["pd"]), num(o["v"])) for o in e["outputs"]],
                      extra_nonce=ub(e["extra_nonce"]), version=num(e["version"]), claims=claims)
    c.eq("encode(fields)", e["hex"], hx(ch.encode_coinbase(cb2)))
    h = ch.coinbase_hash(b)
    c.eq("hash", e["hash"], hx(h))
    c.eq("leaf", e["leaf"], hx(sha3_labeled("leaf", h)))
    _unknown_keys(e, COINBASE_KEYS, c, "coinbase %s" % e.get("name"))


def _decode_only(fn):
    def chk(e, c):
        if e.get("layer", "decode") != "decode":
            c.errs.append("unexpected layer %r" % e.get("layer"))
            return
        rej, _ = rejects(lambda: fn(ub(e["hex"])))
        c.ok("decoder accepted an invalid encoding", rej)
    return chk


def chk_header(e, c):
    b = ub(e["hex"])
    h = ch.decode_header(b)
    for k in ("version", "height", "timestamp", "weight", "fees", "generated", "epochs_proven", "nonce"):
        c.eq(k, num(e[k]), getattr(h, k))
    for k in ("prev_id", "tx_root", "witness_root", "state_root", "epoch_root"):
        c.eq(k, e[k], hx(getattr(h, k)))
    h2 = ch.Header(height=num(e["height"]), timestamp=num(e["timestamp"]), prev_id=ub(e["prev_id"]),
                   tx_root=ub(e["tx_root"]), witness_root=ub(e["witness_root"]),
                   state_root=ub(e["state_root"]), epoch_root=ub(e["epoch_root"]),
                   weight=num(e["weight"]), fees=num(e["fees"]), generated=num(e["generated"]),
                   epochs_proven=num(e["epochs_proven"]), nonce=num(e["nonce"]),
                   version=num(e["version"]))
    c.eq("encode(fields)", e["hex"], hx(ch.encode_header(h2)))
    c.eq("size", num(e["size"]), len(b))
    c.eq("block_id", e["block_id"], hx(ch.block_id(b)))


EPOCH_PROOF_KEYS = {"name", "hex", "epoch", "n_leaves", "payees", "system_id", "proof", "id",
                    "n_payees", "d", "task_level", "units", "total_units", "payee_digest", "y"}


def chk_epoch_proof(e, c):
    b = ub(e["hex"])
    ep = ch.decode_epoch_proof(b)
    n = num(e["n_leaves"])
    pds = [_pd_hex(x) for x in e["payees"]]
    c.eq("epoch", num(e["epoch"]), ep.epoch)
    c.eq("n_leaves", n, ep.n_leaves)
    c.eq("payees (positional list)", pds, [hx(pd) for pd in ep.payees])
    c.eq("len(payees) = P(n_leaves)", epo.payee_count(n), len(pds))
    c.eq("system_id", num(e["system_id"]), ep.system_id)
    c.eq("proof", e["proof"], hx(ep.proof))
    ep2 = ch.EpochProof(num(e["epoch"]), n, [ub(x) for x in pds], num(e["system_id"]), ub(e["proof"]))
    c.eq("encode(fields)", e["hex"], hx(ch.encode_epoch_proof(ep2)))
    c.eq("id", e["id"], hx(ch.epoch_proof_id(b)))
    # Optional derived values (04 §4.5.7), checked when the file carries them.
    if "n_payees" in e:
        c.eq("n_payees = P(n)", num(e["n_payees"]), epo.payee_count(n))
    if "d" in e:
        c.eq("d(n)", num(e["d"]), epo.tree_depth(n))
    if "task_level" in e:
        c.eq("task level K", num(e["task_level"]), epo.task_level(n))
    if "units" in e:
        c.eq("units", [num(u) for u in e["units"]], epo.position_units(n))
    if "total_units" in e:
        c.eq("U(n)", num(e["total_units"]), epo.total_units(n))
    for key in ("payee_digest", "y"):
        if key in e:
            c.eq(key, e[key], hx(epo.statement_bytes(ch.epoch_proof_payee_digest(ep))))
    _unknown_keys(e, EPOCH_PROOF_KEYS, c, "epoch_proof %s" % e.get("name"))


def chk_block(e, c):
    bd = ch.parse_block(ub(e["header"]), ub(e["body"]), ub(e["witnesses"]))
    c.eq("n_tx", num(e["n_tx"]), len(bd.body.txs))
    c.eq("n_ep", num(e["n_ep"]), len(bd.body.epoch_proofs))
    c.eq("coinbase_hash", e["coinbase_hash"], hx(bd.coinbase_hash))
    c.eq("txids", list(e["txids"]), [hx(x) for x in bd.txids])
    c.eq("wtxids", list(e["wtxids"]), [hx(x) for x in bd.wtxids])
    c.eq("epoch_proof_ids", list(e["epoch_proof_ids"]), [hx(x) for x in bd.epoch_proof_ids])
    c.eq("tx_root", e["tx_root"], hx(bd.tx_root))
    c.eq("witness_root", e["witness_root"], hx(bd.witness_root))
    c.eq("epoch_root", e["epoch_root"], hx(bd.epoch_root))
    c.eq("header.tx_root", hx(bd.tx_root), hx(bd.header.tx_root))
    c.eq("header.witness_root", hx(bd.witness_root), hx(bd.header.witness_root))
    c.eq("header.epoch_root", hx(bd.epoch_root), hx(bd.header.epoch_root))
    c.eq("block_id", e["block_id"], hx(bd.block_id))
    c.eq("body re-encoding", e["body"],
         hx(ch.encode_body(bd.body.coinbase_bytes, bd.body.tx_bytes, bd.body.epoch_proof_bytes)))
    c.eq("witness body re-encoding", e["witnesses"], hx(b"".join(bd.witness_bytes)))


def chk_body_invalid(e, c):
    b = ub(e["hex"])
    layer = e["layer"]
    if layer == "decode":
        rej, _ = rejects(lambda: ch.decode_body(b))
        c.ok("body decoder accepted an invalid body", rej)
    elif layer == "validity":
        rej, _ = rejects(lambda: ch.check_body_v1(ch.decode_body(b)))
        c.ok("body accepted by decoder and n_ep <= 4 rule", rej)
    else:
        c.errs.append("unknown layer %r" % layer)


def chk_witness_body_invalid(e, c):
    if e.get("layer", "decode") != "decode":
        c.errs.append("unexpected layer %r" % e.get("layer"))
        return
    rej, _ = rejects(lambda: ch.decode_witness_body(ub(e["hex"]), num(e["n_tx"])))
    c.ok("witness-body decoder accepted an invalid witness body", rej)


def chk_implied_fee(e, c):
    shape = ch.shape_from_name(e["shape"])
    _no_registry(e, c)
    kind = ch.make_kind(shape, e["first_contact"], num(e["tier"]))
    c.eq("tx_bytes", num(e["tx_bytes"]), ch.kind_size(kind))
    c.eq("witness_max", num(e["witness_max"]), ch.WITNESS_MAX[shape])
    nw = ch.nominal_weight(kind)
    c.eq("nominal_weight", num(e["nominal_weight"]), nw)
    c.eq("fee", num(e["fee"]), ch.implied_fee(kind, num(e["f_min"])))


def chk_anchor(e, c):
    got = ch.resolve_anchor(num(e["height"]), num(e["anchor"]), num(e["anchor_window"]))
    exp = e["anchor_height"]
    c.eq("anchor_height", None if exp is None else num(exp), got)


def chk_genesis(e, c):
    g = ch.build_genesis(num(e["genesis_time"]), ub(e["bitcoin_hash"]))
    c.eq("header", e["header"], hx(g["header"]))
    c.eq("body", e["body"], hx(g["body"]))
    c.eq("block_id", e["block_id"], hx(g["block_id"]))
    c.eq("state_root", e["state_root"], hx(g["state_root"]))
    c.eq("weight", num(e["weight"]), g["weight"])


def chk_mtp(e, c):
    ts = [num(x) for x in e["timestamps"]]
    c.eq("mtp", num(e["mtp"]), ch.mtp(ts))
    for k in e["checks"]:
        c.eq("valid(timestamp=%s)" % k["timestamp"], k["valid"], ch.timestamp_valid(ts, num(k["timestamp"])))


def chk_pow(e, c):
    t = e["target"]
    if not (isinstance(t, str) and t.startswith("0x") and len(t) == 66):
        c.errs.append("target is not 0x + 64 hex digits: %r" % (t,))
    c.eq("valid", e["valid"], ch.pow_valid(ub(e["hash"]), num(t)))


def chk_reward(e, c):
    rs = ch.reward_split(num(e["height"]), num(e["generated"]), num(e["fees"]), num(e["incl"]),
                         num(e["weight"]), num(e["m_s"]), slow_start=num(e["slow_start"]))
    for k in ("base_full", "base", "base_after_penalty", "agg", "miner"):
        c.eq(k, num(e[k]), rs[k])


def chk_supply(e, c):
    got = ch.supply_next(num(e["generated"]), num(e["coinbase_total"]), num(e["fees"]),
                         num(e["agg"]), num(e["claimed_agg"]))
    exp = e["next"]
    c.eq("next", None if exp is None else num(exp), got)


def chk_note_tree(e, c):
    leaves = [ch.digest_felts(ub(x)) for x in e["leaves"]]
    t = ch.NoteTree()
    for lf in leaves:
        t.append(lf)
    root = ch.felts_bytes(t.root())
    c.eq("root (frontier)", e["root"], hx(root))
    levels = ch.tree_levels(leaves)
    c.eq("root (levels)", hx(root), hx(ch.felts_bytes(ch.tree_root_from_levels(levels))))
    for pe in e["paths"]:
        pos = num(pe["pos"])
        path = [ch.digest_felts(ub(x)) for x in pe["path"]]
        c.eq("path length (pos %d)" % pos, 32, len(path))
        if pos < len(leaves):
            mine = ch.auth_path(levels, pos)
            c.eq("path (pos %d)" % pos, list(pe["path"]), [hx(ch.felts_bytes(x)) for x in mine])
            c.eq("root from path (pos %d)" % pos, pe["root"],
                 hx(ch.felts_bytes(ch.root_from_path(leaves[pos], pos, path))))
        else:
            c.errs.append("path position %d outside the leaves" % pos)
        c.eq("path root == tree root (pos %d)" % pos, e["root"], pe["root"])


CHAIN_PARAM_KEYS = list(ch.MAINNET_PARAMS) + ["genesis_time", "initial_target"]
# Chain parameters that may be absent from `chain.params`; the mainnet value is used then.
# (`registry_mult` was one until D132 removed it; a file that still lists it is stale.)
OPTIONAL_CHAIN_PARAMS = {}


def check_chain(d, report):
    """Section `chain`: returns the list of failing block messages. The D65 state and the
    header economics are checked with the independent D65 reference (kd_ref.chain.d65())."""
    msgs = []
    params = d["params"]
    pp = {}
    for k in ch.MAINNET_PARAMS:
        if k not in params and k in OPTIONAL_CHAIN_PARAMS:
            pp[k] = OPTIONAL_CHAIN_PARAMS[k]
            report.append("chain: params lack %r, using %d" % (k, OPTIONAL_CHAIN_PARAMS[k]))
            continue
        if k not in params:
            msgs.append("chain params lack %r" % k)
            continue
        v = params[k]
        pp[k] = [num(x) for x in v] if isinstance(v, list) else num(v)
    for k in params:
        if k in FIXED_PARAMS:
            if num(params[k]) != FIXED_PARAMS[k]:
                msgs.append("chain parameter %s = %s, kd_ref uses the constant %d"
                            % (k, params[k], FIXED_PARAMS[k]))
        elif k not in CHAIN_PARAM_KEYS:
            msgs.append("unknown chain parameter %r" % k)
    if msgs:
        return msgs, 0
    dp = {k: num(v) for k, v in d.get("d65_params", {}).items()}
    mock_fails = []

    def mock_verify(ep, statement):
        # The mock proof is the encoded chain statement (56 elements, 4 bytes LE each).
        want = epo.statement_bytes(statement)
        if bytes(ep.proof) == want:
            return True
        got = [int.from_bytes(ep.proof[4 * j:4 * j + 4], "little") for j in range(len(ep.proof) // 4)]
        diff = [j for j in range(56) if j >= len(got) or got[j] != statement[j]]
        mock_fails.append("epoch %d: mock proof (%d B) != statement; differing elements %s; file %s, refimpl %s"
                          % (ep.epoch, len(ep.proof), diff[:16], [got[j] for j in diff[:8] if j < len(got)],
                             [statement[j] for j in diff[:8]]))
        return False

    st = ch.ChainState(pp, num(params["genesis_time"]), ub(d["bitcoin_hash"]), dp,
                       epoch_proof_verifier=mock_verify)
    n_ok = 0
    n_tx = 0
    claims = 0
    for i, b in enumerate(d["blocks"]):
        c = Ctx()
        try:
            c.eq("height", num(b["height"]), st.height)
            got = st.apply(ub(b["header"]), ub(b["body"]), ub(b["witnesses"]))
        except Exception as ex:  # noqa: BLE001
            msgs.append("block %d: rejected: %s: %s" % (i, type(ex).__name__, ex))
            msgs.extend("block %d: %s" % (i, m) for m in mock_fails)
            msgs.append("(remaining %d blocks not checked)" % (len(d["blocks"]) - i - 1))
            return msgs, n_ok
        for k in ("generated", "f_min", "fees", "weight", "cb_total", "k"):
            c.eq(k, num(b[k]), got[k])
        if "n_leaves" in b:
            c.eq("n_leaves", [num(x) for x in b["n_leaves"]], got["n_leaves"])
        c.eq("block_id", b["block_id"], hx(got["block_id"]))
        c.eq("state_root", b["state_root"], hx(got["state_root"]))
        c.eq("sigma", b["sigma"], hx(got["sigma"]))
        n_tx += got["n_tx"]
        claims += got["k"]
        if c.errs:
            msgs.extend("block %d: %s" % (i, m) for m in c.errs)
        else:
            n_ok += 1
    report.append("chain: %d blocks, %d transactions, %d epoch claims, %d nullifiers, %d note-tree leaves"
                  % (len(d["blocks"]), n_tx, claims, st.n_nullifiers, st.state.notes.count))
    report.append("chain: %d mock epoch proofs equal to the computed chain statements (n(E) = %s)"
                  % (len(st.statements), {E: st.leaf_counts[E] for _, E, _ in st.statements}))
    return msgs, n_ok


# ====================================================================== file B

INT_KEYS = {"nonce", "start", "epoch", "prefix", "port", "kind", "protocol_version",
            "best_height", "services", "index", "n_chunks", "n"}


def norm(x, key=None):
    if isinstance(x, dict):
        return {k: norm(v, k) for k, v in x.items()}
    if isinstance(x, list):
        if key == "indexes":
            return [num(v) for v in x]
        return [norm(v) for v in x]
    if key in INT_KEYS and x is not None:
        return num(x)
    if isinstance(x, str) and key not in ("address", "ip", "network"):
        return x.lower()
    return x


def chk_short_id(e, c):
    c.eq("short_id", e["short_id"], hx(p2p.short_id(num(e["nonce"]), ub(e["wtxid"]))))


def chk_network_id(e, c):
    # D134: the id covers the genesis in effect, recomputed here from its inputs (05 §5.11).
    g = ch.build_genesis(num(e["genesis_time"]), ub(e["bitcoin_hash"]))
    c.eq("genesis_id", e["genesis_id"], hx(g["block_id"]))
    c.eq("id", e["id"], hx(p2p.network_id(e["network"], g["block_id"])))


def chk_hello(e, c):
    b = ub(e["hex"])
    f = p2p.decode_hello(b)
    for k in ("network_id", "protocol_version", "best_height", "services", "address"):
        c.eq(k, norm(e[k], k), f[k])
    c.eq("encode(fields)", e["hex"], hx(p2p.encode_hello(norm(e))))


def chk_hello_invalid(e, c):
    rej, _ = rejects(lambda: p2p.decode_hello(ub(e["hex"])))
    c.ok("Hello decoder accepted an invalid Hello", rej)


def chk_message(e, c):
    b = ub(e["hex"])
    name, f = p2p.decode_message(b)
    c.eq("type", e["type"], name)
    try:
        c.ok("payload within the 06 §6.7 structural bound of %s" % name, len(b) <= p2p.max_payload(name))
    except KeyError:
        pass
    c.eq("fields", norm(e["fields"]), f)
    c.eq("encode(fields)", e["hex"], hx(p2p.encode_message(e["type"], norm(e["fields"]))))


def chk_message_invalid(e, c):
    rej, why = rejects(lambda: p2p.decode_message(ub(e["hex"])))
    c.ok("message decoder accepted an invalid message", rej)
    # "(count only)" / "(length only)": a count or length one above its bound and nothing after
    # it. The bound must reject it, not the end of the input.
    if rej and e["name"].endswith(("(count only)", "(length only)")):
        c.ok("rejected by the end of input, not by the bound: %s" % why,
             "truncated" not in why and ">" in why)


def _leaves(e):
    return [(snap.felts(ub(x["value"]), snap.DIGEST), snap.felts(ub(x["next"]), snap.DIGEST))
            for x in e["leaves"]]


def chk_snapshot_chunk(e, c):
    leaves = _leaves(e)
    root = snap.chunk_root(leaves)
    c.eq("chunk_root", e["chunk_root"], hx(snap.fbytes(root)))
    c.eq("sorted", e["sorted"], snap.sorted_list_ok(leaves))
    if e["complete"]:
        # A whole tree in one chunk: its depth-40 root from the leaves, and via the chunk root.
        c.eq("nf_root (leaves)", e["nf_root"], hx(snap.fbytes(snap.nf_root_from_leaves(leaves))))
        c.eq("nf_root (chunk roots)", e["nf_root"],
             hx(snap.fbytes(snap.nf_root_from_chunk_roots([root]))))
        c.ok("a complete tree starts with the sentinel value", leaves and leaves[0][0] == [0] * snap.DIGEST)
        c.ok("a complete tree is a sorted list", snap.sorted_list_ok(leaves))
    else:
        c.ok("nf_root only for complete trees", e["nf_root"] is None)


def chk_snapshot_nf_root(e, c):
    roots = [snap.felts(ub(x), snap.WIDE) for x in e["chunk_roots"]]
    c.eq("nf_root", e["nf_root"], hx(snap.fbytes(snap.nf_root_from_chunk_roots(roots))))


def chk_snapshot_frontier(e, c):
    cms = [snap.felts(ub(x), snap.WIDE) for x in e["leaves"]]
    n = num(e["note_count"])
    c.eq("note_count", n, len(cms))
    root = snap.subtree_root(cms, snap.NOTE_TREE_DEPTH, 0)
    c.eq("note_root (leaves)", e["note_root"], hx(snap.fbytes(root)))
    fr = snap.frontier_from_leaves(cms)
    c.eq("frontier", list(e["frontier"]), [hx(snap.fbytes(x)) for x in fr])
    got = snap.frontier_note_root(n, [snap.felts(ub(x), snap.WIDE) for x in e["frontier"]])
    c.eq("note_root (frontier)", e["note_root"], hx(snap.fbytes(got)))


def chk_snapshot_state(e, c):
    sig = ub(e["sigma"])
    f = p2p.sigma_fields(sig)
    for k in ("note_root", "note_count", "nf_root", "nf_count", "cbq_root"):
        c.eq(k, norm(e[k], k) if k.endswith("root") else num(e[k]), f[k])
    for k in ("reg_root", "reg_count"):
        if k in e:
            c.errs.append("%s: the registry fields of σ were removed by D132" % k)
    h = num(e["height"])
    c.eq("state_root", e["state_root"], hx(snap.fbytes(snap.state_root(h, snap.felts(sig, p2p.SIGMA_ELEMS)))))
    stale = [snap.felts(ub(x), 13) for x in e["stale"]]
    lists = [[snap.felts(ub(x), snap.WIDE) for x in lst] for lst in e["queue"]]
    c.eq("cbq_root (queue)", e["cbq_root"], hx(snap.fbytes(snap.queue_root(h, stale, lists))))


# ====================================================================== file C

def chk_seed_height(e, c):
    c.eq("seed_height", num(e["seed_height"]), ch.seed_height(num(e["height"])))


# ====================================================================== driver

FILE_A = ["params", "tx", "tx_invalid", "witness", "witness_invalid", "wtxid", "coinbase",
          "coinbase_invalid", "header", "header_invalid", "epoch_proof", "epoch_proof_invalid",
          "block", "body_invalid", "witness_body_invalid", "implied_fee", "anchor", "genesis",
          "mtp", "pow_check", "reward", "supply", "note_tree", "chain"]
FILE_B = ["short_id", "network_id", "hello", "hello_invalid", "message",
          "message_invalid", "snapshot_chunk", "snapshot_nf_root", "snapshot_frontier",
          "snapshot_state"]
FILE_C = ["seed_height"]


def run_list(doc, name, entries, fn, notes):
    fails = []
    for i, e in enumerate(entries):
        c = Ctx()
        try:
            if fn is chk_tx:
                fn(e, c, notes)
            elif fn is chk_wtxid or getattr(fn, "needs_doc", False):
                fn(e, c, doc)
            else:
                fn(e, c)
        except Exception as ex:  # noqa: BLE001
            c.errs.append("exception %s: %s" % (type(ex).__name__, ex))
        notes.extend(n for n in c.notes if n not in notes)
        if c.errs:
            label = e.get("name", "#%d" % i) if isinstance(e, dict) else "#%d" % i
            fails.append("entry %d (%s): %s" % (i, label, "; ".join(c.errs)))
    return len(entries), fails


CHECKERS = {
    "tx": chk_tx, "tx_invalid": chk_tx_invalid, "witness": chk_witness,
    "witness_invalid": chk_witness_invalid, "wtxid": chk_wtxid, "coinbase": chk_coinbase,
    "coinbase_invalid": _decode_only(ch.decode_coinbase), "header": chk_header,
    "header_invalid": _decode_only(ch.decode_header), "epoch_proof": chk_epoch_proof,
    "epoch_proof_invalid": _decode_only(ch.decode_epoch_proof), "block": chk_block,
    "body_invalid": chk_body_invalid, "witness_body_invalid": chk_witness_body_invalid,
    "implied_fee": chk_implied_fee, "anchor": chk_anchor, "genesis": chk_genesis,
    "mtp": chk_mtp, "pow_check": chk_pow, "reward": chk_reward, "supply": chk_supply,
    "note_tree": chk_note_tree,
    "short_id": chk_short_id,
    "network_id": chk_network_id, "hello": chk_hello, "hello_invalid": chk_hello_invalid,
    "message": chk_message, "message_invalid": chk_message_invalid,
    "snapshot_chunk": chk_snapshot_chunk, "snapshot_nf_root": chk_snapshot_nf_root,
    "snapshot_frontier": chk_snapshot_frontier, "snapshot_state": chk_snapshot_state,
    "seed_height": chk_seed_height,
}


def check_file(path, sections):
    """-> (n_failing_sections, missing_file: bool)."""
    if not os.path.isfile(path):
        print("vector file not found: %s" % path)
        return 0, True
    try:
        with open(path, "r", encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError) as ex:
        print("cannot read %s: %s" % (path, ex))
        return 0, True
    print("checking %s" % os.path.relpath(path, REPO) if path.startswith(REPO) else "checking %s" % path)
    bad = 0
    notes = []
    for name in sections:
        t0 = time.time()
        if name not in doc:
            print("  [FAIL] %-20s MISSING section" % name)
            bad += 1
            continue
        if name == "params":
            c = Ctx()
            try:
                chk_params(doc[name], c)
            except Exception as ex:  # noqa: BLE001
                c.errs.append("exception %s: %s" % (type(ex).__name__, ex))
            n, fails = 1, c.errs
        elif name == "chain":
            info = []
            try:
                fails, _ = check_chain(doc[name], info)
            except Exception as ex:  # noqa: BLE001
                fails = ["exception %s: %s" % (type(ex).__name__, ex)]
            n = len(doc[name].get("blocks", []))
            notes.extend(info)
        else:
            entries = doc[name]
            if not isinstance(entries, list):
                print("  [FAIL] %-20s not a list" % name)
                bad += 1
                continue
            n, fails = run_list(doc, name, entries, CHECKERS[name], notes)
        status = "PASS" if not fails else "FAIL"
        if n == 0:
            status, fails = "FAIL", ["section is empty"]
        print("  [%s] %-20s %4d entries, %d failing  (%.2fs)" % (status, name, n, len(fails), time.time() - t0))
        for m in fails[:MAX_MSGS]:
            print("        " + m)
        if len(fails) > MAX_MSGS:
            print("        ... %d more" % (len(fails) - MAX_MSGS))
        if fails:
            bad += 1
    for k in sorted(doc):
        if k != "description" and k not in sections:
            print("  [FAIL] %-20s unknown section (not checked)" % k)
            bad += 1
    for m in notes:
        print("  note: " + m)
    return bad, False


def main(argv):
    paths = list(DEFAULTS)
    for i, var in enumerate(ENV_VARS):
        if os.environ.get(var):
            paths[i] = os.environ[var]
    for i, a in enumerate(argv[1:4]):
        paths[i] = a
    t0 = time.time()
    total_bad = 0
    missing = False
    for path, secs in zip(paths, (FILE_A, FILE_B, FILE_C)):
        bad, miss = check_file(path, secs)
        total_bad += bad
        missing = missing or miss
    print("elapsed %.2fs" % (time.time() - t0))
    if missing:
        print("RESULT: INCOMPLETE (vector file missing)%s" % (", %d failing sections" % total_bad if total_bad else ""))
        return 2
    if total_bad:
        print("RESULT: FAIL (%d failing sections)" % total_bad)
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
