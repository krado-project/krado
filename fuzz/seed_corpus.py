#!/usr/bin/env python3
"""Seed corpora of the fuzz targets from the committed vector files.

Usage: python3 -I fuzz/seed_corpus.py <corpus dir>

Writes one file per seed into <corpus dir>/<target>/ (named by the SHA-1 of its content, as
libFuzzer does). Inputs that need the real code (fixture blocks, real proofs, a wallet file)
come from the `gen_seeds` binary instead. Standard library only.
"""

import hashlib
import json
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VEC = {
    "m1a": "crates/kd-crypto/tests/vectors/m1a.json",
    "m1b": "crates/kd-core/tests/vectors/m1b.json",
    "m9": "crates/kd-consensus/tests/vectors/m9.json",
    "d65": "crates/kd-consensus/tests/vectors/d65.json",
    "m9_p2p": "crates/kd-p2p/tests/vectors/m9_p2p.json",
    "p2pool": "crates/kd-p2pool/tests/vectors/p2pool.json",
}


def load(name):
    with open(os.path.join(ROOT, VEC[name]), encoding="utf-8") as f:
        return json.load(f)


def unhex(s):
    try:
        return bytes.fromhex(s)
    except (TypeError, ValueError):
        return None


class Corpus:
    def __init__(self, out):
        self.out = out
        self.count = {}

    def put(self, target, data):
        if isinstance(data, str):
            data = data.encode("utf-8")
        if data is None:
            return
        d = os.path.join(self.out, target)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, hashlib.sha1(data).hexdigest()), "wb") as f:
            f.write(data)
        self.count[target] = self.count.get(target, 0) + 1

    def hexes(self, target, items, key="hex", prefix=b""):
        for it in items:
            b = unhex(it.get(key, "")) if isinstance(it, dict) else None
            if b is not None:
                self.put(target, prefix + b)


def frame(payload):
    return struct.pack("<I", len(payload)) + payload


def varint(v):
    """Canonical unsigned LEB128 (kd_core::wire, also for u128)."""
    out = bytearray()
    while True:
        low = v & 0x7F
        v >>= 7
        if v == 0:
            out.append(low)
            return bytes(out)
        out.append(low | 0x80)


def p2pool_seeds(c, pool, m9, p2p):
    """`p2pool_message`: every overlay message type of 06 §6.12.7 with valid and boundary
    bodies, the shares and side data of the vectors (the target decodes them as well), and
    the base messages 0x01-0x04."""
    t = "p2pool_message"
    sides = [unhex(v["hex"]) for v in pool["side_data"] + pool["side_data_invalid"]]
    shares = [unhex(v["hex"]) for v in pool["share"]]
    ids = [unhex(v["share_id"]) for v in pool["share"]] + [bytes(32), bytes([0xEE]) * 32]
    for b in sides + shares:
        c.put(t, b)
    for sh in shares:
        c.put(t, bytes([0x71, 0]) + sh)
        c.put(t, bytes([0x71, 1]) + sh)
    for i, sid in enumerate(ids):
        for h, cd in ((0, 1), (i + 1, 1 << 64), (2 ** 48, 2 ** 128 - 1)):
            c.put(t, bytes([0x70]) + sid + varint(h) + varint(cd))
    c.put(t, bytes([0x72]) + varint(1) + ids[0])
    c.put(t, bytes([0x72]) + varint(16) + b"".join(ids[i % len(ids)] for i in range(16)))
    for m in (1, 512):
        c.put(t, bytes([0x73]) + ids[0] + struct.pack("<H", m))
    c.put(t, bytes([0x74]) + varint(0))
    c.put(t, bytes([0x74]) + varint(len(ids)) + b"".join(ids))
    for idx in ([0], [0, 1, 6143], list(range(64))):
        c.put(t, bytes([0x75]) + ids[0] + varint(len(idx)) + b"".join(varint(i) for i in idx))
    txs = [unhex(v["hex"]) for v in m9["tx"]]
    wits = [unhex(v["hex"]) for v in m9["witness"]]
    pairs = [(a, b) for a, b in zip(txs, wits) if a is not None and b is not None]
    c.put(t, bytes([0x76]) + ids[0] + varint(0))
    if pairs:
        body = b"".join(varint(i) + a + b for i, (a, b) in enumerate(pairs[:3]))
        c.put(t, bytes([0x76]) + ids[0] + varint(min(3, len(pairs))) + body)
    c.put(t, bytes([0x77]) + varint(1) + ids[0])
    c.put(t, bytes([0x77]) + varint(len(ids)) + b"".join(ids))
    for m in p2p["message"]:
        b = unhex(m.get("hex", ""))
        if b is not None and b[:1] in (b"\x01", b"\x02", b"\x03", b"\x04"):
            c.put(t, b)


def onion_seeds(c):
    """`p2p_onion`: Tor's PROXY v1 headers (06 §6.8, D137), valid and malformed, alone and
    followed by the stream they precede."""
    t = "p2p_onion"
    good = [
        "PROXY TCP6 fc00:dead:beef:4dad::ffff:ffff ::1 65535 42\r\n",
        "PROXY TCP6 fc00:dead:beef:4dad::0:0 ::1 0 38470\r\n",
        "PROXY TCP6 fc00:dead:beef:4dad::102:304 ::1 772 18081\r\n",
        "PROXY TCP6 fc00:dead:beef:4dad:0:0:1:2 ::1 0 1\r\n",
        "PROXY TCP6 fc00:dead:beef:4dad::2a 0:0:0:0:0:0:0:1 1 1\r\n",
    ]
    bad = [
        "PROXY TCP6 fc00:dead:beef:4dad::1:2 ::1 1 2\n",
        "PROXY TCP6 fc00:dead:beef:4dad::1:2 ::1 1 2 3\r\n",
        "PROXY TCP6 FC00:DEAD:BEEF:4DAD::1:2 ::1 1 2\r\n",
        "PROXY TCP6 fc00:dead:beef:4dad::1:2 ::1 01 2\r\n",
        "PROXY TCP6 fc00:dead:beef:4dad::1:2 ::1.2.3.4 1 2\r\n",
        "PROXY TCP6 fc00:dead:beef:4dae::1:2 ::1 1 2\r\n",
        "PROXY TCP4 192.0.2.1 192.0.2.2 1 2\r\n",
        "PROXY UNKNOWN\r\n",
        "POST / HTTP/1.1\r\n",
        "PROXY TCP6 " + "f" * 100 + "\r\n",
    ]
    for s in good + bad:
        c.put(t, s)
        c.put(t, s + "\x16\x03\x01\x02\x00\x01")
    c.put(t, good[0].replace("\r\n", "") + " " * 60)


def authsig_seeds(c):
    """`crypto_authsig`: structurally valid encodings (`q` u32, `h` u8, then 4 + 8·152 + 8·h
    canonical KoalaBear elements) at the boundary heights, and malformed ones. Honest
    signatures come from `gen_seeds`."""
    t = "crypto_authsig"
    p = 2_130_706_433

    def enc(q, h, elem=0, n_extra=0):
        n = 4 + 8 * 152 + 8 * h + n_extra
        return struct.pack("<IB", q, h) + struct.pack("<I", elem) * n

    for q, h in ((0, 0), (1, 1), (3, 2), (2 ** 20 - 1, 20), (12345, 17)):
        c.put(t, enc(q, h))
        c.put(t, enc(q, h, p - 1))
    for data in (enc(0, 21), enc(2, 1), enc(0, 0, p), enc(0, 0, n_extra=1), enc(0, 1)[:-1],
                 enc(0, 0, 0xFFFFFFFF), b"", bytes(5)):
        c.put(t, data)


def rpc_guard_seeds(c):
    """`rpc_guard`: node RPC requests (every method, single, notification and batch) and the
    shapes the D176 guard looks for (escapes, duplicate members, deep nesting, value floods)."""
    t = "rpc_guard"
    methods = [
        "get_info", "get_fee_info", "get_f_min", "get_blocks", "get_mempool",
        "send_raw_transaction", "get_public_nodes", "get_block_statements", "get_witnesses",
        "get_epoch_info", "get_epoch_manifest", "get_pending_epoch_proof", "get_net_stats",
        "get_block_template", "validate_block_template", "check_template_header",
        "submit_block", "submit_epoch_proof",
    ]
    calls = []
    for i, m in enumerate(methods):
        req = {"jsonrpc": "2.0", "id": i, "method": m, "params": {"height": i, "hex": "00" * 8}}
        calls.append(req)
        c.put(t, json.dumps(req))
        c.put(t, json.dumps({"id": [i, {"a": "}]"}], "jsonrpc": "2.0", "params": [i],
                             "method": m}, separators=(",", ":")))
    c.put(t, json.dumps({"jsonrpc": "2.0", "method": "get_info"}))
    c.put(t, json.dumps(calls[:16]))
    c.put(t, json.dumps(calls[:17]))
    c.put(t, json.dumps([]))
    for s in (
        r'{"jsonrpc":"2.0","id":1,"method":"submit_block"}',
        r'{"jsonrpc":"2.0","id":1,"method":"get_info"}',
        r'{"jsonrpc":"2.0","id":"\"method\"","method":"get_info"}',
        r'{"jsonrpc":"2.0","id":1,"method":"get_info","method":"submit_block"}',
        r'{"jsonrpc":"2.0","id":1,"method":1}',
        r'{"jsonrpc":"2.0","id":1,"meth',
        r' { "method" : "get_info" , "id" : -1.5e+3 , "jsonrpc" : "2.0" } ',
        r'{"jsonrpc":"2.0","id":null,"method":"get_blocks","params":{"start":0,"count":true}}',
        '{"id"]',
        "0,0,0",
        # Positional notifications (serde accepts them for jsonrpsee's `Notification`;
        # jsonrpsee takes a body starting with `[` for a batch): the campaign of 2026-11-20.
        '["2.0", "x~", 6] ',
        '\t["2.0","2.0",6\t\t]',
        '[["2.0", 1, "get_info"]]',
    ):
        c.put(t, s)
    c.put(t, '{"jsonrpc":"2.0","id":[' + "0," * 1100 + '0],"method":"get_info"}')
    c.put(t, "[" * 130 + "]" * 130)
    c.put(t, '{"a":' * 64 + "1" + "}" * 64)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    c = Corpus(sys.argv[1])
    m1a, m1b, m9, d65, p2p = (load(n) for n in ("m1a", "m1b", "m9", "d65", "m9_p2p"))
    p2pool_seeds(c, load("p2pool"), m9, p2p)
    onion_seeds(c)
    authsig_seeds(c)
    rpc_guard_seeds(c)

    # kd-core wire encodings (valid and invalid vectors).
    for v in (m9, d65):
        c.hexes("core_tx", v.get("tx", []) + v.get("tx_invalid", []))
        c.hexes("core_header", v.get("header", []) + v.get("header_invalid", []))
        c.hexes("core_coinbase", v.get("coinbase", []) + v.get("coinbase_invalid", []))
        c.hexes("core_epoch_proof", v.get("epoch_proof", []) + v.get("epoch_proof_invalid", []))
        c.hexes("consensus_block", v.get("header", []))
    c.hexes("core_witness", m9["witness"] + m9["witness_invalid"])
    c.hexes("core_block_body", m9["body_invalid"])
    blocks = m9["block"] + m9["chain"]["blocks"] + m9["genesis"]
    c.hexes("core_header", blocks, key="header")
    c.hexes("core_block_body", blocks, key="body")
    for b in m9["block"]:
        n = b.get("n_tx", 0)
        w = unhex(b.get("witnesses", ""))
        if w is not None and n < 256:
            c.put("core_witness", bytes([n]) + w)
    for b in m9["witness_body_invalid"]:
        w = unhex(b.get("hex", ""))
        if w is not None and b.get("n_tx", 0) < 256:
            c.put("core_witness", bytes([b["n_tx"]]) + w)
    for b in blocks:
        h, body = unhex(b.get("header", "")), unhex(b.get("body", ""))
        w = unhex(b.get("witnesses", "")) or b""
        if h is not None and body is not None:
            c.put("consensus_block", h + struct.pack("<I", len(body)) + body + w)
    # core_misc: selector 3 = StateVector (sigma).
    for sec in ("state_root", "running_state"):
        c.hexes("core_misc", d65.get(sec, []), key="sigma", prefix=bytes([3]))
    for b in m9["chain"]["blocks"]:
        s = unhex(b.get("sigma", ""))
        if s is not None:
            c.put("core_misc", bytes([3]) + s)

    # The transaction proof encoding vectors (D199): real proofs, binary files.
    for n in (2, 8):
        path = os.path.join(ROOT, f"crates/kd-circuit/tests/vectors/tx_proof_{n}to2.bin")
        with open(path, "rb") as f:
            proof = f.read()
        c.put("codec_proof_diff", proof)
        c.put("circuit_proof", proof)

    # P2P messages, frames, hellos.
    msgs = [unhex(m["hex"]) for m in p2p["message"]]
    msgs = [m for m in msgs if m is not None]
    c.hexes("p2p_message", p2p["message"] + p2p["message_invalid"])
    for m in msgs:
        if 0x50 <= m[0] <= 0x57:  # snapshot sync messages (06 §6.7)
            c.put("p2p_snapshot", m)
    for m in msgs:
        c.put("p2p_framing", bytes([0]) + frame(m))
        if m[0] in (1, 2, 3, 4):  # Ping, Pong, GetPeers, Peers are also overlay messages
            c.put("agg_overlay", m)
    for t in range(0x60, 0x69):  # overlay types: empty and minimal bodies
        c.put("agg_overlay", bytes([t]))
        c.put("agg_overlay", bytes([t, 0]) + bytes(32) + bytes([1, 0]))
    c.put("p2p_framing", bytes([0]) + b"".join(frame(m) for m in msgs))
    c.put("p2p_framing", bytes([3]) + b"".join(frame(m) for m in msgs[:8]))
    for m in p2p["message_invalid"]:
        b = unhex(m.get("hex", ""))
        if b is not None:
            c.put("p2p_framing", bytes([0]) + frame(b))
    for h in p2p["hello"] + p2p["hello_invalid"]:
        b = unhex(h.get("hex", ""))
        if b is None:
            continue
        c.put("p2p_hello", b)
        for kind in range(3):
            c.put("p2p_hello", bytes([kind]) + frame(b))

    # Addresses, keys, F4Jumble, seed phrases.
    for a in m1a["address"]:
        c.put("crypto_address", a["encoded"])
    for f in m1a["f4jumble"]:
        c.hexes("crypto_address", [f], key="in_hex")
        c.hexes("crypto_address", [f], key="out_hex")
    for k in m1b.get("keys", []):
        for acc in k.get("accounts", []):
            for key in ("ivk", "fvk"):
                if isinstance(acc.get(key), str):
                    c.put("crypto_address", acc[key])
            for d in acc.get("deposits", []):
                if isinstance(d.get("deposit_address"), str):
                    c.put("crypto_address", d["deposit_address"])
            for key, val in acc.items():
                if isinstance(val, str) and val.startswith("kd"):
                    c.put("crypto_address", val)
    for s in m1a["seed"]:
        c.put("crypto_seed", " ".join(s["words"]) + "\n" + s.get("passphrase", ""))

    # Stratum: daemon templates around the vector headers, and miner requests.
    for b in m9["block"][:3]:
        t = {
            "header": b["header"],
            "height": None,
            "body": b.get("body", ""),
            "witnesses": b.get("witnesses", ""),
            "seed": "11" * 32,
            "target": "0x" + "ff" * 32,
        }
        for h in m9["header"]:
            if h.get("hex") == b["header"]:
                t["height"] = int(h["height"])
        if t["height"] is None:
            t["height"] = 0
        c.put("stratum_json", json.dumps(t))
        c.put("stratum_json", json.dumps({"jsonrpc": "2.0", "id": 1, "result": t}))
    for h in m9["header"]:
        t = {"header": h["hex"], "height": int(h["height"]), "body": "", "witnesses": "",
             "seed": "00" * 32, "target": "0x" + "0f" * 32}
        c.put("stratum_json", json.dumps(t))
    for req in (
        {"id": 1, "jsonrpc": "2.0", "method": "login",
         "params": {"login": "x", "pass": "x", "agent": "xmrig/6", "algo": ["rx/xkd"]}},
        {"id": 2, "jsonrpc": "2.0", "method": "submit",
         "params": {"id": "00" * 16, "job_id": "1", "nonce": "deadbeef", "result": "ab" * 32}},
        {"id": 3, "jsonrpc": "2.0", "method": "keepalived", "params": {"id": "00" * 16}},
        {"id": 4, "jsonrpc": "2.0", "method": "getjob", "params": {"id": "00" * 16}},
    ):
        c.put("stratum_json", json.dumps(req))

    # Wallet RPC requests (every method, object and positional parameters).
    addr = m1a["address"][0]["encoded"]
    methods = [
        ("get_balance", {}), ("get_height", {}), ("refresh", {}),
        ("get_address", {"index": 1}), ("create_address", {}),
        ("create_deposit_address", {}), ("get_deposit_address", {"index": 0}),
        ("transfer", {"destination": addr, "amount": 1000, "tier": 0}),
        ("get_transfers", {}), ("get_payment_proof", {"txid": "00" * 32}),
        ("check_payment_proof", {"address": addr, "proof": "0102" + "00" * 41}),
        ("export_viewkey", {"incoming": True}),
    ]
    for i, (m, p) in enumerate(methods):
        c.put("wallet_rpc", json.dumps({"jsonrpc": "2.0", "id": i, "method": m, "params": p}))
        c.put("wallet_rpc", json.dumps({"jsonrpc": "2.0", "id": i, "method": m, "params": [p]}))
    c.put("wallet_rpc", json.dumps([{"jsonrpc": "2.0", "id": i, "method": m, "params": p}
                                    for i, (m, p) in enumerate(methods[:4])]))

    # Wallet records: payment proofs (selector 9), one of each kind.
    ref = struct.pack("<Q", 5) + bytes(32) + bytes([1])
    for body in (bytes([0]) + ref + bytes(64),
                 bytes([1]) + ref + bytes(64) + struct.pack("<I", 2) + ref,
                 bytes([2]) + struct.pack("<I", 3) + ref):
        c.put("wallet_records", bytes([9, 1]) + body)

    for t in sorted(c.count):
        print(f"{t}: {c.count[t]} seeds")


if __name__ == "__main__":
    main()
