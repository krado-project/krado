"""P2P message codec (spec 06 §6.7), peer addresses, short ids, Hello.

The registry messages 0x40/0x41 and 0x58-0x5B were removed by D132; those type bytes are
reserved and decode as unknown types.

Messages are represented as (type_name, fields) where `fields` is the JSON form used by
the M9 vector files (byte strings as lowercase hex). Embedded consensus structures
(headers, bodies, transactions, witnesses, coinbases, epoch proofs) are fully decoded
with kd_ref.chain (canonical checks and decoding bounds) and carried as hex of their
canonical bytes.

Standard library only. Written from the specification.
"""

from . import chain as ch
from .encoding import varint_encode
from .kdf import kdf, sha3_labeled

DecodeError = ch.DecodeError

MAX_FRAME_LEN = 32 * 1024 * 1024
MAX_TXS = ch.MAX_TXS

PING, PONG, GET_PEERS, PEERS = 0x01, 0x02, 0x03, 0x04
RPC_ENDPOINT, PUBLIC_NODES = 0x05, 0x06  # protocol version 2 (D136)
GET_HEADERS, HEADERS, GET_BLOCK_DATA, BLOCK_DATA = 0x10, 0x11, 0x12, 0x13
GET_WITNESS, WITNESS, COMPACT_BLOCK, GET_BLOCK_TXS, BLOCK_TXS = 0x14, 0x15, 0x16, 0x17, 0x18
BLOCK_NOT_FOUND = 0x19
INV_TX, GET_TX, TX, STEM_TX = 0x20, 0x21, 0x22, 0x23
INV_EPOCH_PROOF, GET_EPOCH_PROOF, EPOCH_PROOF = 0x30, 0x31, 0x32
GET_SNAPSHOT_MANIFEST, SNAPSHOT_MANIFEST, GET_SNAPSHOT_CHUNK, SNAPSHOT_CHUNK = 0x50, 0x51, 0x52, 0x53
GET_CHAIN_PROOF, CHAIN_PROOF, GET_STATE_FIELDS, STATE_FIELDS = 0x54, 0x55, 0x56, 0x57
RETIRED_TYPES = (0x40, 0x41, 0x58, 0x59, 0x5A, 0x5B)  # the registry messages (D132); MUST NOT be reused

TYPE_NAMES = {
    PING: "Ping", PONG: "Pong", GET_PEERS: "GetPeers", PEERS: "Peers",
    RPC_ENDPOINT: "RpcEndpoint", PUBLIC_NODES: "PublicNodes",
    GET_HEADERS: "GetHeaders", HEADERS: "Headers", GET_BLOCK_DATA: "GetBlockData",
    BLOCK_DATA: "BlockData", GET_WITNESS: "GetWitness", WITNESS: "Witness",
    COMPACT_BLOCK: "CompactBlock", GET_BLOCK_TXS: "GetBlockTxs", BLOCK_TXS: "BlockTxs",
    BLOCK_NOT_FOUND: "BlockNotFound",
    INV_TX: "InvTx", GET_TX: "GetTx", TX: "Tx", STEM_TX: "StemTx",
    INV_EPOCH_PROOF: "InvEpochProof", GET_EPOCH_PROOF: "GetEpochProof",
    EPOCH_PROOF: "EpochProof",
    GET_SNAPSHOT_MANIFEST: "GetSnapshotManifest", SNAPSHOT_MANIFEST: "SnapshotManifest",
    GET_SNAPSHOT_CHUNK: "GetSnapshotChunk", SNAPSHOT_CHUNK: "SnapshotChunk",
    GET_CHAIN_PROOF: "GetChainProof", CHAIN_PROOF: "ChainProof",
    GET_STATE_FIELDS: "GetStateFields", STATE_FIELDS: "StateFields",
}
TYPE_CODES = {v: k for k, v in TYPE_NAMES.items()}

# count bounds (06 §6.7 table)
MAX_PEERS = 1000
MAX_PUBLIC_NODES = 250           # PublicNodes entries (D136)
MAX_PUBLIC_NODE_AGE = 23         # whole hours; endpoints expire after 24 h (06 §6.8)
MAX_LOCATOR = 64
MAX_HEADERS = 2000
MAX_GET_BLOCK_DATA = 128
MAX_BLOCK_NOT_FOUND = 128        # 1 <= n <= 128 (D116)
MAX_BLOCK_TXS = 100_000
MAX_INV_TX = 1000
MAX_INV_EP = 16
MAX_COMPACT_EP = 16
SHORT_ID_LEN = 6
# snapshot sync (06 §6.7, §6.9; 05 §5.1, §5.3, §5.10)
CHUNK_INDEX_LIMIT = 1 << 24      # start, index < 2^24
MAX_N_CHUNKS = 1 << 24           # n_chunks <= 2^24
MAX_FRONTIER = 32
N_STALE = 4
N_QUEUE_LISTS = 60
MAX_QUEUE_LIST = 1024            # MAX_COINBASE_OUTPUTS
MAX_ROOTS_PAGE = 65536
MAX_CHUNK_LEAVES = 65536
MAX_CHAIN_PROOFS = 1
MAX_STATE_FIELDS = 2000
# 05 §5.3 (D132, D344, D369): note_root (13) | note_count (4) | nf_root (13) | nf_count (4) | cbq_root (13)
SIGMA_ELEMS = 47
SIGMA_LEN = 4 * SIGMA_ELEMS      # 188 bytes
SIGMA_LIMBS = list(range(13, 17)) + list(range(30, 34))
ID_LEN = 48                      # txid, wtxid, block_id, epoch_proof_id: SHA3-384 (D340)
FP_LEN = 32                      # RPC key fingerprint (06 §6.11, non-consensus, unchanged)
WIDE_BYTES = 52                  # wide digest (D337, D369)
DIGEST_BYTES = 36                # digest (D337)
PROOF_DIGEST_BYTES = 52          # proof digest, 13 elements (D370)
MAX_EPOCH_PROOF_OBJECT = ch.MAX_EPOCH_PROOF_OBJECT   # 2 005 606 B (06 §6.7, D83, D126, D145, D344)

ADDR_IPV4, ADDR_IPV6, ADDR_ONION = 4, 6, 0x10
# Kind 0x11 was the I2P destination, removed by D139: reserved, an invalid encoding.
_HOST_CHARS = set(b"abcdefghijklmnopqrstuvwxyz0123456789.-")


def hx(b):
    return bytes(b).hex()


def ub(s):
    return bytes.fromhex(s)


# ---------------------------------------------------------------- short ids, network id

def short_id(nonce, wtxid):
    return sha3_labeled("shortid", nonce.to_bytes(8, "little") + bytes(wtxid))[:SHORT_ID_LEN]


def network_id(name, genesis_id):
    """06 §6.7 (D134): KDF("network", name, genesis_id, 32), two inputs (01 §1.3);
    genesis_id = block_id of the network's genesis block in effect (05 §5.11)."""
    if name not in ("mainnet", "testnet", "devnet"):
        raise ValueError("unknown network %r" % (name,))
    genesis_id = bytes(genesis_id)
    if len(genesis_id) != ID_LEN:
        raise ValueError("genesis id must be %d bytes" % ID_LEN)
    return kdf("network", [name.encode("ascii"), genesis_id], 32)


# ---------------------------------------------------------------- anonymity address strings

def check_anon_address(s, kind=None):
    """The Hello / peer-address string rules of 06 §6.7. `s` is bytes.

    1-255 bytes; `host[:port]`; host of [a-z0-9.-] longer than and ending in ".onion"
    (".i2p" hosts are invalid since D139; `kind`, if given, must be ADDR_ONION);
    optional decimal port, no leading zeros, 1..65535.
    Returns the string (str). Raises DecodeError.
    """
    s = bytes(s)
    if not 1 <= len(s) <= 255:
        raise DecodeError("address length %d not in 1..255" % len(s))
    parts = s.split(b":")
    if len(parts) > 2:
        raise DecodeError("more than one ':' in address")
    host = parts[0]
    if not host or any(c not in _HOST_CHARS for c in host):
        raise DecodeError("address host has invalid characters")
    if not (host.endswith(b".onion") and len(host) > len(b".onion")):
        raise DecodeError("address host must be longer than and end in .onion")
    if kind is not None and kind != ADDR_ONION:
        raise DecodeError("address kind is not the onion kind")
    if len(parts) == 2:
        port = parts[1]
        if not port or any(not 0x30 <= c <= 0x39 for c in port):
            raise DecodeError("port is not decimal")
        if len(port) > 1 and port[0] == 0x30:
            raise DecodeError("port has leading zeros")
        if len(port) > 5 or not 1 <= int(port) <= 65535:
            raise DecodeError("port out of range")
    return s.decode("ascii")


def _ipv4_str(b):
    return ".".join(str(x) for x in b)


def _ipv4_parse(s):
    parts = s.split(".")
    if len(parts) != 4:
        raise ValueError("bad IPv4 %r" % s)
    out = bytes(int(x) for x in parts)
    if _ipv4_str(out) != s:
        raise ValueError("non-canonical IPv4 text %r" % s)
    return out


def read_addr(r):
    kind = r.u8()
    if kind == ADDR_IPV4:
        ip = r.take(4)
        port = r.u16le()
        if port == 0:
            raise DecodeError("port 0")
        return {"kind": 4, "ip": _ipv4_str(ip), "port": port}
    if kind == ADDR_IPV6:
        ip = r.take(16)
        if ip[:10] == b"\x00" * 10 and ip[10:12] == b"\xff\xff":
            raise DecodeError("IPv4-mapped IPv6 address")
        port = r.u16le()
        if port == 0:
            raise DecodeError("port 0")
        return {"kind": 6, "ip": hx(ip), "port": port}
    if kind == ADDR_ONION:
        ln = r.u8()
        s = check_anon_address(r.take(ln), kind)
        return {"kind": kind, "address": s}
    raise DecodeError("unknown address kind %d" % kind)


def encode_addr(a):
    kind = a["kind"]
    if kind == 4:
        return bytes([4]) + _ipv4_parse(a["ip"]) + int(a["port"]).to_bytes(2, "little")
    if kind == 6:
        ip = ub(a["ip"])
        if len(ip) != 16:
            raise ValueError("IPv6 must be 16 bytes")
        return bytes([6]) + ip + int(a["port"]).to_bytes(2, "little")
    if kind == ADDR_ONION:
        s = a["address"].encode("ascii")
        return bytes([kind, len(s)]) + s
    raise ValueError("unknown address kind")


# ---------------------------------------------------------------- Hello

HELLO_FIXED = 53


def decode_hello(b):
    r = ch.Reader(b)
    nid = r.take(32)
    pv = r.u32le()
    best = r.u64le()
    services = r.u64le()
    ln = r.u8()
    addr = None
    if ln:
        addr = check_anon_address(r.take(ln))
    r.done()
    return {"network_id": hx(nid), "protocol_version": pv, "best_height": best,
            "services": services, "address": addr}


def encode_hello(f):
    addr = f.get("address")
    a = b"" if addr is None else addr.encode("ascii")
    if len(a) > 255:
        raise ValueError("address too long")
    return (ub(f["network_id"]) + int(f["protocol_version"]).to_bytes(4, "little")
            + int(f["best_height"]).to_bytes(8, "little") + int(f["services"]).to_bytes(8, "little")
            + bytes([len(a)]) + a)


# ---------------------------------------------------------------- helpers

def _count(r, bound, what):
    n = r.varint()
    if n > bound:
        raise DecodeError("%s count %d > %d" % (what, n, bound))
    return n


def _slice(r, fn):
    s = r.pos
    fn(r)
    return r.buf[s:r.pos]


def _tx_witness(r):
    return {"tx": hx(_slice(r, ch.read_tx)), "witness": hx(_slice(r, ch.read_witness))}


def _u64(x):
    return int(x).to_bytes(8, "little")


def _id(s):
    b = ub(s)
    if len(b) != ID_LEN:
        raise ValueError("id must be %d bytes" % ID_LEN)
    return b


def _fixed_hex(s, n):
    b = ub(s)
    if len(b) != n:
        raise ValueError("expected %d bytes" % n)
    return b


# ---------------------------------------------------------------- message decoder

def decode_message(payload):
    """payload = type u8 || body -> (type_name, fields). Raises DecodeError."""
    payload = bytes(payload)
    if not payload:
        raise DecodeError("empty payload")
    if len(payload) > MAX_FRAME_LEN:
        raise DecodeError("payload above MAX_FRAME_LEN")
    t = payload[0]
    if t not in TYPE_NAMES:
        raise DecodeError("unknown message type 0x%02x" % t)
    r = ch.Reader(payload, 1)
    f = _DECODERS[t](r)
    r.done()
    return TYPE_NAMES[t], f


def _d_nonce(r):
    return {"nonce": r.u64le()}


def _d_empty(r):
    return {}


def _d_peers(r):
    n = _count(r, MAX_PEERS, "Peers")
    return {"addrs": [read_addr(r) for _ in range(n)]}


def _d_rpc_endpoint(r):
    # D162: the endpoint and the 32-byte fingerprint of the RPC key serving it (06 §6.11)
    a = read_addr(r)
    return {"addr": a, "fp": hx(r.take(FP_LEN))}


def _d_public_nodes(r):
    n = _count(r, MAX_PUBLIC_NODES, "PublicNodes")
    out = []
    for _ in range(n):
        a = read_addr(r)
        fp = hx(r.take(FP_LEN))
        age = r.u8()
        if age > MAX_PUBLIC_NODE_AGE:
            raise DecodeError("public node age %d > %d" % (age, MAX_PUBLIC_NODE_AGE))
        out.append({"addr": a, "fp": fp, "age": age})
    return {"nodes": out}


def _d_get_headers(r):
    n = _count(r, MAX_LOCATOR, "GetHeaders locator")
    loc = [hx(r.take(ID_LEN)) for _ in range(n)]
    return {"locator": loc, "stop": hx(r.take(ID_LEN))}


def _d_headers(r):
    n = _count(r, MAX_HEADERS, "Headers")
    return {"headers": [hx(_slice(r, ch.read_header)) for _ in range(n)]}


def _d_get_block_data(r):
    n = _count(r, MAX_GET_BLOCK_DATA, "GetBlockData")
    return {"ids": [hx(r.take(ID_LEN)) for _ in range(n)]}


def _d_block_not_found(r):
    # 06 §6.7: n || n x block_id, 1 <= n <= 128 (an empty list is invalid).
    n = _count(r, MAX_BLOCK_NOT_FOUND, "BlockNotFound")
    if n == 0:
        raise DecodeError("BlockNotFound without ids")
    return {"ids": [hx(r.take(ID_LEN)) for _ in range(n)]}


def _d_block_data(r):
    hdr = _slice(r, ch.read_header)
    body = _slice(r, ch.read_body)
    return {"header": hx(hdr), "body": hx(body)}


def _d_get_witness(r):
    bid = r.take(ID_LEN)
    start = r.varint()
    if start >= MAX_TXS:
        raise DecodeError("GetWitness start >= MAX_TXS")
    return {"block_id": hx(bid), "start": start}


def _d_witness(r):
    bid = r.take(ID_LEN)
    start = r.varint()
    n = r.varint()
    if start + n > MAX_TXS:
        raise DecodeError("Witness start + n > MAX_TXS")
    ws = [hx(_slice(r, ch.read_witness)) for _ in range(n)]
    return {"block_id": hx(bid), "start": start, "witnesses": ws}


def _d_compact_block(r):
    hdr = _slice(r, ch.read_header)
    cb = _slice(r, ch.read_coinbase)
    n_ep = r.u8()
    if n_ep > MAX_COMPACT_EP:
        raise DecodeError("CompactBlock n_ep %d > %d" % (n_ep, MAX_COMPACT_EP))
    eps = [hx(_slice(r, ch.read_epoch_proof)) for _ in range(n_ep)]
    nonce = r.u64le()
    n = _count(r, MAX_TXS, "CompactBlock short ids")
    sids = [r.take(SHORT_ID_LEN) for _ in range(n)]
    return {"header": hx(hdr), "coinbase": hx(cb), "epoch_proofs": eps, "nonce": nonce,
            "short_ids": [hx(s) for s in sids]}


def _d_get_block_txs(r):
    bid = r.take(ID_LEN)
    n = _count(r, MAX_BLOCK_TXS, "GetBlockTxs")
    idx = []
    for _ in range(n):
        i = r.varint()
        if i >= MAX_TXS:
            raise DecodeError("index >= MAX_TXS")
        if idx and i <= idx[-1]:
            raise DecodeError("indexes not strictly increasing")
        idx.append(i)
    return {"block_id": hx(bid), "indexes": idx}


def _d_block_txs(r):
    bid = r.take(ID_LEN)
    n = _count(r, MAX_BLOCK_TXS, "BlockTxs")
    return {"block_id": hx(bid), "txs": [_tx_witness(r) for _ in range(n)]}


def _d_inv_tx(r):
    n = _count(r, MAX_INV_TX, "InvTx")
    items = []
    for _ in range(n):
        t = r.take(ID_LEN)
        w = r.take(ID_LEN)
        items.append({"txid": hx(t), "wtxid": hx(w)})
    return {"items": items}


def _d_get_tx(r):
    n = _count(r, MAX_INV_TX, "GetTx")
    return {"wtxids": [hx(r.take(ID_LEN)) for _ in range(n)]}


def _d_epoch_items(r):
    n = _count(r, MAX_INV_EP, "epoch proof inventory")
    items = []
    for _ in range(n):
        e = r.varint()
        items.append({"epoch": e, "id": hx(r.take(ID_LEN))})
    return {"items": items}


def _d_epoch_proof(r):
    return {"epoch_proof": hx(_slice(r, ch.read_epoch_proof))}


# ---------------------------------------------------------------- snapshot sync (0x50-0x57)

def _chunk_index(r, what):
    v = r.varint()
    if v >= CHUNK_INDEX_LIMIT:
        raise DecodeError("%s %d >= 2^24" % (what, v))
    return v


def check_sigma(b):
    """05 §5.3 (D132, D344): 47 canonical 4-byte elements (188 B); the 8 limbs of note_count
    and nf_count < 2^16."""
    b = bytes(b)
    if len(b) != SIGMA_LEN or not ch.is_canonical_digest(b):
        raise DecodeError("sigma not %d canonical elements" % SIGMA_ELEMS)
    el = [int.from_bytes(b[4 * i:4 * i + 4], "little") for i in range(SIGMA_ELEMS)]
    for i in SIGMA_LIMBS:
        if el[i] >= 1 << 16:
            raise DecodeError("sigma limb >= 2^16")
    return hx(b)


def sigma_fields(b):
    """sigma bytes -> dict of its components (note_root, note_count, nf_root, nf_count, cbq_root)."""
    check_sigma(b)
    b = bytes(b)
    el = [int.from_bytes(b[4 * i:4 * i + 4], "little") for i in range(SIGMA_ELEMS)]
    limbs = lambda xs: sum(x << (16 * k) for k, x in enumerate(xs))  # noqa: E731
    return {"note_root": hx(b[0:52]), "note_count": limbs(el[13:17]), "nf_root": hx(b[68:120]),
            "nf_count": limbs(el[30:34]), "cbq_root": hx(b[136:188])}


def _d_get_manifest(r):
    e = r.varint()
    return {"epoch": e, "start": _chunk_index(r, "start")}


def _d_manifest(r):
    epoch = r.varint()
    bid = r.take(ID_LEN)
    start = _chunk_index(r, "start")
    n_chunks = r.varint()
    if n_chunks > MAX_N_CHUNKS:
        raise DecodeError("n_chunks > 2^24")
    f = {"epoch": epoch, "block_id": hx(bid), "start": start, "n_chunks": n_chunks,
         "state": None, "chunk_roots": []}
    if n_chunks == 0:
        if bid != bytes(ID_LEN):
            raise DecodeError("unavailable manifest must have block_id = 0")
        return f
    if start == 0:
        sigma = check_sigma(r.take(SIGMA_LEN))
        n_f = r.u8()
        if n_f > MAX_FRONTIER:
            raise DecodeError("n_f > 32")
        frontier = [hx(r.digest(WIDE_BYTES)) for _ in range(n_f)]
        stale = [hx(r.digest(PROOF_DIGEST_BYTES)) for _ in range(N_STALE)]
        queue = []
        for _ in range(N_QUEUE_LISTS):
            n = _count(r, MAX_QUEUE_LIST, "queue list")
            queue.append([hx(r.digest(WIDE_BYTES)) for _ in range(n)])
        f["state"] = {"sigma": sigma, "frontier": frontier, "stale": stale, "queue": queue}
    n = _count(r, MAX_ROOTS_PAGE, "chunk roots")
    if start + n > n_chunks:
        raise DecodeError("start + n > n_chunks")
    f["chunk_roots"] = [hx(r.digest(WIDE_BYTES)) for _ in range(n)]
    return f


def _d_get_chunk(r):
    e = r.varint()
    return {"epoch": e, "index": _chunk_index(r, "index")}


def _d_chunk(r):
    e = r.varint()
    i = _chunk_index(r, "index")
    n = _count(r, MAX_CHUNK_LEAVES, "chunk leaves")
    leaves = []
    for _ in range(n):
        v = r.digest(DIGEST_BYTES)
        u = r.digest(DIGEST_BYTES)
        leaves.append({"value": hx(v), "next": hx(u)})
    return {"epoch": e, "index": i, "leaves": leaves}


def _d_get_chain_proof(r):
    return {"epoch": r.varint()}


def _d_chain_proof(r):
    e = r.varint()
    n = r.u8()
    if n > MAX_CHAIN_PROOFS:
        raise DecodeError("ChainProof n %d > 1" % n)
    eps = []
    for _ in range(n):
        b = _slice(r, ch.read_epoch_proof)
        if ch.decode_epoch_proof(b).epoch != e:
            raise DecodeError("ChainProof epoch proof of another epoch")
        eps.append(hx(b))
    return {"epoch": e, "epoch_proofs": eps}


def _d_get_state_fields(r):
    bid = r.take(ID_LEN)
    return {"block_id": hx(bid), "n": _count(r, MAX_STATE_FIELDS, "GetStateFields")}


def _d_state_fields(r):
    bid = r.take(ID_LEN)
    n = _count(r, MAX_STATE_FIELDS, "StateFields")
    return {"block_id": hx(bid), "sigmas": [check_sigma(r.take(SIGMA_LEN)) for _ in range(n)]}


_DECODERS = {
    PING: _d_nonce, PONG: _d_nonce, GET_PEERS: _d_empty, PEERS: _d_peers,
    RPC_ENDPOINT: _d_rpc_endpoint, PUBLIC_NODES: _d_public_nodes,
    GET_HEADERS: _d_get_headers, HEADERS: _d_headers, GET_BLOCK_DATA: _d_get_block_data,
    BLOCK_DATA: _d_block_data, GET_WITNESS: _d_get_witness, WITNESS: _d_witness,
    COMPACT_BLOCK: _d_compact_block, GET_BLOCK_TXS: _d_get_block_txs, BLOCK_TXS: _d_block_txs,
    BLOCK_NOT_FOUND: _d_block_not_found,
    INV_TX: _d_inv_tx, GET_TX: _d_get_tx, TX: _tx_witness, STEM_TX: _tx_witness,
    INV_EPOCH_PROOF: _d_epoch_items, GET_EPOCH_PROOF: _d_epoch_items,
    EPOCH_PROOF: _d_epoch_proof,
    GET_SNAPSHOT_MANIFEST: _d_get_manifest, SNAPSHOT_MANIFEST: _d_manifest,
    GET_SNAPSHOT_CHUNK: _d_get_chunk, SNAPSHOT_CHUNK: _d_chunk,
    GET_CHAIN_PROOF: _d_get_chain_proof, CHAIN_PROOF: _d_chain_proof,
    GET_STATE_FIELDS: _d_get_state_fields, STATE_FIELDS: _d_state_fields,
}


# ---------------------------------------------------------------- message encoder

def encode_message(name, f):
    """(type_name, fields) -> payload. Embedded structures are given as hex bytes and
    copied verbatim (decode the result to validate it)."""
    t = TYPE_CODES[name]
    out = bytearray([t])
    if t in (PING, PONG):
        out += _u64(f["nonce"])
    elif t == GET_PEERS:
        pass
    elif t == PEERS:
        out += varint_encode(len(f["addrs"]))
        for a in f["addrs"]:
            out += encode_addr(a)
    elif t == RPC_ENDPOINT:
        out += encode_addr(f["addr"]) + _fixed_hex(f["fp"], FP_LEN)
    elif t == PUBLIC_NODES:
        out += varint_encode(len(f["nodes"]))
        for x in f["nodes"]:
            out += encode_addr(x["addr"]) + _fixed_hex(x["fp"], FP_LEN) + bytes([int(x["age"])])
    elif t == GET_HEADERS:
        out += varint_encode(len(f["locator"]))
        for x in f["locator"]:
            out += _id(x)
        out += _id(f["stop"])
    elif t == HEADERS:
        out += varint_encode(len(f["headers"])) + b"".join(ub(x) for x in f["headers"])
    elif t in (GET_BLOCK_DATA, BLOCK_NOT_FOUND):
        out += varint_encode(len(f["ids"])) + b"".join(_id(x) for x in f["ids"])
    elif t == BLOCK_DATA:
        out += ub(f["header"]) + ub(f["body"])
    elif t == GET_WITNESS:
        out += _id(f["block_id"]) + varint_encode(int(f["start"]))
    elif t == WITNESS:
        out += (_id(f["block_id"]) + varint_encode(int(f["start"]))
                + varint_encode(len(f["witnesses"])) + b"".join(ub(x) for x in f["witnesses"]))
    elif t == COMPACT_BLOCK:
        out += ub(f["header"]) + ub(f["coinbase"]) + bytes([len(f["epoch_proofs"])])
        out += b"".join(ub(x) for x in f["epoch_proofs"])
        out += _u64(f["nonce"]) + varint_encode(len(f["short_ids"]))
        for s in f["short_ids"]:
            b = ub(s)
            if len(b) != SHORT_ID_LEN:
                raise ValueError("short id must be 6 bytes")
            out += b
    elif t == GET_BLOCK_TXS:
        out += _id(f["block_id"]) + varint_encode(len(f["indexes"]))
        out += b"".join(varint_encode(int(i)) for i in f["indexes"])
    elif t == BLOCK_TXS:
        out += _id(f["block_id"]) + varint_encode(len(f["txs"]))
        out += b"".join(ub(x["tx"]) + ub(x["witness"]) for x in f["txs"])
    elif t == INV_TX:
        out += varint_encode(len(f["items"]))
        out += b"".join(_id(x["txid"]) + _id(x["wtxid"]) for x in f["items"])
    elif t == GET_TX:
        out += varint_encode(len(f["wtxids"])) + b"".join(_id(x) for x in f["wtxids"])
    elif t in (TX, STEM_TX):
        out += ub(f["tx"]) + ub(f["witness"])
    elif t in (INV_EPOCH_PROOF, GET_EPOCH_PROOF):
        out += varint_encode(len(f["items"]))
        out += b"".join(varint_encode(int(x["epoch"])) + _id(x["id"]) for x in f["items"])
    elif t == EPOCH_PROOF:
        out += ub(f["epoch_proof"])
    elif t in (GET_SNAPSHOT_MANIFEST,):
        out += varint_encode(int(f["epoch"])) + varint_encode(int(f["start"]))
    elif t == SNAPSHOT_MANIFEST:
        out += varint_encode(int(f["epoch"])) + _id(f["block_id"])
        out += varint_encode(int(f["start"])) + varint_encode(int(f["n_chunks"]))
        if int(f["n_chunks"]) > 0:
            st = f["state"]
            if st is not None:
                out += ub(st["sigma"]) + bytes([len(st["frontier"])])
                out += b"".join(ub(x) for x in st["frontier"])
                out += b"".join(ub(x) for x in st["stale"])
                for lst in st["queue"]:
                    out += varint_encode(len(lst)) + b"".join(ub(x) for x in lst)
            out += varint_encode(len(f["chunk_roots"])) + b"".join(ub(x) for x in f["chunk_roots"])
    elif t == GET_SNAPSHOT_CHUNK:
        out += varint_encode(int(f["epoch"])) + varint_encode(int(f["index"]))
    elif t == SNAPSHOT_CHUNK:
        out += varint_encode(int(f["epoch"])) + varint_encode(int(f["index"]))
        out += varint_encode(len(f["leaves"]))
        out += b"".join(ub(x["value"]) + ub(x["next"]) for x in f["leaves"])
    elif t == GET_CHAIN_PROOF:
        out += varint_encode(int(f["epoch"]))
    elif t == CHAIN_PROOF:
        out += varint_encode(int(f["epoch"])) + bytes([len(f["epoch_proofs"])])
        out += b"".join(ub(x) for x in f["epoch_proofs"])
    elif t == GET_STATE_FIELDS:
        out += _id(f["block_id"]) + varint_encode(int(f["n"]))
    elif t == STATE_FIELDS:
        out += _id(f["block_id"]) + varint_encode(len(f["sigmas"]))
        out += b"".join(ub(x) for x in f["sigmas"])
    return bytes(out)


def check_short_ids_distinct(fields):
    """06 §6.7: short ids of a CompactBlock MUST be pairwise distinct ("invalid data").
    A semantic check after decoding, not part of the message decoder."""
    sids = list(fields["short_ids"])
    if len(set(sids)) != len(sids):
        raise ch.ValidityError("duplicate short ids in CompactBlock")


# ---------------------------------------------------------------- structural size bounds (06 §6.7)

def _vl(v):
    return len(varint_encode(v))


U64_VARINT = 10


def max_payload(name):
    """Structural maximum payload length (type byte included) of the messages whose bound
    06 §6.7 "Size limits" lists and this module computes (Tx/StemTx, the state messages)."""
    if name in ("Tx", "StemTx"):
        # largest transaction (8->2, two first contacts, 2 611 B; 03 §3.5) and the largest
        # decodable witness (MAX_WITNESS_PROOFS proofs of MAX_PROOF_BYTES each)
        wit = 1 + ch.MAX_WITNESS_PROOFS * (1 + _vl(ch.MAX_PROOF_BYTES) + ch.MAX_PROOF_BYTES)
        return 1 + ch.MAX_TX_LEN + wit
    if name == "RpcEndpoint":
        return 1 + 2 + 255 + FP_LEN
    if name == "PublicNodes":
        return 1 + _vl(MAX_PUBLIC_NODES) + MAX_PUBLIC_NODES * (2 + 255 + FP_LEN + 1)
    if name == "StateFields":
        return 1 + ID_LEN + _vl(MAX_STATE_FIELDS) + MAX_STATE_FIELDS * SIGMA_LEN
    if name == "SnapshotManifest":
        # the largest page is a first page (start = 0) with the state part (D85)
        return (1 + U64_VARINT + ID_LEN + _vl(0) + _vl(MAX_N_CHUNKS) + SIGMA_LEN + 1
                + MAX_FRONTIER * WIDE_BYTES + N_STALE * PROOF_DIGEST_BYTES
                + N_QUEUE_LISTS * (_vl(MAX_QUEUE_LIST) + MAX_QUEUE_LIST * WIDE_BYTES)
                + _vl(MAX_ROOTS_PAGE) + MAX_ROOTS_PAGE * WIDE_BYTES)
    raise KeyError(name)
