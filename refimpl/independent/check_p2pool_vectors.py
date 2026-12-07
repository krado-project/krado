#!/usr/bin/env python3
"""Check the Rust-generated P2Pool vector file against the independent reference p2pool_ref.py.

Vector file: crates/kd-p2pool/tests/vectors/p2pool.json, or the file given with
`--vectors PATH`. If the default file does not exist yet, the checker runs the p2pool_ref
self-tests only and says so (exit 0); a missing `--vectors` file is a failure. Every top-level
section must be understood here (an unknown section is a failure), every entry must have at
least one comparable key, an entry key the checker does not know is a failure, and every
comparison must match.

Value conventions: byte strings are hex, u64 values JSON integers, u128 / u256 values decimal
strings (JSON integers are accepted as well).

Schema (spec 06 §6.12, 02 §2.7):
  consensus_id[]       {name, network_id, chain {name, t_s, k, w_max, uncle_depth, max_uncles,
                        uncle_penalty, min_share_difficulty, q, split_version}, chain_params,
                        consensus_id}
  side_data[]          {name, consensus_id, parent, uncles[], side_height, difficulty,
                        cum_difficulty, pd, salt, hex, side_commit, extra_nonce, max_uncles?}
  side_data_invalid[]  {name, hex, max_uncles?}                       must fail to decode
  share[]              {name, header, coinbase, txids[], side, hex, share_id, tx_root,
                        consensus_id?}
  split_seed[]         {name, consensus_id, prev_id, parent, seed}
  split[]              {name, m, q, min_coinbase_output, seed, contributions[{pd, weight}],
                        mode: exact|sampled|none|invalid, outputs[{pd, v}]}
  window[]             {name, l, w_max, uncle_penalty, s, shares[{id, parent, side_height,
                        difficulty, pd, uncles[]}], contributions[{pd, weight}]}
  retarget[]           {name, t_s, w_max, min_share_difficulty, p (id | null),
                        shares[{id, parent, side_height, timestamp, cum_difficulty, uncles[]}],
                        difficulty}
  uncles[]             {name, uncle_depth, s_parent, s_side_height, uncle, shares[...], eligible}
  mining_key[]         {name, view, ok, mine, network, encoded, destinations[{j, mdiv[4], pd}]}
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import p2pool_ref as R  # noqa: E402

VEC = os.path.join(R.ROOT, "crates/kd-p2pool/tests/vectors/p2pool.json")
META_KEYS = {"description", "schema", "version", "comment"}
ENTRY_META = {"name", "description", "comment"}
NOTES = []


class Cmp:
    """Collects the comparisons of one entry."""

    def __init__(self, cases, entry, known):
        self.cases = cases
        self.name = str(entry.get("name", "?"))
        self.n = 0
        extra = sorted(set(entry) - set(known) - ENTRY_META)
        if extra:
            self.fail("keys", "unknown entry key(s) %s (extend the checker)" % ", ".join(extra))

    def eq(self, key, mine, exp):
        self.n += 1
        ok = mine == exp
        self.cases.append(("%s %s" % (self.name, key), ok,
                           "" if ok else "mine %s, file %s" % (clip(mine), clip(exp))))

    def fail(self, key, detail):
        self.n += 1
        self.cases.append(("%s %s" % (self.name, key), False, detail))

    def run(self, key, fn):
        """Evaluate fn() -> (mine, exp); a raised error is a failure of that key."""
        try:
            mine, exp = fn()
        except (R.P2PoolError, KeyError, ValueError, TypeError, IndexError) as ex:
            self.fail(key, "error: %r" % ex)
            return
        self.eq(key, mine, exp)

    def done(self):
        if self.n == 0:
            self.cases.append((self.name, False, "entry has no comparable key"))


def clip(x, n=300):
    s = repr(x)
    return s if len(s) <= n else s[:n] + "..."


def hx(s, n=None):
    if not isinstance(s, str):
        raise ValueError("expected a hex string, got %r" % (s,))
    b = bytes.fromhex(s)
    if n is not None and len(b) != n:
        raise ValueError("expected %d bytes, got %d" % (n, len(b)))
    return b


def num(x):
    if isinstance(x, bool):
        raise ValueError("boolean is not a number")
    if isinstance(x, int):
        return x
    if isinstance(x, str) and x.isdigit():
        return int(x)
    raise ValueError("expected an integer or a decimal string, got %r" % (x,))


def graph_of(shares):
    g = {}
    for s in shares:
        sid = hx(s["id"], R.ID_LEN)
        if sid in g:
            raise ValueError("duplicate share id %s" % s["id"])
        node = {"parent": hx(s["parent"], R.ID_LEN), "side_height": num(s["side_height"]),
                "uncles": [hx(u, R.ID_LEN) for u in s.get("uncles", [])]}
        if "difficulty" in s:
            node["difficulty"] = num(s["difficulty"])
        if "pd" in s:
            node["pd"] = hx(s["pd"], R.PD_LEN)
        if "timestamp" in s:
            node["timestamp"] = num(s["timestamp"])
        if "cum_difficulty" in s:
            node["cum_difficulty"] = num(s["cum_difficulty"])
        g[sid] = node
    return g


def contributions_of(lst):
    return [(hx(c["pd"], R.PD_LEN), num(c["weight"])) for c in lst]


# ------------------------------------------------------------ sections

def sec_consensus_id(lst, cases):
    for e in lst:
        c = Cmp(cases, e, {"network_id", "chain", "chain_params", "consensus_id"})
        ch = e["chain"]
        extra = set(ch) - set(R.Chain.FIELDS)
        if extra:
            c.fail("chain", "unknown chain key(s) %s" % sorted(extra))
        chain = R.Chain(ch["name"], num(ch["t_s"]), num(ch["k"]), num(ch["w_max"]),
                        num(ch["uncle_depth"]), num(ch["max_uncles"]), num(ch["uncle_penalty"]),
                        num(ch["min_share_difficulty"]), num(ch["q"]), num(ch["split_version"]))
        if "chain_params" in e:
            c.run("chain_params", lambda: (R.chain_params(chain).hex(), e["chain_params"]))
        if "consensus_id" in e:
            c.run("consensus_id", lambda: (R.consensus_id(hx(e["network_id"], 32), chain).hex(),
                                           e["consensus_id"]))
        c.done()


SIDE_KEYS = {"consensus_id", "parent", "uncles", "side_height", "difficulty", "cum_difficulty",
             "pd", "salt", "hex", "side_commit", "extra_nonce", "max_uncles"}


def sec_side_data(lst, cases):
    for e in lst:
        c = Cmp(cases, e, SIDE_KEYS)
        mu = num(e.get("max_uncles", R.MAX_UNCLES_DECODE))
        sd = R.SideData(hx(e["parent"], R.ID_LEN), [hx(u, R.ID_LEN) for u in e["uncles"]],
                        num(e["side_height"]), num(e["difficulty"]), num(e["cum_difficulty"]),
                        hx(e["pd"], R.PD_LEN), hx(e["salt"], 16))
        if "hex" in e:
            c.run("encode", lambda: (R.encode_side(sd, mu).hex(), e["hex"]))
            c.run("decode", lambda: (R.decode_side(hx(e["hex"]), mu), sd))
        side_bytes = hx(e["hex"]) if "hex" in e else R.encode_side(sd, mu)
        if "side_commit" in e:
            c.run("side_commit", lambda: (R.side_commit(hx(e["consensus_id"], 32), side_bytes).hex(),
                                          e["side_commit"]))
        if "extra_nonce" in e:
            c.run("extra_nonce", lambda: (
                R.extra_nonce(R.side_commit(hx(e["consensus_id"], 32), side_bytes)).hex(),
                e["extra_nonce"]))
        c.done()


def sec_side_data_invalid(lst, cases):
    for e in lst:
        c = Cmp(cases, e, {"hex", "max_uncles"})
        mu = num(e.get("max_uncles", R.MAX_UNCLES_DECODE))
        b = hx(e["hex"])
        try:
            R.decode_side(b, mu)
            c.fail("rejected", "decodes (strict)")
        except R.P2PoolError as ex:
            c.eq("rejected", True, True)
            try:
                R.decode_side(b, mu, strict=False)
                NOTES.append("side_data_invalid %s: rejected only by the 6.12.2 field constraints (%s), "
                             "which this reference treats as decoding rules (ambiguity A2)"
                             % (c.name, ex))
            except R.P2PoolError:
                pass
        c.done()


def sec_share(lst, cases):
    for e in lst:
        c = Cmp(cases, e, {"header", "coinbase", "txids", "side", "hex", "share_id", "tx_root",
                           "consensus_id"})
        txids = [hx(t, R.ID_LEN) for t in e["txids"]]
        if "hex" in e:
            c.run("encode", lambda: (R.encode_share(hx(e["header"]), hx(e["coinbase"]), txids,
                                                    hx(e["side"])).hex(), e["hex"]))
            try:
                d = R.decode_share(hx(e["hex"]))
            except R.P2PoolError as ex:
                c.fail("decode", "error: %r" % ex)
                d = None
            if d is not None:
                c.eq("decode header", d["header"].hex(), e["header"])
                c.eq("decode coinbase", d["coinbase"].hex(), e["coinbase"])
                c.eq("decode txids", [t.hex() for t in d["txids"]], e["txids"])
                c.eq("decode side", d["side"].hex(), e["side"])
                if d["header_obj"].tx_root != R.tx_root(d["coinbase"], d["txids"]):
                    NOTES.append("share %s: header.tx_root is not the root of the coinbase and "
                                 "txids (rule 5 would reject this share)" % c.name)
                if d["coinbase_obj"].height != d["header_obj"].height:
                    NOTES.append("share %s: coinbase.height != header.height" % c.name)
                if "consensus_id" in e:
                    c.eq("extra_nonce", R.check_extra_nonce(hx(e["consensus_id"], 32),
                                                            d["coinbase_obj"], d["side"]), True)
        if "share_id" in e:
            c.run("share_id", lambda: (R.share_id(hx(e["header"])).hex(), e["share_id"]))
        if "tx_root" in e:
            c.run("tx_root", lambda: (R.tx_root(hx(e["coinbase"]), txids).hex(), e["tx_root"]))
        c.done()


def sec_split_seed(lst, cases):
    for e in lst:
        c = Cmp(cases, e, {"consensus_id", "prev_id", "parent", "seed"})
        c.run("seed", lambda: (R.split_seed(hx(e["consensus_id"], 32), hx(e["prev_id"], R.ID_LEN),
                                            hx(e["parent"], R.ID_LEN)).hex(), e["seed"]))
        c.done()


def sec_split(lst, cases):
    for e in lst:
        c = Cmp(cases, e, {"m", "q", "min_coinbase_output", "seed", "contributions", "mode", "outputs"})
        try:
            mode, outs = R.split(num(e["m"]), contributions_of(e["contributions"]), hx(e["seed"], 32),
                                 num(e["q"]), num(e["min_coinbase_output"]))
        except R.P2PoolError as ex:
            c.fail("split", "error: %r" % ex)
            c.done()
            continue
        if "mode" in e:
            c.eq("mode", mode, e["mode"])
        if "outputs" in e:
            c.eq("outputs", [(pd.hex(), v) for pd, v in outs],
                 [(o["pd"], num(o["v"])) for o in e["outputs"]])
        c.done()


def sec_window(lst, cases):
    for e in lst:
        c = Cmp(cases, e, {"l", "w_max", "uncle_penalty", "s", "shares", "contributions"})
        c.run("contributions", lambda: (
            [(pd.hex(), w) for pd, w in R.window(hx(e["s"], R.ID_LEN), graph_of(e["shares"]), num(e["l"]),
                                                  num(e["w_max"]), num(e["uncle_penalty"]))],
            [(x["pd"], num(x["weight"])) for x in e["contributions"]]))
        c.done()


def sec_retarget(lst, cases):
    for e in lst:
        c = Cmp(cases, e, {"t_s", "w_max", "min_share_difficulty", "p", "shares", "difficulty"})
        p = None if e["p"] is None else hx(e["p"], R.ID_LEN)
        c.run("difficulty", lambda: (
            R.retarget(p, graph_of(e["shares"]), num(e["t_s"]), num(e["w_max"]),
                       num(e["min_share_difficulty"])),
            num(e["difficulty"])))
        c.done()


def sec_uncles(lst, cases):
    for e in lst:
        c = Cmp(cases, e, {"uncle_depth", "s_parent", "s_side_height", "uncle", "shares", "eligible"})
        try:
            ok, why = R.uncle_eligible(num(e["uncle_depth"]), hx(e["s_parent"], R.ID_LEN),
                                       num(e["s_side_height"]), hx(e["uncle"], R.ID_LEN),
                                       graph_of(e["shares"]))
        except (R.P2PoolError, KeyError, ValueError) as ex:
            c.fail("eligible", "error: %r" % ex)
            c.done()
            continue
        if not isinstance(e["eligible"], bool):
            c.fail("eligible", "not a boolean: %r" % (e["eligible"],))
        else:
            c.eq("eligible (mine: %s)" % why, ok, e["eligible"])
        c.done()


def sec_mining_key(lst, cases):
    for e in lst:
        c = Cmp(cases, e, {"view", "ok", "mine", "network", "encoded", "destinations"})
        net = e.get("network", "mainnet")
        ok = hx(e["ok"], R.PD_LEN)
        if "mine" in e:
            c.run("mine", lambda: (R.mine_root(hx(e["view"], 32)).hex(), e["mine"]))
        mine = hx(e["mine"], 32) if "mine" in e else R.mine_root(hx(e["view"], 32))
        if "encoded" in e:
            c.run("encoded", lambda: (R.encode_mining_key(ok, mine, net), e["encoded"]))
            c.run("decoded", lambda: (R.decode_mining_key(e["encoded"], net), (ok, mine)))
        for d in e.get("destinations", []):
            j = num(d["j"])
            mdiv, pd = R.mining_destination(ok, mine, j)
            if "mdiv" in d:
                c.eq("mdiv[%d]" % j, mdiv, [num(x) for x in d["mdiv"]])
            if "pd" in d:
                c.eq("pd[%d]" % j, pd.hex(), d["pd"])
        c.done()


SECTIONS = {
    "consensus_id": sec_consensus_id,
    "side_data": sec_side_data,
    "side_data_invalid": sec_side_data_invalid,
    "share": sec_share,
    "split_seed": sec_split_seed,
    "split": sec_split,
    "window": sec_window,
    "retarget": sec_retarget,
    "uncles": sec_uncles,
    "mining_key": sec_mining_key,
}


def check_file(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            vec = json.load(f)
    except (OSError, ValueError) as ex:
        print("FAIL cannot read %s: %s" % (path, ex))
        return 1
    if not isinstance(vec, dict):
        print("FAIL %s is not a JSON object" % path)
        return 1
    results = []
    for key, val in vec.items():
        if key in META_KEYS:
            continue
        cases = []
        fn = SECTIONS.get(key)
        if fn is None:
            cases.append((key, False, "section not understood by check_p2pool_vectors.py (extend the checker)"))
        elif not isinstance(val, list):
            cases.append((key, False, "section is not a list"))
        else:
            for e in val:
                try:
                    fn([e], cases)
                except (KeyError, ValueError, TypeError, IndexError, R.P2PoolError) as ex:
                    cases.append(("%s %s" % (key, e.get("name", "?") if isinstance(e, dict) else "?"),
                                  False, "malformed entry: %r" % ex))
            if not cases:
                cases.append((key, False, "empty section"))
        results.append((key, cases))
    bad = 0
    for key, cases in results:
        fails = [(n, d) for n, ok, d in cases if not ok]
        print("%s %-20s %d/%d" % ("PASS" if not fails else "FAIL", key, len(cases) - len(fails), len(cases)))
        for n, d in fails[:20]:
            print("     mismatch: %s %s" % (n, d))
        bad += len(fails)
    for n in NOTES:
        print("note: %s" % n)
    if not results:
        print("FAIL %s has no sections" % path)
        return 1
    print("check_p2pool_vectors: %s" % ("all sections passed" if not bad else "%d mismatch(es)" % bad))
    return 1 if bad else 0


def main(argv):
    path = None
    if argv[:1] == ["--vectors"] and len(argv) == 2:
        path = argv[1]
    elif argv:
        print("usage: check_p2pool_vectors.py [--vectors PATH]", file=sys.stderr)
        return 2
    rc = R.run_self_tests()
    if rc:
        return rc
    if path is not None:
        if not os.path.exists(path):
            print("FAIL %s does not exist" % path)
            return 1
        return check_file(path)
    if not os.path.exists(VEC):
        # stderr: scripts/check.sh discards the stdout of passing checkers.
        print("check_p2pool_vectors: SKIP %s does not exist yet (p2pool_ref self-tests only)"
              % os.path.relpath(VEC, R.ROOT), file=sys.stderr)
        return 0
    return check_file(VEC)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
