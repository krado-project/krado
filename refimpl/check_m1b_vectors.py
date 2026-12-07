#!/usr/bin/env python3
"""Recompute every entry of the Rust-generated M1b vector file with kd_ref.

Usage: python3 -I refimpl/check_m1b_vectors.py [path/to/m1b.json]
Default path: crates/kd-core/tests/vectors/m1b.json (relative to the repo root).
Exit status: 0 all pass, 1 any mismatch, 2 file missing or unreadable.

X-Wing is out of scope: xwing_pk, ct and ss are taken from the file as given
inputs; everything derived from them is recomputed.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from kd_ref import address, seed  # noqa: E402
from kd_ref import poseidon1 as p2  # noqa: E402
from kd_ref import protocol as pr  # noqa: E402
from kd_ref.kdf import sha3_256  # noqa: E402

DEFAULT = os.path.join(os.path.dirname(HERE), "crates", "kd-core", "tests", "vectors", "m1b.json")

SECTIONS = ["permutation", "sponge", "node", "nf_leaf", "sponge12", "keys", "notes", "coinbase", "channels",
            "statements", "empty_roots", "links"]


def hx(b):
    return bytes(b).hex()


def ub(s):
    return bytes.fromhex(s)


def short(x, n=90):
    s = x if isinstance(x, str) else json.dumps(x)
    return s if len(s) <= n else s[:n] + "...(%d chars)" % len(s)


class Section:
    def __init__(self, name):
        self.name = name
        self.entries = 0
        self.failed = 0
        self.fields = 0
        self.msgs = []
        self._cur = None
        self._cur_bad = False

    def entry(self, label):
        self._finish()
        self._cur = label
        self._cur_bad = False
        self.entries += 1

    def _finish(self):
        if self._cur is not None and self._cur_bad:
            self.failed += 1
        self._cur = None

    def eq(self, field, got, want):
        self.fields += 1
        if got != want:
            self._cur_bad = True
            self.msgs.append("%s.%s: expected %s, got %s" % (self._cur, field, short(want), short(got)))
            return False
        return True

    def error(self, field, exc):
        self.fields += 1
        self._cur_bad = True
        self.msgs.append("%s.%s: exception %s: %s" % (self._cur, field, type(exc).__name__, exc))

    def done(self):
        self._finish()


def run(sec, label, fn):
    sec.entry(label)
    try:
        fn()
    except Exception as e:  # report and continue
        sec.error("<compute>", e)


# ---------------------------------------------------------------- sections

def check_permutation(doc, sec):
    n, bad = p2.self_test()
    sec.entry("constants_file.test_vectors")
    sec.eq("count_ok", bad, [])
    for k, e in enumerate(doc.get("permutation", [])):
        run(sec, "permutation[%d](%s)" % (k, e.get("name")),
            lambda e=e: sec.eq("output", p2.permute(e["input"]), e["output"]))


def check_sponge(doc, sec):
    for k, e in enumerate(doc.get("sponge", [])):
        run(sec, "sponge[%d](ds=%d,len=%d,out=%d)" % (k, e["ds"], len(e["input"]), e["out_len"]),
            lambda e=e: sec.eq("output", p2.sponge(e["ds"], e["input"], e["out_len"]),
                               e["output"]))


def check_node(doc, sec):
    """MD2 tree node (01 §1.2, D371)."""
    for k, e in enumerate(doc.get("node", [])):
        run(sec, "node[%d]" % k, lambda e=e: sec.eq("out", p2.h2(e["a"], e["b"]), e["out"]))


def check_nf_leaf(doc, sec):
    """Nullifier-tree leaf f(v || [DS_NFLEAF] || u || 0^5) (05 §5.3, D371)."""
    for k, e in enumerate(doc.get("nf_leaf", [])):
        run(sec, "nf_leaf[%d]" % k, lambda e=e: sec.eq("out", p2.nf_leaf(e["v"], e["u"]), e["out"]))


def check_sponge12(doc, sec):
    for k, e in enumerate(doc.get("sponge12", [])):
        run(sec, "sponge12[%d](len=%d)" % (k, len(e["input"])),
            lambda e=e: sec.eq("output", p2.sponge12(e["input"]), e["output"]))


def check_keys(doc, sec):
    for ki, w in enumerate(doc.get("keys", [])):
        def one(ki=ki, w=w):
            entropy = ub(w["entropy"])
            sec.eq("phrase", " ".join(seed.to_words(entropy, w["birthday"])), w["phrase"])
            ent2, bd2, feat2 = seed.from_words(w["phrase"].split())
            sec.eq("phrase_decode", (hx(ent2), bd2, feat2), (w["entropy"], w["birthday"], 0))
            master = seed.master(entropy, w["passphrase"])
            sec.eq("master", hx(master), w["master"])
            for acc in w["accounts"]:
                a = pr.Account(master, acc["account"])
                pfx = "acct%d." % acc["account"]
                sec.eq(pfx + "sk", a.sk, acc["sk"])
                sec.eq(pfx + "ak", a.ak, acc["ak"])
                sec.eq(pfx + "nk", a.nk, acc["nk"])
                sec.eq(pfx + "ok", a.ok, acc["ok"])
                sec.eq(pfx + "view", hx(a.view), acc["view"])
                sec.eq(pfx + "out", hx(a.out), acc["out"])
                sec.eq(pfx + "self", hx(a.self_), acc["self"])
                sec.eq(pfx + "d_int", a.d_int, acc["d_int"])
                sec.eq(pfx + "pd_int", a.pd_int, acc["pd_int"])
                sec.eq(pfx + "ivk_bytes", hx(a.ivk_bytes()), acc["ivk_bytes"])
                sec.eq(pfx + "fvk_bytes", hx(a.fvk_bytes()), acc["fvk_bytes"])
                sec.eq(pfx + "ivk", address.encode("ivk", address.MAINNET, a.ivk_bytes()), acc["ivk"])
                sec.eq(pfx + "fvk", address.encode("fvk", address.MAINNET, a.fvk_bytes()), acc["fvk"])
                # FVK decoders recompute ok_a from ak_a, nk_a (01 §1.6).
                fvk = address.decode("fvk", address.MAINNET, acc["fvk"])
                assert fvk[0] == 0, "owner type of a type-0 FVK"
                ak2 = p2.digest_from_bytes(fvk[65:101])
                nk2 = p2.digest_from_bytes(fvk[101:137])
                sec.eq(pfx + "fvk_recomputed_ok", pr.ok_of(ak2, nk2), acc["ok"])
                for s in acc["subaddresses"]:
                    q = pfx + "sub%d." % s["i"]
                    sub = a.subaddress(s["i"])
                    sec.eq(q + "d", sub["d"], s["d"])
                    sec.eq(q + "pd", sub["pd"], s["pd"])
                    sec.eq(q + "kemseed", hx(sub["kemseed"]), s["kemseed"])
                    fa = pr.full_address_bytes(sub["pd"], ub(s["xwing_pk"]))
                    sec.eq(q + "full_address_bytes", hx(fa), s["full_address_bytes"])
                    sec.eq(q + "full_address", address.encode("full", address.MAINNET, fa),
                           s["full_address"])
                    sec.eq(q + "full_address_testnet", address.encode("full", address.TESTNET, fa),
                           s["full_address_testnet"])
                    # D132: no reg_key / short address any more; a file that has them is stale.
                    for k in ("reg_key", "short_address"):
                        sec.eq(q + k + " (removed by D132)", k in s, False)
                    sec.eq(q + "full_address_roundtrip",
                           hx(address.decode("full", address.MAINNET, s["full_address"])),
                           s["full_address_bytes"])
                for dd in acc["deposits"]:
                    q = pfx + "dep%d." % dd["j"]
                    dep = a.deposit(dd["j"])
                    sec.eq(q + "dep", hx(dep["dep"]), dd["dep"])
                    sec.eq(q + "ddiv", dep["ddiv"], dd["ddiv"])
                    sec.eq(q + "pd", dep["pd"], dd["pd"])
                    sec.eq(q + "deposit_address_bytes", hx(dep["address_bytes"]),
                           dd["deposit_address_bytes"])
                    sec.eq(q + "deposit_address",
                           address.encode("deposit", address.MAINNET, dep["address_bytes"]),
                           dd["deposit_address"])
        run(sec, "keys[%d]" % ki, one)


def check_notes(doc, sec):
    notes = doc.get("notes", {})
    for k, n in enumerate(notes.get("notes", [])):
        def one(n=n):
            v = int(n["v"])
            sec.eq("cm", pr.note_cm(n["pd"], v, n["rho"], n["rcm"]), n["cm"])
            sec.eq("nf", pr.note_nf(n["nk"], n["rho"]), n["nf"])
        run(sec, "notes[%d]" % k, one)
    for k, o in enumerate(notes.get("output_rho", [])):
        def one(o=o):
            sec.eq("rho_0", pr.output_rho(o["nf0"], 0), o["rho_0"])
            sec.eq("rho_1", pr.output_rho(o["nf0"], 1), o["rho_1"])
        run(sec, "output_rho[%d]" % k, one)


def check_coinbase(doc, sec):
    for k, c in enumerate(doc.get("coinbase", [])):
        def one(c=c):
            h, kk, v = int(c["height"]), c["k"], int(c["v"])
            sec.eq("pd_bytes", hx(p2.digest_to_bytes(c["pd"])), c["pd_bytes"])
            rho = pr.coinbase_rho(h, kk)
            rcm = pr.coinbase_rcm(h, kk)
            sec.eq("rho", rho, c["rho"])
            sec.eq("rcm", rcm, c["rcm"])
            cm = pr.coinbase_cm(c["pd"], v, h, kk)
            sec.eq("cm", cm, c["cm"])
            sec.eq("cm_bytes", hx(p2.digest_to_bytes(cm)), c["cm_bytes"])
        run(sec, "coinbase[%d](h=%s,k=%d)" % (k, c["height"], c["k"]), one)


def check_channels(doc, sec):
    ch = doc.get("channels", {})
    fc = ch.get("first_contact")
    if fc:
        def one():
            fa = ub(fc["full_address_bytes"])
            sec.eq("full_address_len", len(fa), 1268)
            sec.eq("ct_len", len(ub(fc["ct"])), 1120)
            sec.eq("full_address_sha3", hx(sha3_256(fa)), fc["full_address_sha3"])
            es = pr.encaps_seed(ub(fc["out_a"]), fc["nf0"], fc["j"], fa, ub(fc["r"]))
            sec.eq("eseed", hx(es), fc["eseed"])
            K = pr.contact_key(ub(fc["ss"]))
            sec.eq("K", hx(K), fc["K"])
            sec.eq("tag_0", hx(pr.channel_tag(K, 0)), fc["tag_0"])
        run(sec, "first_contact", one)
    for k, o in enumerate(ch.get("outputs", [])):
        def one(o=o):
            K = ub(o["K"])
            v = int(o["v"])
            r = pr.channel_output(K, o["n"], o["pd"], v, o["rho"])
            sec.eq("tag", hx(r["tag"]), o["tag"])
            sec.eq("mask", hx(r["mask"]), o["mask"])
            sec.eq("rcm", r["rcm"], o["rcm"])
            sec.eq("enc_v", hx(r["enc_v"]), o["enc_v"])
            sec.eq("cm", r["cm"], o["cm"])
            sec.eq("decrypt", pr.dec_value(ub(o["enc_v"]), r["mask"]), v)
        run(sec, "outputs[%d](%s,n=%d)" % (k, o["kind"], o["n"]), one)


def check_statements(doc, sec):
    st = doc.get("statements", {})
    hashes = []
    for k, s in enumerate(st.get("statements", [])):
        def one(s=s):
            root = p2.digest_from_bytes(ub(s["root"]))
            nfs = [p2.digest_from_bytes(ub(x)) for x in s["nullifiers"]]
            cms = [p2.digest_from_bytes(ub(x)) for x in s["cm_out"]]
            el = pr.statement_elements(s["pool_id"], root, nfs, cms, int(s["fee"]), ub(s["txid"]))
            sec.eq("elements", el, s["elements"])
            hsh = pr.statement_hash(el)
            sec.eq("hash_bytes", len(ub(s["hash"])), 4 * p2.PROOF_DIGEST)
            sec.eq("hash", hx(p2.digest_to_bytes(hsh)), s["hash"])
            # hash recomputed from the file's own element list as well
            sec.eq("hash_from_file_elements",
                   hx(p2.digest_to_bytes(pr.statement_hash(s["elements"]))), s["hash"])
        run(sec, "statements[%d](n_in=%d)" % (k, len(s["nullifiers"])), one)
        hashes.append(p2.digest_from_bytes(ub(s["hash"])))
    for k, r in enumerate(st.get("roots", [])):
        def one(r=r):
            m = r["m"]
            if m > len(hashes):
                raise ValueError("m=%d exceeds the %d statements in the file" % (m, len(hashes)))
            s_e, s_e2 = pr.statement_root(hashes[:m])
            sec.eq("statement_root_bytes", len(ub(r["statement_root"])), 4 * p2.PROOF_DIGEST)
            sec.eq("merkle_root", hx(p2.digest_to_bytes(s_e)), r["merkle_root"])
            sec.eq("statement_root", hx(p2.digest_to_bytes(s_e2)), r["statement_root"])
            if m == 1:
                sec.eq("m1_is_s1", s_e, hashes[0])
        run(sec, "roots[%d](m=%d)" % (k, r["m"]), one)


def check_empty_roots(doc, sec):
    want = doc.get("empty_roots", [])
    got = pr.empty_roots(len(want) - 1) if want else []
    for k, w in enumerate(want):
        run(sec, "E_%d" % k, lambda k=k, w=w: sec.eq("root", hx(p2.digest_to_bytes(got[k])), w))
    if want:
        sec.entry("count")
        sec.eq("len", len(want), pr.TREE_DEPTH + 1)


def check_links(doc, sec):
    """Cross-section consistency (inputs of one section that should be outputs of another)."""
    accounts = []
    for w in doc.get("keys", []):
        accounts += w.get("accounts", [])
    subs = {s["full_address_bytes"]: s for a in accounts for s in a["subaddresses"]}
    deps = {d["dep"]: d for a in accounts for d in a["deposits"]}
    selfs = {a["self"]: a for a in accounts}
    fc = doc.get("channels", {}).get("first_contact")
    if fc:
        sec.entry("first_contact")
        sec.eq("full_address_is_a_keys_subaddress", fc["full_address_bytes"] in subs, True)
        sec.eq("out_a_is_a_keys_out_root", any(a["out"] == fc["out_a"] for a in accounts), True)
    for k, o in enumerate(doc.get("channels", {}).get("outputs", [])):
        sec.entry("outputs[%d](%s)" % (k, o["kind"]))
        if o["kind"] == "contact" and fc:
            sec.eq("K_is_first_contact_K", o["K"], fc["K"])
            sec.eq("pd_is_first_contact_pd", hx(p2.digest_to_bytes(o["pd"])),
                   fc["full_address_bytes"][:104])
        elif o["kind"] == "deposit":
            d = deps.get(o["K"])
            sec.eq("K_is_a_keys_deposit_secret", d is not None, True)
            if d:
                sec.eq("pd_is_that_deposit_pd", o["pd"], d["pd"])
        elif o["kind"] == "self":
            a = selfs.get(o["K"])
            sec.eq("K_is_a_keys_self_secret", a is not None, True)
            if a:
                sec.eq("pd_is_that_pd_int", o["pd"], a["pd_int"])
    for k, c in enumerate(doc.get("coinbase", [])):
        pass  # coinbase pd values are free inputs


CHECKS = {
    "permutation": check_permutation,
    "sponge": check_sponge,
    "node": check_node,
    "nf_leaf": check_nf_leaf,
    "sponge12": check_sponge12,
    "keys": check_keys,
    "notes": check_notes,
    "coinbase": check_coinbase,
    "channels": check_channels,
    "statements": check_statements,
    "empty_roots": check_empty_roots,
    "links": check_links,
}


def main(argv):
    path = argv[1] if len(argv) > 1 else DEFAULT
    if not os.path.isfile(path):
        print("vector file not found: %s" % path)
        return 2
    try:
        with open(path, "r", encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError) as e:
        print("cannot read %s: %s" % (path, e))
        return 2
    print("checking %s" % path)
    if doc.get("p") != p2.P:
        print("  field modulus in file %r != KoalaBear %d" % (doc.get("p"), p2.P))
        return 1
    known = set(SECTIONS) | {"p", "description"}
    unknown = sorted(k for k in doc if k not in known)
    total_fail = 0
    for name in SECTIONS:
        sec = Section(name)
        CHECKS[name](doc, sec)
        sec.done()
        if sec.entries == 0:
            print("  %-12s MISSING (no entries in file)" % name)
            total_fail += 1
            continue
        status = "PASS" if sec.failed == 0 else "FAIL"
        print("  %-12s %s  %d/%d entries passed (%d field checks)"
              % (name, status, sec.entries - sec.failed, sec.entries, sec.fields))
        for msg in sec.msgs[:10]:
            print("      " + msg)
        if len(sec.msgs) > 10:
            print("      ... %d more" % (len(sec.msgs) - 10))
        total_fail += sec.failed
    for k in unknown:
        print("  %-12s NOT CHECKED (unknown section)" % k)
        total_fail += 1
    if total_fail:
        print("RESULT: FAIL (%d failing entries)" % total_fail)
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
