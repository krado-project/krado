#!/usr/bin/env python3
"""Check the Rust-generated D65 vector file against the independent reference d65_ref.py.

Vector file: crates/kd-consensus/tests/vectors/d65.json, or the file given with
`--vectors PATH`. If the default file does not exist yet, the checker runs the d65_ref
self-tests only and says so (exit 0); a missing `--vectors` file is a failure. Once it exists, every
top-level section must be understood here and every comparison must match; an
unknown section is a failure (it would otherwise pass unchecked).

Value conventions (docs/testing.md "Vector-format conventions"): field elements are JSON
integers; digests may be hex (canonical 4-byte LE elements) or lists of elements; u64/u128
values may be decimal strings; byte strings are hex. Entries are compared on every key
the checker knows; an entry with no comparable key is a failure. In the sections changed by
D83 (coinbase, epoch_proof, payee_positions, payee_digest, split, packing, chain_statement)
an entry key the checker does not know is a failure as well.

Expected schema (proposed; sections may be absent):
  params            {name: value} overrides of d65_ref.MAINNET (lower-case 05 §5.1 names)
  genesis           {note_root, nf_root, q_0, cbq_root, sigma (188 B, 47 elements), state_root}
  header[]          {name, hex, block_id, <Header fields>}       05 §5.2
  header_invalid[]  {name, hex}                                  must be a decoding failure (D82)
  state_root[]      {name, height, sigma, state_root}            05 §5.3
  running_state[]   {name, height, sigma, acc? {fees_acc, weight_acc, cb_acc, out_index, phase,
                     q_new, q_mat, matured_left, grp, grp_n, grp_acc}, digest}   04 §4.5.3 D(ρ)
  note_tree[]       {name, cms[], root}
  nullifier_tree[]  {name, inserts[], roots[] (after each insert), count, rejects[]}
  cbq[]             {name, height, outputs[{pd, v}], cms[], q}
  cbq_root[]        {name, slots[{slot, q}], root}
  coinbase[]        {name, hex, height, outputs[{pd, v}], claims[n_leaves …], extra_nonce,
                     payee_section_size, weight_part, hash?}               03 §3.6 (D83)
  coinbase_invalid[] {name, hex}                                 must be a decoding failure
  epoch_proof[]     {name, hex, epoch, n_leaves, payees[pd …] (P(n_leaves) entries), system_id,
                     proof, id, y}                               05 §5.10 (D83)
  epoch_proof_invalid[] {name, hex}                              must be a decoding failure
  payee_positions[] {name, n, d, k_task, task_count, count, positions[[k, i] …] (level-major,
                     the P(n) positions, root last), units[count] (the root's includes
                     U_CHAIN, D145),
                     total_units}                                04 §4.5.3, §4.5.7
  payee_digest[]    {name, n, payees[pd …], y, nodes[{k, i, y}] (level-major)}   04 §4.5.7
  split[]           {name, payout, n?, units[]?, values[]}       05 §5.7 (units = the units of n)
  packing[]         {name, blocks[{height, n_matured, shapes[2|8 …], n_out}],
                     units["B"|"C"|"T2"|"T8" …], leaves[{template, first_unit, n_units}],
                     n_leaves}                                   04 §4.5.3 packing v1
  economics[]       {name, params?, headers[hex], rows[{height, <derived keys of
                     d65_ref.Economics rows>, claims[{epoch, AGG, incl, payout}], valid}],
                     records[] (rec_h per height), p_e[{epoch, root}], a_e[{epoch, root}]}
  header_record[]   {name, height, block_id, state_root, f_min, w_prime, fees, cb_total, k_h,
                     payouts[], rec}
  chain_statement[] {name, epoch, state_root, a_e, vk, n_leaves, y | payees[pd …], statement[58]}
  leaves[]          {name, params?, blocks[{height, shapes[]}], valid[]}
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import d65_ref as R  # noqa: E402

VEC = os.path.join(R.ROOT, "crates/kd-consensus/tests/vectors/d65.json")

RESULTS = []
META_KEYS = {"description", "p", "schema", "version"}


class Cmp:
    """Collects the comparisons of one entry."""

    def __init__(self, cases, name):
        self.cases, self.name, self.n = cases, name, 0

    def eq(self, key, mine, exp):
        self.n += 1
        ok = same(mine, exp)
        self.cases.append(("%s %s" % (self.name, key), ok, "" if ok else "mine %s, file %s" % (clip(show(mine)), clip(exp))))

    def opt(self, entry, key, fn):
        if key in entry:
            try:
                mine = fn()
            except (ValueError, KeyError, AssertionError) as e:
                self.n += 1
                self.cases.append(("%s %s" % (self.name, key), False, "error: %s" % e))
                return
            self.eq(key, mine, entry[key])

    def done(self):
        if self.n == 0:
            self.cases.append((self.name, False, "no comparable key in entry"))


def clip(x, n=400):
    t = str(x)
    return t if len(t) <= n else t[:n // 2] + " … " + t[-n // 4:] + " (%d chars)" % len(t)


def show(x):
    if isinstance(x, (bytes, bytearray)):
        return x.hex()
    if isinstance(x, tuple) and all(isinstance(v, int) for v in x):
        return R.felts_to_bytes(x).hex() if all(0 <= v < R.P for v in x) else list(x)
    return x


def same(mine, exp):
    if isinstance(mine, (bytes, bytearray)):
        return isinstance(exp, str) and bytes(mine).hex() == exp.lower()
    if isinstance(mine, bool):
        return exp is mine
    if isinstance(mine, int):
        try:
            return int(exp) == mine
        except (TypeError, ValueError):
            return False
    if isinstance(mine, (tuple, list)):
        if isinstance(exp, str):
            try:
                return all(isinstance(v, int) for v in mine) and R.felts_to_bytes(mine).hex() == exp.lower()
            except ValueError:
                return False
        if isinstance(exp, list) and len(exp) == len(mine):
            return all(same(a, b) for a, b in zip(mine, exp))
        return False
    return mine == exp


def digest(x, n):
    if isinstance(x, str):
        return R.felts_from_bytes(bytes.fromhex(x), n)
    if len(x) != n:
        raise ValueError("expected %d elements" % n)
    return tuple(R.check_felts([int(v) for v in x]))


def b32(x):
    b = bytes.fromhex(x)
    if len(b) != 48:
        raise ValueError("expected 48 bytes")
    return b


def params_of(d, base=None):
    over = dict(base or {})
    over.update(d.get("params", {}))
    return R.Params.make(**{k: (v if isinstance(v, list) else int(v)) for k, v in over.items()})


def outputs_of(lst):
    return [(digest(o["pd"], 13), int(o["v"])) for o in lst]


def rejected(fn, *a):
    try:
        fn(*a)
    except (ValueError, KeyError):
        return True
    return False


def decode_failure(fn, *a):
    """'' if fn raises DecodeError (a decoding failure, D82), else what happened."""
    try:
        fn(*a)
    except R.DecodeError:
        return ""
    except (ValueError, KeyError) as ex:
        return "rejected, but not as a decoding failure: %r" % ex
    return "accepted"


# ---------------------------------------------------------------- sections


def sec_genesis(g, P, cases):
    gc = R.genesis_constants(P)
    c = Cmp(cases, "genesis")
    for k_file, k_mine in (("note_root", "note_root"), ("nf_root", "nf_root"), ("q_0", "q_0"),
                           ("cbq_root", "cbq_root"),
                           ("sigma", "sigma"), ("state_root", "R_0"), ("r_0", "R_0")):
        c.opt(g, k_file, lambda k=k_mine: gc[k])
    # D132: the registry fields of σ are gone; a file that still has them is stale.
    for k in ("reg_root", "reg_count"):
        if k in g:
            cases.append(("genesis " + k, False, "registry field removed by D132"))
    c.done()


def header_from_entry(e):
    h = {}
    for k in R.HEADER_FIELDS:
        v = e[k]
        if k in ("prev_id", "tx_root", "witness_root", "epoch_root"):
            h[k] = b32(v)
        elif k == "state_root":
            h[k] = digest(v, 13)
        else:
            h[k] = int(v)
    return h


def sec_header(lst, P, cases):
    for e in lst:
        c = Cmp(cases, "header " + e.get("name", "?"))
        b = bytes.fromhex(e["hex"])
        try:
            dec = R.decode_header(b)
        except ValueError as ex:
            cases.append((c.name + " decodes", False, str(ex)))
            continue
        c.eq("re-encodes", R.encode_header(dec), e["hex"])
        if all(k in e for k in R.HEADER_FIELDS):
            c.eq("fields", R.encode_header(header_from_entry(e)), e["hex"])
        c.opt(e, "block_id", lambda: R.block_id(b))
        c.opt(e, "size", lambda: len(b))
        c.done()


def sec_invalid(decoder):
    """Every *_invalid entry is malformed data: the decoder must fail with DecodeError (D82)."""
    def run(lst, P, cases):
        for e in lst:
            why = decode_failure(decoder, bytes.fromhex(e["hex"]), P)
            cases.append(("invalid " + e.get("name", "?"), not why, why))
    return run


def sec_state_root(lst, P, cases):
    for e in lst:
        c = Cmp(cases, "state_root " + e.get("name", str(e.get("height"))))
        sig = e["sigma"]
        sigma = R.sigma_from_bytes(bytes.fromhex(sig)) if isinstance(sig, str) else tuple(int(v) for v in sig)
        c.opt(e, "state_root", lambda: R.state_root(int(e["height"]), sigma))
        c.done()


def acc_of(a):
    return {"fees_acc": int(a["fees_acc"]), "weight_acc": int(a["weight_acc"]), "cb_acc": int(a["cb_acc"]),
            "out_index": int(a["out_index"]), "phase": int(a["phase"]), "q_new": digest(a["q_new"], 13),
            "q_mat": digest(a["q_mat"], 13), "matured_left": int(a["matured_left"]), "grp": int(a["grp"]),
            "grp_n": int(a["grp_n"]), "grp_acc": int(a["grp_acc"])}


def sec_running_state(lst, P, cases):
    """D(ρ) (04 §4.5.3): R_h for a closed state (no `acc`), else S12(DS_RUNSTATE, …)."""
    for e in lst:
        c = Cmp(cases, "running_state " + e.get("name", "?"))
        sig = e["sigma"]
        sigma = R.sigma_from_bytes(bytes.fromhex(sig)) if isinstance(sig, str) else tuple(int(v) for v in sig)
        acc = acc_of(e["acc"]) if e.get("acc") is not None else None
        c.opt(e, "digest", lambda: R.running_state_digest(int(e["height"]), sigma, acc))
        c.done()


def sec_note_tree(lst, P, cases):
    for e in lst:
        c = Cmp(cases, "note_tree " + e.get("name", "?"))
        t = R.NoteTree(P)
        cms = [digest(x, 13) for x in e["cms"]]
        for cm in cms:
            t.append(cm)
        c.opt(e, "root", t.root)
        c.opt(e, "count", lambda: t.count)
        c.done()


def sec_nullifier_tree(lst, P, cases):
    for e in lst:
        c = Cmp(cases, "nullifier_tree " + e.get("name", "?"))
        t = R.NullifierTree(P)
        roots = []
        try:
            for x in e.get("inserts", []):
                t.insert(digest(x, 9))
                roots.append(t.root())
        except ValueError as ex:
            cases.append((c.name + " inserts", False, str(ex)))
            continue
        if "roots" in e:
            c.eq("roots", roots, e["roots"])
        c.opt(e, "root", t.root)
        c.opt(e, "count", lambda: t.count)
        if "initial_root" in e:
            c.eq("initial_root", R.NullifierTree(P).root(), e["initial_root"])
        for x in e.get("rejects", []):
            c.n += 1
            v = digest(x, 9) if not (isinstance(x, str) and len(x) != 72) else None
            cases.append((c.name + " reject " + str(x)[:16], v is not None and rejected(t.insert, v), "accepted"))
        c.done()


def sec_cbq(lst, P, cases):
    for e in lst:
        c = Cmp(cases, "cbq " + e.get("name", "?"))
        h = int(e["height"])
        outs = outputs_of(e.get("outputs", []))
        cms = [R.coinbase_cm(pd, v, h, k) for k, (pd, v) in enumerate(outs)]
        if "cms" in e:
            c.eq("cms", cms, e["cms"])
            cms = [digest(x, 13) for x in e["cms"]] if not outs else cms
        c.opt(e, "q", lambda: R.cbq_digest(h, cms))
        c.done()


def sec_cbq_root(lst, P, cases):
    for e in lst:
        c = Cmp(cases, "cbq_root " + e.get("name", "?"))
        q = R.CoinbaseQueue(P)
        for s in e["slots"]:
            q.write(int(s["slot"]), digest(s["q"], 13))
        c.opt(e, "root", q.root)
        c.done()


def coinbase_of(e):
    return {"height": int(e["height"]), "outputs": outputs_of(e.get("outputs", [])),
            "claims": [int(n) for n in e.get("claims", [])],
            "extra_nonce": bytes.fromhex(e.get("extra_nonce", ""))}


def unknown_keys(c, e, known):
    """Changed / new sections (D83): an entry key the checker does not know is a failure, so
    that no comparison key passes unchecked."""
    extra = sorted(set(e) - set(known) - INFO_KEYS)
    if extra:
        c.n += 1
        c.cases.append(("%s keys" % c.name, False, "unknown key(s) %s (extend the checker)" % extra))


INFO_KEYS = {"name", "description", "note", "comment"}


def sec_coinbase(lst, P, cases):
    for e in lst:
        c = Cmp(cases, "coinbase " + e.get("name", "?"))
        unknown_keys(c, e, ("hex", "height", "outputs", "claims", "extra_nonce", "payee_section_size",
                            "weight_part", "hash"))
        b = bytes.fromhex(e["hex"])
        try:
            dec = R.decode_coinbase(b, P)
        except ValueError as ex:
            cases.append((c.name + " decodes", False, str(ex)))
            continue
        c.eq("re-encodes", R.encode_coinbase(dec), e["hex"])
        if "outputs" in e and "height" in e:
            c.eq("fields", R.encode_coinbase(coinbase_of(e)), e["hex"])
        c.opt(e, "height", lambda: dec["height"])
        if "outputs" in e:
            c.eq("outputs", [list(pd) + [v] for pd, v in dec["outputs"]],
                 [list(pd) + [v] for pd, v in outputs_of(e["outputs"])])
        c.opt(e, "claims", lambda: dec["claims"])
        c.opt(e, "extra_nonce", lambda: dec["extra_nonce"])
        c.opt(e, "hash", lambda: R.sha3_labeled(b"coinbase", b))
        c.opt(e, "payee_section_size", lambda: R.payee_section_size(dec, P))
        c.opt(e, "weight_part", lambda: R.coinbase_body_weight_part(dec, P))
        c.done()


def pds_of(lst):
    return [digest(x, 13) for x in lst]


def sec_epoch_proof(lst, P, cases):
    for e in lst:
        c = Cmp(cases, "epoch_proof " + e.get("name", "?"))
        unknown_keys(c, e, ("hex", "epoch", "n_leaves", "payees", "system_id", "proof", "id", "y"))
        b = bytes.fromhex(e["hex"])
        try:
            dec = R.decode_epoch_proof(b, P)
        except ValueError as ex:
            cases.append((c.name + " decodes", False, str(ex)))
            continue
        c.eq("re-encodes", R.encode_epoch_proof(dec), e["hex"])
        c.opt(e, "epoch", lambda: dec["epoch"])
        c.opt(e, "n_leaves", lambda: dec["n_leaves"])
        c.opt(e, "system_id", lambda: dec["system_id"])
        c.opt(e, "proof", lambda: dec["proof"])
        if "payees" in e:
            c.eq("payees", dec["payees"], e["payees"])
        c.opt(e, "id", lambda: R.epoch_proof_id(b))
        c.opt(e, "y", lambda: R.payee_digest(dec["n_leaves"], dec["payees"], P))
        c.done()


def sec_payee_positions(lst, P, cases):
    """04 §4.5.3 shape, 04 §4.5.7 positions and units for leaf count n."""
    for e in lst:
        c = Cmp(cases, "payee_positions " + e.get("name", "?"))
        unknown_keys(c, e, ("n", "d", "k_task", "task_count", "count", "positions", "units", "total_units"))
        try:
            n = R.check_leaf_count(int(e["n"]))
        except ValueError as ex:
            cases.append((c.name + " n", False, str(ex)))
            continue
        K = R.task_level(n, P)
        c.opt(e, "d", lambda: R.tree_depth(n))
        c.opt(e, "k_task", lambda: K)
        c.opt(e, "task_count", lambda: R.level_count(n, K))
        c.opt(e, "count", lambda: R.payee_count(n, P))
        c.opt(e, "positions", lambda: [[k, i] for k, i in R.payee_positions(n, P)])
        c.opt(e, "units", lambda: R.position_units(n, P))
        c.opt(e, "total_units", lambda: R.total_units(n, P))
        if "units" in e:  # the file's units must also sum to its total
            c.eq("Σ units = U(n)", sum(int(u) for u in e["units"]), R.total_units(n, P))
        c.done()


def sec_payee_digest(lst, P, cases):
    """04 §4.5.7 native computation of Y from n and the positional list."""
    for e in lst:
        c = Cmp(cases, "payee_digest " + e.get("name", "?"))
        unknown_keys(c, e, ("n", "payees", "y", "nodes"))
        n = int(e["n"])
        try:
            Y, nodes = R.payee_digest_nodes(n, pds_of(e["payees"]), P)
        except ValueError as ex:
            cases.append((c.name + " list", False, "rejected: %s" % ex))
            continue
        c.opt(e, "y", lambda: Y)
        if "nodes" in e:
            order = R.payee_positions(n, P)
            c.eq("nodes", [[k, i, nodes[(k, i)]] for k, i in order],
                 [[int(x["k"]), int(x["i"]), x["y"]] for x in e["nodes"]])
        c.done()


def sec_split(lst, P, cases):
    """05 §5.7: units (the positions' units of n, if n is given) and the split."""
    for e in lst:
        c = Cmp(cases, "split " + e.get("name", "?"))
        unknown_keys(c, e, ("payout", "n", "units", "values"))
        if "n" in e:
            c.opt(e, "units", lambda: R.position_units(int(e["n"]), P))
        units = [int(u) for u in e["units"]] if "units" in e else R.position_units(int(e["n"]), P)
        c.opt(e, "values", lambda: R.split_payout(int(e["payout"]), units))
        c.done()


def sec_packing(lst, P, cases):
    """04 §4.5.3 packing v1 from per-block data."""
    for e in lst:
        c = Cmp(cases, "packing " + e.get("name", "?"))
        unknown_keys(c, e, ("blocks", "units", "leaves", "n_leaves"))
        blocks = [{"height": b.get("height"), "n_matured": int(b["n_matured"]),
                   "shapes": [int(s) for s in b["shapes"]], "n_out": int(b["n_out"])} for b in e["blocks"]]
        units, leaves, n = R.packing_v1(blocks)
        c.opt(e, "units", lambda: units)
        if "leaves" in e:
            c.eq("leaves", [[t, f, k] for t, f, k in leaves],
                 [[x["template"], int(x["first_unit"]), int(x["n_units"])] for x in e["leaves"]])
        c.opt(e, "n_leaves", lambda: n)
        c.done()


ROW_KEYS = ("G", "raw", "base_full", "base", "M_L", "M_S", "base_p", "fees", "agg", "F_min", "k_h", "claimed",
            "miner_cap", "cb_total", "W_prime", "header_size", "block_id", "state_root")
ROW_ALIASES = {"g": "G", "m_l": "M_L", "m_s": "M_S", "f_min": "F_min", "w_prime": "W_prime",
               "base_prime": "base_p", "penalized_base": "base_p"}


def sec_economics(lst, P, cases):
    for e in lst:
        p = params_of(e, P) if "params" in e else P
        c = Cmp(cases, "economics " + e.get("name", "?"))
        eco = R.Economics(p)
        rows = [eco.add(bytes.fromhex(x)) for x in e["headers"]]
        for exp in e.get("rows", []):
            h = int(exp["height"])
            r = rows[h]
            for k, v in exp.items():
                key = ROW_ALIASES.get(k, k)
                if key in ROW_KEYS:
                    if r[key] is None:
                        c.n += 1
                        cases.append(("%s h=%d %s" % (c.name, h, k), False, "undefined (header invalid)"))
                    else:
                        c.eq("h=%d %s" % (h, k), r[key], v)
                elif k == "claims":
                    c.eq("h=%d claims" % h, [[x["epoch"], x["AGG"], x["incl"], x["payout"]] for x in r["claims"]],
                         [[int(x["epoch"]), int(x.get("AGG", x.get("agg"))), int(x["incl"]), int(x["payout"])] for x in v])
                elif k == "valid":
                    c.eq("h=%d valid" % h, not r["errors"], bool(v))
        recs = {}
        if "records" in e or "p_e" in e or "a_e" in e:
            recs = {r["height"]: R.record_of_row(r) for r in rows if not r["errors"] or r["height"] == 0}
        if "records" in e:
            c.eq("records", [recs.get(h) for h in range(len(e["records"]))], e["records"])
        for x in e.get("p_e", []):
            c.eq("P_%s" % x["epoch"], R.p_e_root(int(x["epoch"]), recs, p), x["root"])
        if "a_e" in e:
            A = R.accumulators(recs, max(int(x["epoch"]) for x in e["a_e"]), p)
            for x in e["a_e"]:
                c.eq("A_%s" % x["epoch"], A[int(x["epoch"])], x["root"])
        c.done()


def sec_header_record(lst, P, cases):
    for e in lst:
        c = Cmp(cases, "header_record " + e.get("name", "?"))
        c.opt(e, "rec", lambda: R.header_record(
            int(e["height"]), b32(e["block_id"]), digest(e["state_root"], 13), int(e["f_min"]), int(e["w_prime"]),
            int(e["fees"]), int(e["cb_total"]), int(e["k_h"]), [int(v) for v in e["payouts"]]))
        c.done()


def sec_chain_statement(lst, P, cases):
    """05 §5.10: limbs16_u64(E) ‖ R ‖ A ‖ vk ‖ Y ‖ [n] ‖ [d(n)] ‖ 0^2, Y from `y` or from n and
    the positional list `payees` (both given: Y is also compared)."""
    for e in lst:
        c = Cmp(cases, "chain_statement " + e.get("name", "?"))
        unknown_keys(c, e, ("epoch", "state_root", "a_e", "vk", "n_leaves", "y", "payees", "statement"))
        n = int(e["n_leaves"])
        y = digest(e["y"], 13) if "y" in e else R.payee_digest(n, pds_of(e["payees"]), P)
        c.opt(e, "statement", lambda: R.chain_statement(int(e["epoch"]), digest(e["state_root"], 13),
                                                        digest(e["a_e"], 13), digest(e["vk"], 13), y, n))
        if "payees" in e and "y" in e:
            c.eq("y", R.payee_digest(n, pds_of(e["payees"]), P), e["y"])
        c.done()


def sec_leaves(lst, P, cases):
    for e in lst:
        p = params_of(e, P) if "params" in e else P
        c = Cmp(cases, "leaves " + e.get("name", "?"))
        ll = R.LeavesLimit(p)
        c.opt(e, "valid", lambda: [ll.add_block(int(b["height"]), [int(s) for s in b["shapes"]]) for b in e["blocks"]])
        c.done()


SECTIONS = {
    "genesis": sec_genesis,
    "header": sec_header,
    "header_invalid": sec_invalid(lambda b, P: R.decode_header(b)),
    "state_root": sec_state_root,
    "running_state": sec_running_state,
    "note_tree": sec_note_tree,
    "nullifier_tree": sec_nullifier_tree,
    "cbq": sec_cbq,
    "cbq_root": sec_cbq_root,
    "coinbase": sec_coinbase,
    "coinbase_invalid": sec_invalid(R.decode_coinbase),
    "epoch_proof": sec_epoch_proof,
    "epoch_proof_invalid": sec_invalid(R.decode_epoch_proof),
    "payee_positions": sec_payee_positions,
    "payee_digest": sec_payee_digest,
    "split": sec_split,
    "packing": sec_packing,
    "economics": sec_economics,
    "header_record": sec_header_record,
    "chain_statement": sec_chain_statement,
    "leaves": sec_leaves,
}


def check_file(path):
    with open(path) as f:
        vec = json.load(f)
    if "p" in vec and int(vec["p"]) != R.P:
        print("FAIL d65.json field modulus %s != %d" % (vec["p"], R.P))
        return 1
    try:
        P = params_of(vec)
    except (KeyError, ValueError) as ex:
        print("FAIL params: %s" % ex)
        return 1
    for key, val in vec.items():
        if key in META_KEYS or key == "params":
            continue
        cases = []
        fn = SECTIONS.get(key)
        if fn is None:
            cases.append((key, False, "section not understood by check_d65_vectors.py (extend the checker)"))
        else:
            try:
                fn(val, P, cases)
            except (KeyError, ValueError, TypeError, IndexError) as ex:
                cases.append((key, False, "malformed section: %r" % ex))
            if not cases:
                cases.append((key, False, "empty section"))
        RESULTS.append((key, cases))
    bad = 0
    for key, cases in RESULTS:
        fails = [(n, d) for n, ok, d in cases if not ok]
        print("%s %-20s %d/%d" % ("PASS" if not fails else "FAIL", key, len(cases) - len(fails), len(cases)))
        for n, d in fails[:20]:
            print("     mismatch: %s %s" % (n, d))
        bad += len(fails)
    if not RESULTS:
        print("FAIL d65.json has no sections")
        return 1
    print("check_d65_vectors: %s" % ("all sections passed" if not bad else "%d mismatch(es)" % bad))
    return 1 if bad else 0


def main(argv):
    path = None
    if argv[:1] == ["--vectors"] and len(argv) == 2:
        path = argv[1]
    elif argv:
        print("usage: check_d65_vectors.py [--vectors PATH]", file=sys.stderr)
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
        print("check_d65_vectors: SKIP %s does not exist yet (d65_ref self-tests only)"
              % os.path.relpath(VEC, R.ROOT), file=sys.stderr)
        return 0
    return check_file(VEC)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
