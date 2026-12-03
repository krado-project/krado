"""Recompute every entry of an m1a-format vector file (docs/m1a-brief.md)."""

from . import address, encoding, merkle, seed
from .errors import RefError
from .f4jumble import f4jumble, f4jumble_inv
from .kdf import SHA3_LABELS, SHA3_LABELS_RETIRED, kdf, kdf_field, sha3_labeled

SECTIONS = ("kdf", "kdf_field", "varint", "varint_invalid_hex", "pack_var", "pack_fixed",
            "limbs", "merkle", "seed", "f4jumble", "address", "addr_checksum", "address_invalid",
            "sha3_labeled")

# Sections of refimpl/vectors/m1a_ref_extra.json (not part of the brief's format).
EXTRA_SECTIONS = ("canonical", "varint_invalid_exact_hex", "seed_features",
                  "seed_invalid", "f4jumble_below_address_threshold", "f4jumble_invalid_len",
                  "address_valid_uppercase")


def _h(s):
    return bytes.fromhex(s)


def _short(x, n=80):
    s = repr(x)
    return s if len(s) <= n else s[:n] + "..."


def _expect_error(errs, fn, what, exc=RefError):
    try:
        fn()
    except exc:
        return
    except RefError as ex:
        errs.append("%s: wrong error %s" % (what, type(ex).__name__))
        return
    errs.append("%s: accepted invalid input" % (what,))


def check_entry(section, e):
    """Return a list of human-readable mismatch descriptions (empty = pass)."""
    errs = []

    def expect(what, got, want):
        if got != want:
            errs.append("%s: got %s, want %s" % (what, _short(got), _short(want)))

    try:
        if section == "kdf":
            expect("out_hex", kdf(e["label"], [_h(x) for x in e["inputs_hex"]], e["outlen"]).hex(),
                   e["out_hex"].lower())
        elif section == "kdf_field":
            expect("out", kdf_field(e["label"], [_h(x) for x in e["inputs_hex"]], e["n"], e["p"]),
                   e["out"])
        elif section == "varint":
            v = int(e["value"])
            expect("encode", encoding.varint_encode(v).hex(), e["hex"].lower())
            expect("decode", encoding.varint_decode_exact(_h(e["hex"])), v)
        elif section == "varint_invalid_hex":
            try:
                v = encoding.varint_decode_exact(_h(e))
                errs.append("accepted invalid varint %s as %d" % (e, v))
            except RefError:
                pass
        elif section == "pack_var":
            expect("elems", encoding.pack_var(_h(e["hex"])), e["elems"])
        elif section == "pack_fixed":
            expect("elems", encoding.pack_fixed(_h(e["hex"])), e["elems"])
        elif section == "limbs":
            v = int(e["value"])
            expect("limbs", encoding.u64_to_limbs(v), e["limbs"])
            expect("from limbs", encoding.limbs_to_u64(e["limbs"]), v)
        elif section == "merkle":
            expect("root_hex", merkle.merkle_root([_h(x) for x in e["leaves_hex"]]).hex(),
                   e["root_hex"].lower())
        elif section == "seed":
            ent = _h(e["entropy_hex"])
            feats = e.get("features", 0)
            expect("words", seed.to_words(ent, e["birthday"], feats), e["words"])
            if feats == 0:
                expect("from_words", seed.from_words(e["words"]), (ent, e["birthday"], 0))
            else:
                try:
                    seed.from_words(e["words"])
                    errs.append("from_words accepted non-zero features")
                except seed.UnsupportedVersion:
                    pass
            if "master_hex" in e:
                expect("master_hex", seed.master(ent, e.get("passphrase", "")).hex(),
                       e["master_hex"].lower())
        elif section == "f4jumble":
            expect("f4jumble", f4jumble(_h(e["in_hex"])).hex(), e["out_hex"].lower())
            expect("f4jumble_inv", f4jumble_inv(_h(e["out_hex"])).hex(), e["in_hex"].lower())
        elif section == "address":
            payload = _h(e["payload_hex"])
            expect("encode", address.encode(e["kind"], e["network"], payload), e["encoded"])
            expect("decode", address.decode(e["kind"], e["network"], e["encoded"]).hex(),
                   payload.hex())
        elif section == "sha3_labeled":
            if e["label"] in SHA3_LABELS_RETIRED or e["label"] not in SHA3_LABELS:
                errs.append("label %r is not in the 01 §1.3 table (or retired)" % (e["label"],))
            expect("out_hex", sha3_labeled(e["label"], _h(e["data_hex"])).hex(), e["out_hex"])
        elif section == "addr_checksum":
            expect("chk_hex", address.addr_checksum(e["hrp"], _h(e["payload_hex"])).hex(),
                   e["chk_hex"].lower())
        elif section == "canonical":
            expect("canonical", encoding.is_canonical(_h(e["hex"]), e["p"]), e["canonical"])
        elif section == "varint_invalid_exact_hex":
            _expect_error(errs, lambda: encoding.varint_decode_exact(_h(e)), e)
        elif section == "seed_features":
            ent = _h(e["entropy_hex"])
            expect("words", seed.to_words(ent, e["birthday"], e["features"]), e["words"])
            expect("decode(allow)", seed.from_words(e["words"], allow_features=True),
                   (ent, e["birthday"], e["features"]))
            _expect_error(errs, lambda: seed.from_words(e["words"]), "features", seed.UnsupportedVersion)
        elif section == "seed_invalid":
            _expect_error(errs, lambda: seed.from_words(e["words"]), e["reason"])
        elif section == "f4jumble_below_address_threshold":
            expect("f4jumble", f4jumble(_h(e["in_hex"])).hex(), e["out_hex"])
            expect("f4jumble_inv", f4jumble_inv(_h(e["out_hex"])).hex(), e["in_hex"])
        elif section == "f4jumble_invalid_len":
            _expect_error(errs, lambda: f4jumble(bytes(e)), "len %d" % e)
            _expect_error(errs, lambda: f4jumble_inv(bytes(e)), "inv len %d" % e)
        elif section == "address_invalid":
            _expect_error(errs, lambda: address.decode(e["kind"], e["network"], e["encoded"]),
                          e["name"] if "name" in e else e["reason"])
        elif section == "address_valid_uppercase":
            expect("decode", address.decode(e["kind"], e["network"], e["encoded"]).hex(),
                   e["payload_hex"])
        else:
            errs.append("unknown section")
    except (RefError, KeyError, TypeError, ValueError) as ex:
        errs.append("exception %s: %s" % (type(ex).__name__, ex))
    return errs


def check_all(doc):
    """Return {section: (n_pass, n_fail, [failure messages])} plus unknown sections."""
    results = {}
    for section, entries in doc.items():
        if section not in SECTIONS and section not in EXTRA_SECTIONS:
            results[section] = None
            continue
        npass, fails = 0, []
        for k, e in enumerate(entries):
            errs = check_entry(section, e)
            if errs:
                fails.append("#%d: %s" % (k, "; ".join(errs)))
            else:
                npass += 1
        results[section] = (npass, len(fails), fails)
    return results
