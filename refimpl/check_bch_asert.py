"""Cross-check our ASERT core against Bitcoin Cash's official aserti3-2d vectors.

Usage:  python3 -I refimpl/check_bch_asert.py [run files...]
        (default: every refimpl/vectors/bch_asert/run* file)

BCH parameters: 600 s spacing, 172 800 s half-life, compact nBits targets,
powLimit = target(0x1d00ffff). Procedure, as in BCH's pow.cpp:
  refTarget = SetCompact(anchor nBits)
  next      = aserti3-2d(refTarget, time - anchor_parent_time, height - anchor_height)
              clamped to [1, powLimit]
  nBits     = GetCompact(next)
The aserti3-2d core is OUR asert_core() from consensus_math.py (full-precision
integers); only the compact encoding and the BCH parameters are BCH-specific.
Each vector line "it height time nbits" gives the nBits of the block after the
block at `height` whose timestamp is `time`.
"""
import glob
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import consensus_math as cm  # noqa: E402

BCH_SPACING = 600
BCH_HALF_LIFE = 2 * 24 * 3600
BCH_POW_LIMIT_BITS = 0x1d00ffff
MAX_DETAILS = 5


def set_compact(bits):
    """arith_uint256::SetCompact; rejects negative / overflowing encodings."""
    size = bits >> 24
    word = bits & 0x007fffff
    if size <= 3:
        value = word >> (8 * (3 - size))
    else:
        value = word << (8 * (size - 3))
    negative = word != 0 and (bits & 0x00800000) != 0
    overflow = word != 0 and (size > 34 or (word > 0xff and size > 33)
                              or (word > 0xffff and size > 32))
    if negative or overflow:
        raise ValueError("invalid compact 0x%08x (negative=%s overflow=%s)"
                         % (bits, negative, overflow))
    return value


def get_compact(target):
    """arith_uint256::GetCompact for a non-negative 256-bit target."""
    assert 0 <= target < 2**256
    size = (target.bit_length() + 7) // 8
    if size <= 3:
        compact = (target & 0xffffffffffffffff) << (8 * (3 - size))
    else:
        compact = (target >> (8 * (size - 3))) & 0xffffffffffffffff
    if compact & 0x00800000:
        compact >>= 8
        size += 1
    assert compact & ~0x007fffff == 0 and size < 256
    return compact | (size << 24)


POW_LIMIT = set_compact(BCH_POW_LIMIT_BITS)


def bch_next_bits(anchor_bits, time_diff, height_diff):
    ref = set_compact(anchor_bits)
    nxt = cm.asert_core(ref, time_diff, height_diff, BCH_SPACING, BCH_HALF_LIFE,
                        max_target=POW_LIMIT)
    return get_compact(nxt), nxt


def parse_run(path):
    hdr = {}
    rows = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            if line.startswith("##"):
                body = line[2:].strip()
                if ":" in body:
                    k, v = body.split(":", 1)
                    hdr[k.strip()] = v.strip()
                continue
            if line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) != 4:
                raise ValueError("%s: malformed line %r" % (path, line))
            rows.append((int(parts[0]), int(parts[1]), int(parts[2]), int(parts[3], 16)))
    return hdr, rows


def check_run(path):
    hdr, rows = parse_run(path)
    anchor_height = int(hdr["anchor height"])
    anchor_parent_time = int(hdr["anchor parent time"])
    anchor_bits = int(hdr["anchor nBits"], 16)
    iterations = int(hdr["iterations"])
    problems = []
    if get_compact(set_compact(anchor_bits)) != anchor_bits:
        problems.append("anchor nBits does not round-trip")
    if len(rows) != iterations or [r[0] for r in rows] != list(range(1, iterations + 1)):
        problems.append("iteration count/sequence mismatch (%d rows, header %d)"
                        % (len(rows), iterations))
    fails = []
    at_limit = 0
    for (it, height, t, exp_bits) in rows:
        try:
            got_bits, nxt = bch_next_bits(anchor_bits, t - anchor_parent_time,
                                          height - anchor_height)
        except Exception as ex:  # noqa: BLE001
            fails.append((it, height, t, exp_bits, None, "%s: %s" % (type(ex).__name__, ex)))
            continue
        if nxt == POW_LIMIT:
            at_limit += 1
        if got_bits != exp_bits:
            fails.append((it, height, t, exp_bits, got_bits, None))
    return hdr, rows, problems, fails, at_limit


def main(argv):
    files = argv[1:] or sorted(glob.glob(os.path.join(HERE, "vectors", "bch_asert", "run*")))
    if not files:
        print("no run files found")
        return 2
    total = total_fail = 0
    bad = False
    for path in files:
        hdr, rows, problems, fails, at_limit = check_run(path)
        total += len(rows)
        total_fail += len(fails)
        status = "PASS" if not fails and not problems else "FAIL"
        bad |= status == "FAIL"
        print("[%s] %s: %d vectors, %d mismatches, %d at powLimit  -- %s"
              % (status, os.path.basename(path), len(rows), len(fails), at_limit,
                 hdr.get("description", "")))
        for p in problems:
            print("    problem: %s" % p)
        for (it, height, t, exp_bits, got_bits, err) in fails[:MAX_DETAILS]:
            if err:
                print("    it %d height %d time %d: error %s" % (it, height, t, err))
            else:
                print("    it %d height %d time %d: expected 0x%08x got 0x%08x"
                      % (it, height, t, exp_bits, got_bits))
    print("TOTAL: %d files, %d vectors, %d mismatches" % (len(files), total, total_fail))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
