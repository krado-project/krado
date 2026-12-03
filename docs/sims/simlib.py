"""Shared inputs of the Q5–Q9 simulations: emission schedule, transaction kinds and measured
sizes and costs. Exact consensus formulas come from the Python reference
(`refimpl/consensus_math.py`); measured values are cited from `docs/benchmarks*.md`."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "refimpl"))
import consensus_math as cm  # noqa: E402

# Baseline of the analysis (`docs/design/parameters-q5-q9.md` §1-§7): the values in force when it
# was made. D148 raised FEE_NUM to 10 and D149 lowered the short-term cap to 10 (the reference
# `cm` has the adopted values); the comparison tables keep the baseline explicit.
FEE_NUM_V0 = 4
SHORT_TERM_CAP_V0 = 50

COIN = cm.ATOMIC_PER_COIN
BLOCKS_PER_DAY = 720
BLOCKS_PER_YEAR = 262_800          # 365 days
WITNESS_MAX = (252_314, 306_381)   # 05 §5.1, D48: 2→2, 8→2
EPOCH_LEN = 720
PRUNE_DEPTH = 1440
EPOCH_MIN_DEPTH = 60
EPOCH_PROOF_WEIGHT = 2_100_000
SLOW_START = cm.SLOW_START

# 03 §3.5 sizes: 3 + 32·n_in + 2·56, + 1 120 per first-contact output.
def tx_size(n_in, first_contacts):
    return 3 + 32 * n_in + 112 + 1120 * first_contacts


KINDS = [
    # name, n_in, first contacts, measured mean witness bytes (docs/benchmarks.md §1)
    ("2→2, channel outputs", 2, 0, 224_100),
    ("2→2, 1 first contact", 2, 1, 224_100),
    ("2→2, 2 first contacts", 2, 2, 224_100),
    ("8→2, channel outputs", 8, 0, 271_000),
    ("8→2, 1 first contact", 8, 1, 271_000),
]


def nominal_weight(n_in, fc, perm_mult=cm.PERM_MULT, discount=cm.WITNESS_DISCOUNT):
    wmax = WITNESS_MAX[0 if n_in == 2 else 1]
    return cm.nominal_weight(tx_size(n_in, fc), wmax, perm_mult, discount)


# Transaction mix used for loads (docs/benchmarks.md §4): 85 % 2→2 of which 20 % with one
# first-contact output, 15 % 8→2 (channel outputs).
MIX = [(0.85 * 0.8, 2, 0, 224_100), (0.85 * 0.2, 2, 1, 224_100), (0.15, 8, 0, 271_000)]
NULLIFIERS_PER_TX = sum(f * n for f, n, _, _ in MIX)            # 2.9
PERM_BYTES_PER_TX = sum(f * tx_size(n, c) for f, n, c, _ in MIX)
WITNESS_BYTES_PER_TX = sum(f * w for f, _, _, w in MIX)
WEIGHT_PER_TX = sum(f * nominal_weight(n, c) for f, n, c, _ in MIX)

# Measured costs.
VERIFY_S = {2: 0.0153, 8: 0.0191}  # tx proof verification, 1 server core (benchmarks.md §1)
VERIFY_S_PER_TX = sum(f * VERIFY_S[n] for f, n, _, _ in MIX)
HEADER_BYTES = 213                 # typical header (05 §5.2)
SIGMA_BYTES = 160                  # σ_h kept per block by HISTORY nodes
SNAPSHOT_BYTES_PER_NF = 64         # benchmarks.md §4
EPOCH_PROOF_BYTES = 1_573_744      # largest measured chain proof


def emission_by_block(years=12, slow_start=SLOW_START):
    """Yield (h, G(h), base_full(h), base(h)) assuming every coin is claimed (G grows by base)."""
    g = 0
    for h in range(1, years * BLOCKS_PER_YEAR + 1):
        bf = cm.base_full(g)
        b = bf * min(h, slow_start) // slow_start
        yield h, g, bf, b
        g += b


def yearly_rewards(years=12):
    """base_full at the start of each year and the mean base over each year, in coins."""
    starts, means = {}, {}
    acc, n, y = 0, 0, 0
    for h, g, bf, b in emission_by_block(years):
        yy = (h - 1) // BLOCKS_PER_YEAR
        if yy != y:
            means[y] = acc / n / COIN
            acc, n, y = 0, 0, yy
        if (h - 1) % BLOCKS_PER_YEAR == 0:
            starts[yy] = (bf / COIN, g / COIN)
        acc += b
        n += 1
    means[y] = acc / n / COIN
    return starts, means


def human_bytes(b):
    for unit, f in (("TB", 1e12), ("GB", 1e9), ("MB", 1e6), ("KB", 1e3)):
        if b >= f:
            return "%.1f %s" % (b / f, unit)
    return "%.0f B" % b


def f_min_coins(base_full_coins, m_l=cm.Z, fee_num=FEE_NUM_V0, fee_den=cm.FEE_DEN):
    """F_min per weight unit in coins (real-valued: the ceil is < 1 atomic unit)."""
    return fee_num * base_full_coins * cm.Z / (fee_den * m_l * m_l)

