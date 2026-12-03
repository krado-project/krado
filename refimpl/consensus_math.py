"""Independent reference implementation of the consensus integer math.

Written only from spec/05-consensus.md (sections 5.1, 5.6, 5.7, 5.8); it does not
look at the Rust code. Python 3 standard library only, and every value is an
exact Python integer (no floating point anywhere).

Run the self-checks with:  python3 -I refimpl/consensus_math.py
"""

# --------------------------------------------------------------------------
# 5.1 Parameters
# --------------------------------------------------------------------------
BLOCK_TIME = 120
ATOMIC_PER_COIN = 10**12
MONEY_SUPPLY = 2**64 - 1
EMISSION_SPEED_FACTOR = 19
TAIL_REWARD = 600_000_000_000
SLOW_START = 10_080
PERM_MULT = 16
WITNESS_DISCOUNT = 4
Z = 4_000_000
FEE_NUM = 10              # D148 (was 4)
FEE_DEN = 1000
FEE_TIERS = (1, 5, 25, 1000)
ASERT_HALF_LIFE = 17_280
MTP_WINDOW = 11
MAX_TARGET = 2**256 - 1

SHORT_WINDOW = 100        # 5.8 M_S window
SHORT_TERM_CAP = 10       # 5.8 M_S <= SHORT_TERM_CAP * M_L (D149; was 50)
LONG_WINDOW = 100_000     # 5.8 M_L window

I64_MIN = -(2**63)
I64_MAX = 2**63 - 1
U64_MAX = 2**64 - 1


class SpecOverflow(ArithmeticError):
    """An intermediate left the width the spec gives for it."""


# --------------------------------------------------------------------------
# Small exact-integer helpers
# --------------------------------------------------------------------------
def trunc_div(a, b):
    """Integer division rounding toward zero (C / Rust semantics), exact."""
    if b == 0:
        raise ZeroDivisionError("trunc_div by zero")
    q = abs(a) // abs(b)
    return q if (a >= 0) == (b >= 0) else -q


def ceil_div(a, b):
    """ceil(a / b) for a >= 0, b > 0, exact."""
    assert a >= 0 and b > 0
    return -((-a) // b)


def _check_i64(x, what):
    if not (I64_MIN <= x <= I64_MAX):
        raise SpecOverflow("%s = %d does not fit in signed 64-bit" % (what, x))
    return x


# --------------------------------------------------------------------------
# 5.6 ASERT (aserti3-2d with full 256-bit targets)
# --------------------------------------------------------------------------
def asert_factor(frac):
    """65536 * 2^(frac/65536), the cubic approximation of the reference.

    The spec says "u64 arithmetic as in the reference"; we compute exactly and
    raise if the exact value would not fit in u64 (it never does for
    0 <= frac < 65536, which asert_factor_fits_u64() checks exhaustively).
    """
    assert 0 <= frac < 65536
    poly = 195766423245049 * frac + 971821376 * frac * frac + 5127 * frac ** 3 + 2**47
    if poly > U64_MAX:
        raise SpecOverflow("factor polynomial overflows u64 at frac=%d" % frac)
    return 65536 + (poly >> 48)


def asert_factor_fits_u64():
    """Exhaustively check that no u64 intermediate of the factor wraps.

    Partial sums are checked in the order the reference adds them.
    Returns the largest intermediate value seen.
    """
    worst = 0
    for frac in range(65536):
        terms = (195766423245049 * frac, 971821376 * frac * frac, 5127 * frac ** 3, 2**47)
        acc = 0
        for t in terms:
            if t > U64_MAX:
                raise SpecOverflow("term overflows u64 at frac=%d" % frac)
            acc += t
            if acc > U64_MAX:
                raise SpecOverflow("partial sum overflows u64 at frac=%d" % frac)
        worst = max(worst, acc)
    return worst


def asert_core(anchor_target, time_diff, height_diff, block_time, half_life,
               max_target=MAX_TARGET, check_i64=True):
    """The core aserti3-2d computation shared by our chain and the BCH check.

    anchor_target : T_A (full-precision integer, 1 <= T_A)
    time_diff     : t_parent - t_anchor_parent (signed)
    height_diff   : h_parent - h_anchor (our anchor is genesis, so = h)
    Returns the next target, clamped to [1, max_target].
    """
    if anchor_target < 1:
        raise ValueError("anchor target must be >= 1")
    inner = time_diff - block_time * (height_diff + 1)
    prod = inner * 65536
    if check_i64:
        _check_i64(block_time * (height_diff + 1), "BLOCK_TIME*(h+1)")
        _check_i64(inner, "t_h - t_A - BLOCK_TIME*(h+1)")
        _check_i64(prod, "exponent numerator")
    exponent = trunc_div(prod, half_life)       # signed, truncating
    shifts = exponent >> 16                       # arithmetic shift == floor(exponent / 65536)
    frac = exponent - shifts * 65536
    assert 0 <= frac < 65536
    factor = asert_factor(frac)
    if shifts >= 256:
        return max_target
    if shifts <= -256:
        return 1
    num = anchor_target * factor
    if shifts >= 0:
        nxt = (num << shifts) >> 16
    else:
        nxt = (num >> -shifts) >> 16
    if nxt < 1:
        return 1
    if nxt > max_target:
        return max_target
    return nxt


def next_target(anchor_target, genesis_time, parent_height, parent_time,
                half_life=ASERT_HALF_LIFE, block_time=BLOCK_TIME):
    """target(h + 1) given the parent at height h with timestamp t_h (5.6)."""
    t_a = genesis_time - block_time
    return asert_core(anchor_target, parent_time - t_a, parent_height,
                      block_time, half_life)


def work(target):
    """Work of one block: floor(2^256 / (target + 1)) (5.5)."""
    if not (1 <= target <= MAX_TARGET):
        raise ValueError("target out of range")
    return (1 << 256) // (target + 1)


# --------------------------------------------------------------------------
# 5.7 Emission
# --------------------------------------------------------------------------
def raw_reward(generated):
    return (MONEY_SUPPLY - min(generated, MONEY_SUPPLY)) >> EMISSION_SPEED_FACTOR


def base_full(generated):
    """base_full(h) given G(h)."""
    return max(TAIL_REWARD, raw_reward(generated))


def base(height, generated, slow_start=SLOW_START):
    """base(h) = base_full(h) * min(h, SLOW_START) / SLOW_START (floor)."""
    return base_full(generated) * min(height, slow_start) // slow_start


# --------------------------------------------------------------------------
# 5.8 Weight, penalty and fees
# --------------------------------------------------------------------------
def penalty(reward, weight, median):
    """penalty(R, W, M): R if W <= M, else floor(R * (2MW - W^2) / M^2).

    For W > 2M the expression is negative; such a block is invalid
    (block_weight <= 2*M_S) so we raise rather than invent a value.
    """
    if weight <= median:
        return reward
    if median <= 0:
        raise ValueError("median must be positive")
    num = 2 * median * weight - weight * weight
    if num < 0:
        raise ValueError("W > 2M: penalty undefined (block invalid)")
    return reward * num // (median * median)


def median(values):
    """Sort ascending; odd -> middle; even -> floor((a + b) / 2) of the middle two."""
    if not values:
        raise ValueError("median of empty list")
    s = sorted(values)
    n = len(s)
    if n % 2 == 1:
        return s[n // 2]
    return (s[n // 2 - 1] + s[n // 2]) // 2


def padded_window(recent, window, fill=Z):
    """The window [h - N, h - 1]: the last N values, padded before genesis.

    `recent` is the list of values of the blocks before h, oldest first
    (so len(recent) == h when the whole history is supplied).
    """
    if window <= 0:
        raise ValueError("window must be positive")
    tail = list(recent[-window:]) if recent else []
    return [fill] * (window - len(tail)) + tail


def padded_median(recent, window, fill=Z):
    return median(padded_window(recent, window, fill))


def f_min(generated, m_l, z=Z, fee_num=FEE_NUM, fee_den=FEE_DEN):
    """F_min(h) = max(1, ceil(FEE_NUM * base_full(h) * Z / (FEE_DEN * M_L(h)^2)))."""
    return max(1, ceil_div(fee_num * base_full(generated) * z, fee_den * m_l * m_l))


def long_term_weight(block_weight, m_l):
    """LTW(b) = min(block_weight(b), floor(14 * M_L(b) / 10))."""
    return min(block_weight, 14 * m_l // 10)


def nominal_weight(tx_bytes, witness_max, perm_mult=PERM_MULT,
                   witness_discount=WITNESS_DISCOUNT):
    """PERM_MULT * |Tx| + ceil(WITNESS_MAX / WITNESS_DISCOUNT)."""
    return perm_mult * tx_bytes + ceil_div(witness_max, witness_discount)


def implied_fee(tier, f_min_at_anchor, nom_weight):
    return FEE_TIERS[tier] * f_min_at_anchor * nom_weight


def short_term_median(recent, m_l, short_window=SHORT_WINDOW, z=Z, cap=SHORT_TERM_CAP):
    """M_S = min(max(Z, median(last short_window weights, padded with Z)), cap * M_L)
    (05 §5.8, D149)."""
    return min(max(z, padded_median(recent, short_window, z)), cap * m_l)


# --------------------------------------------------------------------------
# Chain-level medians (M_L, LTW, M_S) over a whole weight history
# --------------------------------------------------------------------------
def chain_medians(block_weights, long_window=LONG_WINDOW, short_window=SHORT_WINDOW, z=Z,
                  cap=SHORT_TERM_CAP):
    """Given block_weight(0..n-1), return lists M_L, LTW, M_S for heights 0..n.

    M_L(h) = max(Z, median(LTW over [h-N_L, h-1], padded with Z))
    M_S(h) = min(max(Z, median(block_weight over [h-N_S, h-1], padded with Z)),
                 SHORT_TERM_CAP*M_L(h))
    Quadratic; meant for small test histories only.
    """
    m_l, ltw, m_s = [], [], []
    for h in range(len(block_weights) + 1):
        ml = max(z, padded_median(ltw, long_window, z))
        m_l.append(ml)
        m_s.append(short_term_median(block_weights[:h], ml, short_window, z, cap))
        if h < len(block_weights):
            ltw.append(long_term_weight(block_weights[h], ml))
    return m_l, ltw, m_s


if __name__ == "__main__":
    w = asert_factor_fits_u64()
    print("factor polynomial: max intermediate %d (2^64-1 = %d, headroom %d) -> u64 OK"
          % (w, U64_MAX, U64_MAX - w))
    assert asert_factor(0) == 65536
    assert work(MAX_TARGET) == 1 and work(1) == 2**255
    assert median([1, 2]) == 1 and median([3, 1, 2]) == 2
    print("self-checks OK")
