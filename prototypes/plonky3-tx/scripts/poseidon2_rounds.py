#!/usr/bin/env python3
"""Re-derive Poseidon2 round numbers with the logic of the Poseidon2 authors'
reference script (HorizenLabs/poseidon2 `poseidon2_rust_params.sage`, same
inequalities as `calc_round_numbers.py`): statistical, interpolation and three
Groebner-basis bounds, plus the binomial bound of eprint 2023/537, then the
+2 R_F and +7.5% R_P security margin. Pure Python, no Sage.

Usage: python3 -I poseidon2_rounds.py
"""
from math import ceil, floor, inf, lgamma, log


def log2_binomial(n, k):
    if k < 0 or k > n:
        return -inf
    return (lgamma(n + 1) - lgamma(k + 1) - lgamma(n - k + 1)) / log(2)


def sat_inequiv_alpha(p, t, R_F, R_P, alpha, M):
    n = ceil(log(p, 2))
    R_F_1 = 6 if M <= ((floor(log(p, 2) - ((alpha - 1) / 2.0))) * (t + 1)) else 10
    R_F_2 = 1 + ceil(log(2, alpha) * min(M, n)) + ceil(log(t, alpha)) - R_P
    R_F_3 = (log(2, alpha) * min(M, log(p, 2))) - R_P
    R_F_4 = t - 1 + log(2, alpha) * min(M / float(t + 1), log(p, 2) / 2.0) - R_P
    R_F_5 = (t - 2 + (M / float(2 * log(alpha, 2))) - R_P) / float(t - 1)
    R_F_max = max(ceil(R_F_1), ceil(R_F_2), ceil(R_F_3), ceil(R_F_4), ceil(R_F_5))
    r_temp = floor(t / 3.0)
    over = (R_F - 1) * t + R_P + r_temp + r_temp * (R_F / 2.0) + R_P + alpha
    under = r_temp * (R_F / 2.0) + R_P + alpha
    binom_log = log2_binomial(over, under)
    if binom_log == inf:
        binom_log = M + 1
    cost_gb4 = ceil(2 * binom_log)
    return (R_F >= R_F_max) and (cost_gb4 >= M)


def find_rounds(p, t, alpha, M, margin=True):
    best = (inf, 0, 0, 0, 0)
    for R_P_t in range(1, 500):
        for R_F_t in range(4, 100):
            if R_F_t % 2 != 0:
                continue
            if sat_inequiv_alpha(p, t, R_F_t, R_P_t, alpha, M):
                rf, rp = R_F_t, R_P_t
                if margin:
                    rf += 2
                    rp = int(ceil(rp * 1.075))
                cost = t * rf + rp
                if cost < best[0] or (cost == best[0] and rf < best[1]):
                    best = (cost, rf, rp, R_F_t, R_P_t)
    return best


if __name__ == "__main__":
    p = 2**31 - 2**24 + 1  # KoalaBear
    alpha = 3  # smallest d with gcd(d, p - 1) = 1
    for t in (16, 24, 32):
        _, rf, rp, rf0, rp0 = find_rounds(p, t, alpha, 128)
        print(
            f"KoalaBear t={t} alpha={alpha} M=128: bound-satisfying minimum "
            f"(R_F, R_P)=({rf0},{rp0}); with reference margin: R_F={rf}, R_P={rp}"
        )
