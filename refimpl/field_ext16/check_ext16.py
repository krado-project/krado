#!/usr/bin/env python3
"""KoalaBear degree-16 binomial extension K16 = F_p[X]/(X^16 - 3): derivation and check of the
constants of `BinomialExtensionData<16>` (vendor/patches/plonky3/0010-koalabear-binomial-ext16.patch,
vendor/plonky3/p3-koala-bear/src/koala_bear.rs), the field of the experimental Q128 proof profile.

Standard library only; run as `python3 -I refimpl/field_ext16/check_ext16.py` (well under 1 s).
One PASS / FAIL line per check; exit status 1 on any failure.

Every derivation is also run for Plonky3's own binomial extensions of degrees 4 and 8 and must
reproduce their upstream constants: the degree-16 constants come from the same construction.

* W = 3: for d = 2^k, X^d - W is irreducible over F_p iff W is a quadratic non-residue and
  p = 1 mod 4 when 4 | d (Lidl-Niederreiter, Theorem 3.75); checked again by Rabin's test
  (X^(p^d) = X mod f and gcd(X^(p^(d/2)) - X, f) = 1).
* DTH_ROOT = W^((p - 1)/d): p = 1 mod d, so X^p = DTH_ROOT * X and the Frobenius multiplies the
  coefficient of X^i by DTH_ROOT^i (Plonky3's `frobenius`).
* EXT_TWO_ADICITY = v2(p^d - 1) = 24 + log2(d).
* TWO_ADIC_EXTENSION_GENERATORS (bits 25 .. 24 + log2 d): X^127 has order 2^(24 + log2 d), its
  d-th power being 3^127, the base field's generator of the 2^24-th roots of unity
  (TWO_ADIC_GENERATORS[24], 3 = KoalaBear's multiplicative generator, p - 1 = 2^24 * 127); the
  lower generators are its successive squares. All are monomials 3^k X^j.
* EXT_GENERATOR = X + c with the smallest c >= 1 of multiplicative order p^d - 1, tested against
  the complete factorization of p^d - 1. The factorization of p^16 - 1 below is complete: the
  product is checked and every factor is prime (Miller-Rabin to the first 13 prime bases, which
  is deterministic below 3.3e24 (Sorenson-Webster); above it a Pocklington n - 1 certificate,
  built recursively). p^4 - 1 and p^8 - 1 divide p^16 - 1, so they factor over the same primes.
"""
import math
import os
import re
import sys

P = 2**31 - 2**24 + 1  # KoalaBear
W = 3
BASE_TWO_ADICITY = 24
DEGREES = (4, 8, 16)

# The complete factorization of p^16 - 1 (checked below; also in the Rust test
# `extension_test::test_sedecic_extension`).
FACTORS_16 = {
    2: 28,
    3: 1,
    5: 1,
    17: 2,
    127: 1,
    137: 1,
    283: 1,
    5281: 1,
    761681: 1,
    1254833: 1,
    89885885136577: 1,
    460186587576481: 1,
    453990990362758349: 1,
    260283155268050089696848485460377: 1,
    1276568709702237658813941757620152753: 1,
}


def mono(d, j, c):
    v = [0] * d
    v[j] = c
    return v


# Degrees 4 and 8: upstream Plonky3 0.9.0-rc.2 (`p3-koala-bear`); degree 16: patch 0010.
EXPECT = {
    4: {
        "DTH_ROOT": 2113994754,
        "EXT_GENERATOR": [2, 1, 0, 0],
        "EXT_TWO_ADICITY": 26,
        "TWO_ADIC_EXTENSION_GENERATORS": [mono(4, 2, 1759267465), mono(4, 3, 777715144)],
    },
    8: {
        "DTH_ROOT": 1748172362,
        "EXT_GENERATOR": [10, 1] + [0] * 6,
        "EXT_TWO_ADICITY": 27,
        "TWO_ADIC_EXTENSION_GENERATORS": [
            mono(8, 4, 1759267465),
            mono(8, 6, 777715144),
            mono(8, 7, 14348907),
        ],
    },
    16: {
        "DTH_ROOT": 148625052,
        "EXT_GENERATOR": [10, 1] + [0] * 14,
        "EXT_TWO_ADICITY": 28,
        "TWO_ADIC_EXTENSION_GENERATORS": [
            mono(16, 8, 1759267465),
            mono(16, 12, 777715144),
            mono(16, 14, 14348907),
            mono(16, 15, 2187),
        ],
    },
}

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
KOALA_SRC = os.path.join(ROOT, "vendor", "plonky3", "p3-koala-bear", "src")

FAILS = []


def check(name, ok, detail=""):
    print("%s %s%s" % ("PASS" if ok else "FAIL", name, (": " + detail) if detail and not ok else ""))
    if not ok:
        FAILS.append(name)


# --- integers -----------------------------------------------------------------------------------

MR_BASES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41)
MR_DETERMINISTIC_BELOW = 3317044064679887385961981  # first 13 prime bases (Sorenson-Webster)


def miller_rabin(n):
    if n < 2:
        return False
    for q in MR_BASES:
        if n % q == 0:
            return n == q
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in MR_BASES:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def brent(n):
    """A non-trivial factor of the odd composite n (Pollard-Brent rho), or None."""
    for c in range(1, 64):
        y, r, q, g = 2, 1, 1, 1
        x = ys = 0
        while g == 1:
            x = y
            for _ in range(r):
                y = (y * y + c) % n
            k = 0
            while k < r and g == 1:
                ys = y
                for _ in range(min(128, r - k)):
                    y = (y * y + c) % n
                    q = q * abs(x - y) % n
                g = math.gcd(q, n)
                k += 128
            r *= 2
            if r > 1 << 24:
                break
        if g == n:
            g = 1
            while g == 1:
                ys = (ys * ys + c) % n
                g = math.gcd(abs(x - ys), n)
        if 1 < g < n:
            return g
    return None


def factor(n):
    """Prime factorization {q: e} of n >= 1 (leaves judged by Miller-Rabin; `is_prime` proves them)."""
    out = {}
    for q in range(2, 1000):
        while n % q == 0:
            out[q] = out.get(q, 0) + 1
            n //= q
    stack = [n] if n > 1 else []
    while stack:
        m = stack.pop()
        if miller_rabin(m):
            out[m] = out.get(m, 0) + 1
            continue
        g = brent(m)
        if g is None:
            raise ValueError("could not split %d" % m)
        stack += [g, m // g]
    return out


def is_prime(n, certs):
    """A proof: deterministic Miller-Rabin below the bound, else Pocklington with F = n - 1."""
    if not miller_rabin(n):
        return False
    if n < MR_DETERMINISTIC_BELOW:
        return True
    fs = factor(n - 1)
    if not all(is_prime(q, certs) for q in fs):
        return False
    witnesses = {}
    for q in fs:
        for a in range(2, 1000):
            if pow(a, n - 1, n) != 1:
                return False
            if math.gcd(pow(a, (n - 1) // q, n) - 1, n) == 1:
                witnesses[q] = a
                break
        else:
            return False
    certs.append((n, fs, witnesses))
    return True


def v2(n):
    return (n & -n).bit_length() - 1


# --- F_p[X]/(X^d - W), coefficients lowest first ------------------------------------------------


def ring_mul(a, b, d):
    t = [0] * (2 * d)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                if y:
                    t[i + j] += x * y
    return [(t[k] + W * t[k + d]) % P for k in range(d)]


def ring_pow(a, e, d):
    r = mono(d, 0, 1)
    for bit in bin(e)[2:]:
        r = ring_mul(r, r, d)
        if bit == "1":
            r = ring_mul(r, a, d)
    return r


def poly_trim(a):
    while a and a[-1] == 0:
        a.pop()
    return a


def poly_mod(a, b):
    a = poly_trim(list(a))
    inv = pow(b[-1], P - 2, P)
    while len(a) >= len(b):
        c = a[-1] * inv % P
        s = len(a) - len(b)
        for i, y in enumerate(b):
            a[s + i] = (a[s + i] - c * y) % P
        poly_trim(a)
    return a


def poly_gcd(a, b):
    a, b = poly_trim(list(a)), poly_trim(list(b))
    while b:
        a, b = b, poly_mod(a, b)
    inv = pow(a[-1], P - 2, P)
    return [x * inv % P for x in a]


def rabin_irreducible(d):
    """Rabin's test for f = X^d - W with d a power of two (the only prime divisor of d is 2)."""
    f = [(-W) % P] + [0] * (d - 1) + [1]
    x = mono(d, 1, 1)
    y = x
    half = None
    for k in range(1, d + 1):
        y = ring_pow(y, P, d)  # X^(p^k) mod f
        if k == d // 2:
            half = y
    h = [(a - b) % P for a, b in zip(half, x)]
    return y == x and poly_gcd(f, h) == [1]


# --- the vendored Rust sources ------------------------------------------------------------------


def ints(s):
    return [int(t.strip(), 0) for t in s.split(",") if t.strip()]


def load_rust():
    """Constants of koala_bear.rs per degree, its TWO_ADIC_GENERATORS, the Rust test factorization."""
    with open(os.path.join(KOALA_SRC, "koala_bear.rs"), encoding="utf-8") as fh:
        src = fh.read()
    out = {}
    for d in DEGREES:
        m = re.search(r"impl BinomialExtensionData<%d> for KoalaBearParameters \{(.*?)\n\}" % d, src, re.S)
        if not m:
            continue
        b = m.group(1)
        c = {}
        m1 = re.search(r"const W: KoalaBear = KoalaBear::new\((\w+)\);", b)
        c["W"] = int(m1.group(1), 0) if m1 else None
        m1 = re.search(r"const DTH_ROOT: KoalaBear = KoalaBear::new\((\w+)\);", b)
        c["DTH_ROOT"] = int(m1.group(1), 0) if m1 else None
        m1 = re.search(r"const EXT_GENERATOR: \[KoalaBear; %d\] =\s*KoalaBear::new_array\(\[([^\]]*)\]\);" % d, b)
        c["EXT_GENERATOR"] = ints(m1.group(1)) if m1 else None
        m1 = re.search(r"const EXT_TWO_ADICITY: usize = (\d+);", b)
        c["EXT_TWO_ADICITY"] = int(m1.group(1)) if m1 else None
        m1 = re.search(r"type ArrayLike = \[\[KoalaBear; %d\]; (\d+)\];" % d, b)
        c["ArrayLike rows"] = int(m1.group(1)) if m1 else None
        m1 = re.search(r"TWO_ADIC_EXTENSION_GENERATORS: Self::ArrayLike =\s*KoalaBear::new_2d_array\(\[(.*?)\]\);", b, re.S)
        c["TWO_ADIC_EXTENSION_GENERATORS"] = [ints(r) for r in re.findall(r"\[([^\[\]]*)\]", m1.group(1))] if m1 else None
        c["mul_w is 3a"] = "a.double() + a" in b
        out[d] = c
    m = re.search(r"const TWO_ADIC_GENERATORS: Self::ArrayLike = &KoalaBear::new_array\(\[(.*?)\]\);", src, re.S)
    base_gens = ints(m.group(1)) if m else None
    with open(os.path.join(KOALA_SRC, "extension_test.rs"), encoding="utf-8") as fh:
        tests = fh.read()
    i = tests.find("mod test_sedecic_extension")
    test_fact = None
    if i >= 0:
        j = tests.find("\nmod ", i + 1)
        body = tests[i : j if j >= 0 else len(tests)]
        test_fact = {int(q): int(e) for q, e in re.findall(r"\(BigUint::from\((\d+)u\d+\),\s*(\d+)\)", body)}
    return out, base_gens, test_fact


# --- checks ---------------------------------------------------------------------------------------


def main():
    try:
        rust, base_gens, test_fact = load_rust()
        check("vendored p3-koala-bear sources read (koala_bear.rs, extension_test.rs)", True)
    except OSError as e:
        rust, base_gens, test_fact = {}, None, None
        check("vendored p3-koala-bear sources read (koala_bear.rs, extension_test.rs)", False, str(e))

    # Base field.
    check("base: p = 2^31 - 2^24 + 1 is prime, p - 1 = 2^24 * 127",
          miller_rabin(P) and P - 1 == 2**24 * 127 and miller_rabin(127))
    check("base: 3 generates F_p^* (KoalaBear's multiplicative generator)",
          pow(3, (P - 1) // 2, P) == P - 1 and pow(3, (P - 1) // 127, P) != 1)
    g24 = pow(3, 127, P)
    check("base: 3^127 = %d has order 2^24" % g24,
          pow(g24, 2**24, P) == 1 and pow(g24, 2**23, P) == P - 1)
    check("base: koala_bear.rs TWO_ADIC_GENERATORS[24] = 3^127",
          base_gens is not None and len(base_gens) == 25 and base_gens[24] == g24)

    # The factorization of p^16 - 1.
    n16 = P**16 - 1
    prod = 1
    for q, e in FACTORS_16.items():
        prod *= q**e
    check("p^16 - 1: product of the %d listed prime powers" % len(FACTORS_16), prod == n16)
    for q in sorted(FACTORS_16):
        certs = []
        ok = is_prime(q, certs)
        how = "Miller-Rabin, deterministic" if q < MR_DETERMINISTIC_BELOW else (
            "Miller-Rabin + Pocklington certificate, %d level(s)" % len(certs))
        check("p^16 - 1: factor %d is prime (%s)" % (q, how), ok)
    check("p^16 - 1: Rust test_sedecic_extension uses this factorization", test_fact == FACTORS_16,
          "parsed %r" % (test_fact,))

    for d in DEGREES:
        exp = EXPECT[d]
        tag = "d=%d%s" % (d, " (upstream)" if d != 16 else " (patch 0010)")
        k = d.bit_length() - 1
        n = P**d - 1
        derived = {}

        # Irreducibility of X^d - 3.
        check("%s: X^%d - 3 irreducible (3 non-residue, p = 1 mod 4)" % (tag, d),
              pow(W, (P - 1) // 2, P) == P - 1 and (d % 4 != 0 or P % 4 == 1))
        check("%s: X^%d - 3 irreducible (Rabin's test)" % (tag, d), rabin_irreducible(d))

        # Frobenius constant.
        derived["DTH_ROOT"] = pow(W, (P - 1) // d, P)
        check("%s: DTH_ROOT = 3^((p-1)/%d) = %d, X^p = DTH_ROOT * X" % (tag, d, derived["DTH_ROOT"]),
              (P - 1) % d == 0 and ring_pow(mono(d, 1, 1), P, d) == mono(d, 1, derived["DTH_ROOT"]))

        # Two-adicity and the two-adic generators.
        derived["EXT_TWO_ADICITY"] = v2(n)
        check("%s: EXT_TWO_ADICITY = v2(p^%d - 1) = %d = 24 + log2(%d)" % (tag, d, v2(n), d),
              v2(n) == BASE_TWO_ADICITY + k)
        top = BASE_TWO_ADICITY + k
        g = ring_pow(mono(d, 1, 1), 127, d)
        j = 127 % d
        check("%s: X^127 = 3^%d X^%d has order exactly 2^%d" % (tag, 127 // d, j, top),
              g == mono(d, j, pow(3, 127 // d, P))
              and ring_pow(g, 2**top, d) == mono(d, 0, 1)
              and ring_pow(g, 2 ** (top - 1), d) == mono(d, 0, P - 1))
        chain = {top: g}
        for bits in range(top, BASE_TWO_ADICITY, -1):
            chain[bits - 1] = ring_mul(chain[bits], chain[bits], d)
        check("%s: squaring chain from 2^%d ends at 3^127 (bits 24)" % (tag, top),
              chain[BASE_TWO_ADICITY] == mono(d, 0, g24))
        derived["TWO_ADIC_EXTENSION_GENERATORS"] = [chain[b] for b in range(BASE_TWO_ADICITY + 1, top + 1)]
        desc = ", ".join("bits %d: %d X^%d" % (b, max(chain[b]), chain[b].index(max(chain[b])))
                         for b in range(BASE_TWO_ADICITY + 1, top + 1))
        check("%s: two-adic generators are monomials (%s)" % (tag, desc),
              all(sum(1 for c in chain[b] if c) == 1 for b in range(BASE_TWO_ADICITY + 1, top + 1)))

        # The factorization of p^d - 1 over the primes of p^16 - 1.
        fd, rest = {}, n
        for q in FACTORS_16:
            while rest % q == 0:
                fd[q] = fd.get(q, 0) + 1
                rest //= q
        check("%s: p^%d - 1 factors over the primes of p^16 - 1 (%d primes)" % (tag, d, len(fd)),
              rest == 1 and n16 % n == 0)

        # The generator: the smallest c >= 1 such that X + c has order p^d - 1.
        one = mono(d, 0, 1)
        c = 0
        for c in range(1, 100):
            x = [c, 1] + [0] * (d - 2)
            if all(ring_pow(x, n // q, d) != one for q in sorted(fd)):
                break
        derived["EXT_GENERATOR"] = [c, 1] + [0] * (d - 2)
        check("%s: EXT_GENERATOR = X + %d, the smallest X + c of order p^%d - 1" % (tag, c, d), True)

        for key in ("DTH_ROOT", "EXT_TWO_ADICITY", "EXT_GENERATOR", "TWO_ADIC_EXTENSION_GENERATORS"):
            check("%s: derived %s = expected" % (tag, key), derived[key] == exp[key],
                  "derived %r, expected %r" % (derived[key], exp[key]))

        r = rust.get(d)
        if r is None:
            check("%s: koala_bear.rs has BinomialExtensionData<%d>" % (tag, d), False)
            continue
        bad = [key for key in ("DTH_ROOT", "EXT_TWO_ADICITY", "EXT_GENERATOR", "TWO_ADIC_EXTENSION_GENERATORS")
               if r[key] != exp[key]]
        if r["W"] != W:
            bad.append("W")
        if r["ArrayLike rows"] != k:
            bad.append("ArrayLike")
        if not r["mul_w is 3a"]:
            bad.append("mul_w")
        check("%s: koala_bear.rs BinomialExtensionData<%d> equals the derivation" % (tag, d), not bad,
              "differs: %s" % ", ".join(bad))

    bits = math.log2(P) * 16
    check("K16 has p^16 = 2^%.1f elements" % bits, (P**16).bit_length() == 496)
    print("%s: %d failure(s)" % ("FAILED" if FAILS else "all checks passed", len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
