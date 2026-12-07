#!/usr/bin/env python3
"""Proven soundness calculator for a FRI-based STARK.

Protocol model: univariate AIR -> DEEP-ALI -> batched FRI, compiled with the
BCS transformation (Fiat-Shamir + Merkle commitments) in the random oracle
model.  Only *proven* bounds are used: proximity parameters stay inside the
Johnson bound (list-decoding regime, "JBR") or the unique-decoding radius
("UDR"); no up-to-capacity conjecture is used anywhere.

Python 3 standard library only.  Runs with ``python3 -I``.

Primary sources (equation / theorem numbers are cited in the code):

[ethSTARK]  StarkWare, "ethSTARK Documentation", version 1.2 (July 2023),
            ePrint 2021/582.  Theorem 1 (Johnson bound), Theorem 3 / Eq. (10)
            (batched FRI), Theorem 5 (vector round-by-round soundness of the
            DEEP-ALI + FRI IOP), Remark 6 (constraint batching with powers),
            Theorem 6 (grinding), Claim 1, Theorem 7 (= BCS16 Thm 7.1),
            Theorem 8 and Corollary 3 (bits of security of the compiled
            argument), Sections 5.10 and 7.1.1 (published parameter sets).
[BCIKS20]   Ben-Sasson, Carmon, Ishai, Kopparty, Saraf, "Proximity Gaps for
            Reed-Solomon Codes", FOCS 2020 / J. ACM 2023; ECCC TR20-083
            revision 3 (July 2021).  Theorem 1.2 (Eq. 1.1, unique decoding),
            Theorem 5.1 (Eq. 5.3, Johnson regime), Theorems 6.1 / 6.2 (curves),
            Theorems 7.1 / 7.2 / 7.4 (weighted correlated agreement),
            Lemma 8.2 and Theorem 8.3 (batched FRI).
[BCHKS25]   Ben-Sasson, Carmon, Haboeck, Kopparty, Saraf, "On Proximity Gaps
            for Reed-Solomon Codes", ECCC TR25-169 (Nov 2025), = ePrint
            2025/2055.  Theorem 1.5 (Eq. 1), Theorem 4.2 (curves),
            Corollary 4.4 (weighted).  Optional (``--gap-bound bchks25``).
[Hab22]     U. Haboeck, "A summary on the FRI low degree test", ePrint
            2022/1216, Theorem 8 (DEEP-ALI).  Optional (``--deep-bound
            habock``); see README for the provenance caveat.
[BCS16]     Ben-Sasson, Chiesa, Spooner, "Interactive Oracle Proofs", TCC 2016,
            Theorem 7.1.
[CMS19]     Chiesa, Manohar, Spooner, "Succinct Arguments in the Quantum Random
            Oracle Model", TCC 2019, ePrint 2019/834 (QROM bound
            O(t^2 eps_rbr + t^3 / 2^kappa)).
[Hab22b]    U. Haboeck, "Multivariate lookups based on logarithmic
            derivatives", ePrint 2022/1530 (LogUp; optional lookup term).

All error terms are handled as log2 values (errors down to 2^-2000 and below
would underflow a float otherwise).
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from dataclasses import dataclass, field, asdict
from typing import List, Optional, Tuple

FIELDS = {
    "koalabear": 2**31 - 2**24 + 1,
    "babybear": 2**31 - 2**27 + 1,
    "m31": 2**31 - 1,
    "goldilocks": 2**64 - 2**32 + 1,
}

# Upper limit for the automatic search over the Johnson multiplicity m.  The
# optimum is always small (the commit-phase term grows like m^7 or m^5).
M_SEARCH_CAP = 1000


# ----------------------------------------------------------------------------
# log2 helpers
# ----------------------------------------------------------------------------

def log2_sum(values: List[float]) -> float:
    """log2(sum 2^v) for a list of log2 values (stable)."""
    vals = [v for v in values if v != -math.inf]
    if not vals:
        return -math.inf
    top = max(vals)
    return top + math.log2(sum(2.0 ** (v - top) for v in vals))


def log2_sub(log2_big: float, small: float) -> float:
    """log2(2^log2_big - small) for a positive real `small` << 2^log2_big."""
    ratio = small / 2.0 ** log2_big if log2_big < 1000 else 0.0
    return log2_big + math.log2(1.0 - ratio)


# ----------------------------------------------------------------------------
# Parameters
# ----------------------------------------------------------------------------

@dataclass
class Params:
    p: int                      # base field size
    ext_degree: int             # |K| = p^ext_degree (challenge field)
    trace_log: int              # log2 of trace length N (rows)
    columns: int                # number of committed trace columns w
    constraint_degree: int      # max AIR constraint degree d
    constraints: int            # number of AIR constraints C
    log_blowup: int             # R, rate rho = 2^-R
    queries: int                # number of FRI queries s
    fold_log_arity: int = 1     # FRI folding arity 2^fold_log_arity
    final_degree: int = 0       # degree bound of the final FRI polynomial
    batched_polys: Optional[int] = None  # functions batched into FRI
    quotient_chunks: Optional[int] = None  # a: composition-polynomial chunks
    ood_points: int = 2         # out-of-domain opening points per column
    # grinding (proof-of-work bits) per round, ethSTARK Theorem 6
    grind_query: float = 0.0
    grind_commit: float = 0.0   # applied to every FRI folding challenge
    grind_batch: float = 0.0    # FRI batching (DEEP combination) challenge
    grind_deep: float = 0.0     # out-of-domain point
    grind_ali: float = 0.0      # constraint-combination challenge
    grind_lookup: float = 0.0   # lookup (LogUp) challenge
    # analysis options
    m: Optional[int] = None     # Johnson multiplicity (None = optimise)
    regime: str = "auto"        # auto | johnson | unique
    gap_bound: str = "bciks20"  # bciks20 | bchks25
    deep_bound: str = "ethstark"  # ethstark | habock
    constraint_batching: str = "powers"  # powers | independent
    fri_batching: str = "powers"         # powers | independent
    # figure of merit when m is optimised and for --min-queries: "classical" = ethSTARK Cor. 3
    # total (default), "quantum" = quantum_bits (CMS19 work-normalised, the pq128 target)
    objective: str = "classical"
    bciks_denominator: float = 2.0  # 2: BCIKS20 Lemma 8.2/Thm 8.3, ethSTARK Eq.(10); 3: Thm 7.4 / ethSTARK Thm 5
    # lookups (optional)
    lookups: int = 0            # number of looked-up columns/expressions M
    lookup_table_rows: int = 0  # rows of the lookup table T
    lookup_tuple_width: int = 1  # columns S combined per lookup tuple
    # hash / Fiat-Shamir
    digest_elems: int = 10      # Merkle digest size in base-field elements (spec 01 1.1)
    hash_bits: Optional[float] = None  # overrides digest_elems*log2(p)
    budget_log: float = 60.0    # classical attacker: T = 2^budget_log hash queries
    quantum_budget_log: float = 60.0  # quantum attacker: t = 2^quantum_budget_log queries
    target: float = 128.0

    # ---- derived quantities ----
    @property
    def N(self) -> int:
        return 1 << self.trace_log

    @property
    def n0(self) -> int:
        return 1 << (self.trace_log + self.log_blowup)

    @property
    def rho(self) -> float:
        return 2.0 ** (-self.log_blowup)

    @property
    def q(self) -> int:
        return self.p ** self.ext_degree

    @property
    def log2q(self) -> float:
        return math.log2(self.q)

    @property
    def a(self) -> int:
        """Number of composition (quotient) chunks; d_max = a * N."""
        if self.quotient_chunks is not None:
            return self.quotient_chunks
        need = max(1, self.constraint_degree - 1)
        return 1 << (need - 1).bit_length()  # next power of two (Plonky3 convention)

    @property
    def n_batched(self) -> int:
        """Number of functions combined by the FRI batching challenge."""
        if self.batched_polys is not None:
            return self.batched_polys
        # one DEEP quotient per (column, opening point) plus the quotient chunks;
        # each extension-field chunk is committed as ext_degree base columns.
        return self.columns * self.ood_points + self.a * self.ext_degree

    @property
    def kappa(self) -> float:
        if self.hash_bits is not None:
            return self.hash_bits
        return self.digest_elems * math.log2(self.p)

    @property
    def rho_plus(self) -> float:
        """Rate of the code containing the extracted trace polynomials.

        DEEP quotients raise the degree by the number of points divided out
        (ethSTARK Lemma 7: +1 per single-point quotient; Hab22 Remark 7: +m_c
        for multi-point quotients).  We use the conservative +ood_points.
        """
        return (self.N + self.ood_points) / self.n0

    def fri_rounds(self) -> List[Tuple[int, int]]:
        """List of (log2 arity, log2 size of the folded domain) per FRI round."""
        log_final = max(0, math.ceil(math.log2(self.final_degree + 1)))
        if log_final > self.trace_log:
            raise ValueError("final degree exceeds trace length")
        rounds = []
        d = self.trace_log
        log_n = self.trace_log + self.log_blowup
        while d > log_final:
            step = min(self.fold_log_arity, d - log_final)
            d -= step
            log_n -= step
            rounds.append((step, log_n))
        return rounds


@dataclass
class Term:
    name: str
    log2_raw: float      # log2 of the round-by-round error before grinding
    grinding: float      # bits of grinding applied to this round
    source: str

    @property
    def log2_eff(self) -> float:
        return self.log2_raw - self.grinding

    @property
    def bits(self) -> float:
        return -self.log2_eff


@dataclass
class Analysis:
    regime: str
    m: Optional[int]
    list_size: float
    alpha: float                  # per-query acceptance bound
    terms: List[Term] = field(default_factory=list)
    params: Optional[Params] = None

    @property
    def log2_rbr(self) -> float:
        """log2 of max_i eps_i * 2^-z_i (ethSTARK Theorem 8)."""
        return max(t.log2_eff for t in self.terms)

    @property
    def log2_pre_query(self) -> float:
        return max(t.log2_eff for t in self.terms if not t.name.startswith("FRI query"))

    @property
    def lambda_rbr(self) -> float:
        # ethSTARK Corollary 3, condition 1: max eps_i 2^-z_i <= 2^-(lambda+1)
        return -self.log2_rbr - 1.0

    @property
    def lambda_hash(self) -> float:
        # ethSTARK Corollary 3, condition 2: kappa >= 2 lambda + 3
        return (self.params.kappa - 3.0) / 2.0

    @property
    def total_bits(self) -> float:
        return min(self.lambda_rbr, self.lambda_hash)

    def bottleneck(self) -> Term:
        return max(self.terms, key=lambda t: t.log2_eff)


# ----------------------------------------------------------------------------
# Proximity-gap error functions (return log2 of the error)
# ----------------------------------------------------------------------------

def bciks20_line_error(m: int, rho: float, n_code: float, log2q: float,
                       denominator: float = 2.0) -> float:
    """Johnson-regime correlated-agreement error for one line, unweighted.

    BCIKS20 Theorem 5.1, Eq. (5.3): |S| > (1+1/2m)^7 m^7 n^2 / (3 rho^{3/2}),
    i.e. eps = (m+1/2)^7 n^2 / (3 rho^{3/2} q).  Lemma 8.2 / Theorem 8.3 (and
    ethSTARK Eq. (10)) print 2 rho^{3/2} in the denominator; the default
    denominator=2 is the more conservative of the two.
    """
    return (7 * math.log2(m + 0.5) + 2 * math.log2(n_code)
            - math.log2(denominator) - 1.5 * math.log2(rho) - log2q)


def bciks20_weighted_extra(m: int, rho: float, n0: float, log2q: float) -> float:
    """Second term of BCIKS20 Theorem 7.2 / 7.4 (weighted agreement):
    (2m+1)(M n + 1)/(sqrt(rho) q) with M n = |D^(0)| as in Lemma 8.2."""
    return math.log2(2 * m + 1) + math.log2(n0 + 1) - 0.5 * math.log2(rho) - log2q


def bchks25_line_error(m: int, rho: float, gamma: float, n_code: float,
                       log2q: float) -> float:
    """BCHKS25 Theorem 1.5, Eq. (1) (lines) = Theorem 4.2 with M = 1:
    a > (2(m+1/2)^5 + 3(m+1/2) gamma rho) / (3 rho^{3/2}) * n + (m+1/2)/sqrt(rho).
    Corollary 4.4 extends the same bound to weighted agreement (needed by the
    FRI folding analysis) with no extra term."""
    mm = m + 0.5
    val = (2 * mm**5 + 3 * mm * gamma * rho) / (3 * rho**1.5) * n_code + mm / math.sqrt(rho)
    return math.log2(val) - log2q


def johnson_list_size(rho: float, rho_plus: float, m: int) -> Optional[float]:
    """List size for agreement alpha = sqrt(rho)(1+1/2m) w.r.t. RS[rho_plus].

    ethSTARK Theorem 1 (Johnson bound): RS of rate r is (1-sqrt(r)-eta,
    1/(2 eta sqrt(r)))-list-decodable; with eta = alpha - sqrt(rho_plus) as in
    the proof of ethSTARK Theorem 5 (which then simplifies to m/(rho-2m/|D|)).
    Returns None if eta <= 0 (m too large for this trace length).
    """
    alpha = math.sqrt(rho) * (1 + 1 / (2 * m))
    eta = alpha - math.sqrt(rho_plus)
    if eta <= 0:
        return None
    return 1.0 / (2 * eta * math.sqrt(rho_plus))


# ----------------------------------------------------------------------------
# Round-by-round error vector
# ----------------------------------------------------------------------------

def _common_iop_terms(P: Params, ell: float) -> List[Term]:
    """ALI, DEEP and lookup rounds (ethSTARK Theorem 5 items 1-2)."""
    terms = []
    log2q = P.log2q
    # --- ALI: random combination of constraints (ethSTARK Thm 5 item 1) ---
    if P.constraint_batching == "powers":
        # Remark 6: leading coefficient is a nonzero polynomial of degree
        # <= C-1 in the single challenge.
        coeff = max(1, P.constraints - 1)
        src = "ethSTARK Thm 5 item 1 + Remark 6 (powers): ell*(C-1)/|K|"
    else:
        coeff = 1
        src = "ethSTARK Thm 5 item 1 (independent coefficients): ell/|K|"
    terms.append(Term("ALI (constraint combination)",
                      math.log2(ell * coeff) - log2q, P.grind_ali, src))

    # --- DEEP out-of-domain sample ---
    N, n0, a = P.N, P.n0, P.a
    if P.deep_bound == "ethstark":
        d_max = a * N
        num = ell * ell * (d_max + N + a)
        den = log2_sub(log2q, a * n0 + N)
        src = "ethSTARK Thm 5 item 2: ell^2 (d_max+N+a)/(|K|-(a|D|+N)), d_max=a*N"
    else:
        num = ell * (P.constraint_degree * (N + P.ood_points - 1) + (N - 1))
        den = log2_sub(log2q, N + n0)
        src = "Hab22 Thm 8 (as transcribed by soundcalc): ell (d(N+m_c-1)+N-1)/(|K|-N-|D|)"
    terms.append(Term("DEEP (out-of-domain point)", math.log2(num) - den, P.grind_deep, src))

    # --- optional LogUp lookup challenge ---
    if P.lookups > 0:
        h = P.lookups * P.N + max(P.lookup_table_rows, 0)
        num = ell * h * max(1, P.lookup_tuple_width)
        terms.append(Term(f"LogUp lookups (M={P.lookups}, T={P.lookup_table_rows})",
                          math.log2(num) - log2q, P.grind_lookup,
                          "Schwartz-Zippel on the LogUp identity (Hab22b), "
                          "x ell for the list of trace candidates"))
    return terms


def analyse_johnson(P: Params, m: int) -> Optional[Analysis]:
    rho, n0, log2q = P.rho, P.n0, P.log2q
    ell = johnson_list_size(rho, P.rho_plus, m)
    if ell is None:
        return None
    alpha = math.sqrt(rho) * (1 + 1 / (2 * m))   # BCIKS20 Thm 8.3: alpha = sqrt(rho)(1+1/2m)
    gamma = 1 - alpha
    an = Analysis("johnson", m, ell, alpha, params=P)
    an.terms = _common_iop_terms(P, ell)

    mult = (P.n_batched - 1) if P.fri_batching == "powers" else 1
    mult = max(1, mult)
    rounds = P.fri_rounds()
    if P.gap_bound == "bciks20":
        extra = bciks20_weighted_extra(m, rho, n0, log2q)
        base = bciks20_line_error(m, rho, n0, log2q, P.bciks_denominator)
        # batching: Thm 7.4 (independent, affine space) or Thm 7.2 (powers =
        # curve of degree N_b-1, factor l); max of the two Theorem-7 terms;
        # = ethSTARK Theorem 5 item 3 when mult = 1.
        val = math.log2(mult) + max(base, extra)
        src = (f"BCIKS20 Thm 7.{2 if mult > 1 else 4} (weighted CA), "
               f"(m+1/2)^7 n^2/({P.bciks_denominator:g} rho^1.5 q)" + (" x (N_b-1)" if mult > 1 else ""))
        an.terms.append(Term(f"FRI batching (N_b={P.n_batched}, {P.fri_batching})",
                             val, P.grind_batch, src))
        for i, (la, log_n) in enumerate(rounds):
            t = 1 << la
            # ethSTARK proof of Thm 5 item 4 / BCIKS20 Lemma 8.2:
            # Pr[E^(l+1)] <= (t_l - 1) (zeta^(l) + (2m+1)(n+1)/(sqrt(rho) q)),
            # zeta^(l) = eps_3 |D^(l+1)|^2 / n^2 = line error at the folded length.
            v = math.log2(t - 1) + log2_sum([
                bciks20_line_error(m, rho, 2.0 ** log_n, log2q, P.bciks_denominator), extra])
            an.terms.append(Term(f"FRI fold round {i + 1} (arity {t}, |D|=2^{log_n})", v,
                                 P.grind_commit,
                                 "ethSTARK Thm 5 item 4 / BCIKS20 Lemma 8.2"))
    elif P.gap_bound == "bchks25":
        # BCHKS25 is stated with rho = k/n (dimension k+1); use (N-1)/n, which
        # only increases the error.
        rho_b = (P.N - 1) / n0
        val = math.log2(mult) + bchks25_line_error(m, rho_b, gamma, n0, log2q)
        an.terms.append(Term(f"FRI batching (N_b={P.n_batched}, {P.fri_batching})", val,
                             P.grind_batch,
                             "BCHKS25 Thm 4.2 / Cor 4.4" + (" x (N_b-1)" if mult > 1 else "")))
        for i, (la, log_n) in enumerate(rounds):
            t = 1 << la
            v = math.log2(t - 1) + bchks25_line_error(m, rho_b, gamma, 2.0 ** log_n, log2q)
            an.terms.append(Term(f"FRI fold round {i + 1} (arity {t}, |D|=2^{log_n})", v,
                                 P.grind_commit,
                                 "BCHKS25 Thm 4.2 (curve deg t-1) + Cor 4.4 (weighted)"))
    else:
        raise ValueError(f"unknown gap bound {P.gap_bound}")

    # query phase: ethSTARK Thm 5 item 5 / BCIKS20 Thm 8.3: (sqrt(rho)(1+1/2m))^s
    an.terms.append(Term(f"FRI query phase (s={P.queries})", P.queries * math.log2(alpha),
                         P.grind_query, "ethSTARK Thm 5 item 5: (sqrt(rho)(1+1/2m))^s"))
    return an


def analyse_unique(P: Params) -> Analysis:
    """Unique-decoding regime: list size 1.

    Agreement threshold alpha = (1 + rho_plus)/2, so that every word has at
    most one codeword of RS[rho_plus] (and of RS[rho]) at that agreement.
    """
    rho, n0, log2q = P.rho, P.n0, P.log2q
    alpha = (1 + P.rho_plus) / 2
    an = Analysis("unique", None, 1.0, alpha, params=P)
    an.terms = _common_iop_terms(P, 1.0)
    mult = max(1, (P.n_batched - 1) if P.fri_batching == "powers" else 1)
    # BCIKS20 Thm 1.2 Eq. (1.1): eps_U = n/q (affine spaces, Thm 1.6);
    # Thm 6.1: curves of degree l need |S| > l*n.
    an.terms.append(Term(f"FRI batching (N_b={P.n_batched}, {P.fri_batching})",
                         math.log2(mult) + math.log2(n0) - log2q, P.grind_batch,
                         "BCIKS20 Thm 1.2 Eq.(1.1) / Thm 6.1: l*n/q"))
    # Folding rounds need weighted agreement (Lemma 8.2 structure).  BCIKS20
    # Thm 7.1 (Version I) holds for any alpha in (sqrt(rho),1) with eps from
    # Thm 1.2 and the additional condition l (M|D|+1)/q (1/eta + 3/sqrt(rho)),
    # eta = min(alpha - sqrt(rho), sqrt(rho)/20).
    sr = math.sqrt(rho)
    eta = min(alpha - sr, sr / 20)
    extra = math.log2(n0 + 1) + math.log2(1 / eta + 3 / sr) - log2q
    for i, (la, log_n) in enumerate(P.fri_rounds()):
        t = 1 << la
        v = math.log2(t - 1) + log2_sum([log_n - log2q, extra])
        an.terms.append(Term(f"FRI fold round {i + 1} (arity {t}, |D|=2^{log_n})", v,
                             P.grind_commit, "BCIKS20 Thm 7.1 + Thm 1.2 (UDR), Lemma 8.2 structure"))
    an.terms.append(Term(f"FRI query phase (s={P.queries})", P.queries * math.log2(alpha),
                         P.grind_query, "((1+rho+)/2)^s, unique-decoding radius"))
    return an


def m_range(P: Params) -> range:
    hi = 3
    while hi < M_SEARCH_CAP and johnson_list_size(P.rho, P.rho_plus, hi + 1) is not None:
        hi += 1
    return range(3, hi + 1) if johnson_list_size(P.rho, P.rho_plus, 3) is not None else range(0)


def analyse(P: Params) -> Tuple[Analysis, List[Analysis]]:
    """Return (best analysis, all candidate analyses considered)."""
    cands: List[Analysis] = []
    if P.regime in ("auto", "unique") and P.m is None:
        cands.append(analyse_unique(P))
    if P.regime in ("auto", "johnson") or P.m is not None:
        ms = [P.m] if P.m is not None else list(m_range(P))
        best_j = None
        for m in ms:
            if m < 3:
                raise ValueError("Johnson multiplicity m must be >= 3")
            an = analyse_johnson(P, m)
            if an is None:
                if P.m is not None:
                    raise ValueError(f"m={m} is too large for this trace length / rate")
                continue
            if best_j is None or score(an) > score(best_j):
                best_j = an
        if best_j is not None:
            cands.append(best_j)
    if not cands:
        raise ValueError("no admissible regime")
    best = max(cands, key=score)
    return best, cands


def score(an: Analysis) -> float:
    """The figure an analysis is ranked by: P.objective selects the classical total or the
    quantum work-normalised bits."""
    return quantum_bits(an) if an.params.objective == "quantum" else an.total_bits


# ----------------------------------------------------------------------------
# Fiat-Shamir budget and quantum (QROM) estimates
# ----------------------------------------------------------------------------

def classical_success_log2(an: Analysis, log2_T: float) -> float:
    """ethSTARK Theorem 8: eps(T) <= T * max_i eps_i 2^-z_i + 3 (T^2+1)/2^kappa."""
    k = an.params.kappa
    return min(0.0, log2_sum([log2_T + an.log2_rbr, math.log2(3) + log2_sum([2 * log2_T, 0.0]) - k]))


def collision_log2(an: Analysis, log2_T: float) -> float:
    k = an.params.kappa
    return min(0.0, math.log2(3) + log2_sum([2 * log2_T, 0.0]) - k)


def quantum_success_log2(an: Analysis, log2_t: float) -> float:
    """CMS19: O(t^2 eps_rbr + t^3/2^kappa) for t quantum queries (O(1) taken as 1)."""
    k = an.params.kappa
    return min(0.0, log2_sum([2 * log2_t + an.log2_rbr, 3 * log2_t - k]))


def quantum_bits(an: Analysis) -> float:
    """Work-normalised quantum security: log2 of the t at which the CMS19 bound
    (constant 1) reaches 1, i.e. min(-log2(eps_rbr)/2, kappa/3)."""
    return min(-an.log2_rbr / 2.0, an.params.kappa / 3.0)


# ----------------------------------------------------------------------------
# Minimal number of queries
# ----------------------------------------------------------------------------

def min_queries(P: Params, target: Optional[float] = None, max_s: int = 5000):
    """Smallest s with total proven bits >= target.

    Returns (s, analysis) or (None, best pre-query ceiling analysis)."""
    target = P.target if target is None else target
    best = None
    ceiling = None
    base = Params(**{**asdict(P), "queries": 0})
    cands: List[Analysis] = []
    if P.regime in ("auto", "unique") and P.m is None:
        cands.append(analyse_unique(base))
    if P.regime in ("auto", "johnson") or P.m is not None:
        ms = [P.m] if P.m is not None else list(m_range(P))
        for m in ms:
            an = analyse_johnson(base, m)
            if an is not None:
                cands.append(an)
    quantum = P.objective == "quantum"
    for an in cands:
        if quantum:
            # quantum_bits = min(-log2 eps_rbr / 2, kappa/3): the query term needs 2*target bits
            pre_bits = -an.log2_pre_query / 2.0
            cap = min(pre_bits, an.params.kappa / 3.0)
            goal = 2.0 * target
        else:
            pre_bits = -an.log2_pre_query - 1.0
            cap = min(pre_bits, an.lambda_hash)
            goal = target + 1.0
        if ceiling is None or cap > ceiling[0]:
            ceiling = (cap, an)
        if cap < target:
            continue
        per_query = -math.log2(an.alpha)
        need = goal - P.grind_query
        s = max(0, math.ceil(need / per_query - 1e-12))
        while s * per_query + P.grind_query + 1e-12 < goal:
            s += 1
        if s > max_s:
            continue
        # prefer fewer queries; on a tie prefer the larger pre-query margin
        key = (s, -pre_bits)
        if best is None or key < best[0]:
            best = (key, an)
    if best is None:
        return None, ceiling[1] if ceiling else None
    (s, _), an = best
    P2 = Params(**{**asdict(P), "queries": s})
    if an.regime == "johnson":
        final = analyse_johnson(P2, an.m)
    else:
        final = analyse_unique(P2)
    return s, final


def grinding_deficits(an: Analysis, target: float) -> List[Tuple[str, float]]:
    """Pre-query rounds whose error alone exceeds 2^-(target+1): the total
    grinding (ethSTARK Thm 6) that round would need to reach the target."""
    out = []
    for t in an.terms:
        if t.name.startswith("FRI query"):
            continue
        need = target + 1.0 - (-t.log2_raw)
        if need > 0:
            out.append((t.name, need))
    return out


def sweep(P: Params, blowups=(1, 2, 3, 4), grindings=(0, 16, 20, 24)):
    rows = []
    for R in blowups:
        row = []
        for z in grindings:
            Q = Params(**{**asdict(P), "log_blowup": R, "grind_query": float(z)})
            s, an = min_queries(Q)
            if s is None:
                ceil_bits = min(-an.log2_pre_query - 1.0, an.lambda_hash) if an else float("nan")
                row.append({"log_blowup": R, "grinding": z, "queries": None,
                            "ceiling_bits": ceil_bits,
                            "bottleneck": max((t for t in an.terms if not t.name.startswith("FRI query")),
                                              key=lambda t: t.log2_eff).name if an else None})
            else:
                row.append({"log_blowup": R, "grinding": z, "queries": s,
                            "regime": an.regime, "m": an.m, "bits": an.total_bits})
        rows.append(row)
    return rows


# ----------------------------------------------------------------------------
# Output
# ----------------------------------------------------------------------------

def fmt_bits(x: float) -> str:
    if x == math.inf:
        return "inf"
    return f"{x:7.2f}"


def describe_params(P: Params) -> str:
    rounds = P.fri_rounds()
    return "\n".join([
        f"  base field p = {P.p} (log2 p = {math.log2(P.p):.3f}), extension degree {P.ext_degree}"
        f" -> |K| = 2^{P.log2q:.2f}",
        f"  trace N = 2^{P.trace_log}, columns w = {P.columns}, constraints C = {P.constraints},"
        f" constraint degree d = {P.constraint_degree}, quotient chunks a = {P.a}",
        f"  rate rho = 2^-{P.log_blowup}, LDE |D| = 2^{P.trace_log + P.log_blowup},"
        f" OOD points = {P.ood_points}, rho+ = (N+{P.ood_points})/|D|",
        f"  FRI: batched functions N_b = {P.n_batched} ({P.fri_batching}), arity 2^{P.fold_log_arity},"
        f" final degree <= {P.final_degree}, {len(rounds)} folding rounds, s = {P.queries} queries",
        f"  grinding bits: query {P.grind_query:g}, commit/fold {P.grind_commit:g},"
        f" batch {P.grind_batch:g}, DEEP {P.grind_deep:g}, ALI {P.grind_ali:g}"
        + (f", lookup {P.grind_lookup:g}" if P.lookups else ""),
        f"  bounds: proximity gaps {P.gap_bound}, DEEP {P.deep_bound},"
        f" constraint batching {P.constraint_batching}",
        f"  Merkle/FS hash output kappa = {P.kappa:.1f} bits; classical budget T = 2^{P.budget_log:g},"
        f" quantum budget t = 2^{P.quantum_budget_log:g}",
    ])


def report(P: Params, best: Analysis, cands: List[Analysis]) -> str:
    out = ["Parameters", describe_params(P), ""]
    for an in sorted(cands, key=lambda a: a.regime):
        tag = " (selected)" if an is best else ""
        if an.regime == "johnson":
            hdr = (f"Regime: Johnson / list decoding, m = {an.m}"
                   f"{' (given)' if P.m else ' (optimised)'}; list size ell = {an.list_size:.2f};"
                   f" per-query acceptance alpha = sqrt(rho)(1+1/2m) = {an.alpha:.5f}{tag}")
        else:
            hdr = (f"Regime: unique decoding; list size 1; per-query acceptance"
                   f" alpha = (1+rho+)/2 = {an.alpha:.5f}{tag}")
        out.append(hdr)
        out.append(f"  {'round-by-round term':<46} {'raw':>7} {'grind':>6} {'bits':>7}  source")
        for t in an.terms:
            out.append(f"  {t.name:<46} {fmt_bits(-t.log2_raw)} {t.grinding:6.1f} {fmt_bits(t.bits)}  {t.source}")
        out.append(f"  -> max round error 2^{an.log2_rbr:.2f} (bottleneck: {an.bottleneck().name});"
                   f" lambda_rbr = {an.lambda_rbr:.2f} (ethSTARK Cor. 3: -log2 max - 1)")
        out.append(f"  -> Merkle/hash collisions (BCS16 Thm 7.1): lambda_hash = (kappa-3)/2 = {an.lambda_hash:.2f}")
        out.append(f"  => proven security {an.total_bits:.2f} bits")
        deficits = grinding_deficits(an, P.target)
        if deficits:
            out.append(f"  pre-query rounds above 2^-{P.target + 1:g}; total grinding each would need:")
            for name, need in deficits:
                out.append(f"     {name:<46} >= {need:6.2f} bits")
        out.append("")
    an = best
    lt = P.budget_log
    out.append("Fiat-Shamir query budget (ethSTARK Thm 8: eps(T) <= T*max_i eps_i 2^-z_i + 3(T^2+1)/2^kappa)")
    out.append(f"  T = 2^{lt:g}: RO-query term 2^{lt + an.log2_rbr:.2f}, collision term"
               f" 2^{collision_log2(an, lt):.2f}, total success probability <= 2^{classical_success_log2(an, lt):.2f}")
    out.append("")
    lq = P.quantum_budget_log
    out.append("Quantum (QROM), Chiesa-Manohar-Spooner 2019: eps_q(t) = O(t^2 eps_rbr + t^3/2^kappa)")
    out.append(f"  quadratic degradation in the query term (Grover-type, tight up to small factors):"
               f" work-normalised ~ min(-log2 eps_rbr / 2, kappa/3) = {quantum_bits(an):.1f} bits"
               f" (eps_rbr = 2^{an.log2_rbr:.2f})")
    out.append(f"  t = 2^{lq:g} quantum queries: success <= ~2^{quantum_success_log2(an, lq):.2f}"
               f" (O(1) constant taken as 1)")
    out.append("")
    verdict = "MEETS" if an.total_bits >= P.target else "DOES NOT MEET"
    out.append(f"TOTAL proven classical security: {an.total_bits:.2f} bits"
               f" [{an.regime}{'' if an.m is None else f', m={an.m}'}] -> {verdict} target {P.target:g}")
    return "\n".join(out)


def sweep_report(P: Params, rows) -> str:
    out = [f"Sweep: minimal FRI queries for >= {P.target:g} proven bits", describe_params(P), ""]
    grinds = [c["grinding"] for c in rows[0]]
    out.append("  log_blowup | " + " | ".join(f"grind {g:>3}" for g in grinds))
    for row in rows:
        cells = []
        for c in row:
            if c["queries"] is None:
                cells.append(f"{'n/a':>9}")
            else:
                tag = "U" if c["regime"] == "unique" else f"J{c['m']}"
                cells.append(f"{c['queries']:>4} {tag:<4}")
        out.append(f"  {row[0]['log_blowup']:>10} | " + " | ".join(cells))
    out.append("  (U = unique-decoding analysis, Jm = Johnson regime with multiplicity m;"
               " n/a = unreachable by queries alone)")
    for row in rows:
        for c in row:
            if c["queries"] is None:
                out.append(f"  log_blowup {c['log_blowup']}, grind {c['grinding']}: pre-query ceiling"
                           f" {c['ceiling_bits']:.2f} bits (bottleneck: {c['bottleneck']})")
                break
    return "\n".join(out)


def parse_args(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    g = ap.add_argument_group("field")
    g.add_argument("--p", type=str, default="koalabear",
                   help="base field size: integer, python-style power expression (e.g. 2**31-1) or one of "
                        + ", ".join(FIELDS))
    g.add_argument("--ext-degree", type=int, default=5)
    g = ap.add_argument_group("AIR")
    g.add_argument("--trace-log", type=int, default=10, help="log2 of trace rows N")
    g.add_argument("--columns", type=int, default=300)
    g.add_argument("--constraint-degree", type=int, default=3)
    g.add_argument("--constraints", type=int, default=300)
    g.add_argument("--quotient-chunks", type=int, default=None,
                   help="composition chunks a (default next_pow2(d-1))")
    g.add_argument("--ood-points", type=int, default=2, help="opening points per column (z, z*g)")
    g.add_argument("--lookups", type=int, default=0, help="number of LogUp lookups M (0 = no term)")
    g.add_argument("--lookup-table-rows", type=int, default=0)
    g.add_argument("--lookup-tuple-width", type=int, default=1)
    g = ap.add_argument_group("FRI")
    g.add_argument("--log-blowup", type=int, default=2)
    g.add_argument("--fold-arity", type=int, default=2, help="FRI folding arity (power of two)")
    g.add_argument("--final-degree", type=int, default=0, help="degree bound of the final FRI polynomial")
    g.add_argument("--queries", type=int, default=100)
    g.add_argument("--batched-polys", type=int, default=None,
                   help="functions batched into FRI (default columns*ood_points + a*ext_degree)")
    g = ap.add_argument_group("grinding (bits)")
    g.add_argument("--grinding", "--grind-query", dest="grind_query", type=float, default=0.0)
    g.add_argument("--grind-commit", type=float, default=0.0, help="per FRI folding challenge")
    g.add_argument("--grind-batch", type=float, default=0.0, help="FRI batching challenge")
    g.add_argument("--grind-deep", type=float, default=0.0)
    g.add_argument("--grind-ali", type=float, default=0.0)
    g.add_argument("--grind-lookup", type=float, default=0.0)
    g = ap.add_argument_group("analysis")
    g.add_argument("--m", type=int, default=None, help="Johnson multiplicity m >= 3 (default: optimise)")
    g.add_argument("--regime", choices=["auto", "johnson", "unique"], default="auto")
    g.add_argument("--gap-bound", choices=["bciks20", "bchks25"], default="bciks20")
    g.add_argument("--deep-bound", choices=["ethstark", "habock"], default="ethstark")
    g.add_argument("--constraint-batching", choices=["powers", "independent"], default="powers")
    g.add_argument("--fri-batching", choices=["powers", "independent"], default="powers")
    g.add_argument("--bciks-denominator", type=float, default=2.0, choices=[2.0, 3.0])
    g.add_argument("--objective", choices=["classical", "quantum"], default="classical",
                   help="figure maximised over m and targeted by --min-queries: classical total"
                        " (ethSTARK Cor. 3) or quantum work-normalised bits (CMS19)")
    g = ap.add_argument_group("hash / Fiat-Shamir")
    g.add_argument("--digest-elems", type=int, default=10)
    g.add_argument("--hash-bits", type=float, default=None, help="override Merkle digest size in bits")
    g.add_argument("--budget-log", type=float, default=60.0, help="classical attacker: log2 hash queries")
    g.add_argument("--quantum-budget-log", type=float, default=60.0)
    ap.add_argument("--target", type=float, default=128.0)
    ap.add_argument("--sweep", action="store_true",
                    help="minimal queries for log_blowup in {1,2,3,4} x grinding in {0,16,20,24}")
    ap.add_argument("--min-queries", action="store_true", help="print minimal queries for the given parameters")
    ap.add_argument("--json", action="store_true")
    return ap.parse_args(argv)


def parse_p(s: str) -> int:
    s = s.strip().lower()
    if s in FIELDS:
        return FIELDS[s]
    if all(ch in "0123456789+-*() " for ch in s):
        # restricted arithmetic expression: integers, + - * ** and parentheses
        val = eval(s, {"__builtins__": {}}, {})  # noqa: S307 - characters whitelisted above
        return int(val)
    raise ValueError(f"cannot parse field size {s!r}")


def params_from_args(a) -> Params:
    arity = a.fold_arity
    if arity < 2 or arity & (arity - 1):
        raise SystemExit("--fold-arity must be a power of two >= 2")
    return Params(
        p=parse_p(a.p), ext_degree=a.ext_degree, trace_log=a.trace_log, columns=a.columns,
        constraint_degree=a.constraint_degree, constraints=a.constraints, log_blowup=a.log_blowup,
        queries=a.queries, fold_log_arity=arity.bit_length() - 1, final_degree=a.final_degree,
        batched_polys=a.batched_polys, quotient_chunks=a.quotient_chunks, ood_points=a.ood_points,
        grind_query=a.grind_query, grind_commit=a.grind_commit, grind_batch=a.grind_batch,
        grind_deep=a.grind_deep, grind_ali=a.grind_ali, grind_lookup=a.grind_lookup,
        m=a.m, regime=a.regime, gap_bound=a.gap_bound, deep_bound=a.deep_bound,
        constraint_batching=a.constraint_batching, fri_batching=a.fri_batching,
        bciks_denominator=a.bciks_denominator, objective=a.objective, lookups=a.lookups,
        lookup_table_rows=a.lookup_table_rows, lookup_tuple_width=a.lookup_tuple_width,
        digest_elems=a.digest_elems, hash_bits=a.hash_bits, budget_log=a.budget_log,
        quantum_budget_log=a.quantum_budget_log, target=a.target)


def analysis_to_dict(an: Analysis) -> dict:
    return {
        "regime": an.regime, "m": an.m, "list_size": an.list_size, "alpha": an.alpha,
        "terms": [{"name": t.name, "bits_raw": -t.log2_raw, "grinding": t.grinding,
                   "bits": t.bits, "source": t.source} for t in an.terms],
        "lambda_rbr": an.lambda_rbr, "lambda_hash": an.lambda_hash, "total_bits": an.total_bits,
        "classical_success_log2_at_budget": classical_success_log2(an, an.params.budget_log),
        "quantum_bits": quantum_bits(an),
        "quantum_success_log2_at_budget": quantum_success_log2(an, an.params.quantum_budget_log),
    }


def main(argv=None) -> int:
    a = parse_args(argv)
    P = params_from_args(a)
    if a.sweep:
        rows = sweep(P)
        if a.json:
            print(json.dumps(rows, indent=2))
        else:
            print(sweep_report(P, rows))
        return 0
    if a.min_queries:
        s, an = min_queries(P)
        if a.json:
            print(json.dumps({"queries": s, "analysis": analysis_to_dict(an) if an else None}, indent=2))
        elif s is None:
            print(f"unreachable: pre-query ceiling {min(-an.log2_pre_query - 1, an.lambda_hash):.2f} bits"
                  f" (bottleneck: {max((t for t in an.terms if not t.name.startswith('FRI query')), key=lambda t: t.log2_eff).name})")
        else:
            print(f"minimal queries: {s}")
            print(report(an.params, an, [an]))
        return 0
    best, cands = analyse(P)
    if a.json:
        print(json.dumps({"best": analysis_to_dict(best),
                          "candidates": [analysis_to_dict(c) for c in cands]}, indent=2))
    else:
        print(report(P, best, cands))
    return 0


if __name__ == "__main__":
    sys.exit(main())
