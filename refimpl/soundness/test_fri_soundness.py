#!/usr/bin/env python3
"""Self-tests for fri_soundness.py (standard library only).

Run:  python3 -I refimpl/soundness/test_fri_soundness.py

The first group reproduces numbers published in the ethSTARK documentation
v1.2 (ePrint 2021/582, Sections 5.10.2 and 7.1.1) and in BCIKS20 (ECCC
TR20-083 rev. 3, numerical example after Theorem 8.3).
"""

import importlib.util
import math
import os
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True  # keep the source tree clean
HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("fri_soundness", os.path.join(HERE, "fri_soundness.py"))
fs = importlib.util.module_from_spec(_spec)
sys.modules["fri_soundness"] = fs  # dataclasses needs the module registered
_spec.loader.exec_module(fs)

ETHSTARK_P = 2**61 + 20 * 2**32 + 1  # ethSTARK base field (Section 5.10)
KOALABEAR = fs.FIELDS["koalabear"]
M31 = fs.FIELDS["m31"]


def ethstark_params(**kw):
    """The ethSTARK Rescue statement of Section 7.1.1: e = 3, rho = 1/4, m = 3,
    |H0| = 2^20, |D| = 2^22, d_max = 2^22 (a = 4 chunks); ethSTARK samples
    independent coefficients and uses single-point DEEP quotients
    (rho+ = (2^h+1)/|D|); Theorem 5 item 3 uses 3 rho^{3/2}."""
    base = dict(p=ETHSTARK_P, ext_degree=3, trace_log=20, columns=12, constraint_degree=3,
                constraints=24, log_blowup=2, queries=79, fold_log_arity=3, final_degree=127,
                quotient_chunks=4, ood_points=1, grind_query=20, m=3, regime="johnson",
                constraint_batching="independent", fri_batching="independent",
                bciks_denominator=3.0, hash_bits=512)
    base.update(kw)
    return fs.Params(**base)


def term(an, prefix):
    return next(t for t in an.terms if t.name.startswith(prefix))


class EthSTARKPublished(unittest.TestCase):
    """ethSTARK documentation v1.2, Section 7.1.1 (proven RbR parameters)."""

    def test_individual_round_errors(self):
        an, _ = fs.analyse(ethstark_params())
        # 7.1.1 item 1: eps_1 = ell/|K| <= 2^-179
        self.assertGreaterEqual(term(an, "ALI").bits, 179.0)
        # item 2: eps_2 <= 2^-151
        self.assertGreaterEqual(term(an, "DEEP").bits, 151.0)
        # item 3: eps_3 = (m+1/2)^7 n^2 / (3 rho^{3/2} q) "<= 2^-125"; the exact
        # value is 2^-124.93 (the paper rounds (3.5)^7 * 2^44 / (3/8) to 2^56).
        self.assertAlmostEqual(-term(an, "FRI batching").log2_raw, 125.0, delta=0.1)
        # item 4: folding rounds <= 2^-125
        for t in an.terms:
            if t.name.startswith("FRI fold"):
                self.assertGreaterEqual(t.bits, 125.0)
        # item 5: eps_k = (sqrt(rho)(1+1/2m))^s = (7/12)^s
        self.assertAlmostEqual(an.alpha, 7 / 12, places=12)

    def test_80_bits_s79(self):
        an, _ = fs.analyse(ethstark_params(queries=79))
        self.assertGreaterEqual(an.total_bits, 80.0)
        an, _ = fs.analyse(ethstark_params(queries=78))
        self.assertLess(an.total_bits, 80.0)
        s, _ = fs.min_queries(ethstark_params(), target=80)
        self.assertEqual(s, 79)

    def test_100_bits_s105(self):
        an, _ = fs.analyse(ethstark_params(queries=105))
        self.assertGreaterEqual(an.total_bits, 100.0)
        s, _ = fs.min_queries(ethstark_params(), target=100)
        self.assertEqual(s, 105)

    def test_128_bits_s141_with_commit_grinding(self):
        # 7.1.1 item 3: s = 141, z_k = 20 and z_i = 4 for the rounds 3..k-1
        P = ethstark_params(queries=141, grind_batch=4, grind_commit=4)
        an, _ = fs.analyse(P)
        # 128 bits up to the paper's rounding of eps_3 (see above)
        self.assertAlmostEqual(an.total_bits, 128.0, delta=0.1)
        self.assertGreaterEqual(term(an, "FRI query").bits, 129.0)
        s, _ = fs.min_queries(P, target=127.9)
        self.assertEqual(s, 141)
        # without the 4 bits of commit grinding the pre-query error caps security
        s, _ = fs.min_queries(ethstark_params(), target=127.9)
        self.assertIsNone(s)

    def test_section_5_10_2_eq21(self):
        # Eq. (21): with Eq. (10) (denominator 2 rho^{3/2}) the pre-query error is <= 2^-122
        an, _ = fs.analyse(ethstark_params(bciks_denominator=2.0))
        pre = fs.log2_sum([t.log2_raw for t in an.terms if not t.name.startswith("FRI query")])
        self.assertLessEqual(pre, -122.0)

    def test_section_5_10_2_degree4(self):
        # "work with a degree 4 extension field ... s = 140 (with zeta = 20) will
        # reach the target soundness error" (error below 2^-128)
        an, _ = fs.analyse(ethstark_params(ext_degree=4, queries=140))
        self.assertLessEqual(an.log2_rbr, -128.0)


class BCIKS20Published(unittest.TestCase):
    """Numerical example after BCIKS20 Theorem 8.3 (ECCC rev. 3)."""

    def test_theorem_8_3_example(self):
        m, rho, n, log2q = 2**11 - 1, 2.0**-4, 2.0**20, 256.0
        first = fs.bciks20_line_error(m, rho, n, log2q, denominator=2.0)
        # second summand of eps_C with sum l^(i) bounded by n as in the example
        second = fs.bciks20_weighted_extra(m, rho, n, log2q) + math.log2(n)
        self.assertLess(fs.log2_sum([first, second]), -133.0)
        alpha = math.sqrt(rho) * (1 + 1 / (2 * m))
        self.assertLess(65 * math.log2(alpha), -129.97)
        self.assertGreater(65 * math.log2(alpha), -129.98)


class Properties(unittest.TestCase):

    def kb(self, **kw):
        base = dict(p=KOALABEAR, ext_degree=5, trace_log=10, columns=300, constraint_degree=3,
                    constraints=300, log_blowup=3, queries=132, grind_query=20)
        base.update(kw)
        return fs.Params(**base)

    def test_query_grinding_adds_bits(self):
        a0 = fs.analyse_unique(self.kb(grind_query=0))
        a1 = fs.analyse_unique(self.kb(grind_query=16))
        self.assertAlmostEqual(term(a1, "FRI query").bits - term(a0, "FRI query").bits, 16.0)

    def test_monotone_in_queries(self):
        prev = -1
        for s in range(10, 200, 10):
            an, _ = fs.analyse(self.kb(queries=s))
            self.assertGreaterEqual(an.total_bits + 1e-9, prev)
            prev = an.total_bits

    def test_auto_is_best_of_regimes(self):
        best, cands = fs.analyse(self.kb())
        self.assertEqual(best.total_bits, max(c.total_bits for c in cands))

    def test_fixed_m_matches_search(self):
        best, _ = fs.analyse(self.kb(regime="johnson"))
        an = fs.analyse_johnson(self.kb(), best.m)
        self.assertAlmostEqual(an.total_bits, best.total_bits)

    def test_bchks25_not_worse_than_bciks20(self):
        for R in (1, 2, 3, 4):
            for m in (3, 5, 10):
                a = fs.analyse_johnson(self.kb(log_blowup=R), m)
                b = fs.analyse_johnson(self.kb(log_blowup=R, gap_bound="bchks25"), m)
                self.assertGreaterEqual(term(b, "FRI batching").bits, term(a, "FRI batching").bits)

    def test_list_size_matches_ethstark_simplification(self):
        # ethSTARK Thm 5: ell <= m / (rho - 2m/|D|) (single-point quotients)
        P = ethstark_params()
        ell = fs.johnson_list_size(P.rho, P.rho_plus, 3)
        self.assertLessEqual(ell, 3 / (P.rho - 6 / P.n0) + 1e-9)
        self.assertGreater(ell, 11.9)

    def test_fri_rounds(self):
        P = self.kb(trace_log=10, fold_log_arity=2, final_degree=7)
        # N = 2^10, |D| = 2^13, final length 8: dims 2^10 -> 2^8 -> 2^6 -> 2^4 -> 2^3
        self.assertEqual(P.fri_rounds(), [(2, 11), (2, 9), (2, 7), (1, 6)])

    def test_degree4_needs_pre_query_grinding(self):
        # README answer: |K| ~ 2^124 cannot reach 128 proven bits by queries alone,
        # for any rate, already because eps_ALI >= 1/|K|.
        for p in (KOALABEAR, M31):
            for t in (8, 10, 12):
                P = fs.Params(p=p, ext_degree=4, trace_log=t, columns=50, constraint_degree=3,
                              constraints=2, log_blowup=2, queries=0,
                              fri_batching="independent", gap_bound="bchks25")
                for R in (1, 2, 3, 4):
                    s, _ = fs.min_queries(fs.Params(**{**fs.asdict(P), "log_blowup": R}))
                    self.assertIsNone(s)

    def test_degree5_reference_query_counts(self):
        # README table (KoalaBear^5, N = 2^10, 300 columns, 300 constraints)
        expect = {(1, 20): 264, (2, 20): 161, (3, 20): 132, (4, 20): 120, (4, 0): 142}
        for (R, z), s_exp in expect.items():
            s, an = fs.min_queries(self.kb(log_blowup=R, grind_query=z))
            self.assertEqual(s, s_exp, (R, z))
            self.assertGreaterEqual(an.total_bits, 128.0)

    def test_hash_term(self):
        P = self.kb()
        self.assertAlmostEqual(P.kappa, 10 * math.log2(KOALABEAR))
        an, _ = fs.analyse(fs.Params(**{**fs.asdict(P), "digest_elems": 8}))
        self.assertLess(an.lambda_hash, 128.0)  # 8-element digests (~248 bits) are too short

    def test_quantum(self):
        an, _ = fs.analyse(self.kb())
        self.assertAlmostEqual(fs.quantum_bits(an), min(-an.log2_rbr / 2, an.params.kappa / 3))
        self.assertLessEqual(fs.quantum_success_log2(an, 10), 0.0)


class Q128Profile(unittest.TestCase):
    """The consensus proof system kd_circuit::q128 (D350, docs/benchmarks/q128.md). Shipped
    (D384, D391): the transaction AIR without the signature slot (D390), challenge field of
    degree 16, 79 + 16 committed columns, 478 batched polynomials (2*(79+16) + 8*(16+16) + 16
    + 16), 13-element digests, 885 / 939 constraints, committed trace heights 2^11 / 2^13
    (`degree_bits`), final polynomials of 2^9 / 2^10, rate 1/16, 133 queries, Johnson regime
    m = 3 (`SHAPES`, `johnson`, `test_d384_shipped_set`). The unique-regime tests (`quantum`)
    keep the D350 history on the D337-D349 AIR (88 + 16 columns, 496 polynomials,
    `SHAPES_D350`): 285 queries at rate 1/8 gave at least 128
    quantum bits (QROM, work-normalised) for both shapes and 284 did not; the hash term kappa/3
    is above 128. The Rust test
    `q128::tests::parameters_are_the_documented_set` pins the same inputs,
    `proof_verifies_and_has_the_calculator_shape` checks them against a real proof."""

    SHAPES = {2: dict(constraints=885, final_degree=511, trace_log=11),
              8: dict(constraints=939, final_degree=1023, trace_log=13)}
    SHAPES_D350 = {2: dict(constraints=1100, final_degree=1023, trace_log=13),
                   8: dict(constraints=1154, final_degree=2047, trace_log=14)}

    def quantum(self, n_in, **kw):
        base = dict(p=KOALABEAR, ext_degree=16, columns=104, quotient_chunks=8, batched_polys=496,
                    constraint_degree=5, log_blowup=3, fold_log_arity=3, queries=285,
                    grind_query=20, regime="unique", digest_elems=13)
        base.update(self.SHAPES_D350[n_in])
        base.update(kw)
        an = fs.analyse_unique(fs.Params(**base))
        return fs.quantum_bits(an), an

    def test_shipped_parameters_reach_128_quantum_bits(self):
        for n_in, expect in ((2, 128.28), (8, 128.28)):
            q, an = self.quantum(n_in)
            self.assertGreaterEqual(q, 128.0, n_in)
            self.assertAlmostEqual(q, expect, delta=0.01)
            self.assertEqual(an.bottleneck().name, "FRI query phase (s=285)")
            # the hash term: kappa = 13 log2 p = 402.85 bits
            self.assertGreaterEqual(an.params.kappa / 3, 128.0)
            self.assertAlmostEqual(an.params.kappa / 3, 134.28, delta=0.01)
            # every round before the queries keeps > 2*128 bits (degree-16 field)
            self.assertGreater(-an.log2_pre_query, 2 * 128 + 200)

    def test_285_queries_are_the_minimum(self):
        for n_in in (2, 8):
            self.assertLess(self.quantum(n_in, queries=284)[0], 128.0, n_in)

    def test_log_blowup_4_alternative(self):
        for n_in in (2, 8):
            self.assertGreaterEqual(self.quantum(n_in, log_blowup=4, queries=259)[0], 128.0)
            self.assertLess(self.quantum(n_in, log_blowup=4, queries=258)[0], 128.0)

    def test_d384_shipped_set(self):
        # D384, D391 (docs/design/pq128-jbr.md): rate 1/16, 133 queries, 20-bit query grinding,
        # final polynomials of 2^9 / 2^10 (one fold each), Johnson regime with m = 3 on the BCIKS20 bounds: 128.21 quantum bits, 132: 127.32; every
        # round before the queries keeps > 2*128 + 150 bits; kappa/3 = 134.28 caps it at m >= 6.
        for n_in in (2, 8):
            fd = 511 if n_in == 2 else 1023
            P = self.johnson(n_in, log_blowup=4, queries=133, m=3, final_degree=fd)
            an = fs.analyse_johnson(P, 3)
            self.assertAlmostEqual(fs.quantum_bits(an), 128.21, delta=0.01)
            self.assertEqual(an.bottleneck().name, "FRI query phase (s=133)")
            self.assertGreater(-an.log2_pre_query, 2 * 128 + 150)
            self.assertAlmostEqual(an.list_size, 48.1, delta=0.1)
            less = fs.analyse_johnson(self.johnson(n_in, log_blowup=4, queries=132, m=3,
                                                   final_degree=fd), 3)
            self.assertAlmostEqual(fs.quantum_bits(less), 127.32, delta=0.01)
            self.assertLess(fs.quantum_bits(less), 128.0)
            self.assertAlmostEqual(fs.quantum_bits(fs.analyse_johnson(P, 6)), 134.28, delta=0.01)

    def test_12_element_digests_cap_below_128(self):
        # V1's stock hashers (<24, 12, 12>): kappa/3 = 123.95 whatever the query count
        for n_in in (2, 8):
            for s in (285, 400):
                q, _ = self.quantum(n_in, digest_elems=12, queries=s)
                self.assertAlmostEqual(q, 123.95, delta=0.01)

    def test_v1_reference(self):
        # ProofParams::V1, the baseline (consensus before D350) on the same AIR: 64.8 / 64.6
        # quantum bits (88 + 5 columns, 276 batched polynomials, 12-element digests)
        for n_in, expect in ((2, 64.78), (8, 64.56)):
            q, _ = self.quantum(n_in, ext_degree=5, columns=93, batched_polys=276, queries=132,
                                digest_elems=12, final_degree=511 if n_in == 2 else 1023)
            self.assertAlmostEqual(q, expect, delta=0.01)

    # --- Johnson (list-decoding) regime, docs/design/pq128-jbr.md ---------------------------

    def johnson(self, n_in, **kw):
        base = dict(p=KOALABEAR, ext_degree=16, columns=95, quotient_chunks=8, batched_polys=478,
                    constraint_degree=5, log_blowup=3, fold_log_arity=3, queries=285,
                    grind_query=20, regime="johnson", objective="quantum", digest_elems=13)
        base.update(self.SHAPES[n_in])
        base.update(kw)
        return fs.Params(**base)

    def test_johnson_minimal_queries_for_the_quantum_target(self):
        # BCIKS20 Thm 5.1/7.2/8.3 with m searched for the quantum figure: 158 queries at rate
        # 1/8 (m = 114) and 119 at rate 1/16 (m = 43); one query fewer misses 128 at every m.
        for n_in in (2, 8):
            for lb, s_min, m, one_less in ((3, 158, 114, 127.69), (4, 119, 43, 127.96)):
                s, an = fs.min_queries(self.johnson(n_in, log_blowup=lb))
                self.assertEqual((s, an.m), (s_min, m), (n_in, lb))
                self.assertGreaterEqual(fs.quantum_bits(an), 128.0)
                self.assertGreater(-an.log2_pre_query, 2 * 128 + 100)  # every other term
                best, _ = fs.analyse(self.johnson(n_in, log_blowup=lb, queries=s_min - 1))
                self.assertAlmostEqual(fs.quantum_bits(best), one_less, delta=0.01)
                self.assertLess(fs.quantum_bits(best), 128.0)

    def test_johnson_m3_sets(self):
        # the textbook multiplicity m = 3 (ethSTARK 7.1.1): 185 queries at rate 1/8, 133 at 1/16
        for n_in in (2, 8):
            for lb, s, at, below in ((3, 185, 128.18, 127.54), (4, 133, 128.21, 127.32)):
                q = fs.quantum_bits(fs.analyse_johnson(self.johnson(n_in, log_blowup=lb, queries=s), 3))
                self.assertAlmostEqual(q, at, delta=0.01)
                q = fs.quantum_bits(fs.analyse_johnson(self.johnson(n_in, log_blowup=lb, queries=s - 1), 3))
                self.assertAlmostEqual(q, below, delta=0.01)

    def test_classical_objective_is_the_default(self):
        # the default search ranks by the classical total, which the hash term caps at 199.93
        an, _ = fs.analyse(self.johnson(2, objective="classical", queries=158))
        self.assertAlmostEqual(an.total_bits, 199.93, delta=0.01)
        self.assertEqual(fs.Params(p=KOALABEAR, ext_degree=16, trace_log=13, columns=1,
                                   constraint_degree=2, constraints=1, log_blowup=3,
                                   queries=1).objective, "classical")


class CLI(unittest.TestCase):

    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-I", os.path.join(HERE, "fri_soundness.py"), *args],
                              capture_output=True, text=True, check=True).stdout

    def test_single(self):
        out = self.run_cli("--p", "2130706433", "--ext-degree", "5", "--trace-log", "10",
                           "--columns", "300", "--log-blowup", "3", "--queries", "132", "--grinding", "20")
        self.assertIn("TOTAL proven classical security", out)
        self.assertIn("MEETS target 128", out)

    def test_sweep(self):
        out = self.run_cli("--p", "koalabear", "--ext-degree", "5", "--trace-log", "10", "--sweep")
        self.assertIn("log_blowup", out)
        self.assertIn(" 132 U", out)

    def test_p_expression(self):
        out = self.run_cli("--p", "2**31-1", "--ext-degree", "4", "--min-queries")
        self.assertIn("unreachable", out)

    def test_quantum_min_queries(self):
        out = self.run_cli("--ext-degree", "16", "--columns", "95", "--constraints", "885",
                           "--constraint-degree", "5", "--quotient-chunks", "8", "--batched-polys",
                           "478", "--fold-arity", "8", "--final-degree", "511", "--trace-log", "11",
                           "--log-blowup", "3", "--grinding", "20", "--digest-elems", "13",
                           "--regime", "johnson", "--objective", "quantum", "--min-queries")
        self.assertIn("minimal queries: 158", out)
        self.assertIn("m = 114", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
