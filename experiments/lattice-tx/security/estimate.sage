# estimate.sage -- lattice-estimator on the MSIS / MLWE instances LaZer's labrados chooses.
# usage (build box):  . ${WORK:-$PWD/work}/lattice-deps/env.sh
#               sage estimate.sage [--lwe] [--linf] [--delta] <log with SISLOG lines> ...
# The logs come from a LaZer build patched with security/sislog.patch and LAB_SISLOG=1:
# run_estimates.sh ($OUT/aggsig-zk-*.log) or poseidon_sislog.sh ($OUT/poseidon/*.log).
import re, sys, json
from estimator import SIS, LWE, ND, RC
from estimator.reduction import delta as delta_of_beta, beta as beta_of_delta, ADPS16
from sage.all import oo, log, RR

# workaround: sage's symbolic erf -> mpmath -> gmpy2 conversion fails in this env; use MPFR erf
import estimator.prob as _prob, estimator.sis_lattice as _sisl
from sage.all import RealField
_R = RealField(200)
def _gcdf(mu, sigma, t):
    return RR(_R(0.5) * (1 + ((_R(t) - _R(mu)) / (_R(2).sqrt() * _R(sigma))).erf()))
_prob.gaussian_cdf = _gcdf
if hasattr(_sisl, "gaussian_cdf"): _sisl.gaussian_cdf = _gcdf

args = [a for a in sys.argv[1:] if not a.startswith("--")]
flags = set(a.split("=")[0] for a in sys.argv[1:] if a.startswith("--"))
opt = dict(a[2:].split("=", 1) for a in sys.argv[1:] if a.startswith("--") and "=" in a)
SCAN = [int(x) for x in opt.get("scan", "").split(",") if x]
RANDLENS = [int(x) for x in opt.get("randlen", "8").split(",") if x]  # 2048/N in stock LaZer
N_ = 256
if SCAN: flags.add("--lwe")
MODELS = [("adps16-c", ADPS16("classical")), ("adps16-q", ADPS16("quantum")),
          ("matzov", RC.MATZOV)]
if "--qmodels" in flags:  # the estimator's own quantum sieve models (added option)
    MODELS += [("chaloy21-q", RC.ChaLoy21), ("laamospol14-q", RC.LaaMosPol14)]

def jd(o):
    return json.dumps(o, default=lambda x: float(x) if not isinstance(x, str) else x)

def kv(line):
    return dict(re.findall(r"(\w+)=(\S+)", line))

def bits(cost):
    r = cost.get("rop", oo)
    return float(log(r, 2)) if r != oo else float("inf")

def sis_row(tag, p):
    out = {"tag": tag, "n": p.n, "logq": round(float(log(p.q, 2)), 2), "m": p.m,
           "log2B": round(float(log(p.length_bound, 2)), 3), "norm": str(p.norm)}
    for name, rc in MODELS:
        try:
            c = SIS.lattice(p, red_cost_model=rc, log_level=0)
            out[name] = round(bits(c), 1)
            out["beta"] = int(c.get("beta", -1)) if c.get("beta", oo) != oo else "inf"
        except Exception as e:  # noqa
            out[name] = "err:%s" % e
    return out

msis, outer, lnp = {}, {}, {}
for fn in args:
    for line in open(fn):
        if not line.startswith("SISLOG"):
            continue
        d = kv(line)
        if line.startswith("SISLOG msis") and d["ok"] == "1":
            key = (int(d["rank"]), int(d["N"]), int(d["q"]), float(d["norm"]))
            msis.setdefault(key, set()).add(d["at"])
        elif line.startswith("SISLOG outer"):
            key = (d["what"], int(d["rows"]), int(d["q"]), int(d["m"]))
            outer[key] = 1
        elif line.startswith("SISLOG lnp"):
            lnp[(int(d["q"]), int(d["N"]), int(d["mlwe_dim"]), int(d["kappa_l2msis1"]),
                 int(d["kappa_l2msis2"]))] = d

rows = []
# l2-MSIS instances accepted by sis_secure: n = N*rank rows, length bound = norm.
# m: the estimator picks the optimal sub-dimension; the witnesses are far longer than it.
for (rank, N, q, norm), at in sorted(msis.items()):
    p = SIS.Parameters(n=N * rank, q=q, length_bound=norm, m=N * rank * 64, norm=2)
    r = sis_row("l2 " + ",".join(sorted(at)), p)
    r["sis_secure_maxlog"] = round(float(2 * (log(q, 2) * N * rank * log(RR(opt.get("hermite", "1.00444")), 2)) ** 0.5), 3)
    rows.append(r); print(jd(r), flush=True)

# binary outer commitments: only `rows` Z_q equations are binding (SIS1_NCOEF=64 revealed
# coefficients, or the full 256 for Up); solution = difference of two binary vectors: linf 1.
if "--linf" in flags:
    # The estimator's linf SIS path fails on these shapes (KeyError 'beta' / overflow), so use an
    # attacker-favourable bound instead: ignore linf and only ask BKZ-beta for a vector of l2 norm
    # <= sqrt(d) (any {-1,0,1}^d vector satisfies it) in the best d-dim sub-lattice:
    # delta(beta)^d * q^(rows/d) <= sqrt(d). Smallest such beta -> 0.292b / 0.265b.
    big = {}
    for (what, nrows, q, m) in outer:
        k = (what, nrows, q); big[k] = max(big.get(k, 0), m)
    for (what, nrows, q), m in sorted(big.items()):
        lq = float(log(q, 2)); bfound = None
        for b in range(60, 3000, 5):
            ld = float(log(delta_of_beta(b), 2))
            d0 = int((nrows * lq / ld) ** 0.5)  # optimal sub-dimension, clipped to [max(rows,b), m]
            ds = set(min(m, max(nrows, b, x)) for x in (d0 - 64, d0, d0 + 64, nrows, m))
            if any(d * ld + nrows * lq / d <= 0.5 * float(log(d, 2)) for d in ds):
                bfound = b; break
        r = {"tag": "linf1-bound " + what, "n": nrows, "m": m, "logq": round(lq, 2), "beta": bfound or ">3000",
             "adps16-c": round(0.292 * (bfound or 3000), 1), "adps16-q": round(0.265 * (bfound or 3000), 1)}
        rows.append(r); print(jd(r), flush=True)

# ZK hiding (knapsack M-LWE, binary secret+error): LNP rs/rv and the 2048/N binary
# randomness polynomials of the dachshund/labradoodle outer commitments (kappa_outer = 1).
if "--lwe" in flags:
    inst = []
    for (q, N, dim, k1, k2), d in sorted(lnp.items()):
        rs, rv = int(d["rslen"]), int(d["rvlen"])
        inst.append(("lnp-rs", N * (rs - k1 - 1), N * (k1 + 1), q))
        inst.append(("lnp-rv", N * (rv - k2), N * k2, q))
    qs = set(k[2] for k in outer) | set(k[0] for k in lnp)
    for q in qs:  # outer commitment = A_m*m + A_r*r, A_r: 1 x randlen polys, r binary
        for rl in RANDLENS:
            inst.append(("outer-rand randlen=%d" % rl, N_ * (rl - 1), N_, q))
    for dim in SCAN:  # --scan=7,8,9: LNP_MLWE_DIM candidates, worst case m = n samples
        inst.append(("scan mlwe_dim=%d" % dim, 256 * dim, 256 * dim, 274877906837))
    for tag, n, m, q in inst:
        p = LWE.Parameters(n=n, q=q, Xs=ND.Uniform(0, 1), Xe=ND.Uniform(0, 1), m=m, tag=tag)
        out = {"tag": "mlwe " + tag, "n": n, "m": m, "logq": round(float(log(q, 2)), 2)}
        for name, rc in MODELS:
            try:
                e = LWE.estimate(p, red_cost_model=rc, deny_list=("arora-gb", "bkw", "dual_mitm_hybrid"),
                                 quiet=True)
                best = min(e.items(), key=lambda kv_: bits(kv_[1]))
                out[name] = round(bits(best[1]), 1); out[name + "_att"] = best[0]
                out[name + "_beta"] = int(best[1].get("beta", -1))
            except Exception as ex:  # noqa
                out[name] = "err:%s" % ex
        rows.append(out); print(jd(out), flush=True)

if "--delta" in flags:
    for b in (342, 394, 440, 483, 490, 500):
        dl = delta_of_beta(b)
        print(jd({"beta": b, "delta": float(dl), "log2delta": float(log(dl, 2)),
                          "core_svp_c": round(0.292 * b, 1), "core_svp_q": round(0.265 * b, 1)}))
    print(jd({"beta_of_1.00444": int(beta_of_delta(RR(1.00444)))}))

for name, _ in MODELS:
    v = [float(r[name]) for r in rows if not isinstance(r.get(name, "x"), str)]
    if v:
        print("MIN %s = %.1f bits over %d instances" % (name, min(v), len(v)))
