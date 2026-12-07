# summarize.py <estimator log> ... -- MIN lines of `sage estimate.sage` outputs ($OUT/est-*.log of
# run_estimates.sh; raw logs are not kept in the repository).
import json,sys
for fn in sys.argv[1:]:
    R=[json.loads(l) for l in open(fn) if l.startswith('{"tag')]
    print("==",fn.split('/')[-1],len(R))
    for k in ["adps16-c","adps16-q","matzov","chaloy21-q","laamospol14-q"]:
        if not any(isinstance(r.get(k),(int,float)) for r in R): continue
        V=[(r[k],r["tag"],r.get("beta",r.get(k+"_beta"))) for r in R if isinstance(r.get(k),(int,float)) and "scan" not in r["tag"]]
        m=min(V); print(" MIN",k,m)
    for grp in ["l2","linf1","mlwe"]:
        V=[r for r in R if r["tag"].startswith(grp) and "scan" not in r["tag"] and isinstance(r.get("adps16-q"),(int,float))]
        if V:
            r=min(V,key=lambda r:r["adps16-q"]); print(" ",grp,len(V),"min q:",r["tag"],r.get("n"),r.get("log2B"),r.get("adps16-c"),r["adps16-q"],r.get("matzov"))
    for r in R:
        if "scan" in r["tag"]: print("  scan",r["tag"],r["adps16-c"],r["adps16-q"],r["matzov"])
