#!/usr/bin/env python3
"""summarise results.jsonl (+ rss.txt) of a series dir: per (k, zk, tx, params_only) min/mean/max.

usage: python3 summarize.py <dir>; <dir> is the output directory of run_final.sh, run_queue.sh,
run_after.sh, run_omp8.sh or run_series.sh (raw outputs are not kept in the repository)."""
import json, sys, re, os, statistics as S
d = sys.argv[1]
rows = [json.loads(l) for l in open(os.path.join(d, 'results.jsonl'))]
rss = {}
if os.path.exists(os.path.join(d, 'rss.txt')):
    for l in open(os.path.join(d, 'rss.txt')):
        m = re.match(r'\S+/(\S+)\s+Maximum resident set size \(kbytes\): (\d+)', l)
        if m:
            rss[m.group(1)] = int(m.group(2)) / 2**20
groups = {}
for r in rows:
    groups.setdefault((r.get('tx', False), r.get('params_only', False), r['k'], r['zk'], r.get('omp') or '1', r.get('cpus') or 0), []).append(r)
print('| shape | zk | reps | ok | proof KB (LaZer est.) | prove s min/mean/max | verify s min/mean/max | stmt build s | encode s | peak RSS GB | load1 |')
print('|---|---|---|---|---|---|---|---|---|---|---|')
for (tx, po, k, zk, omp, cpus), rs in sorted(groups.items()):
    name = ('tx' if tx else 'k%d' % k) + '_zk%d' % zk + ('_params' if po else '')
    shape = ('8->2 tx' if tx else 'k=%d' % k) + (' params-only' if po else '') + (' omp%s/%dcpu' % (omp, cpus) if omp != '1' else '')
    f = lambda key: '%.2f/%.2f/%.2f' % (min(x[key] for x in rs), S.mean(x[key] for x in rs), max(x[key] for x in rs)) if all(x.get(key) is not None for x in rs) else '-'
    ok = all(x.get('verify_ok') for x in rs) if not po else (rs[0]['gen_params_err'] == 0)
    print('| %s | %d | %d | %s | %s | %s | %s | %.2f | %.2f | %s | %s |' % (
        shape, zk, len(rs), ok, rs[0]['proof_kb_est'], f('prove_s'), f('verify_s'),
        rs[0]['statement_build_s'], rs[0]['encode_s'],
        '%.2f' % rss[name] if name in rss else '-', '%s-%s' % (min(float(x.get('load1', 0)) for x in rs), max(float(x.get('load1', 0)) for x in rs))))
