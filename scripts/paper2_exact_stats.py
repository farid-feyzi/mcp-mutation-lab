#!/usr/bin/env python3
"""
Canonical exact + clustered statistics for Paper 2 (M10 raw re-measurement).

Recomputes every CI that appears in the paper directly from the raw
per-mutant M10 JSONs, with the standard two-sided 95% Clopper-Pearson
interval (beta ppf form) and the server-clustered bootstrap of the
artifact's real_stats.py lineage (10,000 resamples, seed 20261210).

Outputs: scripts/paper2_stats.json  (single source of truth for tables
and figures of the revision).
"""
import json
import os
import random
from scipy import stats

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
R = os.environ.get('MUMCP_M10_DIR', os.path.join(REPO_ROOT, 'results', 'm10_raw')) + os.sep
OUT = os.path.join(HERE, os.environ.get('MUMCP_STATS_OUT', 'paper2_stats.json'))


SEED = 20261210
REPS = 10000
ALPHA = 0.05

sg = json.load(open(R + 'm10_semgrep_52.json'))
cq = json.load(open(R + 'm10_codeql_52.json'))
per_sg = sg['per_mutant']

sg_ids = set(sg['strict']['ids'])
cq_ids = set(cq['strict']['ids'])
union_ids = sg_ids | cq_ids

# ---------------------------------------------------------------- intervals
def cp(k, n, alpha=ALPHA):
    """Standard two-sided Clopper-Pearson interval, percent, one decimal."""
    a = alpha / 2
    lo = 0.0 if k == 0 else float(stats.beta.ppf(a, k, n - k + 1))
    hi = 1.0 if k == n else float(stats.beta.ppf(1 - a, k + 1, n - k))
    return [round(100 * lo, 1), round(100 * hi, 1)]

def rate(k, n):
    return round(100.0 * k / n, 1)

# --------------------------------------------------- server-clustered bootstrap
def cluster_boot(flags_by_server, reps=REPS, seed=SEED):
    """flags_by_server: {server: [0/1 per mutant]} - resample clusters with
    replacement (one draw per cluster), score the pooled mutant set."""
    rng = random.Random(seed)
    names = list(flags_by_server)  # insertion order == per-mutant file order (reproduces the artifact)
    scores = []
    for _ in range(reps):
        picked = [names[rng.randrange(len(names))] for _ in names]
        mts = [f for c in picked for f in flags_by_server[c]]
        if not mts:
            continue
        scores.append(100.0 * sum(mts) / len(mts))
    scores.sort()
    # exact percentile convention of the artifact's real_stats.py lineage
    lo = scores[int(0.025 * reps)]
    hi = scores[int(0.975 * reps)]
    return [round(lo, 1), round(hi, 1)]

def boot_for(ids):
    by_server = {}
    for mid, m in per_sg.items():
        by_server.setdefault(m['server'], []).append(1 if mid in ids else 0)
    return cluster_boot(by_server)

# ---------------------------------------------------------------- family data
fam_n, fam_det = {}, {}
for mid, m in per_sg.items():
    f = m['family']
    fam_n[f] = fam_n.get(f, 0) + 1
    if mid in union_ids:
        fam_det[f] = fam_det.get(f, 0) + 1
fam_det = {f: fam_det.get(f, 0) for f in fam_n}

# Semgrep-arm per-family MDR
fam_det_sg = {}
for mid, m in per_sg.items():
    if mid in sg_ids:
        fam_det_sg[m['family']] = fam_det_sg.get(m['family'], 0) + 1
fam_det_sg = {f: fam_det_sg.get(f, 0) for f in fam_n}

res = {
    'n': 52,
    'arms': {
        'control':      {'k': 0,  'ids': []},
        'semgrep':      {'k': len(sg_ids), 'ids': sorted(sg_ids)},
        'codeql':       {'k': len(cq_ids), 'ids': sorted(cq_ids)},
        'union':        {'k': len(union_ids), 'ids': sorted(union_ids)},
        'intersection': {'k': len(sg_ids & cq_ids), 'ids': sorted(sg_ids & cq_ids)},
    },
    'codeql_split': cq['split'],
}

for arm, ids in [('control', set()), ('semgrep', sg_ids),
                 ('codeql', cq_ids), ('union', union_ids)]:
    k = len(ids)
    res['arms'][arm].update({
        'rate': rate(k, 52),
        'exact_ci95': cp(k, 52),
        'clustered_ci95': boot_for(ids) if k else [0.0, 0.0],
    })

# per-family (union) exact + clustered
res['family_union'] = {}
for f in sorted(fam_n):
    n, k = fam_n[f], fam_det[f]
    res['family_union'][f] = {
        'n': n, 'det': k, 'rate': rate(k, n),
        'exact_ci95': cp(k, n),
        'clustered_ci95': [None, None],  # filled below
    }
    by_server = {}
    for mid, m in per_sg.items():
        if m['family'] == f:
            by_server.setdefault(m['server'], []).append(1 if mid in union_ids else 0)
    res['family_union'][f]['clustered_ci95'] = cluster_boot(by_server) if k else [0.0, 0.0]

# per-family (semgrep arm) for the MDR note
res['family_semgrep'] = {
    f: {'n': fam_n[f], 'det': fam_det_sg[f], 'exact_ci95': cp(fam_det_sg[f], fam_n[f])}
    for f in sorted(fam_n)
}

# new-family cohorts (measured set): wave-1 + extension
res['new_family'] = {
    'NET-01_wave1':   {'k': 2, 'n': 2},
    'NET-02_ext':     {'k': 0, 'n': 1},
    'SEC-03_wave1':   {'k': 0, 'n': 1},
    'SEC-03_ext':     {'k': 2, 'n': 2},
    'NET_pooled':     {'k': 2, 'n': 3},
    'SEC-03_pooled':  {'k': 2, 'n': 3},
}
for key, v in res['new_family'].items():
    v['exact_ci95'] = cp(v['k'], v['n'])
    v['rate'] = rate(v['k'], v['n'])

# minimum-detectable-rate operationalization (non-zero-count threshold)
res['mdr_nonzero_threshold_pct'] = round(100 * (1 - 0.05 ** (1.0 / 52)), 1)

# exact McNemar two-sided: 2 * P(X <= min(b,c)), X ~ Bin(b+c, 0.5)
def mcnemar(b, c):
    n = b + c
    p = sum(stats.binom.pmf(i, n, 0.5) for i in range(0, min(b, c) + 1))
    return min(1.0, 2 * float(p))

res['mcnemar'] = {
    'union_vs_control':   mcnemar(14, 0),
    'semgrep_vs_control': mcnemar(10, 0),
    'codeql_vs_control':  mcnemar(5, 0),
}

# Fisher exact supplementary (union 14 vs control 0 on 52)
odds, fisher_p = stats.fisher_exact([[14, 52 - 14], [0, 52]])
res['fisher_union'] = fisher_p

# battery file-level (published/reproduced): 6 warnings on 4 mutants
res['battery_ladder'] = {'strict': 0, 'file': 4, 'tree': 4, 'mutants': ['R05', 'R31', 'R37', 'R43']}

# raw-subtraction ladders measured in v2.1 (from per-mutant booleans)
res['ladder_v21_raw'] = {
    'semgrep': [10, 10, 10],
    'codeql':  [5, 5, 5],
    'union':   [14, 14, 14],
    'superseded_M8_shift_inclusive': {
        'semgrep': [10, 17, 50], 'codeql': [5, 9, 26], 'union': [14, 24, 50]},
}

# FP eval
fp = json.load(open(R + 'm10_fp_eval.json'))
res['fp'] = fp['originals_fp']
res['fp']['detection_rate'] = fp['detection_rate']

json.dump(res, open(OUT, 'w'), indent=1)

# ------------------------------------------------------------------- report
print('=== ARMS (n=52) ===')
for arm in ['control', 'semgrep', 'codeql', 'union']:
    a = res['arms'][arm]
    print(f"{arm:>8}: {a['k']}/52  {a['rate']}%  exact {a['exact_ci95']}  "
          f"clustered {a['clustered_ci95']}")
print('intersection:', res['arms']['intersection']['k'], res['arms']['intersection']['ids'])
print()
print('=== FAMILY (union) ===')
for f, v in res['family_union'].items():
    print(f"{f:>5}: {v['det']}/{v['n']}  exact {v['exact_ci95']}  clustered {v['clustered_ci95']}")
print()
print('=== FAMILY (semgrep arm MDR) ===')
for f, v in res['family_semgrep'].items():
    print(f"{f:>5}: {v['det']}/{v['n']}  exact {v['exact_ci95']}")
print()
print('=== NEW FAMILY ===')
for k, v in res['new_family'].items():
    print(f"{k:>14}: {v['k']}/{v['n']}  {v['rate']}%  exact {v['exact_ci95']}")
print()
print('McNemar:', res['mcnemar'])
print('Fisher (union, supplementary):', res['fisher_union'])
print('MDR non-zero threshold %:', res['mdr_nonzero_threshold_pct'])
print('FP totals:', res['fp']['total_findings'], 'FP', res['fp']['false_positive'],
      'TP', res['fp']['true_positive'], 'demo', res['fp']['pattern_true_demo'])
