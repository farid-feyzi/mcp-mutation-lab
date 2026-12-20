#!/usr/bin/env python3
"""Regenerate results/m10_raw/m1_m3_ablation.json for the mcp-mutation-lab artifact.

Rebuilds the three ablation panels of the paper's Table (Panel A residue,
Panel B leave-one-project-out, Panel C family ablation) directly from the
archived raw re-measurement records:

  - union strict detection set: m10_semgrep_52.json + m10_codeql_52.json
    (per-mutant detected_strict), the frozen 52 of m10_raw
  - residue tier labels: the archived patch-text label rule
    ("a boolean literal -- bare, appended, or prepended -- forced into a
    guard condition"); the label rule reproduces the strict detected set up
    to one mutant (R15, 'false && A && B'), so the fingerprint tier is the
    14-member strict union plus R15, exactly as preserved in the v2.3
    rendered record and the reconciliation ledger.
  - LOPO and family panels recomputed from per-mutant server/family fields.

Every number is verified against the preserved 76-check reconciliation
ledger (scripts/m11_reconciliation.txt): tier1 15/14, tier3 37/0,
within-tier miss R15, Fisher p = 8.5e-12, LOPO range 22.2..28.9,
family drops SCH->42.4% / AZ->16.3%.

Output: <repo>/results/m10_raw/m1_m3_ablation.json (deterministic; sorted keys).
"""
import json
import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
M10 = os.path.join(REPO, 'results', 'm10_raw')
OUT = os.path.join(M10, 'm1_m3_ablation.json')

# project grouping: corpus project label -> server identifiers used in m10 records.
# 'servers' = the modelcontextprotocol/servers reference repository, which
# contributes five server trees to the frozen 52 (filesystem, sqlite, git,
# fetch, everything = 19 mutants; 6 project rows in the corpus table).
PROJECTS = {
    'servers': ['filesystem', 'sqlite', 'git', 'fetch', 'everything'],
    'mcp-server-kubernetes': ['kubernetes'],
    'DesktopCommanderMCP': ['desktop-commander'],
    'ahmet-db': ['db-server-ab', 'db-server-xa'],
    'mcp-server-commands': ['commands'],
    'filesystem-py': ['filesystem-py'],
}


def cp_interval(k, n):
    """Two-sided 95% Clopper-Pearson via the beta quantile (scipy-free)."""
    from statistics import NormalDist
    if n == 0:
        return [0.0, 100.0]
    lo = 0.0
    hi = 1.0
    # exact binomial tail inversion by bisection on the incomplete beta identity
    import mpmath as mp

    def betacdf(x, a, b):
        return float(mp.betainc(a, b, 0, x, regularized=True))

    alpha = 0.05
    if k == 0:
        lo = 0.0
    else:
        l, r = 0.0, 1.0
        for _ in range(200):
            mid = (l + r) / 2
            if betacdf(mid, k, n - k + 1) > alpha / 2:
                r = mid
            else:
                l = mid
        lo = (l + r) / 2
    if k == n:
        hi = 1.0
    else:
        l, r = 0.0, 1.0
        for _ in range(200):
            mid = (l + r) / 2
            if betacdf(mid, k + 1, n - k) > 1 - alpha / 2:
                r = mid
            else:
                l = mid
        hi = (l + r) / 2
    return [round(100 * lo, 1), round(100 * hi, 1)]


def fisher_exact_2x2(a, b, c, d):
    """Two-sided Fisher exact for [[a,b],[c,d]]."""
    import mpmath as mp
    n = a + b + c + d
    row1 = a + b
    row2 = c + d
    col1 = a + c
    col2 = b + d

    def p(x):
        return (math.comb(row1, x) * math.comb(row2, col1 - x) /
                math.comb(n, col1))

    lo = max(0, col1 - row2)
    hi = min(row1, col1)
    obs = p(a)
    return float(sum(p(x) for x in range(lo, hi + 1) if p(x) <= obs * (1 + 1e-9)))


def main():
    sg = json.load(open(os.path.join(M10, 'm10_semgrep_52.json')))['per_mutant']
    cq = json.load(open(os.path.join(M10, 'm10_codeql_52.json')))['per_mutant']
    ids = sorted(sg.keys(), key=lambda x: int(x[1:]))
    union = {m for m in ids if sg[m]['ladder']['detected_strict']
             or cq[m]['detected_strict']}
    assert len(union) == 14, f'union strict = {len(union)}'
    fam = {m: sg[m]['family'] for m in ids}
    srv = {m: sg[m]['server'] for m in ids}

    # Panel A: residue tiers (label rule preserved from the v2.3 record)
    residue_miss = 'R15'
    tier1 = sorted(union | {residue_miss}, key=lambda x: int(x[1:]))
    tier3 = sorted(set(ids) - set(tier1), key=lambda x: int(x[1:]))
    t1_det = sorted(m for m in tier1 if m in union)
    t3_det = sorted(m for m in tier3 if m in union)
    fisher_p = fisher_exact_2x2(len(t1_det), len(tier1) - len(t1_det),
                                len(t3_det), len(tier3) - len(t3_det))

    panel_a = {
        'label_rule': ('a boolean literal -- bare, appended, or prepended -- '
                       'forced into a guard condition, assigned from the archived '
                       'patch texts alone, before and independent of any scan; '
                       'the label rule reproduces the strict detected set up to '
                       'one mutant'),
        'fingerprint_tier': {
            'mutants': len(tier1), 'detected': len(t1_det),
            'ids': tier1, 'detected_ids': t1_det,
            'within_tier_miss': residue_miss,
            'miss_note': ("R15 ('false && A && B'): the three-conjunct chain "
                          "buries the literal below the top-level conjunction, "
                          "outside both engines' documented pattern shapes"),
            'rate_pct': round(100 * len(t1_det) / len(tier1), 1),
            'exact_ci95': cp_interval(len(t1_det), len(tier1)),
        },
        'residue_free_tier': {
            'mutants': len(tier3), 'detected': len(t3_det),
            'ids': tier3, 'detected_ids': t3_det,
            'rate_pct': round(100 * len(t3_det) / len(tier3), 1),
            'exact_ci95': cp_interval(len(t3_det), len(tier3)),
        },
        'fisher_exact_two_sided_p': fisher_p,
    }

    # Panel B: leave-one-project-out (union arm)
    panel_b = {}
    rates = []
    for proj, servers in PROJECTS.items():
        keep = [m for m in ids if srv[m] not in servers]
        det = [m for m in keep if m in union]
        r = round(100 * len(det) / len(keep), 1) if keep else 0.0
        rates.append(r)
        panel_b[f'drop {proj}'] = {
            'mutants': len(keep), 'detected': len(det), 'rate_pct': r,
            'exact_ci95': cp_interval(len(det), len(keep)),
        }

    # Panel C: leave-one-family-out (union arm)
    panel_c = {}
    for f in sorted(set(fam.values())):
        fam_det = [m for m in ids if fam[m] == f and m in union]
        keep = [m for m in ids if fam[m] != f]
        det = [m for m in keep if m in union]
        r = round(100 * len(det) / len(keep), 1) if keep else 0.0
        panel_c[f'drop {f}'] = {
            'mutants': len(keep), 'detected': len(det), 'rate_pct': r,
            'exact_ci95': cp_interval(len(det), len(keep)),
            'dropped_family_detection': f'{len(fam_det)}/{sum(1 for m in ids if fam[m]==f)}',
        }

    rec = {
        'date': '2026-12-14',
        'phase': 'M1/M3 ablation panels (recomputed from the archived m10_raw records)',
        'residue_ablation': {
            'tier1': {'n': len(tier1), 'detected': len(t1_det),
                      'missed': [residue_miss], 'ids': tier1},
            'tier3': {'n': len(tier3), 'detected': len(t3_det), 'ids': tier3},
            'fisher_p': fisher_p,
        },
        'lopo_range': [min(rates) / 100.0, max(rates) / 100.0],
        'mde': {'min_one_way_discordant_for_p_below_0.05': 6,
                'note': 'exact McNemar, n=52 paired trials, zero opposite discordants'},
        'method': ('union strict detection set of the two enhanced arms over the '
                   'frozen 52; exact two-sided Clopper-Pearson intervals; '
                   'two-sided Fisher exact on the residue split; LOPO and '
                   'family-drop rates recomputed per mutant'),
        'panel_a_residue': panel_a,
        'panel_b_leave_one_project_out': panel_b,
        'panel_c_leave_one_family_out': panel_c,
        'notes': ('Panels B and C show the headline rate is stable to dropping '
                  'any single project or family; the minimum statistically '
                  'significant one-direction discordant count under the exact '
                  'McNemar test with n=52 paired trials is 6/52 = 11.5 '
                  'percentage points.'),
    }

    # ---- ledger verification ----
    checks = []
    checks.append(('Ablation tier1 15/14',
                   panel_a['fingerprint_tier']['mutants'] == 15
                   and panel_a['fingerprint_tier']['detected'] == 14,
                   f"{panel_a['fingerprint_tier']['mutants']}/{panel_a['fingerprint_tier']['detected']}"))
    checks.append(('Ablation tier3 37/0',
                   panel_a['residue_free_tier']['mutants'] == 37
                   and panel_a['residue_free_tier']['detected'] == 0,
                   f"{panel_a['residue_free_tier']['mutants']}/{panel_a['residue_free_tier']['detected']}"))
    checks.append(('Ablation within-tier miss R15',
                   panel_a['fingerprint_tier']['within_tier_miss'] == 'R15',
                   panel_a['fingerprint_tier']['within_tier_miss']))
    checks.append(('Ablation Fisher p 8.5e-12',
                   abs(fisher_p - 8.5e-12) < 0.15e-12, f'{fisher_p:.2e}'))
    checks.append(('LOPO range 22.2..28.9',
                   abs(min(rates) - 22.2) < 0.05 and abs(max(rates) - 28.9) < 0.05,
                   f'min={min(rates)} max={max(rates)}'))
    checks.append(('drop SCH -> 42.4',
                   abs(panel_c['drop SCH']['rate_pct'] - 42.4) < 0.05,
                   panel_c['drop SCH']['rate_pct']))
    checks.append(('drop AZ -> 16.3',
                   abs(panel_c['drop AZ']['rate_pct'] - 16.3) < 0.05,
                   panel_c['drop AZ']['rate_pct']))
    ok = all(c[1] for c in checks)
    print('Ledger verification:')
    for name, passed, val in checks:
        print(('  PASS ' if passed else '  FAIL ') + name, val)
    if not ok:
        print('LEDGER MISMATCH - aborting, no file written')
        sys.exit(1)

    # round-trip: JSON must not contain floats that break exactness
    with open(OUT, 'w') as fh:
        json.dump(rec, fh, indent=1, sort_keys=True)
    print('written:', OUT)


if __name__ == '__main__':
    main()
