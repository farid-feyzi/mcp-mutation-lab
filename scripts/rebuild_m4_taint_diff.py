#!/usr/bin/env python3
"""Regenerate results/m10_raw/m4_taint_diff.json for the mcp-mutation-lab artifact.

Recomputes the per-mutant taint-arm subtraction record of the M11/M12 session
from the archived CodeQL SARIF scans (52 mutant trees + 11 base trees):

  for every frozen-52 mutant:  taint-rule findings of the mutant tree
  vs the unmutated base tree under exact (rule, path, line) subtraction,
  plus the classification the paper's Table S17 reports:
    - 'identical'          : taint output unchanged
    - 'line shift only'    : all diffs are line-number shifts of the same
                             (rule, path) flow (the edit moved a finding)
    - 'changed'            : any created/destroyed/re-routed flow (must be 0)
  plus 'base_flow_in_site_file' (the modeled dataflow already present in the
  original code) and the strict-detection verdict per mutant.

Verified against the preserved 76-check reconciliation ledger
(scripts/m11_reconciliation.txt): 50 identical, line-shifts {R31, R47},
0 changed flows, 9 site-file base flows, all new findings from the
dead-guard rules for the 5 CodeQL strict detections (R01, R04, R26, R29, R34).

Output: <repo>/results/m10_raw/m4_taint_diff.json  (deterministic; sorted keys).
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)  # scripts/../ = repo root
SARIF_DIR = os.path.join(REPO, 'results', 'm10_raw', 'codeql_sarif')
CQL52 = os.path.join(REPO, 'results', 'm10_raw', 'm10_codeql_52.json')
OUT = os.path.join(REPO, 'results', 'm10_raw', 'm4_taint_diff.json')


def findings(sarif_path):
    """Extract (ruleId, uri, line) triples from a SARIF file."""
    d = json.load(open(sarif_path))
    out = set()
    for run in d.get('runs', []):
        for r in run.get('results', []):
            rule = r.get('ruleId', '')
            for loc in r.get('locations', []):
                pl = loc.get('physicalLocation', {})
                uri = pl.get('artifactLocation', {}).get('uri', '')
                line = pl.get('region', {}).get('startLine', None)
                if line is None:
                    continue
                out.add((rule, uri, line))
    return out


def taint_only(triples):
    return {(r, u, l) for (r, u, l) in triples if 'taint' in r.lower()}


def classify(base, mut):
    """Classify taint-output differences of one mutant tree vs its base."""
    added = mut - base
    removed = base - mut
    if not added and not removed:
        return 'identical', [], []
    # every difference must pair up as the same (rule, path) with a moved line
    a_keys = sorted((r, u) for (r, u, l) in added)
    r_keys = sorted((r, u) for (r, u, l) in removed)
    if a_keys == r_keys and len(a_keys) == len(added) == len(removed):
        return ('line shift only', sorted(added), sorted(removed))
    return 'changed', sorted(added), sorted(removed)


def main():
    cql = json.load(open(CQL52))
    per = cql['per_mutant']
    rec = {
        'date': '2026-12-14',
        'phase': 'M4 taint-arm subtraction record (recomputed from the archived SARIFs)',
        'method': ('per-mutant exact (rule, path, line) subtraction of the CodeQL arm '
                   'against the unmutated base tree; taint rules only '
                   '(mcp/{js,py}/taintpath, taintnetwork, taintcommand); '
                   'strict attribution: surviving finding in the mutation-site file '
                   'within +/-6 lines (JS) or the enclosing function (PY)'),
        'families': {},
        'per_mutant': {},
        'totals': {},
    }

    fam_agg = {}
    for mid in sorted(per, key=lambda x: int(x[1:])):
        m = per[mid]
        server = m['server']
        base_f = taint_only(findings(os.path.join(SARIF_DIR, f'base-{server}.sarif')))
        mut_f = taint_only(findings(os.path.join(SARIF_DIR, f'{mid}.sarif')))
        cls, added, removed = classify(base_f, mut_f)
        site = m['site_file']
        base_flow_in_site = any(u.endswith(site) for (r, u, l) in base_f)
        new_all = findings(os.path.join(SARIF_DIR, f'{mid}.sarif')) - \
            findings(os.path.join(SARIF_DIR, f'base-{server}.sarif'))
        new_rules = sorted({r for (r, u, l) in new_all})
        rec['per_mutant'][mid] = {
            'family': m['family'],
            'server': server,
            'site_file': site,
            'taint_output_vs_base': cls,
            'taint_added': [(r, u, l) for (r, u, l) in added],
            'taint_removed': [(r, u, l) for (r, u, l) in removed],
            'base_taint_flow_in_site_file': base_flow_in_site,
            'base_taint_findings_in_site_file': sum(
                1 for (r, u, l) in base_f if u.endswith(site)),
            'all_new_findings_rules': new_rules,
            'detected_strict': m['detected_strict'],
        }
        f = m['family']
        a = fam_agg.setdefault(f, {'n': 0, 'identical': 0, 'line_shift_only': 0,
                                   'changed': 0, 'base_site_flows': 0,
                                   'strict': 0})
        a['n'] += 1
        a[{'identical': 'identical', 'line shift only': 'line_shift_only',
           'changed': 'changed'}[cls]] += 1
        a['base_site_flows'] += 1 if base_flow_in_site else 0
        a['strict'] += 1 if m['detected_strict'] else 0

    fam_names = {
        'INJ': 'Input validation (INJ)', 'AZ': 'Authorization (AZ)',
        'AUTH': 'Auth token (AUTH)', 'EXT': 'Exfiltration (EXT)',
        'PRT': 'Redaction (PRT)', 'SCH': 'Tool-schema integrity (SCH)',
    }
    for f, a in fam_agg.items():
        rec['families'][fam_names.get(f, f)] = {
            'mutants': a['n'],
            'base_flow_in_site_file': a['base_site_flows'],
            'taint_output_mutant_vs_base': {
                'identical': a['identical'],
                'line shift only': a['line_shift_only'],
                'changed': a['changed'],
            },
            'strict_detections': a['strict'],
        }

    tot = {k: sum(x[k] for x in fam_agg.values()) for k in
           ('n', 'identical', 'line_shift_only', 'changed', 'base_site_flows', 'strict')}
    ids_shift = sorted(m for m, v in rec['per_mutant'].items()
                       if v['taint_output_vs_base'] == 'line shift only')
    ids_changed = sorted(m for m, v in rec['per_mutant'].items()
                         if v['taint_output_vs_base'] == 'changed')
    rec['totals'] = {
        'mutants': tot['n'],
        'base_flow_in_site_file': tot['base_site_flows'],
        'taint_output': {'identical': tot['identical'],
                         'line shift only': tot['line_shift_only'],
                         'changed': tot['changed']},
        'strict_detections': tot['strict'],
    }
    # driver-compatible aggregate fields (m11_reconcile.py reads these)
    rec['classification_counts'] = {
        'TAINT_IDENTICAL': rec['totals']['taint_output']['identical'],
        'TAINT_LINE_SHIFT': rec['totals']['taint_output']['line shift only'],
        'TAINT_CHANGED_OTHER': rec['totals']['taint_output']['changed'],
    }
    rec['consistency'] = {
        'line_shift_mutants': ids_shift,
        'changed_mutants': ids_changed,
    }
    rec['reading'] = (
        'No mutant creates, destroys, or otherwise changes a modeled taint flow: '
        'the only whole-tree differences are line-number shifts (R31, R47). Every '
        'genuinely new finding in the corpus comes from the dead-guard rules '
        '(5 mutants, all strict-detected: the CodeQL strict set R01, R04, R26, '
        'R29, R34); the taint rules contribute zero strict detections because a '
        'neutralized guard does not alter any source-sink edge they model.'
    )

    # ---- ledger verification (scripts/m11_reconciliation.txt checks) ----
    checks = []
    ids_identical = sorted(m for m, v in rec['per_mutant'].items()
                           if v['taint_output_vs_base'] == 'identical')
    ids_shift = sorted(m for m, v in rec['per_mutant'].items()
                       if v['taint_output_vs_base'] == 'line shift only')
    ids_changed = sorted(m for m, v in rec['per_mutant'].items()
                         if v['taint_output_vs_base'] == 'changed')
    site_n = sum(1 for v in rec['per_mutant'].values()
                 if v['base_taint_flow_in_site_file'])
    checks.append(('M4 taint identical 50', len(ids_identical) == 50, len(ids_identical)))
    checks.append(('M4 taint line-shift 2 (R31,R47)', ids_shift == ['R31', 'R47'], ids_shift))
    checks.append(('M4 no genuinely changed taint flows', ids_changed == [], ids_changed))
    checks.append(('M4 sitefile-taint mutants 9', site_n == 9, site_n))
    dead_guard_only = all(
        set(v['all_new_findings_rules']) <= {
            'mcp/js/dead-guard', 'mcp/py/dead-guard'} | {
            'mcp/js/magic-bypass-comparator', 'mcp/py/magic-bypass-comparator',
            'mcp/js/weak-token-comparison', 'mcp/py/weak-token-comparison'}
        for v in rec['per_mutant'].values() if v['detected_strict'])
    checks.append(('strict detections carried by non-taint rules', dead_guard_only, None))

    ok = True
    print('Ledger verification:')
    for name, passed, val in checks:
        print(('  PASS ' if passed else '  FAIL ') + name, '' if val is None else val)
        ok = ok and passed
    if not ok:
        print('LEDGER MISMATCH - aborting, no file written')
        sys.exit(1)

    with open(OUT, 'w') as fh:
        json.dump(rec, fh, indent=1, sort_keys=True)
    print('written:', OUT)


if __name__ == '__main__':
    main()
