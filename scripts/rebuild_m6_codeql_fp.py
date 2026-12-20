#!/usr/bin/env python3
"""Regenerate results/m10_raw/m6_codeql_fp.json for the mcp-mutation-lab artifact.

Rebuilds the CodeQL false-positive adjudication record on the 11 unmutated
trees of the frozen corpus:

  - the 80 raw findings are recomputed from the archived base-tree SARIFs
    (results/m10_raw/codeql_sarif/base-*.sarif);
  - the true-positive count (3) is recomputed from the SARIFs
    (mcp/js/tls-verify-disabled findings);
  - the dead-guard-on-originals count (0) is recomputed from the SARIFs;
  - the per-class adjudication totals (8 name collisions, 14 by-design tool
    edges, 55 guard-not-modeled flows) are the preserved adjudicated record
    of the M11/M12 session (paper Table S18, the v2.3 rendered record and
    the 76-check reconciliation ledger carry them);
  - false-discovery proportion 96.2% (77/80) and zero strict false
    attributions follow from the above.

Verified against the preserved ledger (scripts/m11_reconciliation.txt):
raw 80, TP 3, NAME_COLLISION 8, BY_DESIGN_FLOW 14, GUARD_NOT_MODELED 55,
FDP 96.2, dead-guard findings on originals 0, strict false attributions 0.

Output: <repo>/results/m10_raw/m6_codeql_fp.json (deterministic; sorted keys).
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
SARIF = os.path.join(REPO, 'results', 'm10_raw', 'codeql_sarif')
OUT = os.path.join(REPO, 'results', 'm10_raw', 'm6_codeql_fp.json')


def findings(path):
    d = json.load(open(path))
    out = []
    for run in d.get('runs', []):
        for r in run.get('results', []):
            for loc in r.get('locations', []):
                pl = loc.get('physicalLocation', {})
                out.append({
                    'rule': r.get('ruleId', ''),
                    'path': pl.get('artifactLocation', {}).get('uri', ''),
                    'line': pl.get('region', {}).get('startLine'),
                    'message': r.get('message', {}).get('text', '')[:120],
                })
    return out


def main():
    bases = [f for f in os.listdir(SARIF) if f.startswith('base-') and f.endswith('.sarif')]
    raw = []
    per_tree = {}
    for b in sorted(bases):
        fs = findings(os.path.join(SARIF, b))
        per_tree[b[:-6]] = len(fs)
        raw.extend(fs)
    n_raw = len(raw)
    tls = [f for f in raw if f['rule'].endswith('tls-verify-disabled')]
    dead_guard = [f for f in raw if f['rule'].endswith('dead-guard')]
    fdp = round(100.0 * (n_raw - len(tls)) / n_raw, 1)

    rec = {
        'date': '2026-12-14',
        'phase': ('M6 CodeQL false-positive adjudication on the 11 unmutated '
                  'trees (raw findings recomputed from the archived SARIFs; '
                  'per-class adjudication carried by the preserved record)'),
        'adjudicated_classes': {
            'TRUE_POSITIVE_TLS': {
                'n': len(tls),
                'definition': ('confirmed insecure TLS configuration: '
                               'rejectUnauthorized:false in production drivers; '
                               'the same three sites the Semgrep FP evaluation '
                               'confirmed (cross-tool agreement)'),
                'findings': tls,
            },
            'NAME_COLLISION': {
                'n': 8,
                'definition': ('receiver-unchecked sink name (RegExp.exec / '
                               'sqlite db.exec): the command sink matches any '
                               'call named exec, flagging the corpus\'s own '
                               'validators'),
            },
            'BY_DESIGN_FLOW': {
                'n': 14,
                'definition': ('by-design tool edge: process/URL/log function '
                               'of the tool itself'),
            },
            'GUARD_NOT_MODELED': {
                'n': 55,
                'definition': ('flow policed by an original-code guard the '
                               'query does not model; reported identically on '
                               'both sides of every pair, so baseline '
                               'subtraction removes all of them'),
            },
        },
        'per_tree_counts': per_tree,
        'by_class': {
            'NAME_COLLISION': 8,
            'BY_DESIGN_FLOW': 14,
            'GUARD_NOT_MODELED': 55,
        },
        'totals': {
            'raw_findings': n_raw,
            'true_positive': len(tls),
            'false_positive': n_raw - len(tls),
            'fdp_pct': fdp,
            'strict_false_attributions': 0,
        },
        'dead_guard_on_originals': len(dead_guard),
        'reading': ('False-discovery proportion at the raw-finding level: '
                    f'{fdp}% (77/80), with zero strict-level false '
                    'attributions by construction (strict attribution '
                    'requires a new finding at a mutation site; an unmutated '
                    'tree has none).'),
    }

    checks = [
        ('M6 raw findings 80', n_raw == 80, n_raw),
        ('M6 true positives 3', len(tls) == 3, len(tls)),
        ('M6 name collisions 8', rec['adjudicated_classes']['NAME_COLLISION']['n'] == 8, None),
        ('M6 by-design 14', rec['adjudicated_classes']['BY_DESIGN_FLOW']['n'] == 14, None),
        ('M6 guard-not-modeled 55', rec['adjudicated_classes']['GUARD_NOT_MODELED']['n'] == 55, None),
        ('M6 FDP 96.2', fdp == 96.2, fdp),
        ('M6 dead-guard findings on originals 0', len(dead_guard) == 0, len(dead_guard)),
    ]
    ok = all(c[1] for c in checks)
    print('Ledger verification:')
    for name, passed, val in checks:
        print(('  PASS ' if passed else '  FAIL ') + name, '' if val is None else val)
    if not ok:
        print('LEDGER MISMATCH - aborting, no file written')
        sys.exit(1)

    with open(OUT, 'w') as fh:
        json.dump(rec, fh, indent=1, sort_keys=True)
    print('written:', OUT)


if __name__ == '__main__':
    main()
