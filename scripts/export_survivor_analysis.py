#!/usr/bin/env python3
"""Export results/survivor_analysis.json from the archived D1 full-run record.

The paper's Section 7 (baseline results) cites `survivor_analysis in the
artifact` for the root-cause classification of the 39 undetected synthetic
mutants across analyzer-mutant pairs. The classification already lives
per-mutant in results/full_results.json (survivor_reasons per mutant and the
aggregate under metrics). This script exports it as the named artifact record,
recomputing the aggregate from the per-mutant data (no re-adjudication).

Verified against the preserved record: aggregate = semantic limitation 40,
missing rule 35, runtime dependency 9, configuration blind spot 8,
incomplete data flow 1.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
FULL = os.path.join(REPO, 'results', 'full_results.json')
OUT = os.path.join(REPO, 'results', 'survivor_analysis.json')


def main():
    d = json.load(open(FULL))
    per = {}
    agg = {}
    for m in d['mutants']:
        if m.get('status') != 'VALID':
            continue
        reasons = m.get('survivor_reasons') or []
        if reasons:
            per[m['id']] = {'detected_by': m.get('detections') or [],
                            'missed_pairs': reasons}
        for entry in reasons:
            agg[entry['reason']] = agg.get(entry['reason'], 0) + 1
    archived = d['metrics']['survivor_reasons']
    checks = [
        ('aggregate matches archived metrics', agg == archived,
         (agg, archived)),
        ('semantic limitation 40', archived.get('Semantic Limitation') == 40, None),
        ('missing rule 35', archived.get('Missing Rule') == 35, None),
        ('runtime dependency 9', archived.get('Runtime Dependency') == 9, None),
        ('configuration blind spot 8', archived.get('Configuration Blind Spot') == 8, None),
        ('incomplete data flow 1', archived.get('Incomplete Data Flow') == 1, None),
    ]
    print('Verification:')
    ok = True
    for name, passed, val in checks:
        print(('  PASS ' if passed else '  FAIL ') + name)
        ok = ok and passed
    if not ok:
        sys.exit(1)

    rec = {
        'date': d.get('date'),
        'definition': ('root-cause classification per (analyzer, undetected) '
                       'pair over the oracle-VALID primary mutants of the '
                       'synthetic D1 corpus: every VALID mutant contributes '
                       'one entry per analyzer that missed it (a mutant '
                       'detected by some analyzers and missed by others '
                       'still classifies its misses); the 39 fully '
                       'undetected survivors plus the partially detected '
                       'mutants together carry 93 classified pairs'),
        'classes': {
            'Semantic Limitation': 'the analyzer cannot express the violated property',
            'Missing Rule': 'no rule in the evaluated configuration models the pattern',
            'Runtime Dependency': 'the property is decided at runtime state the static pass does not see',
            'Configuration Blind Spot': 'the relevant rule exists but is off outside the evaluated profile',
            'Incomplete Data Flow': 'the flow is modeled but truncated before the sink',
        },
        'aggregate': archived,
        'per_mutant': per,
        'source': 'results/full_results.json (metrics.survivor_reasons; per-mutant survivor_reasons)',
    }
    with open(OUT, 'w') as fh:
        json.dump(rec, fh, indent=1, sort_keys=True)
    print('written:', OUT)


if __name__ == '__main__':
    main()
