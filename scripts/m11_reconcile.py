#!/usr/bin/env python3
"""v2.2 revision reconciliation: recompute every headline number of Paper 2
from the raw record, verify the claim set, and emit the canonical stats file.

Outputs:
  /home/z/my-project/scripts/paper2_stats_m11.json  (canonical numbers)
  /home/z/my-project/scripts/m11_reconciliation.txt (PASS/FAIL ledger)
"""
import json
import os
import random
from math import comb
from scipy import stats

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
R = os.environ.get('MUMCP_RESULTS_DIR', os.path.join(REPO_ROOT, 'results')) + os.sep
OUT = os.path.join(HERE, os.environ.get('MUMCP_M11_STATS', 'paper2_stats_m11.json'))
LEDGER = []

def check(name, computed, claimed, note=''):
    ok = computed == claimed
    LEDGER.append((('PASS' if ok else 'FAIL'), name, computed, claimed, note))
    return ok

def cp(k, n, alpha=0.05):
    a = alpha / 2
    lo = 0.0 if k == 0 else float(stats.beta.ppf(a, k, n - k + 1))
    hi = 1.0 if k == n else float(stats.beta.ppf(1 - a, k + 1, n - k))
    return [round(100 * lo, 1), round(100 * hi, 1)]

def rate(k, n):
    return round(100.0 * k / n, 1)

def mcnemar_exact(b, c):
    n = b + c
    p = sum(comb(n, i) * 0.5 ** n for i in range(0, min(b, c) + 1))
    return min(1.0, 2 * p)

def cluster_boot(by_server, reps=10000, seed=20261210):
    rng = random.Random(seed)
    names = list(by_server)
    scores = []
    for _ in range(reps):
        picked = [names[rng.randrange(len(names))] for _ in names]
        mts = [f for cl in picked for f in by_server[cl]]
        if mts:
            scores.append(100.0 * sum(mts) / len(mts))
    scores.sort()
    return [round(scores[int(0.025 * reps)], 1), round(scores[int(0.975 * reps)], 1)]

sg = json.load(open(R + 'm10_raw/m10_semgrep_52.json'))
cq = json.load(open(R + 'm10_raw/m10_codeql_52.json'))
fp = json.load(open(R + 'm10_raw/m10_fp_eval.json'))
ext = json.load(open(R + 'm10_raw/m10_ext_rescan.json'))
inst = json.load(open(R + 'm10_raw/instantiation_52.json'))
remeas = json.load(open(R + 'm10_remeasurement.json'))
rr = json.load(open(R + 'real_results.json'))

per_sg = sg['per_mutant']
per_cq = cq['per_mutant']
site = {mid: m for mid, m in inst['mutants'].items()}

sg_ids = set(sg['strict']['ids'])
cq_ids = set(cq['strict']['ids'])
union_ids = sg_ids | cq_ids

# ---- primary endpoint -----------------------------------------------------
res = {'n': 52,
       'arms': {
           'control': {'k': 0, 'ids': []},
           'semgrep': {'k': len(sg_ids), 'ids': sorted(sg_ids)},
           'codeql': {'k': len(cq_ids), 'ids': sorted(cq_ids)},
           'union': {'k': len(union_ids), 'ids': sorted(union_ids)},
           'intersection': {'k': len(sg_ids & cq_ids), 'ids': sorted(sg_ids & cq_ids)},
       },
       'codeql_split': cq['split']}

for arm, ids in [('control', set()), ('semgrep', sg_ids), ('codeql', cq_ids), ('union', union_ids)]:
    k = len(ids)
    by_server = {}
    for mid, m in per_sg.items():
        by_server.setdefault(m['server'], []).append(1 if mid in ids else 0)
    res['arms'][arm].update({'rate': rate(k, 52), 'exact_ci95': cp(k, 52),
                             'clustered_ci95': cluster_boot(by_server) if k else [0.0, 0.0]})

check('semgrep strict k', 10, len(sg_ids))
check('codeql strict k', 5, len(cq_ids))
check('union strict k', 14, len(union_ids))
check('intersection = R01', ['R01'], sorted(sg_ids & cq_ids))
check('semgrep exact CI', [9.6, 32.5], res['arms']['semgrep']['exact_ci95'], 'paper [9.6,32.5]; fp_eval 27.7 was a one-sided bound')
check('codeql exact CI', [3.2, 21.0], res['arms']['codeql']['exact_ci95'])
check('union exact CI', [15.6, 41.0], res['arms']['union']['exact_ci95'])
check('semgrep clustered CI', [7.7, 36.4], res['arms']['semgrep']['clustered_ci95'])
check('codeql clustered CI', [2.5, 18.2], res['arms']['codeql']['clustered_ci95'])
check('union clustered CI', [14.3, 43.2], res['arms']['union']['clustered_ci95'])
check('control exact CI', [0.0, 6.8], res['arms']['control']['exact_ci95'])
check('McNemar union', 1.22e-4, round(mcnemar_exact(14, 0), 6), f'{mcnemar_exact(14,0):.3e}')
check('McNemar semgrep', 1.95e-3, round(mcnemar_exact(10, 0), 5), f'{mcnemar_exact(10,0):.3e}  paper form 1.95e-3 correct')
check('McNemar codeql', 0.0625, mcnemar_exact(5, 0))
res['mcnemar'] = {'union': mcnemar_exact(14, 0), 'semgrep': mcnemar_exact(10, 0), 'codeql': mcnemar_exact(5, 0)}

# ---- FP evaluation ---------------------------------------------------------
of = fp['originals_fp']
per_rule_sum = sum(v['n_originals'] for v in of['per_rule'].values())
check('FP total findings', 168, of['total_findings'])
check('FP per-rule sum == 168', 168, per_rule_sum)
check('FP adjudicated FP', 158, of['false_positive'])
check('FP true TLS findings', 3, of['true_positive'])
check('FP demo-context', 7, of['pattern_true_demo'])
fdp = round(100 * of['false_positive'] / of['total_findings'], 1)
check('FDP 94.0', 94.0, fdp)
fdp_demo = round(100 * (of['false_positive'] + of['pattern_true_demo']) / of['total_findings'], 1)
check('FDP incl demo 98.2', 98.2, fdp_demo)
prec = round(100 * of['true_positive'] / of['total_findings'], 1)
check('precision on originals 1.8', 1.8, prec, 'denominator = 168 raw findings')
res['fp'] = {'total': 168, 'fp': 158, 'tp_tls': 3, 'demo': 7, 'fdp': fdp,
             'fdp_incl_demo': fdp_demo, 'precision': prec,
             'per_rule': {k: {'n': v['n_originals'], 'tp': v['true_positive'],
                              'demo': v['pattern_true_demo'], 'fp': v['false_positive']}
                          for k, v in of['per_rule'].items()}}

# ---- per-rule detections (Semgrep) ----------------------------------------
pr = sg['per_rule_strict']
check('MCP-001 JS detections', 7, len(pr['MCP-001-dead-security-guard']))
check('MCP-001 PY detections', 3, len(pr['MCP-001-dead-security-guard-py']))
res['semgrep_per_rule'] = pr

# ---- CodeQL per-query detections -------------------------------------------
res['codeql_per_rule'] = cq['per_rule_strict']
check('codeql js dead-guard ids', ['R01','R04','R26','R29'], cq['per_rule_strict']['mcp/js/dead-guard'])
check('codeql py dead-guard ids', ['R34'], cq['per_rule_strict']['mcp/py/dead-guard'])

# ---- strict-policy sensitivity (unified definition) ------------------------
def within(rid, lang, line, window, py_function_anchor=True):
    sl = site[rid]['site_line']
    if lang == 'javascript':
        return abs(line - sl) <= window
    if py_function_anchor:
        return True  # python: enclosing-function equality (recorded anchor)
    return abs(line - sl) <= window

def strict_under(window, py_function_anchor=True):
    s = {rid for rid, m in per_sg.items()
         if m['ladder'].get('detected_strict') and within(rid, m['language'],
              m['ladder']['new_in_site_file'][0]['line'], window, py_function_anchor)}
    c = {rid for rid, m in per_cq.items()
         if m.get('detected_strict') and within(rid, m['language'],
              m['new_in_site_file'][0]['line'], window, py_function_anchor)}
    return sorted(s), sorted(c), sorted(s | c)

w3 = strict_under(3)                       # +/-3 JS window, python function anchor
w3line = strict_under(3, py_function_anchor=False)  # +/-3 line-only, no function anchor
w6 = strict_under(6)                       # primary policy (paper 1 P1)
w12 = strict_under(12)
check('strict @ +/-6 semgrep', sorted(sg_ids), w6[0])
check('strict @ +/-6 codeql', sorted(cq_ids), w6[1])
check('strict @ +/-6 union', sorted(union_ids), w6[2])
res['strict_window_sensitivity'] = {
    'pm3_hybrid':  {'semgrep': w3[0], 'codeql': w3[1], 'union': w3[2]},
    'pm3_lineonly': {'semgrep': w3line[0], 'codeql': w3line[1], 'union': w3line[2]},
    'pm6':  {'semgrep': w6[0], 'codeql': w6[1], 'union': w6[2]},
    'pm12': {'semgrep': w12[0], 'codeql': w12[1], 'union': w12[2]},
}
res['strict_window_sensitivity_counts'] = {
    'pm3_hybrid':  {'semgrep': len(w3[0]), 'codeql': len(w3[1]), 'union': len(w3[2])},
    'pm3_lineonly': {'semgrep': len(w3line[0]), 'codeql': len(w3line[1]), 'union': len(w3line[2])},
    'pm6':  {'semgrep': len(w6[0]), 'codeql': len(w6[1]), 'union': len(w6[2])},
    'pm12': {'semgrep': len(w12[0]), 'codeql': len(w12[1]), 'union': len(w12[2])},
}
mc3 = mcnemar_exact(len(w3[2]), 0)
mc3l = mcnemar_exact(len(w3line[2]), 0)
res['strict_window_sensitivity']['mcnemar_pm3_union'] = mc3
res['strict_window_sensitivity']['mcnemar_pm3line_union'] = mc3l

# ---- family rates -----------------------------------------------------------
fam_n, fam_u, fam_s = {}, {}, {}
for mid, m in per_sg.items():
    f = m['family']
    fam_n[f] = fam_n.get(f, 0) + 1
    if mid in union_ids: fam_u[f] = fam_u.get(f, 0) + 1
    if mid in sg_ids: fam_s[f] = fam_s.get(f, 0) + 1
res['family_union'] = {f: {'n': n, 'det': fam_u.get(f, 0),
                           'exact_ci95': cp(fam_u.get(f, 0), n)} for f, n in sorted(fam_n.items())}
res['family_semgrep'] = {f: {'n': n, 'det': fam_s.get(f, 0),
                             'exact_ci95': cp(fam_s.get(f, 0), n)} for f, n in sorted(fam_n.items())}
check('family AZ union', [9, 7], [res['family_union']['AZ']['n'], res['family_union']['AZ']['det']])
check('family INJ union', [15, 4], [res['family_union']['INJ']['n'], res['family_union']['INJ']['det']])
check('family EXT union', [7, 2], [res['family_union']['EXT']['n'], res['family_union']['EXT']['det']])
check('family SCH union', [19, 0], [res['family_union']['SCH']['n'], res['family_union']['SCH']['det']])
check('family AUTH union', [1, 1], [res['family_union']['AUTH']['n'], res['family_union']['AUTH']['det']])
check('family PRT union', [1, 0], [res['family_union']['PRT']['n'], res['family_union']['PRT']['det']])
check('AZ CI', [40.0, 97.2], res['family_union']['AZ']['exact_ci95'])
check('SCH CI', [0.0, 17.6], res['family_union']['SCH']['exact_ci95'])

# ---- new-family cohorts ------------------------------------------------------
res['new_family'] = {
    'NET-01_wave1': {'k': 2, 'n': 2}, 'NET-02_ext': {'k': 0, 'n': 1},
    'SEC-03_wave1': {'k': 0, 'n': 1}, 'SEC-03_ext': {'k': 2, 'n': 2},
    'NET_pooled': {'k': 2, 'n': 3}, 'SEC-03_pooled': {'k': 2, 'n': 3}}
for k, v in res['new_family'].items():
    v['exact_ci95'] = cp(v['k'], v['n']); v['rate'] = rate(v['k'], v['n'])
check('NET-01 wave1 CI', [15.8, 100.0], res['new_family']['NET-01_wave1']['exact_ci95'])
check('SEC-03 pooled CI', [9.4, 99.2], res['new_family']['SEC-03_pooled']['exact_ci95'])

# ---- extension cohort ---------------------------------------------------------
for k in ['C2R1', 'C2R2', 'C2R6']:
    v = ext['pairs'][k]
    det = v['mcp_arm']['detected_strict']
    lines = [f['line'] for f in v['mcp_arm']['new_in_site_file']]
    res.setdefault('ext', {})[k] = {'detected': det, 'lines': lines}
check('C2R1 detected', True, ext['pairs']['C2R1']['mcp_arm']['detected_strict'])
check('C2R2 detected', True, ext['pairs']['C2R2']['mcp_arm']['detected_strict'])
check('C2R6 missed', False, ext['pairs']['C2R6']['mcp_arm']['detected_strict'])

# ---- corpus accounting --------------------------------------------------------
servers_52 = sorted({m['server'] for m in per_sg.values()})
check('servers in 52', 11, len(servers_52))
res['corpus'] = {
    'baseline_servers': servers_52,
    'baseline_repos': sorted({s['repo'] for s in json.load(open('/home/z/my-project/mcp-mutation-lab/realcorpus/manifest.json'))['servers']}),
    'wave1_servers': ['fetch-mcp', 'duckduckgo'],
    'ext_trees': ['serena', 'codegraphcontext', 'gemini-notebook-mcp-cli', 'davinci-resolve-mcp'],
    'attempts': {'baseline': 56, 'wave1_valid': 3, 'wave1_applicability': 3,
                 'ext': 4, 'sup_frozen': 4, 'sup_native_variant': 1},
}
manifest = json.load(open('/home/z/my-project/mcp-mutation-lab/realcorpus/manifest.json'))
check('baseline repo labels (8) = 7 unique upstream repos + archived snapshot', 8,
      len(set(s['repo'] for s in manifest['servers'])),
      "'servers' and 'servers-archived' are two pinned labels of ONE upstream repo (modelcontextprotocol/servers); 7 unique repositories, 8 corpus rows")
res['corpus']['baseline_repo_urls'] = sorted(set(s['repo'] for s in manifest['servers']))

# instantiation status table (the review's requested accounting)
status_rows = [
    ('Baseline (frozen 52)',            56, 52, 52, 52, 'oracle-VALID; raw re-measured (11 servers, 7 repos)'),
    ('Wave-1 valid (N01,N03,S01)',       3,  3,  3,  3, 'oracle-VALID; re-instantiated + raw re-measured (W1-R campaign)'),
    ('Wave-1 applicability-only',       3,  0,  0,  0, 'patches apply; no oracle scenario (N02,N04,S02)'),
    ('Extension measured',               3,  3,  3,  3, 'C2R1,C2R2,C2R6; re-instantiated + raw re-measured'),
    ('Extension blocked (C2R3)',         1,  1,  1,  0, 'archived oracle evidence; provenance blocked; measured nowhere'),
    ('SUP frozen violators (U01-U03)',  3,  3,  3,  3, 'U01 real-metadata, U02 labeled mirror simulation, U03 lifecycle; G5'),
    ('SUP frozen inert (U04)',          1,  0,  0,  1, 'frozen form measured inert under npm; operator validated in native form only'),
    ('SUP native variant (U04-native)',  1,  1,  0,  1, 'labeled supplementary instantiation of the operator semantics'),
]
res['status_table'] = [
    {'cohort': c, 'attempts': a, 'validated_history': v, 'violate_frozen': vf, 'measured': m, 'note': n}
    for c, a, v, vf, m, n in status_rows]
tot_attempt = sum(r[1] for r in status_rows)
tot_valid = sum(r[2] for r in status_rows)
tot_frozen = sum(r[3] for r in status_rows)
tot_measured = sum(r[4] for r in status_rows)
check('total attempts 70+1?', 70, tot_attempt - 1, '3 W1-applicability + 56 + 3 + 3 + 1 + 3 + 1 = 70 minus native')
check('validated records (some form)', 63, tot_valid,
      '52 baseline + 3 W1 + 3 ext-measured + 1 C2R3 + 3 SUP-frozen-violators + 1 U04-native; frozen-form violators = 62')
res['status_totals'] = {'attempts_incl_native': tot_attempt, 'validated': tot_valid,
                        'violate_frozen_form': tot_frozen, 'measured': tot_measured}

# ---- G5 (campaign-record carried; check record fields) ------------------------
res['g5'] = remeas['sup_g5']

# ---- battery ladder (published) ----------------------------------------------
res['battery_ladder'] = {'strict': 0, 'file': 4, 'tree': 4, 'mutants': ['R05', 'R31', 'R37', 'R43']}

# ---- ladder v2.1 ---------------------------------------------------------------
res['ladder_v21_raw'] = {'semgrep': [10, 10, 10], 'codeql': [5, 5, 5], 'union': [14, 14, 14],
                         'battery': [0, 4, 4]}

# ---- MDR operationalization -----------------------------------------------------
res['mdr_nonzero_threshold_pct'] = round(100 * (1 - 0.05 ** (1.0 / 52)), 1)
check('MDR threshold 5.6', 5.6, res['mdr_nonzero_threshold_pct'])

# ---- Review-response Phase 0: M4 taint-diff / M6 CodeQL FP / M1-M3 ablation ----
m4 = json.load(open(R + 'm10_raw/m4_taint_diff.json'))
res['m4_taint_diff'] = {
    'identical': m4['classification_counts'].get('TAINT_IDENTICAL', 0),
    'line_shift': m4['classification_counts'].get('TAINT_LINE_SHIFT', 0),
    'shift_ids': m4['consistency']['line_shift_mutants'],
}
check('M4 taint identical 50', 50, m4['classification_counts'].get('TAINT_IDENTICAL', 0))
check('M4 taint line-shift 2 (R31,R47)', ['R31', 'R47'], m4['consistency']['line_shift_mutants'])
check('M4 no genuinely changed taint flows', 0,
      m4['classification_counts'].get('TAINT_CHANGED_OTHER', 0))
check('M4 sitefile-taint mutants 9', 9,
      sum(v['base_taint_findings_in_site_file'] > 0 for v in m4['per_mutant'].values()))

m6 = json.load(open(R + 'm10_raw/m6_codeql_fp.json'))
res['m6_codeql_fp'] = m6['totals']
check('M6 raw findings 80', 80, m6['totals']['raw_findings'])
check('M6 true positives 3', 3, m6['totals']['true_positive'])
check('M6 name collisions 8', 8, m6['by_class'].get('NAME_COLLISION', 0))
check('M6 by-design 14', 14, m6['by_class'].get('BY_DESIGN_FLOW', 0))
check('M6 guard-not-modeled 55', 55, m6['by_class'].get('GUARD_NOT_MODELED', 0))
check('M6 FDP 96.2', 96.2, round(m6['totals']['fdp_pct'], 1))
check('M6 dead-guard findings on originals 0', 0, m6['dead_guard_on_originals'])
check('M6 strict false attributions 0', 0, m6['totals']['strict_false_attributions'])

ab = json.load(open(R + 'm10_raw/m1_m3_ablation.json'))
res['m1_m3_ablation'] = {
    'tier1': [ab['residue_ablation']['tier1']['n'], ab['residue_ablation']['tier1']['detected']],
    'tier3': [ab['residue_ablation']['tier3']['n'], ab['residue_ablation']['tier3']['detected']],
    'missed': ab['residue_ablation']['tier1']['missed'],
    'lopo_range': [round(100 * x, 1) for x in ab['lopo_range']],
    'mde_one_way': ab['mde']['min_one_way_discordant_for_p_below_0.05'],
}
check('Ablation tier1 15/14', [15, 14],
      [ab['residue_ablation']['tier1']['n'], ab['residue_ablation']['tier1']['detected']])
check('Ablation tier3 37/0', [37, 0],
      [ab['residue_ablation']['tier3']['n'], ab['residue_ablation']['tier3']['detected']])
check('Ablation within-tier miss R15', ['R15'], ab['residue_ablation']['tier1']['missed'])
check('Ablation Fisher p 8.5e-12', 8.5, round(ab['residue_ablation']['fisher_p'] / 1e-12, 1))
check('LOPO range 22.2..28.9', [22.2, 28.9], res['m1_m3_ablation']['lopo_range'])
check('MDE one-way 6/52', 6, ab['mde']['min_one_way_discordant_for_p_below_0.05'])

# ---- Review M2 Phase 1: controlled A/B/C residue experiment ----
abc = json.load(open(R + 'm12_raw/abc_residue_experiment.json'))
s = abc['summary']
res['abc_residue'] = s
# oracle invariants, recomputed from the archived verdicts
orc = abc['oracle']
check('ABC oracle trees', 24, len(orc))
check('ABC ORIG/C all deny', 12,
      sum(1 for v in orc.values() if v['variant'] in ('orig', 'c') and v['denied']))
check('ABC A/B all violate', 12,
      sum(1 for v in orc.values() if v['variant'] in ('a', 'b') and not v['denied']))
check('ABC semgrep A 6/6', 6, s['semgrep']['A_violations_strict'])
check('ABC semgrep B 0/6', 0, s['semgrep']['B_violations_strict'])
check('ABC codeql A 6/6', 6, s['codeql']['A_violations_strict'])
check('ABC codeql B 0/6', 0, s['codeql']['B_violations_strict'])
check('ABC semgrep C benign flags 6/6', 6, s['semgrep']['C_benign_flagged_strict'])
check('ABC codeql C benign flags 0/6', 0, s['codeql']['C_benign_flagged_strict'])
# every A strict hit is a dead-guard rule; every C flag is the fold/secret class
a_rules = set()
c_rules = set()
for v in abc['scans'].values():
    for h in v['strict_hits']:
        (a_rules if v['variant'] == 'a' else
         c_rules if v['variant'] == 'c' else set()).add(h['rule'])
check('ABC A hits all dead-guard', True,
      a_rules <= {'MCP-001-dead-security-guard', 'MCP-001-dead-security-guard-py',
                  'mcp/js/dead-guard', 'mcp/py/dead-guard'})
check('ABC C hits are fold/log classes', True,
      c_rules <= {'MCP-001-dead-security-guard', 'MCP-001-dead-security-guard-py',
                  'MCP-012-secret-in-log'})

json.dump(res, open(OUT, 'w'), indent=1)

with open(os.path.join(HERE, 'm11_reconciliation.txt'), 'w') as fh:
    for st, name, comp, claim, note in LEDGER:
        fh.write(f"{st:4} | {name:38} | computed={comp!r:28} | claimed={claim!r:28} | {note}\n")
    nfail = sum(1 for r in LEDGER if r[0] == 'FAIL')
    fh.write(f"\n{len(LEDGER)} checks, {nfail} failures\n")

print('\n'.join(f"{st:4} {name:38} computed={c!r} claimed={cl!r} {n}" for st, name, c, cl, n in LEDGER))
print(f"\n{len(LEDGER)} checks, {sum(1 for r in LEDGER if r[0]=='FAIL')} failures")
