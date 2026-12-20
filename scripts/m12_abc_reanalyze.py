#!/usr/bin/env python3
"""M12 fixup: re-run the A/B/C subtraction from the ARCHIVED raw scans.

The campaign run archived every Semgrep JSON and CodeQL SARIF verbatim, but
the first subtraction passed Semgrep's ABSOLUTE tree paths through, so
identical baseline findings (same rule, same file, same line) appeared as
"new" in every variant tree (the path embeds the tree name). This fixup
relativizes all paths to the tree root and recomputes:

  new findings   = (rule, rel.path, line) in variant minus in ORIG
  strict         = new finding in scenario file within +/-6 lines of the
                   first changed line (JS) or its enclosing function (PY)

The raw scans themselves are unchanged; only the analysis is recomputed.
Expected corrections: the auth-js baseline finding (MCP-011 weak-token on
`u.token === undefined`) subtracts from every auth-js variant, so the
Semgrep B-column returns to its true value. CodeQL paths were already
normalized in the campaign run and are re-derived identically here.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from m12_abc_residue import (PROPS, TREES, ORACLE, SCANS, SARIF, OUT,
                             CODEQL_PACK_JS, CODEQL_PACK_PY, REPO_ROOT,
                             py_enclosing_bounds)

LANGS = ('js', 'py')
VARIANTS = ('orig', 'a', 'b', 'c')


def semgrep_f(tag):
    data = json.loads((SCANS / f'{tag}.json').read_text())
    tree = str((TREES / tag).resolve())
    out = []
    for res in data.get('results', []):
        p = res['path']
        # relativize: strip everything up to and including the tree directory
        if p.startswith(tree + '/'):
            p = p[len(tree) + 1:]
        else:
            idx = p.find(tag + '/')
            if idx >= 0:
                p = p[idx + len(tag) + 1:]
        out.append({'rule': res['check_id'].split('.')[-1], 'path': p,
                    'line': res['start']['line']})
    return out


def codeql_f(tag):
    data = json.loads((SARIF / f'{tag}.sarif').read_text())
    out = []
    for r in data['runs']:
        for res in r.get('results', []):
            loc = res['locations'][0]['physicalLocation']
            p = loc['artifactLocation']['uri'].replace('file://', '')
            idx = p.find(tag + '/')
            if idx >= 0:
                p = p[idx + len(tag) + 1:]
            out.append({'rule': res['ruleId'], 'path': p,
                         'line': loc['region']['startLine']})
    return out


def first_changed(prop, lang, variant):
    import m12_abc_residue as M
    _, changed = M.build_variant(prop, lang, variant)
    return changed


def new_findings(base, mut):
    bs = {(f['rule'], f['path'], f['line']) for f in base}
    return [f for f in mut if (f['rule'], f['path'], f['line']) not in bs]


def main():
    oracle = json.loads((OUT / 'abc_residue_experiment.json').read_text())['oracle']
    results = {}
    for prop in PROPS:
        for lang in LANGS:
            o_tag = f'{prop}-{lang}-orig'
            o_sg, o_cq = semgrep_f(o_tag), codeql_f(o_tag)
            for variant in VARIANTS[1:]:
                tag = f'{prop}-{lang}-{variant}'
                first = first_changed(prop, lang, variant)
                site = f'scenario.{ "js" if lang == "js" else "py"}'
                for engine, base, mut in (('semgrep', o_sg, semgrep_f(tag)),
                                          ('codeql', o_cq, codeql_f(tag))):
                    new = new_findings(base, mut)
                    in_file = [f for f in new
                               if f['path'] == site or f['path'].endswith('/' + site)]
                    strict = []
                    for f in in_file:
                        if lang == 'py':
                            src = (TREES / tag / site).read_text()
                            b = py_enclosing_bounds(src, first)
                            ok = b is not None and b[0] <= f['line'] <= b[1]
                        else:
                            ok = abs(f['line'] - first) <= 6
                        if ok:
                            strict.append(f)
                    results[f'{tag}:{engine}'] = {
                        'prop': prop, 'lang': lang, 'variant': variant,
                        'engine': engine,
                        'raw_findings': len(mut),
                        'new_total': len(new),
                        'new_in_site_file': len(in_file),
                        'strict_hits': strict,
                    }

    summary = {}
    for engine in ('semgrep', 'codeql'):
        summary[engine] = {
            'A_violations_strict': sum(1 for k, v in results.items()
                                       if v['variant'] == 'a' and v['engine'] == engine and v['strict_hits']),
            'B_violations_strict': sum(1 for k, v in results.items()
                                       if v['variant'] == 'b' and v['engine'] == engine and v['strict_hits']),
            'C_benign_flagged_new': sum(1 for k, v in results.items()
                                        if v['variant'] == 'c' and v['engine'] == engine and v['new_total']),
            'C_benign_flagged_strict': sum(1 for k, v in results.items()
                                           if v['variant'] == 'c' and v['engine'] == engine and v['strict_hits']),
        }

    rec = {
        'date': '2026-12-15',
        'phase': 'M12 controlled residue experiment (review M2, Phase 1)',
        'fixup_note': 'subtraction recomputed with tree-relative paths from the '
                      'archived raw scans (the campaign pass-through of absolute '
                      'Semgrep paths made identical baseline findings appear new); '
                      'raw scans unchanged',
        'design': 'A=residue-visible violation (dead-guard idiom); '
                  'B=same violation via the corpus tier-3 mechanisms '
                  '(R09 allowlist-helper-true / wider-constant config / '
                  'C2R6 scheme-deletion), call site byte-identical to ORIG; '
                  'C=benign lookalike (guard intact + idiomatic DEBUG=false '
                  'constant-fold block). All verdicts executed by the runtime '
                  'oracle harness before scanning: ORIG/C deny the bad request, '
                  'A/B accept it (violation) -- 24/24 trees.',
        'oracle': oracle,
        'scans': results,
        'summary': summary,
    }
    (OUT / 'abc_residue_experiment.json').write_text(json.dumps(rec, indent=1))
    print(json.dumps(summary, indent=1))
    print('\nper-cell detail:')
    for k, v in sorted(results.items()):
        if v['new_total'] or v['strict_hits']:
            print(f"  {k:24s} new={v['new_total']} strict={[(h['rule'], h['line']) for h in v['strict_hits']]}")


if __name__ == '__main__':
    main()


def write_table():
    """Emit tab_abc.tex from the recomputed record."""
    rec = json.loads((OUT / 'abc_residue_experiment.json').read_text())
    s = rec['summary']
    tex = f'''%% Review-response M2 (Phase 1): controlled residue experiment (A/B/C).
%% AUTO-GENERATED from results/m12_raw/abc_residue_experiment.json
%% by scripts/m12_abc_reanalyze.py -- do not hand-edit.
\\begin{{tabular}}{{@{{}}>{{\\RaggedRight}}p{{5.9cm}}cc@{{}}}}
\\toprule
\\textbf{{Variant (oracle-validated at runtime)}} & \\textbf{{Semgrep v2.1}} & \\textbf{{CodeQL v2.1}} \\\\
\\midrule
A~--- violation, residue visible (literal forced into guard) & \\textbf{{{s['semgrep']['A_violations_strict']}/6}} & \\textbf{{{s['codeql']['A_violations_strict']}/6}} \\\\
B~--- same violations, residue-free (tier-3 corpus mechanisms) & \\textbf{{{s['semgrep']['B_violations_strict']}/6}} & \\textbf{{{s['codeql']['B_violations_strict']}/6}} \\\\
C~--- benign lookalikes (intact guard $+$ idiomatic \\code{{DEBUG=false}} block) & {s['semgrep']['C_benign_flagged_strict']}/6 flagged & {s['codeql']['C_benign_flagged_strict']}/6 flagged \\\\
\\bottomrule
\\end{{tabular}}

\\vspace{{2pt}}
\\raggedright\\scriptsize
Three security properties (authorization, path containment, network destination) $\\times$ two languages; strict attribution $=$ new finding at the edited region. The suite is 24 trees $=$ 18 scanned experimental trees (A/B/C per property--language pair) $+$ 6 unmodified parents (ORIG), which anchor the oracle baseline and the subtraction baseline. A and B are the same six violations: A writes them with the dead-guard idiom; B writes them through the corpus\\textquotesingle s own undetected tier-3 mechanisms~--- the allowlist helper that returns true (R09), the widened allowlist constant, the deleted scheme conjunct (C2R6)~--- leaving the guarded call site byte-identical to the original. The runtime oracle executed every verdict before scanning: ORIG and C deny the should-be-denied request (benign), A and B accept it (violation), 24/24 trees. Semgrep\\textquotesingle s benign flags land on the \\code{{DEBUG}} constant-propagation fold (all six trees; plus \\code{{secret-in-log}} on one debug line that logs a token)~--- the residue shape appearing in innocent code, never the intact guard; CodeQL\\textquotesingle s dead-guard queries match literals syntactically without constant propagation, so C is silent. Prediction was pre-registered in the archived script before execution.\\par
'''
    path = REPO_ROOT / 'paper' / 'tables' / 'p2_tab_abc.tex'
    path.write_text(tex)
    print('written', path)
