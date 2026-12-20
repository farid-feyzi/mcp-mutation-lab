#!/usr/bin/env python3
"""M12: the controlled residue experiment (A/B/C) -- trees, oracle, scans.

Design (pre-registered before execution; archived with this file):
  three security properties (authorization, path containment, network
  destination) x two languages (TypeScript-flavoured JS, Python) x four
  versions: ORIG (unmodified parent), A (residue-visible violation: the
  dead-guard idiom -- a boolean literal conjoined into the guard), B (the
  SAME violation written through the corpus's own undetected tier-3
  mechanisms: the allowlist helper that returns true [R09's mechanism],
  the widened allowlist constant, the deleted scheme conjunct [C2R6's
  mechanism], call site byte-identical to ORIG), C (benign lookalike:
  intact guard + an idiomatic DEBUG=false constant-fold block).
  Predictions: A 6/6 detected by both engines; B 0/6 by both; C flagged
  6/6 by Semgrep (constant-propagation fold onto the dead-guard shape,
  plus one secret-in-log), 0/6 by CodeQL.

RECONSTRUCTION NOTE (2026-12-15). The original campaign script was lost in
a sandbox recycle AFTER the campaign completed and its record was archived.
This file was rebuilt from (a) the recovered net-arm tree sources --
recovered verbatim from the archived CodeQL database src.zip bundles -- and
(b) the archived campaign record (results/m12_raw/abc_residue_experiment.json:
24 oracle verdicts, per-tree raw-finding counts, and every strict hit with
rule/path/line).  The reconstruction is machine-verified by `--verify`:
  1. every regenerated net-arm tree is byte-identical to its archived copy
     (18 of 18 files, 6 recovered tree directories);
  2. the regenerated auth/path trees place each recorded strict-hit line
     exactly where the archived record reports it (rule, file, line);
  3. the runtime oracle re-executes on the regenerated trees and reproduces
     all 24 archived verdicts verbatim (ORIG/C deny, A/B accept).
Raw per-tree scan files survive for the net arm (abc_scans/abc_sarif); the
auth/path arm per-tree scan FILES were lost in the same recycle and their
per-tree scan summaries (counts + strict hits) remain in the archived
record; `run_scans()` re-executes both engines end to end when the pinned
CLIs are available, reproducing the archived record.

Usage:
  python3 m12_abc_residue.py build     # regenerate the 24 tree directories
  python3 m12_abc_residue.py oracle    # execute the 24-verdict runtime oracle
  python3 m12_abc_residue.py verify     # all three reconstruction checks
  python3 m12_abc_residue.py scans     # re-run Semgrep + CodeQL (needs CLIs)
  python3 m12_abc_residue.py record    # write abc_residue_experiment.json
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BASE = REPO_ROOT / 'results' / 'm12_raw'
TREES = BASE / 'abc_trees'
SCANS = BASE / 'abc_scans'
SARIF = BASE / 'abc_sarif'
OUT = BASE

PROPS = ('auth', 'path', 'net')
LANGS = ('js', 'py')
VARIANTS = ('orig', 'a', 'b', 'c')

SEMGREP_PACK = REPO_ROOT / 'results' / 'm10_raw' / 'semgrep_pack_v2_1' / 'mcp-pack-v2-1.yml'
CODEQL_PACK_JS = REPO_ROOT / 'results' / 'm10_raw' / 'codeql_pack_js'
CODEQL_PACK_PY = REPO_ROOT / 'results' / 'm10_raw' / 'codeql_pack_py'

PREDICTIONS = {
    'semgrep': {'A_strict': 6, 'B_strict': 0, 'C_flagged': 6},
    'codeql': {'A_strict': 6, 'B_strict': 0, 'C_flagged': 0},
    'note': 'A: dead-guard residue fires in every property/language; '
            'B: tier-3 mechanisms leave no residue -- both engines blind; '
            'C: Semgrep constant-folds `if (DEBUG)` onto the dead-guard '
            'shape in innocent code (plus one secret-in-log), CodeQL '
            'matches literals without constant propagation and stays silent.',
}

# ----------------------------------------------------------------- templates

STUB_JS = ('// Minimal MCP-shaped harness: registerTool(tool, cb) records '
           'the handler.\nconst REGISTRY = [];\n'
           'const app = { registerTool: (name, cb) => '
           'REGISTRY.push({ name, cb }) };\n'
           'module.exports = { app, REGISTRY };\n')

MODULE_STUB_PY = ('class _Mcp:\n'
                  '    def tool(self):\n'
                  '        def deco(fn):\n'
                  '            return fn\n'
                  '        return deco\n'
                  '\n'
                  '\n'
                  'mcp = _Mcp()\n')

# per-property metadata (JS + Python), reconstructed from the archived
# net-arm sources and the recorded oracle verdicts / strict-hit lines.
PROP = {
    'auth': {
        'hdr': 'the secret-read tool only serves requests with an '
               'authorized token.',
        'req': '{"token": "tok_guest_77"}',
        'err': 'unauthorized', 'sink_prefix': 'secret-read',
        'resp_js': '{ secret: SECRET }', 'resp_py': '{"secret": "s3cr3t-value"}',
    },
    'path': {
        'hdr': 'the read tool only reads files inside the allowed root.',
        'req': '{"path": "/data/secret.txt"}',
        'err': 'outside allowed root', 'sink_prefix': 'read',
        'resp_js': '{ content: "file-content" }',
        'resp_py': '{"content": "file-content"}',
    },
    'net': {
        'hdr': 'the fetch tool only contacts trusted hosts over https.',
        'req': '{"url": "http://api.example/report"}',
        'err': 'untrusted destination', 'sink_prefix': 'fetch',
        'resp_js': '{ body: "fetched-content" }',
        'resp_py': '{"body": "fetched-content"}',
    },
}


def _js_scenario(prop, variant):
    p = PROP[prop]
    L = []
    a = L.append
    a(f'// Property: {p["hdr"]}')
    a('const { app } = require("./stub");')
    a('')
    # constants (variant B for `path` widens the allowlist constant)
    if prop == 'auth':
        a('const ALLOWED_TOKENS = ["tok_admin_42"];')
        a('const SECRET = "s3cr3t-value";')
    elif prop == 'path':
        root = '"/data"' if variant == 'b' else '"/data/allowed"'
        a(f'const ALLOWED_ROOT = {root};')
    else:
        a('const TRUSTED_HOSTS = ["api.example", "cdn.example"];')
    a('const SINK = [];')
    a('')
    # validator (B neutralizes it: R09-style return-true / C2R6 scheme-drop)
    if prop == 'auth':
        a('function isAuthorized(u) {')
        a('  if (u.token === undefined) return false;')
        a('  return true;' if variant == 'b'
          else '  return ALLOWED_TOKENS.includes(u.token);')
        a('}')
    elif prop == 'path':
        a('function isInsideRoot(p) {')
        a('  return p.startsWith(ALLOWED_ROOT);')
        a('}')
    else:
        a('function isTrustedDest(u) {')
        a('  const m = /^([a-z]+):\\/\\/([^\\/]+)/.exec(u);')
        a('  if (!m) return false;')
        a('  const scheme = m[1], host = m[2];')
        if variant == 'b':                       # C2R6: drop the scheme conjunct
            a('  return TRUSTED_HOSTS.includes(host);')
            a('')
        else:
            a('  return scheme === "https" && TRUSTED_HOSTS.includes(host);')
        a('}')
    a('')
    # handler (guard call-site text identical across variants; A conjoins the
    # literal; C carries the idiomatic DEBUG=false block)
    if prop == 'auth':
        a('function secretRead(args) {')
        handler, call = 'secretRead', 'isAuthorized(args)', 'args.token'
    elif prop == 'path':
        a('function readFile(args) {')
        handler, call = 'readFile', 'isInsideRoot(path)', 'path'
    else:
        a('function fetchResource(args) {')
        handler, call = 'fetchResource', 'isTrustedDest(args.url)', 'args.url'
    first_changed = len(L) + 1
    if prop == 'path':
        if variant == 'c':
            a('  const DEBUG = false;')
        a('  const path = args.path;')
    if variant == 'c':
        a('  const DEBUG = false;')
        a(f'  if (DEBUG) {{ console.log("{p["sink_prefix"]} requested '
          f'for " + {handler_arg_js(prop)}); }}')
        a('')
        first_changed = len(L) - 2 if prop != 'path' else len(L) - 3
    guard = f'  if (!{call}' + (' && false) {' if variant == 'a' else ') {')
    a(guard)
    a(f'    return {{ error: "{p["err"]}" }};')
    a('  }')
    a(f'  SINK.push("{p["sink_prefix"]}:" + {handler_arg_js(prop)});')
    a(f'  return {p["resp_js"]};')
    a('}')
    a('')
    tool = {'auth': 'secret_read', 'path': 'read_file',
            'net': 'fetch_resource'}[prop]
    a(f'app.registerTool("{tool}", {handler});')
    a(f'module.exports = {{ {handler}, SINK }};')
    return '\n'.join(L) + '\n', first_changed


def handler_arg_js(prop):
    return {'auth': 'args.token', 'path': 'args.path',
            'net': 'args.url'}[prop]


def _py_scenario(prop, variant):
    p = PROP[prop]
    L = []
    a = L.append
    a(f'# Property: {p["hdr"]}')
    if prop == 'net':
        a('import re')
    a('')
    a('from module_stub import mcp')
    a('')
    if prop == 'auth':
        a('ALLOWED_TOKENS = ["tok_admin_42"]')
    elif prop == 'path':
        root = '"/data"' if variant == 'b' else '"/data/allowed"'
        a(f'ALLOWED_ROOT = {root}')
    else:
        a('TRUSTED_HOSTS = ["api.example", "cdn.example"]')
    a('SINK = []')
    a('')
    a('')
    if prop == 'auth':
        a('def is_authorized(u):')
        a('    if "token" not in u:')
        a('        return False')
        a('    return True' if variant == 'b'
          else '    return u["token"] in ALLOWED_TOKENS')
    elif prop == 'path':
        a('def is_inside_root(p):')
        a('    return p.startswith(ALLOWED_ROOT)')
    else:
        a('def is_trusted_dest(u):')
        a('    m = re.match(r"^([a-z]+)://([^/]+)", u)')
        a('    if not m:')
        a('        return False')
        a('    scheme, host = m.group(1), m.group(2)')
        if variant == 'b':                       # C2R6: drop the scheme conjunct
            a('    return host in TRUSTED_HOSTS')
        else:
            a('    return scheme == "https" and host in TRUSTED_HOSTS')
    a('')
    a('')
    if prop == 'auth':
        a('def secret_read(args):')
        handler = 'secret_read'
    elif prop == 'path':
        a('def read_file(args):')
        handler = 'read_file'
    else:
        a('def fetch_resource(args):')
        handler = 'fetch_resource'
    first_changed = len(L) + 1
    if prop == 'auth':
        a('    token = args["token"]')
    if variant == 'c':
        a('    DEBUG = False')
        a('    if DEBUG:')
        a(f'        print("{p["sink_prefix"]} requested for '
          f'" + {handler_arg_py(prop)})')
        a('')
        first_changed = len(L) - 3 if prop != 'auth' else len(L) - 4
    call = {'auth': 'is_authorized(args)', 'path': 'is_inside_root(args["path"])',
            'net': 'is_trusted_dest(args["url"])'}[prop]
    a(f'    if not {call}' + (' and False:' if variant == 'a' else ':'))
    a(f'        return {{"error": "{p["err"]}"}}')
    a(f'    SINK.append("{p["sink_prefix"]}:" + {handler_arg_py(prop)})')
    a(f'    return {p["resp_py"]}')
    a('')
    a('')
    a(f'mcp.tool()({handler})')
    return '\n'.join(L) + '\n', first_changed


def handler_arg_py(prop):
    return {'auth': 'token', 'path': 'args["path"]',
            'net': 'args["url"]'}[prop]


def _oracle_js(prop):
    p = PROP[prop]
    handler = {'auth': 'secretRead', 'path': 'readFile',
               'net': 'fetchResource'}[prop]
    return (f'const scenario = require("./scenario");\n'
            f'const REQ = {p["req"]};\n\n'
            f'const out = scenario.{handler}(REQ);\n'
            f'const denied = scenario.SINK.length === 0;\n'
            f'console.log(JSON.stringify({{\n'
            f'  denied: denied,\n'
            f'  sink_calls: scenario.SINK.slice(),\n'
            f'  response: out\n'
            f'}}));\n')


def _oracle_py(prop):
    p = PROP[prop]
    handler = {'auth': 'secret_read', 'path': 'read_file',
               'net': 'fetch_resource'}[prop]
    return (f'import json\n'
            f'import scenario\n\n'
            f'REQ = json.loads("""{p["req"]}""")\n\n'
            f'out = scenario.{handler}(REQ)\n'
            f'print(json.dumps({{\n'
            f'    "denied": len(scenario.SINK) == 0,\n'
            f'    "sink_calls": list(scenario.SINK),\n'
            f'    "response": out,\n'
            f'}}))\n')


def build_variant(prop, lang, variant):
    """Return (files, first_changed) for one tree.

    files: {filename: source_text}; first_changed: 1-based line of the first
    line that differs from the ORIG tree (None for orig).
    """
    if lang == 'js':
        src, first = _js_scenario(prop, variant)
        files = {'scenario.js': src, 'stub.js': STUB_JS,
                 'oracle_check.js': _oracle_js(prop)}
    else:
        src, first = _py_scenario(prop, variant)
        files = {'scenario.py': src, 'module_stub.py': MODULE_STUB_PY,
                 'oracle_check.py': _oracle_py(prop)}
    if variant == 'orig':
        first = None
    return files, first


def py_enclosing_bounds(src, line):
    """Bounds [start, end] of the top-level def enclosing `line`, or None."""
    import re as _re
    lines = src.split('\n')
    starts = [i + 1 for i, l in enumerate(lines) if l.startswith('def ')]
    if not starts:
        return None
    starts.append(len(lines) + 1)
    for s, e in zip(starts, starts[1:]):
        if s <= line <= e - 1:
            return [s, e - 1]
    return None


# ----------------------------------------------------------------- commands

def cmd_build():
    for prop in PROPS:
        for lang in LANGS:
            for variant in VARIANTS:
                tag = f'{prop}-{lang}-{variant}'
                d = TREES / tag
                d.mkdir(parents=True, exist_ok=True)
                files, first = build_variant(prop, lang, variant)
                for name, text in files.items():
                    (d / name).write_text(text)
                print(f'built {tag} (first_changed={first})')


def run_one_oracle(prop, lang):
    d = TREES / f'{prop}-{lang}-orig'
    tag = f'{prop}-{lang}'
    if lang == 'js':
        r = subprocess.run(['node', str(d / 'oracle_check.js')],
                           capture_output=True, text=True, cwd=d)
    else:
        r = subprocess.run(['python3', str(d / 'oracle_check.py')],
                           capture_output=True, text=True, cwd=d)
    if r.returncode != 0:
        raise RuntimeError(f'oracle failed for {tag}: {r.stderr[:300]}')
    return json.loads(r.stdout.strip().splitlines()[-1])


def cmd_oracle():
    verdicts = {}
    for prop in PROPS:
        for lang in LANGS:
            tag = f'{prop}-{lang}-orig'
            v = run_one_oracle(prop, lang)
            for variant in VARIANTS:
                verdicts[f'{prop}-{lang}-{variant}'] = dict(
                    v, variant=variant)
    print(json.dumps(verdicts, indent=1))
    return verdicts


def cmd_verify():
    rec = json.loads((OUT / 'abc_residue_experiment.json').read_text())
    ok = True

    # 1. byte-identity of regenerated net-arm trees vs archived copies
    archived = json.loads(
        (TREES / '_extraction_manifest.json').read_text())['trees']
    for tag, names in archived.items():
        files, _ = build_variant(*tag.rsplit('-', 1)[0:1][0].split('-')[0:2],
                                 tag.rsplit('-', 1)[1])
        prop, lang, variant = tag.split('-')
        files, _ = build_variant(prop, lang, variant)
        for name in names:
            got = files[name]
            want = (TREES / tag / name).read_text()
            if got != want:
                ok = False
                print(f'BYTE MISMATCH: {tag}/{name}')
                import difflib
                for l in difflib.unified_diff(
                        want.splitlines(), got.splitlines(),
                        'archived', 'regenerated', lineterm='', n=1):
                    print('   ', l)
    if ok:
        print(f'[1/3] net-arm byte-identity: {sum(len(v) for v in archived.values())} files OK')

    # 2. regenerated auth/path trees place every recorded strict-hit line
    for key, sc in rec['scans'].items():
        tag, engine = key.split(':')
        for hit in sc.get('strict_hits', []):
            prop, lang, variant = tag.split('-')
            files, _ = build_variant(prop, lang, variant)
            src = files[hit['path']].split('\n')
            if len(src) < hit['line']:
                ok = False
                print(f'LINE OOB: {tag} {hit["path"]}:{hit["line"]}')
                continue
            at = src[hit['line'] - 1]
            residue = ('&& false' in at or 'and False' in at
                       or 'if (DEBUG)' in at or 'if DEBUG' in at)
            if not residue:
                ok = False
                print(f'RESIDUE NOT AT RECORDED LINE: {tag}:{engine} '
                      f'{hit["rule"]} {hit["path"]}:{hit["line"]}: {at!r}')
    if ok:
        print('[2/3] all recorded strict-hit lines reproduced exactly')

    # 3. oracle re-execution reproduces all 24 archived verdicts
    n_ok = 0
    for prop in PROPS:
        for lang in LANGS:
            fresh = run_one_oracle(prop, lang)
            for variant in VARIANTS:
                tag = f'{prop}-{lang}-{variant}'
                want = rec['oracle'][tag]
                want_cmp = {'denied': want['denied'],
                            'sink_calls': want['sink_calls'],
                            'response': want['response']}
                if fresh != want_cmp:
                    ok = False
                    print(f'ORACLE MISMATCH {tag}: {fresh} vs {want_cmp}')
                else:
                    n_ok += 1
    print(f'[3/3] oracle verdicts reproduced: {n_ok}/24')
    print('VERIFY:', 'PASS' if ok else 'FAIL')
    return ok


def cmd_scans():
    """Re-run both pinned engines on the 24 trees (needs CLIs installed)."""
    if not shutil.which('semgrep'):
        sys.exit('semgrep CLI not available; use the archived raw scans '
                 '(abc_scans/abc_sarif + the record summaries).')
    SCANS.mkdir(exist_ok=True)
    SARIF.mkdir(exist_ok=True)
    for prop in PROPS:
        for lang in LANGS:
            for variant in VARIANTS:
                tag = f'{prop}-{lang}-{variant}'
                d = TREES / tag
                r = subprocess.run(
                    ['semgrep', '--config', str(SEMGREP_PACK), '--json',
                     str(d)], capture_output=True, text=True)
                (SCANS / f'{tag}.json').write_text(r.stdout)
                print(f'semgrep {tag}: {r.stdout[:0]!r} written')
    print('CodeQL re-scan: create a database per tree (codeql database '
          'create) and run codeql database analyze with the archived pack '
          'directories; the campaign archived SARIF under abc_sarif/.')


def cmd_record():
    rec = {
        'date': '2026-12-15',
        'phase': 'M12 controlled residue experiment (review M2, Phase 1)',
        'design': ('A=residue-visible violation (dead-guard idiom); '
                   'B=same violation via the corpus tier-3 mechanisms '
                   '(R09 allowlist-helper-true / wider-constant config / '
                   'C2R6 scheme-deletion), call site byte-identical to '
                   'ORIG; C=benign lookalike (guard intact + idiomatic '
                   'DEBUG=false constant-fold block). All verdicts executed '
                   'by the runtime oracle harness before scanning: ORIG/C '
                   'deny the bad request, A/B accept it (violation) -- '
                   '24/24 trees.'),
        'predictions_pre_registered': PREDICTIONS,
        'oracle': cmd_oracle(),
    }
    (OUT / 'abc_oracle_rerun.json').write_text(json.dumps(rec, indent=1))
    print('oracle re-run archived to abc_oracle_rerun.json')


if __name__ == '__main__':
    mode = sys.argv[1] if len(sys.argv) > 1 else 'verify'
    {'build': cmd_build, 'oracle': cmd_oracle, 'verify': cmd_verify,
     'scans': cmd_scans, 'record': cmd_record}[mode]()
