"""Semgrep capability-control battery (classic vulnerability patterns, TS + PY).

Purpose (the rule-capability audit): the zero-new-findings result on the 52
real-corpus mutants must not be over-generalized. These controls inject CLASSIC,
textbook-recognizable vulnerability patterns into small files and run them
through the IDENTICAL Semgrep invocation (same version, same pack sets, same
flags) used for the real corpus. If the rules fire here (and they do), the zero
on the mutation corpus is a coverage gap for MCP-context validation semantics,
not a harness artifact or a silent ruleset.

Output: download/results/semgrep_capability.json
"""
import json
import subprocess
import sys
from pathlib import Path

OUT = Path("/home/z/my-project/download/results")
TMP = Path("/tmp/semgrep-capability")
TMP.mkdir(parents=True, exist_ok=True)

PACKS_PY = ["p/python", "p/bandit", "p/r2c-security-audit",
            "p/owasp-top-ten", "p/cwe-top-25", "p/secrets"]
PACKS_TS = ["p/javascript", "p/typescript", "p/nodejs", "p/eslint-plugin-security",
            "p/r2c-security-audit", "p/owasp-top-ten", "p/cwe-top-25", "p/secrets"]
SEMGREP_VERSION = "1.189.0"

# (id, language, weakness class, code)
CONTROLS = [
    ("C01", "ts", "OS command injection (child_process.exec of user input)", """
// classic pattern: child_process with user-controlled string
const { exec } = require('child_process');
function runBackup(userInput) {
  exec('ls ' + userInput, (err, stdout) => console.log(stdout));
}
"""),
    ("C02", "ts", "SQL injection (string-concatenated query)", """
// classic pattern: SQL built by string concatenation
const sqlite = require('sqlite3');
function lookup(db, userId) {
  db.all('SELECT * FROM users WHERE id = ' + userId, (e, r) => r);
}
"""),
    ("C03", "ts", "Hardcoded AWS-style credential in source", """
// classic pattern: AWS access key id literal
const AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE';
const AWS_SECRET_ACCESS_KEY = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';
function sign() { return AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY; }
"""),
    ("C04", "ts", "Non-literal filesystem path (readFileSync shape)", """
const fs = require('fs');
const path = require('path');
function readUserFile(baseDir, userPath) {
  const target = path.join(baseDir, userPath);
  return fs.readFileSync(target, 'utf8');
}
"""),
    ("C05", "py", "eval() of user input", """
def compute(user_input):
    # classic pattern: eval of untrusted input
    return eval(user_input)
"""),
    ("C06", "py", "subprocess with shell=True", """
import subprocess

def run_cmd(user_input):
    # classic pattern: shell=True with untrusted input
    return subprocess.call(user_input, shell=True)
"""),
    ("C07", "py", "SQL injection (f-string query)", """
import sqlite3

def get_user(conn, user_id):
    cur = conn.cursor()
    # classic pattern: f-string SQL
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")
    return cur.fetchall()
"""),
    ("C08", "py", "Hardcoded password (B105 shape)", """
# classic pattern: hardcoded password (bandit B105 shape)
password = "s3cr3t-lab-pass-2026"

def connect():
    return password
"""),
    ("C09", "ts", "http sink with user-controlled URL (SSRF shape)", """
const http = require('http');
function fetchUserUrl(userUrl, cb) {
  http.get(userUrl, (res) => cb(res.statusCode));
}
"""),
]


def scan_file(path, packs):
    cmd = ["semgrep", *sum((["--config", p] for p in packs), []),
           "--json", "--quiet", "--metrics=off", "--timeout", "90", str(path)]
    p = subprocess.run(cmd, cwd="/tmp", capture_output=True, text=True, timeout=600)
    if p.returncode != 0:
        raise RuntimeError(f"scan {path} failed: {p.stderr[-300:]}")
    return json.loads(p.stdout or "{}")


def main():
    results = {}
    for cid, lang, wclass, code in CONTROLS:
        ext = "py" if lang == "py" else "js"
        f = TMP / f"control_{cid}.{ext}"
        f.write_text(code)
        packs = PACKS_PY if lang == "py" else PACKS_TS
        d = scan_file(f, packs)
        fired = sorted({r["check_id"] for r in d.get("results", [])})
        results[cid] = {
            "language": lang,
            "weakness_class": wclass,
            "control_file": str(f),
            "rules_fired": fired,
            "n_findings": len(d.get("results", [])),
            "capability_confirmed": bool(fired),
        }
        print(f"[{cid}] {lang} {wclass[:48]:50s} -> {len(fired)} rule(s): "
              f"{fired[:3]}", flush=True)

    doc = {
        "experiment": "Semgrep rule-capability controls (classic patterns through the "
                      "identical pack configuration used for the real corpus)",
        "semgrep": {"version": SEMGREP_VERSION, "registry_snapshot": "2026-12-11",
                    "packs_python": PACKS_PY, "packs_ts_js": PACKS_TS},
        "purpose": (
            "Guard against over-generalizing the zero-new-findings result: these "
            "controls show the evaluated rule set DOES fire on classic textbook "
            "patterns (sinks, secrets, shell=True, string-concatenated SQL). The real-"
            "corpus mutants never create such patterns - they neutralize validation "
            "semantics around otherwise legitimate code - so the zero reflects a "
            "rule-coverage gap for MCP-context control semantics, not a broken harness "
            "or an inert ruleset."
        ),
        "controls": results,
        "summary": {
            "n_controls": len(results),
            "n_capability_confirmed": sum(1 for r in results.values() if r["capability_confirmed"]),
        },
    }
    (OUT / "semgrep_capability.json").write_text(json.dumps(doc, indent=1))
    print(json.dumps(doc["summary"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
