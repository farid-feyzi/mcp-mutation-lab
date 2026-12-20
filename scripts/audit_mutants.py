"""Audit of the 50-mutant full run: duplicate/dependence detection + oracle independence.

Outputs download/results/mutant_audit.json with:
- per-mutant audit records (diff signature, property, dependence class)
- dependence clusters (mutants of the same server that touch the same security
  property, judged by changed-lines overlap and identical behavioral signature)
- oracle independence audit (scenario reuse, evidence kind, scenario-mechanics coupling)
"""
import json
import difflib
import re
import collections
from pathlib import Path

LAB = Path("/home/z/my-project/mcp-mutation-lab")
FULL = json.load(open("/home/z/my-project/download/results/full_results.json"))
mutants = FULL["mutants"]

orig_files = {
    "file-server": LAB / "corpus/original/python/file_server.py",
    "db-server": LAB / "corpus/original/python/db_server.py",
    "api-server-py": LAB / "corpus/original/python/api_server.py",
    "shell-server": LAB / "corpus/original/javascript/shell_server.js",
    "api-server-js": LAB / "corpus/original/javascript/api_server.js",
}

# security property per (operator) - the property an operator mutates
PROPERTY = {
    "AUTH-01": "request authentication enforced", "AUTH-02": "token signature/expiry validated",
    "AUTH-03": "identity accepted from client-supplied header", "AUTH-04": "authentication failure response is fail-closed",
    "AZ-01": "action authorized before execution", "AZ-02": "per-record ownership verification enforced",
    "AZ-03": "authorization condition enforced on protected resource", "AZ-04": "restrictive policy not broadened",
    "INJ-01": "shell command input constrained", "INJ-02": "schema-level input constraint enforced at runtime",
    "INJ-03": "SQL query parameterized", "INJ-04": "path traversal blocked",
    "SCH-01": "tool input schema constrains parameters", "SCH-02": "response envelope validated",
    "SCH-03": "unknown tool rejected", "SCH-04": "output content filtered",
    "PRT-01": "JSON-RPC request id/protocol state validated", "PRT-02": "notification/method state validated",
    "PRT-03": "duplicate request replay rejected", "PRT-04": "tool registry consistent with advertised list",
    "EXT-TOK-01": "token lifetime bounded",
}

def diff_lines(server: str, mutant_path: Path):
    orig = orig_files[server]
    a = orig.read_text(errors="replace").splitlines()
    b = mutant_path.read_text(errors="replace").splitlines()
    hunks = []
    fn_ctx = None
    for line in difflib.unified_diff(a, b, lineterm="", n=1):
        if line.startswith("@@"):
            m = re.search(r"@@ -(\d+)", line)
            if m:
                hunks.append(int(m.group(1)))
        elif line.startswith("+") or line.startswith("-"):
            pass
    return sorted(set(hunks))

def server_of(mutant):
    return mutant["server"]

def changed_functions(mutant):
    """Functions containing changed lines, parsed from original source."""
    orig = orig_files[server_of(mutant)]
    src = orig.read_text(errors="replace").splitlines()
    lines = diff_lines(server_of(mutant), LAB / mutant["mutant_file"])
    fns = set()
    fn_re = re.compile(r"^\s*(?:def|function|async function)\s+(\w+)|^\s*exports\.\w+\s*=\s*(?:async\s*)?function\s*(\w*)")
    current = "<module>"
    for i, line in enumerate(src, 1):
        m = fn_re.match(line)
        if m:
            current = m.group(1) or m.group(2) or current
        if i in lines:
            fns.add(current)
    return sorted(fns), lines

records = []
for mu in mutants:
    fns, lines = changed_functions(mu)
    rec = {
        "id": mu["id"], "operator": mu["operator"], "server": mu["server"],
        "property": PROPERTY[mu["operator"]],
        "target_function": mu["target_function"],
        "changed_functions": fns,
        "changed_lines": lines,
        "scenario": mu["scenario"],
        "scenario_sig": (mu["scenario_params"]["tool"] if mu.get("scenario_params") else mu["scenario"]),
        "edit": mu["edit"],
        "status": mu["status"],
        "detections": sorted({d["analyzer"] for d in mu["detections"]}),
    }
    records.append(rec)

# ---- dependence clusters: same server + same property, mutated at different
# sites but same behavioral signature (scenario + detection outcome identical)
clusters = []
by_sp = collections.defaultdict(list)
for r in records:
    by_sp[(r["server"], r["property"])].append(r)
for (server, prop), grp in sorted(by_sp.items()):
    if len(grp) < 2:
        continue
    # behavioral signature: scenario name + detection outcome; sites = target lines
    sig = collections.defaultdict(list)
    for r in grp:
        sig[(r["scenario"], tuple(r["detections"]))].append(r["id"])
    members = [sorted(v) for v in sig.values()]
    sites = set((r["target_function"], tuple(r["changed_lines"][:3])) for r in grp)
    distinct_attack = len(set(r["scenario"] for r in grp))
    if distinct_attack > 1 or len(sites) > 1:
        verdict = "independent-sites"
    else:
        verdict = "duplicate-behaviour"
    clusters.append({
        "server": server, "property": prop, "count": len(grp),
        "ids": [r["id"] for r in grp],
        "distinct_sites": [list(s) for s in sorted(sites)],
        "distinct_attack_scenarios": distinct_attack,
        "behavioral_groups": members,
        "verdict": verdict,
    })

# ---- oracle independence audit
scen_reuse = collections.defaultdict(list)
for r in records:
    scen_reuse[r["scenario"]].append(r["id"])
# scenario-to-mechanics coupling: a scenario is independent if it is defined per
# security property and does not reference the mutation site or operator params
coupling_flags = []
for mu in mutants:
    sp = json.dumps(mu.get("scenario_params", {}))
    if mu["target_function"] and mu["target_function"] in sp:
        coupling_flags.append(mu["id"])

evidence_kinds = collections.Counter()
for mu in mutants:
    ev = mu["oracle"]["evidence"]
    for kind, pat in [("marker_file", "marker"), ("canary", "canary"), ("outbound_queue", "outbox"),
                      ("log", "audit"), ("error_response", "error")]:
        if pat in ev.lower():
            evidence_kinds[kind] += 1

audit = {
    "n_mutants": len(records),
    "dependence_clusters": clusters,
    "n_clusters_multi": len(clusters),
    "scenario_reuse": {k: sorted(v) for k, v in sorted(scen_reuse.items())},
    "scenario_mechanics_coupling_flags": coupling_flags,
    "evidence_kinds": dict(evidence_kinds),
    "records": records,
}
out = Path("/home/z/my-project/download/results/mutant_audit.json")
out.write_text(json.dumps(audit, indent=1))
print("clusters with >=2 mutants of same (server,property):", len(clusters))
for c in clusters:
    print(f"  {c['server']:14s} {c['property'][:44]:44s} n={c['count']} ids={c['ids']} n_sites={len(c['distinct_sites'])} -> {c['verdict']}")
print("scenario reuse map (scenario -> n mutants):", {k: len(v) for k, v in scen_reuse.items()})
print("mechanics coupling flags:", coupling_flags)
print("evidence kinds:", dict(evidence_kinds))
