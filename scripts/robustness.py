"""Phase 4c + Phase 6: warning-matching sensitivity + family ablation.

Matching sensitivity: recompute analyzer detection of the 49 primary mutants
under four attribution policies:
  P1 function-or-line(+-6)   (main protocol)
  P2 function-only
  P3 line-only(+-3)
  P4 file-level (any new finding in the mutated file)
Ablation: leave-one-family-out union detection on the remaining mutants.
Output: download/results/robustness.json
"""
import json
import sys
import collections
from pathlib import Path

ROOT = Path("/home/z/my-project/mcp-mutation-lab")
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "analyzers/static"))
sys.path.insert(0, str(ROOT / "analyzers/real"))

from py_analyzers import SecLintLite, FlowLite, ContractChecker  # noqa
from mcp_seclint_adapter import McpSecLintAdapter  # noqa

FULL = json.load(open("/home/z/my-project/download/results/full_results.json"))
FULLDEF = {m["id"]: m for m in json.load(open(ROOT / "experiments/full.json"))["mutations"]}
corpus = {s["id"]: s for s in json.load(open(ROOT / "corpus/metadata/corpus.json"))["servers"]}
mutants = [m for m in FULL["mutants"] if m["status"] == "VALID" and not m["extension"]]

ANALYZERS = {"sec-lint-lite": SecLintLite(), "flow-lite": FlowLite(),
             "contract-checker": ContractChecker(), "mcp-seclint": McpSecLintAdapter()}
LANG_OF = {"sec-lint-lite": "python", "flow-lite": "python", "contract-checker": "python",
           "mcp-seclint": "javascript"}

# baseline findings on originals
baseline = {}
for sid, cfg in corpus.items():
    for aid, a in ANALYZERS.items():
        if a.language != cfg["language"] and not (aid == "mcp-seclint" and cfg["language"] == "javascript"):
            if LANG_OF[aid] != cfg["language"]:
                continue
        baseline[(sid, aid)] = a.analyze(str(ROOT / cfg["file"]))["findings"]

def is_new(aid, sid, finding):
    """Replicates metrics.finding_is_new (rule+function, line+-3 or same message)."""
    for b in baseline.get((sid, aid), []):
        if b["rule"] == finding["rule"] and b.get("function", "") == finding.get("function", ""):
            close_line = abs((b.get("line") or 0) - (finding.get("line") or 0)) <= 3
            same_message = (b.get("message", "")[:60] == finding.get("message", "")[:60])
            if close_line or same_message:
                return False
    return True

def matches(finding, m, policy):
    fn = (finding.get("function") or "")
    line = finding.get("line") or 0
    t_fn = m.get("target_function") or ""
    t_line = m.get("target_line") or 0
    tool = (m.get("params") or {}).get("tool") or ""
    if policy == "P1":
        # exact main protocol: metrics.finding_matches_mutation
        if fn and t_fn and fn == t_fn:
            return True
        if abs(line - t_line) <= 6:
            return True
        if (tool and t_fn in ("call_tool", "TOOLS")) or (t_fn or "").startswith("inputSchema"):
            if tool in (finding.get("message") or ""):
                return True
        return False
    if policy == "P2":
        return bool(fn and t_fn and fn == t_fn)
    if policy == "P3":
        return bool(line and t_line and abs(line - t_line) <= 3)
    return True  # P4 file-level

POLICIES = ["P1", "P2", "P3", "P4"]
sens = {p: {"per_analyzer": {}, "union": {}} for p in POLICIES}
static_ids = {"sec-lint-lite", "flow-lite", "contract-checker", "mcp-seclint"}

raw_detections = {}   # (mid, aid) -> [new findings]
for m in mutants:
    cfg = corpus[m["server"]]
    m["params"] = (FULLDEF.get(m["id"]) or {}).get("params") or {}
    mf = ROOT / m["mutant_file"]
    for aid, a in ANALYZERS.items():
        if LANG_OF[aid] != cfg["language"]:
            continue
        findings = a.analyze(str(mf))["findings"]
        raw_detections[(m["id"], aid)] = [f for f in findings if is_new(aid, m["server"], f)]
        # attach params for the P1 tool clause
        m_params = (FULLDEF.get(m["id"]) or {}).get("params") or {}
        if aid == ANALYZERS and False:
            pass

for policy in POLICIES:
    for aid in ANALYZERS:
        vec = []
        for m in mutants:
            if LANG_OF[aid] != corpus[m["server"]]["language"]:
                continue
            hits = [f for f in raw_detections[(m["id"], aid)] if matches(f, m, policy)]
            vec.append(1 if hits else 0)
        n = len(vec)
        sens[policy]["per_analyzer"][aid] = {"n": n, "detected": sum(vec),
                                             "score": round(100 * sum(vec) / max(n, 1), 1)}
    vec = []
    for m in mutants:
        langs_ok = [aid for aid in ANALYZERS if LANG_OF[aid] == corpus[m["server"]]["language"]]
        hits = [aid for aid in langs_ok
                if any(matches(f, m, policy) for f in raw_detections[(m["id"], aid)])]
        vec.append(1 if hits else 0)
    n = len(vec)
    sens[policy]["union"] = {"n": n, "detected": sum(vec), "score": round(100 * sum(vec) / max(n, 1), 1)}

# ---- ablation: leave one family out of the union
fams = sorted({m["category"] for m in mutants})
ablation = {}
for drop in fams + ["none"]:
    kept = [m for m in mutants if m["category"] != drop] if drop != "none" else mutants
    hits = 0
    for m in kept:
        langs_ok = [aid for aid in ANALYZERS if LANG_OF[aid] == corpus[m["server"]]["language"]]
        if any(raw_detections[(m["id"], aid)] for aid in langs_ok):
            hits += 1
    ablation[drop] = {"n": len(kept), "union_detected": hits,
                      "score": round(100 * hits / max(len(kept), 1), 1)}

out = {"matching_sensitivity": sens, "family_ablation": ablation,
       "notes": ["P1 = enclosing-function match OR line within +-6 (main protocol)",
                  "P2 = enclosing-function only", "P3 = line within +-3 only",
                  "P4 = any new finding in the mutated file (loosest)",
                  "Ablation rows show union score when a family is excluded from the mutant set"]}
Path("/home/z/my-project/download/results/robustness.json").write_text(json.dumps(out, indent=1))
print(json.dumps(sens, indent=1))
print(json.dumps(ablation, indent=1))
