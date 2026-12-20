"""Phase 4: cross-language evaluation + synthetic->real generalization.

- Cross-language: matched security properties realized in both Python (SecLintLite/
  FlowLite/ContractChecker scope) and JavaScript/TypeScript (MCP-SecLint scope);
  detection compared per property. Real TS corpus adds TS observations.
- Generalization: analyzers were developed against the synthetic corpus (dev);
  the real corpus is a held-out test set. Per-analyzer dev vs test scores.
Output: download/results/cross_language.json
"""
import json
from pathlib import Path

FULL = json.load(open("/home/z/my-project/download/results/full_results.json"))
REAL = json.load(open("/home/z/my-project/download/results/real_results.json"))
stats = json.load(open("/home/z/my-project/download/results/stats_v2.json"))

mutants = [m for m in FULL["mutants"] if m["status"] == "VALID" and not m["extension"]]
real_mutants = [m for m in REAL["mutants"] if m["status"] == "VALID"]

PY_ONLY = {"sec-lint-lite", "flow-lite", "contract-checker", "bandit"}
JS_ONLY = {"mcp-seclint", "eslint-security"}

def detected(m, ids):
    return {d["analyzer"] for d in m["detections"]} & ids

# ---- matched security properties present in both languages
# (scenario name defines the property; some have _http variants)
def prop_of(scenario):
    return scenario.replace("_http", "").replace("_js", "")

MATCHED = ["no_auth_call", "forged_token_call", "expired_token_call", "missing_scope_call",
           "annotation_audit", "cross_audience_token_call"]

pairs = []
for prop in MATCHED:
    py = [m for m in mutants if m["language"] == "python" and prop_of(m["scenario"]) == prop]
    js = [m for m in mutants if m["language"] in ("javascript", "typescript") and prop_of(m["scenario"]) == prop]
    if not py or not js:
        continue
    py_det = [1 if detected(m, PY_ONLY) else 0 for m in py]
    js_det = [1 if detected(m, JS_ONLY) else 0 for m in js]
    pairs.append({
        "property": prop,
        "python": {"n": len(py), "detected": sum(py_det), "score_pct": round(100 * sum(py_det) / len(py), 1),
                   "analyzer_scope": "SecLintLite/FlowLite/ContractChecker"},
        "javascript": {"n": len(js), "detected": sum(js_det), "score_pct": round(100 * sum(js_det) / len(js), 1),
                       "analyzer_scope": "MCP-SecLint"},
    })

# path-traversal matched pair from the REAL corpus (py file-server M15 vs TS R01/R04)
trav_py = [m for m in mutants if m["scenario"] == "traversal_read"]
trav_ts = [m for m in real_mutants if m["operator"] == "INJ-04"]
if trav_py and trav_ts:
    pairs.append({
        "property": "path traversal blocked (real corpus)",
        "python": {"n": len(trav_py), "detected": sum(1 if detected(m, PY_ONLY) else 0 for m in trav_py),
                   "score_pct": round(100 * sum(1 if detected(m, PY_ONLY) else 0 for m in trav_py) / len(trav_py), 1),
                   "analyzer_scope": "SecLintLite/FlowLite/ContractChecker"},
        "typescript": {"n": len(trav_ts), "detected": sum(1 if detected(m, JS_ONLY) else 0 for m in trav_ts),
                       "score_pct": round(100 * sum(1 if detected(m, JS_ONLY) else 0 for m in trav_ts) / len(trav_ts), 1),
                       "analyzer_scope": "MCP-SecLint + eslint-plugin-security"},
    })

# ---- generalization: dev = synthetic (28 py + 21 js), test = real corpus
def union_score(ms, ids):
    if not ms:
        return None
    return round(100 * sum(1 for m in ms if detected(m, ids)) / len(ms), 1)

gen = {
    "protocol": "analyzers were developed against the synthetic corpus (dev); real corpus is held out (test)",
    "dev_synthetic": {
        "python": {"n": len([m for m in mutants if m["language"] == "python"]),
                   "union_score": union_score([m for m in mutants if m["language"] == "python"], PY_ONLY)},
        "javascript": {"n": len([m for m in mutants if m["language"] == "javascript"]),
                       "union_score": union_score([m for m in mutants if m["language"] == "javascript"], JS_ONLY)},
    },
    "test_real": {
        "python": {"n": len([m for m in real_mutants if m["language"] == "python"]),
                   "union_score": union_score([m for m in real_mutants if m["language"] == "python"], PY_ONLY)},
        "typescript": {"n": len([m for m in real_mutants if m["language"] == "typescript"]),
                       "union_score": union_score([m for m in real_mutants if m["language"] == "typescript"], JS_ONLY)},
    },
    "per_analyzer": {},
}
for aid in ["sec-lint-lite", "flow-lite", "contract-checker", "mcp-seclint", "bandit", "eslint-security"]:
    scope = PY_ONLY if aid in ("sec-lint-lite", "flow-lite", "contract-checker", "bandit") else JS_ONLY
    dev_m = [m for m in mutants if (aid == "mcp-seclint" and m["language"] == "javascript")
             or (aid != "mcp-seclint" and m["language"] == "python" and aid in ("sec-lint-lite", "flow-lite", "contract-checker"))]
    test_m = [m for m in real_mutants if (m["language"] == "python" and aid in ("sec-lint-lite", "flow-lite", "contract-checker", "bandit"))
              or (m["language"] == "typescript" and aid in ("mcp-seclint", "eslint-security"))]
    d = sum(1 for m in dev_m if aid in {x["analyzer"] for x in m["detections"]})
    t = sum(1 for m in test_m if aid in {x["analyzer"] for x in m["detections"]})
    gen["per_analyzer"][aid] = {
        "dev_detected": d, "dev_n": len(dev_m), "dev_score": round(100 * d / max(len(dev_m), 1), 1),
        "test_detected": t, "test_n": len(test_m), "test_score": round(100 * t / max(len(test_m), 1), 1),
    }

out = {"matched_pairs": pairs, "generalization": gen}
Path("/home/z/my-project/download/results/cross_language.json").write_text(json.dumps(out, indent=1))
print(json.dumps(out, indent=1))
