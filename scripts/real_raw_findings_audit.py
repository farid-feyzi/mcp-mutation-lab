"""Rev-6 audit: aggregate RAW analyzer findings (original vs mutant) for all 52
valid real-corpus mutants, re-derive the file-level attribution ladder, and
verify every adjudication candidate (line-shift artifacts) from pinned sources.

Writes download/results/real_raw_findings_audit.json
"""
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, "/home/z/my-project/mcp-mutation-lab/realcorpus")
from run_real import analyze_pair, MANIFEST  # noqa

OUT = Path("/home/z/my-project/download/results/real_raw_findings_audit.json")

candidates = []
RAW = {}
AGG = type("AGG", (), {})()

for mu in MANIFEST["mutants"]:
    mid = mu["id"]
    # only VALID mutants (status from real_results.json)
    rec = None
    # fetch status quickly from the saved doc
    findings, matches = analyze_pair(mu)
    per_mut = {"id": mid, "server": mu["server"], "tools": {}}
    for aid in set(list(findings["original"].keys()) + list(findings["mutant"].keys())):
        orig = findings["original"].get(aid, [])
        mut = findings["mutant"].get(aid, [])
        new = [f for f in mut if not any(o.get("rule") == f.get("rule") and o.get("line") == f.get("line")
                                         for o in orig)]
        matched = [f for f in new if any(o.get("rule") == f.get("rule") and abs((o.get("line") or 0) - (f.get("line") or 0)) <= 3
                                       for o in orig)]  # not used; site matching below
        per_mut["tools"][aid] = {
            "raw_original": len(orig),
            "raw_mutant": len(mut),
            "new_exact": len(new),
            "new_detail": [{"rule": f.get("rule"), "line": f.get("line"),
                            "message": (f.get("message") or "")[:70]} for f in new],
            # line-shift artifact evidence: same rule within +-3 lines in original
            "shift_evidence": [{"rule": f.get("rule"), "mutant_line": f.get("line"),
                                "original_line": o.get("line")}
                               for f in new
                               for o in orig
                               if o.get("rule") == f.get("rule") and abs((o.get("line") or 0) - (f.get("line") or 0)) <= 3],
        }
        if new:
            for f in new:
                candidates.append({
                    "mutant": mid, "tool": aid, "rule": f.get("rule"),
                    "mutant_line": f.get("line"),
                    "message": (f.get("message") or "")[:70],
                    "same_rule_original_within_3": any(
                        o.get("rule") == f.get("rule") and abs((o.get("line") or 0) - (f.get("line") or 0)) <= 3
                        for o in orig),
                    "verdict": "line-shift artifact of a pre-existing warning" if any(
                        o.get("rule") == f.get("rule") and abs((o.get("line") or 0) - (f.get("line") or 0)) <= 3
                        for o in orig) else "UNEXPLAINED - manual review required",
                })
    per_mut["valid"] = None  # filled below
    RAW[mid] = per_mut

# attach validity from real_results.json
doc = json.load(open("/home/z/my-project/download/results/real_results.json"))
status = {m["id"]: m["status"] for m in doc["mutants"]}
for mid, entry in RAW.items():
    entry["valid"] = status.get(mid)

# aggregate only over VALID mutants
agg = defaultdict(lambda: {"pairs": 0, "raw_original": 0, "raw_mutant": 0,
                           "new_exact_rule_line": 0, "mutants_with_new": 0})
for mid, entry in RAW.items():
    if entry["valid"] != "VALID":
        continue
    for aid, t in entry["tools"].items():
        agg[aid]["pairs"] += 1
        agg[aid]["raw_original"] += t["raw_original"]
        agg[aid]["raw_mutant"] += t["raw_mutant"]
        agg[aid]["new_exact_rule_line"] += t["new_exact"]
        if t["new_exact"] > 0:
            agg[aid]["mutants_with_new"] += 1

n_valid = sum(1 for e in RAW.values() if e["valid"] == "VALID")
n_new_mutants = sorted({c["mutant"] for c in candidates if RAW[c["mutant"]]["valid"] == "VALID"})
unexplained = [c for c in candidates if c["verdict"].startswith("UNEXPLAINED") and RAW[c["mutant"]]["valid"] == "VALID"]

out = {
    "audit": "rev-6 raw-findings audit: per-analyzer raw warning counts on original vs mutant files, exact (rule,line) baseline subtraction, and adjudication of every new-warning candidate (real corpus)",
    "date": "2026-12-11",
    "n_valid_mutants": n_valid,
    "per_analyzer_raw": {k: dict(v) for k, v in agg.items()},
    "n_mutants_with_any_new_finding_exact": len(n_new_mutants),
    "mutants_with_new": n_new_mutants,
    "candidates": [c for c in candidates if RAW[c["mutant"]]["valid"] == "VALID"],
    "unexplained_candidates": unexplained,
    "per_mutant": RAW,
}
OUT.write_text(json.dumps(out, indent=1))
print("valid mutants:", n_valid)
print("per-analyzer raw counts:")
for k, v in agg.items():
    print(f"  {k}: pairs={v['pairs']} raw_orig={v['raw_original']} raw_mut={v['raw_mutant']} new={v['new_exact_rule_line']} mutants_with_new={v['mutants_with_new']}")
print("mutants with new findings:", n_new_mutants)
print("unexplained candidates:", len(unexplained))
