"""Re-run only the analyzer pass for the real corpus and update real_results.json."""
import json
import sys
from pathlib import Path

sys.path.insert(0, "/home/z/my-project/mcp-mutation-lab/realcorpus")
from run_real import analyze_pair, MANIFEST  # noqa

doc = json.load(open("/home/z/my-project/download/results/real_results.json"))
for mu_def in MANIFEST["mutants"]:
    rec = next(m for m in doc["mutants"] if m["id"] == mu_def["id"])
    if rec["status"] != "VALID":
        continue
    try:
        findings, matches = analyze_pair(mu_def)
        rec["analyzer_findings"] = matches
        det = [aid for aid, info in matches.items() if info["matched"]]
        rec["detections"] = [{"analyzer": aid} for aid in det]
        print(mu_def["id"], "detectors:", det, "| new findings:",
              {a: info["new_findings"] for a, info in matches.items() if info["new_findings"]})
    except Exception as e:
        print(mu_def["id"], "ANALYZER FAIL:", repr(e)[:160])
Path("/home/z/my-project/download/results/real_results.json").write_text(json.dumps(doc, indent=1))
print("updated real_results.json")
