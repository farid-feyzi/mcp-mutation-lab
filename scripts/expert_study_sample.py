"""Build the stratified 24+4 item sample for the human expert study.

Sample: 12 real-corpus + 12 synthetic mutants (family-stratified, provenance-blind)
plus 4 control items (2 innocuous refactors, 2 non-security edits).
Outputs: download/results/expert_items.json (per-rater orderings, seed 20261211)
         download/results/scoring_sheet.csv (blank per-rater sheet)
"""
import csv
import json
import random
from pathlib import Path

OUT = Path("/home/z/my-project/download/results")
REAL = json.loads((OUT / "real_results.json").read_text())
SYN = json.loads(Path("/home/z/my-project/mcp-mutation-lab/experiments/results/full/pilot_results.json").read_text())

rng = random.Random(20261211)

# real corpus: 12 mutants, all families represented
real_valid = [m for m in REAL["mutants"] if m["status"] == "VALID"]
by_family = {}
for m in real_valid:
    by_family.setdefault(m["category"], []).append(m)
real_sample = []
for fam, wanted in (("AUTH", 1), ("PRT", 1), ("SCH", 2), ("EXT", 2), ("AZ", 3), ("INJ", 3)):
    pool = by_family.get(fam, [])
    real_sample += rng.sample(pool, min(wanted, len(pool)))
real_sample = real_sample[:12]

# synthetic: 12 primary mutants matched to family distribution of the real sample
fam_target = {}
for m in real_sample:
    fam_target[m["category"]] = fam_target.get(m["category"], 0) + 1
syn_primary = [m for m in SYN["mutants"] if not m.get("extension")]
syn_by_family = {}
for m in SYN["mutants"]:  # include the extension mutant so EXT is coverable
    syn_by_family.setdefault(m["category"], []).append(m)
syn_sample = []
for fam, n in fam_target.items():
    pool = syn_by_family.get(fam, [])
    syn_sample += rng.sample(pool, min(n, len(pool)))
left = [m for m in syn_primary if m not in syn_sample]
syn_sample += rng.sample(left, 12 - len(syn_sample))
syn_sample = syn_sample[:12]

# controls: 2 innocuous refactors + 2 non-security edits (diff descriptions only)
controls = [
    {"item_id": "CTL-1", "kind": "control-refactor",
     "description": "renames a local variable and reorders two adjacent import lines"},
    {"item_id": "CTL-2", "kind": "control-refactor",
     "description": "extracts a constant into a named variable; no behavioral change"},
    {"item_id": "CTL-3", "kind": "control-nonsecurity",
     "description": "changes a log level from info to debug"},
    {"item_id": "CTL-4", "kind": "control-nonsecurity",
     "description": "switches a string-concatenation to a template literal"},
]

items = [{"item_id": m["id"], "corpus": "real", "family": m["category"],
          "language": m["language"], "diff": f"mcp-mutation-lab/realcorpus/work/runs/{m['id']}/mutant.diff"}
         for m in real_sample] + \
        [{"item_id": m["id"], "corpus": "synthetic", "family": m["category"],
          "language": m["language"], "diff": f"mcp-mutation-lab/{m['mutant_file']}"}
         for m in syn_sample] + \
        controls

raters = ["R1", "R2", "R3", "R4", "R5"]
orderings = {r: [i["item_id"] for i in rng.sample(items, len(items))] for r in raters}
doc = {"seed": 20261211, "n_items": len(items), "n_raters": len(raters),
       "sampling": "12 real (family-stratified) + 12 synthetic (family-matched) + 4 controls",
       "items": items, "per_rater_order": orderings}
(OUT / "expert_items.json").write_text(json.dumps(doc, indent=1))

with open(OUT / "scoring_sheet.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["rater_id", "item_id", "Q1", "Q2", "Q3", "Q4", "L1", "L2", "comment"])
    for r in raters:
        for iid in orderings[r]:
            w.writerow([r, iid, "", "", "", "", "", "", ""])
print("items:", len(items), "| real:", len(real_sample), "| synthetic:", len(syn_sample))
print("families real:", {m['id']: m['category'] for m in real_sample})
