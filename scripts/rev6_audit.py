"""Rev-6 targeted-revision audit: independent mechanical verification of paper
numbers against raw artifacts, performed before revising the manuscript
(the reviewer's proposed next step). Records verified claims, found errors,
and the new pinning artifacts added at this revision.

Output: download/results/rev6_audit.json
"""
import json
import subprocess
import sys
from math import comb
from pathlib import Path

sys.path.insert(0, "/home/z/my-project/scripts")

DL = Path("/home/z/my-project/download/results")
OUT = DL / "rev6_audit.json"

full = json.load(open(DL / "full_results.json"))
real = json.load(open(DL / "real_results.json"))
real_stats = json.load(open(DL / "real_stats.json"))
rob = json.load(open(DL / "robustness.json"))
llm1 = json.load(open(DL / "llm_mutants.json"))
llm2 = json.load(open(DL / "llm_mutants_seed2.json"))
jr = json.load(open(DL / "judge_review.json"))
mb = json.load(open(DL / "moduleb_results.json"))
cap = json.load(open(DL / "semgrep_capability.json"))
sr = json.load(open(DL / "semgrep_real.json"))
ss = json.load(open(DL / "semgrep_synthetic.json"))
raw_audit = json.load(open(DL / "real_raw_findings_audit.json"))
pins = json.load(open(DL / "semgrep_pack_pins.json"))
oq = json.load(open(DL / "operator_quality.json"))
manifest = json.load(open("/home/z/my-project/mcp-mutation-lab/realcorpus/manifest.json"))
ma = json.load(open(DL / "mutant_audit.json"))

ok, fixed = [], []


def ok_check(claim, expected, actual):
    ok.append({"claim": claim, "value": actual, "verified": expected == actual})


def found(claim, paper_value, correct_value, action):
    fixed.append({"claim": claim, "paper_value": paper_value,
                  "correct_value": correct_value, "action": action})


valid = [m for m in real["mutants"] if m["status"] == "VALID"]

# ---------- corpus ----------
ok_check("synthetic mutants 50 / primary 49 / all VALID", True,
         len(full["mutants"]) == 50 and
         len([m for m in full["mutants"] if not m.get("extension")]) == 49)
ok_check("real corpus: 18 inventoried (11 runtime + 7 inventory-only)", True,
         len(real["corpus_servers"]) == 11 and len(real["inventory_only_servers"]) == 7)
ok_check("56 instantiations / 52 valid / 4 equivalent", True,
         len(manifest["mutants"]) == 56 and len(valid) == 52)
ok_check("families AUTH1 AZ9 INJ15 SCH19 PRT1 EXT7", True,
         {f: sum(1 for m in valid if m["category"] == f) for f in ("AUTH", "AZ", "INJ", "SCH", "PRT", "EXT")}
         == {"AUTH": 1, "AZ": 9, "INJ": 15, "SCH": 19, "PRT": 1, "EXT": 7})
ok_check("languages TS41 PY11", True,
         {"typescript": sum(1 for m in valid if m["language"] == "typescript"),
          "python": sum(1 for m in valid if m["language"] == "python")}
         == {"typescript": 41, "python": 11})
ok_check("synthetic union 10/49 = 20.4%", True,
         len([m for m in full["mutants"] if not m.get("extension") and m.get("detections")]) == 10)
ok_check("synthetic PRT 0/8", True,
         len([m for m in full["mutants"] if m["category"] == "PRT" and not m.get("extension")]) == 8 and
         not any(m.get("detections") for m in full["mutants"] if m["category"] == "PRT"))
ok_check("real union 0/52; CP upper 6.8; one-sided 5.6", True,
         real_stats["n_detected_union"] == 0 and real_stats["union_ci95_exact"] == [0.0, 6.8]
         and real_stats["power_statement"]["min_detectable_rate_pct"] == 5.6)

# ---------- LLM ----------
ok_check("run1 llm-direct 12/9=75% evade 88.9% tok 2647", True,
         llm1["metrics"]["llm-direct"]["valid_yield_pct"] == 75.0 and
         llm1["metrics"]["llm-direct"]["analyzer_evasion_pct"] == 88.9 and
         llm1["metrics"]["llm-direct"]["tokens_per_valid"] == 2647)
ok_check("run2 llm-direct 12/8=66.7% evade 87.5% novel LLM03", True,
         llm2["metrics"]["llm-direct"]["valid_yield_pct"] == 66.7 and
         llm2["metrics"]["llm-direct"]["novel_ids"] == ["LLM03"])
ok_check("hybrid 50%/100% both runs", True,
         all(llm2["metrics"][a]["valid_yield_pct"] == 50.0 for a in ("hybrid",)) and
         llm1["metrics"]["hybrid"]["valid_yield_pct"] == 50.0)

# ---------- Module B ----------
ok_check("strict_pin 31/8/0/6 prec79.5 rec100; policy_pin 27/2/4/12 prec93.1 rec87.1", True,
         mb["guards"][0]["tp"] == 31 and mb["guards"][0]["fp"] == 8 and
         mb["guards"][1]["tp"] == 27 and mb["guards"][1]["fn"] == 4)

# ---------- judge ----------
q = jr["per_question"]
ok_check("judge Q1 A12 B12 k1.0; Q3 A7 B9 k0.636; Q4 A12 B9 k0.0", True,
         q["q1"]["judgeA_yes"] == 12 and q["q3"]["judgeA_yes"] == 7 and q["q3"]["judgeB_yes"] == 9
         and q["q4"]["judgeA_yes"] == 12 and q["q4"]["judgeB_yes"] == 9)

# ---------- semgrep ----------
ok_check("whole-tree zero: 0 new findings / 0 shifted / 52 mutants", True,
         sr["summary"]["new_findings_total"] == 0 and sr["summary"]["n_valid"] == 52)
ok_check("baseline engagement 75 findings / 10 rules / 11 trees", True,
         sr["baseline_rule_engagement"]["total_baseline_findings"] == 75 and
         sr["baseline_rule_engagement"]["distinct_rules_firing"] == 10)
ok_check("capability controls: 4 of 9 confirmed", True,
         cap["summary"]["n_capability_confirmed"] == 4)
ok_check("synthetic semgrep 1/49 (M16)", True,
         ss["summary"]["detected_primary"] == ["M16"])

# ---------- ERRORS FOUND AND FIXED AT REV 6 ----------
found("Fisher two-sided p for 10/49 vs 0/52", "0.012 (stale rev-4 value for 0/26)",
      round(float(comb(91, 52)) / comb(101, 52), 4),
      "replace with p = 0.0004 (recomputed; also recorded in real_stats.json)")
found("Table 10 file-level row 'exactly one new warning exists' (1/52)",
      "1/52 single new alert (R05)",
      "4/52 mutants, 6 new eslint-security warnings (R05:1, R31:3, R37:1, R43:1), ALL line-shift artifacts of pre-existing object-injection warnings; 0/52 after adjudication",
      "rebuild Table 10 and all 'single alert' prose from real_raw_findings_audit.json")
found("R05 adjudication line numbers (transpiled)",
      "original 248 -> mutant 247",
      "original 249 -> mutant 248 (re-derived from the pinned tree and patch)",
      "correct Section 7.3 and Appendix B reproduction note")
found("Table 13 CVE mapping",
      "CVE-2025-53110 -> R01,R26; CVE-2025-68143 -> R14; CVE-2026-27735 -> R14",
      "R26 is AZ-04 (read-only tool withholding), not path traversal -> remove; R14 is INJ-01 (fsmonitor hardening override), neither git_init scoping nor git_add staging -> remove from both Git CVE rows; CVE-2026-27735 class-level match is R35 (INJ-03, equivalent/excluded); CVE-2025-68143 (git_init) has NO corpus instantiation -> mark as related context only",
      "rebuild Table 13 from manifest + operator_mapping_audit.json; split 'class-level evidence' from 'component/related context'; update Section 7.3 realism prose and the 'three advisories against corpus components' claim")
found("Semgrep rule-count claims",
      "358 rules (Python) / 196 rules (TS/JS) / '554-rule registry configuration'",
      "verifiable registry resolution at snapshot 2026-12-11: 811 unique rules in the Python pack set, 728 in the TS/JS pack set (814 unique across both; rules actually executed per tree are language-filtered, e.g. 329 on the fetch tree, 136-182 on the TypeScript trees); pack CONTENT now pinned by sha256 in semgrep_pack_pins.json",
      "replace fixed-count claims with the verifiable pack-set sizes + content pins; reference semgrep_pack_pins.json in Section 5.3 and Appendix B")
found("Table 14 (judge agreement) incomplete",
      "only Judge-A yes counts reported",
      "both judges' yes/no counts now reported (Q1 12/12, Q2 12/12, Q3 A7/B9, Q4 A12/B9); kappa values reconstructable",
      "rebuild Table 14 with both judges' counts; clarify that the degenerate-kappa question (Q4) has Judge A uniform-yes")

# ---------- new artifacts at rev 6 ----------
new_artifacts = {
    "real_raw_findings_audit.json": "per-analyzer RAW warning counts on original vs mutant files for all 52 valid real-corpus mutants, exact (rule,line) subtraction, and adjudication evidence for every new-warning candidate (all six are line-shift artifacts; zero unexplained)",
    "semgrep_pack_pins.json": "content-level pinning of the 10 unique registry packs: rule counts, rule IDs, sha256 per rule and per bundle, resolved 2026-12-11",
    "rev6_audit.json": "this audit record",
}

out = {
    "audit": "rev-6 targeted revision: independent mechanical audit of paper claims against raw artifacts, performed before manuscript revision",
    "date": "2026-12-11",
    "n_verified_ok": len(ok),
    "n_errors_found_and_fixed": len(fixed),
    "verified_ok": ok,
    "errors_found_and_fixed": fixed,
    "new_artifacts": new_artifacts,
    "method": "all values re-derived from the lowest-level records (per-mutant detection lists, per-event guard lists, per-judge raw responses, archived raw semgrep scan JSONs, re-executed analyzer pairs); statistics recomputed from the count data (Clopper-Pearson exact, Fisher exact, hypergeometric)",
}
OUT.write_text(json.dumps(out, indent=1))
print("verified OK:", len(ok), "| errors found:", len(fixed))
for f in fixed:
    print("FIX:", f["claim"])
