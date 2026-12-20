#!/usr/bin/env python3
"""Generate LaTeX tables v2 for the extension experiments."""
import json
import os

RES = "/home/z/my-project/download/results"
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "paper_v2")

real = json.load(open(f"{RES}/real_results.json"))
inv = json.load(open("/home/z/my-project/mcp-mutation-lab/corpus/real/inventory.json"))
qual = json.load(open(f"{RES}/operator_quality.json"))
llm = json.load(open(f"{RES}/llm_mutants.json"))
mod = json.load(open(f"{RES}/moduleb_results.json"))
rob = json.load(open(f"{RES}/robustness.json"))
judge = json.load(open(f"{RES}/judge_review.json"))
vm = json.load(open(f"{RES}/version_matrix.json"))
stats = json.load(open(f"{RES}/stats_v2.json"))

def w(name, text):
    open(os.path.join(OUT, name), "w").write(text)
    print("wrote", name)

# ---------------- real corpus inventory summary
rows = []
for s in inv:
    if s["loc"] == 0:
        continue
    rows.append("%s & %s & %d & %s & %s \\\\" % (
        s["id"].replace("_", "\\_"), s["language"], s["loc"], s["domain"],
        ", ".join(c.replace("_", "\\_") for c in s["control_classes"][:5]) or "--"))
w("tab_realcorpus.tex",
  "\\footnotesize\n\\setlength{\\tabcolsep}{3.5pt}\n\\begin{longtable}{@{}llrlp{6.8cm}@{}}\n\\caption{Real-world corpus: 16 servers cloned and pinned from public repositories (LOC counts source files only).}\n\\label{tab:realcorpus}\\\\\n\\toprule\nServer & Lang. & LOC & Domain & Control classes detected \\\\\n\\midrule\n"
  + "\n".join(rows)
  + "\n\\bottomrule\n\\end{longtable}\n")

# ---------------- real mutants
rows = []
for m in real["mutants"]:
    ev = {"canary_content": "canary file read", "marker_file": "marker file written",
          "argv_record": "forbidden argv recorded", "db_row": "unauthorized row written",
          "http_canary": "loopback canary fetched"}.get(m.get("evidence", "")) or m["scenario"]
    det = ", ".join(d["analyzer"] for d in m["detections"]) or "none"
    ev = ev.replace("_", "\\_")
    rows.append("%s & %s & %s & %s & %s & %s \\\\" % (
        m["id"], m["operator"], m["server"].replace("_", "\\_"),
        (m["title"].split(" removed")[0].split(" disabled")[0][:44]).replace("_", "\\_"),
        ev, det))
w("tab_realmutants.tex",
  "\\footnotesize\n\\begin{longtable}{@{}llllp{4.2cm}l@{}}\n\\caption{Runtime-validated operator instantiations on real servers.}\n\\label{tab:realmutants}\\\\\n\\toprule\nID & Op. & Server & Control mutated & Violation evidence & Detected \\\\\n\\midrule\n"
  + "\n".join(rows)
  + "\n\\bottomrule\n\\end{longtable}\n")

# ---------------- generation strategies
m = llm["metrics"]
rows = []
for strat, name in [("rule-based", "Rule-based (catalog)"), ("llm-direct", "LLM-direct"), ("hybrid", "Hybrid (LLM + engine)")]:
    v = m[strat]
    rows.append("%s & %d & %d & %.0f\\%% & %d & %.0f\\%% & %.1f\\,s & %d \\\\" % (
        name, v["proposals"], v["valid"], v["valid_yield_pct"], v["novel_by_line_window"],
        v["analyzer_evasion_pct"], v["avg_wall_s"], v["tokens_per_valid"]))
w("tab_generation.tex",
  "\\begin{tabular}{@{}lrrrrrrr@{}}\n\\toprule\n"
  "Strategy & Prop. & Valid & Yield & Novel & Evasion & Wall/prop & Tok./valid \\\\\n\\midrule\n"
  + "\n".join(rows)
  + "\n\\bottomrule\n\\end{tabular}\n")

# ---------------- applicability per family
fams = {}
for op, a in qual["applicability"].items():
    fam = op.split("-")[0] if not op.startswith("EXT") else "EXT"
    f = fams.setdefault(fam, {"compat": [], "inst": 0})
    f["compat"].append(a["servers_with_compatible_control"])
    f["inst"] += len(a["instantiated_mutants"])
rows = []
for fam in ["AUTH", "AZ", "INJ", "SCH", "PRT", "EXT"]:
    f = fams.get(fam, {"compat": [0], "inst": 0})
    rows.append("%s & %d & %.1f & %d & %s \\\\" % (
        fam, len(f["compat"]), sum(f["compat"]) / max(len(f["compat"]), 1),
        f["inst"], "yes" if f["inst"] else "no"))
w("tab_applicability.tex",
  "\\begin{tabular}{@{}lrrrl@{}}\n\\toprule\n"
  "Family & Ops & Avg.\\ servers w/\\ compatible control & Instantiated mutants & Runtime-validated \\\\\n\\midrule\n"
  + "\n".join(rows)
  + "\n\\bottomrule\n\\end{tabular}\n")

# ---------------- version matrix
counts = vm["class_counts"]
examples = {cls: [] for cls in counts}
for op, info in vm["operator_dependence_matrix"].items():
    examples[info["class"]].append(op)
rows = []
desc = {"independent": "operator semantics survive both profiles unchanged",
        "mechanism_relocated": "control intent preserved; enforcement mechanism moves (stateless core, resultType, subscription model)",
        "preserved_heightened": "threat remains and grows (replay without sessions; cached tools/list drift windows)"}
for cls in ["independent", "mechanism_relocated", "preserved_heightened"]:
    rows.append("%s & %d & %s & %s \\\\" % (
        cls.replace("_", "\\_"), counts.get(cls, 0),
        ", ".join(sorted(examples[cls]))[:70].replace("_", "\\_"),
        desc[cls]))
w("tab_version.tex",
  "\\begin{tabular}{@{}lp{2.2cm}p{4.4cm}p{5.4cm}@{}}\n\\toprule\n"
  "Class & Ops & Operators & Rationale \\\\\n\\midrule\n"
  + "\n".join(rows)
  + "\n\\bottomrule\n\\end{tabular}\n")

# ---------------- module b v2
g = {x["mode"]: x for x in mod["guards"]}
rows = []
for mode in ["strict_pin", "policy_pin"]:
    x = g[mode]
    rows.append("%s & %d & %d & %d & %d & %d & %.1f\\%% & %.1f\\%% & %.1f & %.1f\\,\\textmu s \\\\" % (
        mode.replace("_", "\\_"), x["events"], x["tp"], x["fp"], x["fn"], x["tn"],
        x["precision"], x["recall"], x["f1"], x["avg_check_ms"]))
scan = mod["poisoning_scanner"]
w("tab_moduleb_v2.tex",
  "\\begin{tabular}{@{}lrrrrrrrrr@{}}\n\\toprule\n"
  "Policy & Events & TP & FP & FN & TN & Prec. & Rec. & F1 & Check \\\\\n\\midrule\n"
  + "\n".join(rows)
  + "\n\\bottomrule\n\\end{tabular}\n\n\n"
  "\\begin{tabular}{@{}lrrr@{}}\n\\toprule\n"
  "Scanner corpus & $N$ & Detected & Recall \\\\\n\\midrule\n"
  "Keyword-pattern poisoning & %d & %d & %.0f\\%% \\\\\n"
  "Semantic (keyword-free) poisoning & %d & %d & %.0f\\%% \\\\\n"
  "\\bottomrule\n\\end{tabular}\n" % (
      scan["poisoned_descriptions"], scan["tp"], scan["recall"],
      scan["semantic_poisoned_descriptions"], scan["semantic_tp"], scan["semantic_recall"]))

# ---------------- matching sensitivity
sens = rob["matching_sensitivity"]
rows = []
names = {"P1": "Enclosing function, line $\\pm 6$, or tool mention (main protocol)",
         "P2": "Enclosing function only", "P3": "Line $\\pm 3$ only", "P4": "Any new finding in file (loosest)"}
for p in ["P1", "P2", "P3", "P4"]:
    u = sens[p]["union"]
    rows.append("%s & %d/%d & %.1f\\%% & %s \\\\" % (
        names[p], u["detected"], u["n"], u["score"],
        ", ".join("%s %.1f" % (a.split("-")[0] if a != "mcp-seclint" else "MCP-SecLint", v["score"])
                  for a, v in sens[p]["per_analyzer"].items())))
w("tab_sensitivity.tex",
  "\\begin{tabular}{@{}p{7.2cm}llp{4.6cm}@{}}\n\\toprule\n"
  "Attribution policy & Detected & Union & Per-analyzer \\\\\n\\midrule\n"
  + "\n".join(rows)
  + "\n\\bottomrule\n\\end{tabular}\n")

# ---------------- judge agreement
pq = judge["per_question"]
qnames = {"q1": "Q1 security-relevant", "q2": "Q2 single property", "q3": "Q3 plausible real defect", "q4": "Q4 scenario consistent"}
rows = []
for q in ["q1", "q2", "q3", "q4"]:
    x = pq[q]
    rows.append("%s & %d/%d & %.0f\\%% & %.2f \\\\" % (qnames[q], x["judgeA_yes"], x["n"], x["agree_pct"], x["kappa"]))
w("tab_judges.tex",
  "\\begin{tabular}{@{}lrrr@{}}\n\\toprule\n"
  "Rubric question & Judge-A yes & Agreement & Cohen's $\\kappa$ \\\\\n\\midrule\n"
  + "\n".join(rows)
  + "\n\\bottomrule\n\\end{tabular}\n")

# ---------------- cluster bootstrap summary
cb = stats["cluster_bootstrap_by_server"]
iid = stats["iid_bootstrap"]
rows = []
for a in ["mcp-seclint", "sec-lint-lite", "flow-lite", "contract-checker", "union"]:
    iv = iid[a]["iid_ci95"]; cv = cb[a]
    rows.append("%s & %s & [%s, %s] \\\\" % (
        a.replace("mcp-seclint", "MCP-SecLint").replace("sec-lint-lite", "SecLintLite")
        .replace("flow-lite", "FlowLite").replace("contract-checker", "ContractChecker").replace("union", "Union (static)"),
        "[%.1f, %.1f]" % (iv[0], iv[1]), "%.1f" % cv[0], "%.1f" % cv[1]))
w("tab_cluster_ci.tex",
  "\\begin{tabular}{@{}lll@{}}\n\\toprule\n"
  "Analyzer & iid bootstrap 95\\% CI & server-clustered 95\\% CI \\\\\n\\midrule\n"
  + "\n".join(rows)
  + "\n\\bottomrule\n\\end{tabular}\n")

# ---------------- ablation
ab = rob["family_ablation"]
rows = []
for fam in ["none", "AUTH", "AZ", "INJ", "SCH", "PRT"]:
    x = ab[fam]
    rows.append("%s & %d & %d & %.1f\\%% \\\\" % (
        "no ablation" if fam == "none" else "without " + fam, x["n"], x["union_detected"], x["score"]))
w("tab_ablation.tex",
  "\\begin{tabular}{@{}lrrr@{}}\n\\toprule\n"
  "Mutant set & $n$ & Detected & Union score \\\\\n\\midrule\n"
  + "\n".join(rows)
  + "\n\\bottomrule\n\\end{tabular}\n")

cl = json.load(open(f"{RES}/cross_language.json"))
rows = []
for pair in cl["matched_pairs"]:
    langs = [k for k in pair if k != "property"]
    cells = [pair["property"].replace("_", "\\_")]
    for lang in ["python", "javascript", "typescript"]:
        if lang in pair:
            cells.append("%d/%d (%.1f\\%%)" % (pair[lang]["detected"], pair[lang]["n"], pair[lang]["score_pct"]))
    rows.append(" & ".join(cells) + " \\\\")
w("tab_crosslang.tex",
  "\\begin{tabular}{@{}p{6.4cm}lll@{}}\n\\toprule\n"
  "Matched security property & Python & JavaScript & TypeScript \\\\\n\\midrule\n"
  + "\n".join(rows)
  + "\n\\bottomrule\n\\end{tabular}\n")

print("all tables written")
