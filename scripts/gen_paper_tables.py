#!/usr/bin/env python3
"""Generate LaTeX table fragments for the paper directly from the results
JSON and the operator catalog (no hand-typed numbers)."""
import json
import os

LAB = "/home/z/my-project/mcp-mutation-lab"
OUT = "/home/z/my-project/scripts/paper"
doc = json.load(open(os.path.join(LAB, "experiments/results/full/pilot_results.json")))
moduleb = json.load(open(os.path.join(LAB, "experiments/results/moduleb/moduleb_results.json")))
stats = doc["metrics"]["statistics"]

NL = chr(10)
ROW = " \\\\" + NL


def esc(text):
    return (str(text).replace("\\", "\\textbackslash{}").replace("&", "\\&")
            .replace("%", "\\%").replace("_", "\\_").replace("#", "\\#")
            .replace(">", "\\textgreater{}").replace("<", "\\textless{}"))


def ttbrk(text):
    """\\texttt with break points allowed after underscores."""
    return "\\texttt{" + esc(text).replace("\\_", "\\_\\allowbreak{}") + "}"


RAGGED = ">{\\raggedright\\arraybackslash}X"


# ---------------------------------------------------------- results table
ANALYZER_NAMES = {
    "mcp-seclint": "MCP-SecLint (real)",
    "sec-lint-lite": "SecLintLite (rules)",
    "flow-lite": "FlowLite (data-flow)",
    "contract-checker": "ContractChecker (schema)",
    "dyn-probe": "DynProbe (ceiling)",
}
rows = []
for aid, name in ANALYZER_NAMES.items():
    s = doc["metrics"]["per_analyzer"][aid]
    ci = stats["per_analyzer_ci95"][aid]["score_ci95"]
    rows.append((name, s["applicable_valid_mutants"], s["detected"],
                 "%.1f" % s["mutation_score"], "[%.1f, %.1f]" % tuple(ci),
                 "%.1f" % s["precision"] if s["precision"] is not None else "--",
                 "%.1f" % s["f1"] if s["f1"] is not None else "--",
                 "%d" % s["false_positives_baseline"],
                 "%.1f" % s["avg_runtime_ms"],
                 "%.1f" % s["severity_accuracy"] if s["severity_accuracy"] is not None else "--"))
u = doc["metrics"]["union"]
uci = stats["union_ci95"]
rows.append((esc("Union of static analyzers"), u["valid_primary_mutants"],
            u["detected_by_any"], "%.1f" % u["overall_mutation_score"],
            "[%.1f, %.1f]" % tuple(uci), "--", "--", "--", "--", "--"))

with open(os.path.join(OUT, "tab_results.tex"), "w", encoding="utf-8") as fh:
    fh.write("\\begin{tabular}{l r r r l r r r r r}" + NL + "\\toprule" + NL)
    fh.write("Analyzer & $n$ & kill & score & CI95 & P & F1 & FP$_{base}$ & ms & sev" + ROW)
    fh.write("\\midrule" + NL)
    for row in rows:
        fh.write(" & ".join(str(c) for c in row) + ROW)
    fh.write("\\bottomrule" + NL + "\\end{tabular}" + NL)

# ---------------------------------------------------------- McNemar table
with open(os.path.join(OUT, "tab_mcnemar.tex"), "w", encoding="utf-8") as fh:
    fh.write("\\begin{tabularx}{\\textwidth}{" + RAGGED + " r r r}" + NL + "\\toprule" + NL)
    fh.write("Analyzer pair (A vs.\\ B) & only-A & only-B & $p$ (exact McNemar)" + ROW)
    fh.write("\\midrule" + NL)
    for pair in stats["mcnemar_pairwise"]:
        a = ANALYZER_NAMES[pair["analyzers"][0]].split(" (")[0]
        b = ANALYZER_NAMES[pair["analyzers"][1]].split(" (")[0]
        fh.write("%s vs.\\ %s & %d & %d & %.3f" % (a, b, pair["only_a"], pair["only_b"],
                                                   pair["p_value"]) + ROW)
    fh.write("\\bottomrule" + NL + "\\end{tabularx}" + NL)

# ---------------------------------------------------------- operator catalog
CATALOG_DIR = os.path.join(LAB, "operators", "catalog")
ORDER = ["AUTH-01", "AUTH-02", "AUTH-03", "AUTH-04", "AZ-01", "AZ-02", "AZ-03", "AZ-04",
         "INJ-01", "INJ-02", "INJ-03", "INJ-04", "SCH-01", "SCH-02", "SCH-03", "SCH-04",
         "PRT-01", "PRT-02", "PRT-03", "PRT-04", "EXT-TOK-01"]
ops = [json.load(open(os.path.join(CATALOG_DIR, oid + ".json"))) for oid in ORDER]
with open(os.path.join(OUT, "tab_operators.tex"), "w", encoding="utf-8") as fh:
    fh.write("\\begin{table}[htbp]" + NL)
    fh.write("\\centering" + NL)
    fh.write("\\caption{Operator catalog. All operators are implemented in the artifact; EXT-TOK-01 is the extension operator.}" + NL)
    fh.write("\\label{tab:operators}" + NL)
    fh.write("\\footnotesize" + NL)
    fh.write("\\setlength{\\tabcolsep}{3pt}" + NL)
    fh.write("\\begin{tabularx}{\\textwidth}{l " + RAGGED + " l l}" + NL + "\\toprule" + NL)
    fh.write("ID & Transformation target & \\texttt{action} & Property / status" + ROW)
    fh.write("\\midrule" + NL)
    for op in ops:
        action = op["transformation"].get("action", "")
        target = op["transformation"].get("target", "")
        status = "impl." if op["operator_id"] != "EXT-TOK-01" else "ext."
        prop = str(op["security_property"]).split(" ")[0]
        fh.write("%s & %s & %s & %s / %s" % (
            op["operator_id"], esc(op.get("name", "")) + " " + ttbrk(target),
            ttbrk(action), esc(prop), status) + ROW)
    fh.write("\\bottomrule" + NL + "\\end{tabularx}" + NL + "\\end{table}" + NL)

# ---------------------------------------------------------- mutant inventory
DETECTOR_NAMES = dict(ANALYZER_NAMES)
with open(os.path.join(OUT, "tab_mutants.tex"), "w", encoding="utf-8") as fh:
    fh.write("\\footnotesize" + NL)
    fh.write("\\setlength{\\tabcolsep}{3pt}" + NL)
    fh.write("\\begin{longtable}{l l l l l l}" + NL)
    fh.write("\\caption{Mutant inventory: 50 mutants across all 21 operators. All 50 are oracle-VALID; ``--'' means no static analyzer detected the mutant.}" + NL)
    fh.write("\\label{tab:mutants}\\\\" + NL)
    fh.write("\\toprule" + NL)
    fh.write("ID & Operator & Server & Family & Status & Detected by" + ROW)
    fh.write("\\midrule" + NL)
    fh.write("\\endfirsthead" + NL + "\\toprule" + NL)
    fh.write("ID & Operator & Server & Family & Status & Detected by" + ROW)
    fh.write("\\midrule" + NL)
    fh.write("\\endhead" + NL)
    for m in doc["mutants"]:
        dets = ", ".join(DETECTOR_NAMES[d["analyzer"]].split(" (")[0] for d in m["detections"]) or "--"
        fh.write("%s & %s & %s & %s & %s & %s" % (
            m["id"], m["operator"], esc(m["server"]), m["category"], m["status"],
            esc(dets)) + ROW)
    fh.write("\\bottomrule" + NL + "\\end{longtable}" + NL)

# ---------------------------------------------------------- module B table
with open(os.path.join(OUT, "tab_moduleb.tex"), "w", encoding="utf-8") as fh:
    fh.write("\\begin{tabularx}{\\textwidth}{" + RAGGED + " r r r r r r}" + NL + "\\toprule" + NL)
    fh.write("Configuration & events & TP & FP & FN & P (\\%) & R (\\%)" + ROW)
    fh.write("\\midrule" + NL)
    for g in moduleb["guards"]:
        fh.write("%s & %d & %d & %d & %d & %s & %s" % (
            esc(g["mode"]), g["events"], g["tp"], g["fp"], g["fn"],
            g["precision"], g["recall"]) + ROW)
    ps = moduleb["poisoning_scanner"]
    fh.write("poisoning scanner (standalone) & %d & %d & %d & -- & %s & %s" % (
        ps["benign_descriptions"] + ps["poisoned_descriptions"], ps["tp"], ps["fp"],
        ps["precision"], ps["recall"]) + ROW)
    fh.write("\\bottomrule" + NL + "\\end{tabularx}" + NL)

print("wrote tab_results / tab_mcnemar / tab_operators / tab_mutants / tab_moduleb")
