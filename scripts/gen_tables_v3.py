"""Regenerate paper tables + figure data for the expanded real corpus (25 valid / 29 instantiations).

Outputs (paper_v2/):
  tab_realmutants.tex  - all 29 instantiations w/ status + evidence channel
  tab_realcorpus.tex   - 17 inventoried servers, prepared/inventory split
  tab_applicability.tex- family-level operator quality (updated)
  tab_realapplic.tex   - NEW: per-analyzer applicability matrix on the real corpus
  tab_realstats.tex    - NEW: real-corpus result summary (families, CIs, power)
Also updates: inventory.json (+filesystem-py), cross_language.json (generalization).
"""
import json
from pathlib import Path

LAB = Path("/home/z/my-project/mcp-mutation-lab")
RES = Path("/home/z/my-project/download/results")
PAPER = Path("/home/z/my-project/scripts/paper_v2")

real = json.load(open(RES / "real_results.json"))
stats = json.load(open(RES / "real_stats.json"))
qual = json.load(open(RES / "operator_quality.json"))
mapping = json.load(open(RES / "operator_mapping_audit.json"))

# ---------------- 0. inventory.json += filesystem-py ----------------
inv_path = LAB / "corpus" / "real" / "inventory.json"
inv = json.load(open(inv_path))
if not any(s["id"] == "filesystem-py" for s in inv):
    inv.append({"id": "filesystem-py", "loc": 1284,
                "control_classes": ["path-validation", "output-filter"],
                "repo": "javillegasna/filesystem", "lang": "python"})
    inv_path.write_text(json.dumps(inv, indent=1))
    print("inventory.json: added filesystem-py")

# ---------------- 1. cross_language.json generalization update ----------------
cl_path = RES / "cross_language.json"
cl = json.load(open(cl_path))
pa = stats["per_analyzer"]
cl["generalization"]["test_real"] = {
    "python": {"n": 6, "union_score": 0.0},
    "typescript": {"n": 19, "union_score": 0.0},
}
cl["generalization"]["per_analyzer"] = {
    a: {
        "dev_detected": v.get("dev_detected"),
        "dev_n": v.get("dev_n"),
        "dev_score": v.get("dev_score"),
        "test_detected": pa[a]["detected"],
        "test_n": pa[a]["applicable_n"],
        "test_score": pa[a]["score"],
    } for a, v in cl["generalization"]["per_analyzer"].items() if a in pa
}
cl["generalization"]["note"] = ("test side expanded 2026-12-10: 25 oracle-valid mutants "
                                "(19 TypeScript, 6 Python) on 10 runtime-prepared servers")
cl_path.write_text(json.dumps(cl, indent=1))
print("cross_language.json generalization updated")

# ---------------- 2. tab_realmutants.tex (29 rows) ----------------
EVI_SHORT = {"canary_content": "canary read", "marker_file": "marker file",
             "argv_record": "argv record", "db_row": "db write", "secret_payload": "secret leak",
             "response_text": "response text", "http_canary": "http canary",
             "http_status": "http status", "db_state": "db state",
             "response_size": "resp. size", "liveness_bound": "timeout bound",
             "result_count": "result count"}
rows = []
for m in sorted(real["mutants"], key=lambda x: x["id"]):
    st = "valid" if m["status"] == "VALID" else "equiv."
    ev = EVI_SHORT.get(m.get("oracle") and mapping["mutants"] and "x", m.get("_"))
    ev = EVI_SHORT.get(next(r["evidence_channel"] for r in mapping["mutants"] if r["id"] == m["id"]), "—")
    title = m["title"].replace("read_query SELECT-only policy removed", "SELECT-only policy guard removed")
    title = title.replace("write_query statement-type guard removed", "write statement-type guard removed")
    title = title.replace("export_query SELECT-only policy removed", "export SELECT-only guard removed")
    if len(title) > 46:
        title = title[:44] + "…"
    rows.append(f"{m['id']} & {m['operator']} & {m['server'].replace('desktop-commander','desktop-cmdr.')} & "
                f"{title} & {ev} & {st} & none \\\\")
tex = r"""\footnotesize
\setlength{\tabcolsep}{3pt}
\begin{longtable}{@{}llllp{5.4cm}ll@{}}
\caption{Operator instantiations on real MCP servers (29 attempted, 25 oracle-valid,
4 equivalent and excluded from scores). Every valid mutant passed the same four-gate
oracle as the synthetic corpus; ``Detected'' lists analyzers whose warnings match the
mutated site (none did). Operator labels are cross-checked against the catalog;
two earlier mislabels (R01, R04 as INJ-04) are corrected to INJ-03.}
\label{tab:realmutants}\\
\toprule
ID & Op. & Server & Control mutated & Evidence & Status & Detected \\
\midrule
\endfirsthead
\toprule
ID & Op. & Server & Control mutated & Evidence & Status & Detected \\
\midrule
\endhead
\bottomrule
\endfoot
""" + "\n".join(rows) + "\n\\end{longtable}\n"
(PAPER / "tab_realmutants.tex").write_text(tex)
print("tab_realmutants.tex: 29 rows")

# ---------------- 3. tab_realcorpus.tex (17 servers + prepared marker) ----------------
inv_by_id = {s["id"]: s for s in inv}
prepared = {s["id"] for s in real["corpus_servers"]}
inv_only = set(real.get("inventory_only_servers", [])) | {"postgres"}
srv_rows = []
for s in inv:
    if s["id"] == "postgres":
        continue
    marker = "yes" if s["id"] in prepared else "inv."
    loc = s["loc"]
    dom = inv_by_id[s["id"]].get("domain", "")
    dom_map = {"fetch": "API/network", "git": "Repository ops", "sqlite": "Database",
               "mysql-mcp": "Database", "filesystem": "File management",
               "memory": "File management", "everything": "Reference/protocol",
               "puppeteer": "Browser", "slack": "API integration", "github": "API integration",
               "gdrive": "API integration", "desktop-commander": "File+shell",
               "mcp-commands": "Shell/exec", "kubernetes": "Shell/cluster",
               "airtable": "API integration", "db-server-xa": "Database",
               "filesystem-py": "File management"}
    dom = dom_map.get(s["id"], dom or "—")
    classes = ", ".join(s["control_classes"][:4]) + (", …" if len(s["control_classes"]) > 4 else "")
    srv_rows.append(f"{s['id'].replace('desktop-commander','desktop-cmdr.').replace('mcp-commands','commands')} & "
                    f"{'py' if s.get('lang','ts')=='python' else 'ts'} & {marker} & {loc} & {dom} & {classes} \\\\")
tex = r"""\footnotesize
\setlength{\tabcolsep}{3pt}
\begin{longtable}{@{}llrllp{5.6cm}@{}}
\caption{Real-world corpus: 17 servers inventoried from 8 public repositories at
pinned commits (LOC counts source files only). ``Runtime'' = prepared as an isolated
build tree used for oracle-validated mutations (10 servers, 6 distinct GitHub
projects); ``inv.'' = inventory-only (no runtime-validatable control or external
service dependency).}
\label{tab:realcorpus}\\
\toprule
Server & Lang. & Runtime & LOC & Domain & Control classes detected \\
\midrule
\endfirsthead
\toprule
Server & Lang. & Runtime & LOC & Domain & Control classes detected \\
\midrule
\endhead
\bottomrule
\endfoot
""" + "\n".join(srv_rows) + "\n\\end{longtable}\n"
(PAPER / "tab_realcorpus.tex").write_text(tex)
print("tab_realcorpus.tex: 17 servers")

# ---------------- 4. tab_applicability.tex (family quality, updated) ----------------
fam_rows = []
for fam, ops in [("AUTH", ["AUTH-01", "AUTH-02", "AUTH-03", "AUTH-04"]),
                 ("AZ", ["AZ-01", "AZ-02", "AZ-03", "AZ-04"]),
                 ("INJ", ["INJ-01", "INJ-02", "INJ-03", "INJ-04"]),
                 ("SCH", ["SCH-01", "SCH-02", "SCH-03", "SCH-04"]),
                 ("PRT", ["PRT-01", "PRT-02", "PRT-03", "PRT-04"]),
                 ("EXT", ["EXT-TOK-01"])]:
    compat = [qual["applicability"][o]["servers_with_compatible_control"] for o in ops]
    inst = sum(len(qual["applicability"][o]["instantiated_mutants"]) for o in ops)
    inst_ids = [i for o in ops for i in qual["applicability"][o]["instantiated_mutants"]]
    valid_ids = [m["id"] for m in real["mutants"] if m["status"] == "VALID" and m["id"] in inst_ids]
    fam_rows.append(f"{fam} & {len(ops)} & {sum(compat)/len(compat):.1f} & "
                    f"{len(inst_ids)} & {len(valid_ids)} \\\\")
tex = r"""\begin{tabular}{@{}lrrrr@{}}
\toprule
Family & Ops & Avg.\ servers w/\ compatible control & Instantiated & Oracle-valid \\
\midrule
""" + "\n".join(fam_rows) + r"""
\bottomrule
\end{tabular}
"""
(PAPER / "tab_applicability.tex").write_text(tex)
print("tab_applicability.tex updated")

# ---------------- 5. tab_realapplic.tex (per-analyzer applicability matrix, NEW) ----------------
LBL = {"mcp-seclint": ("MCP-SecLint", "real tool"), "eslint-security": ("eslint-plugin-security", "real tool"),
       "bandit": ("Bandit", "real tool"), "sec-lint-lite": ("SecLintLite", "research baseline"),
       "flow-lite": ("FlowLite", "research baseline"), "contract-checker": ("ContractChecker", "research baseline")}
an_rows = []
for a in ["mcp-seclint", "eslint-security", "bandit", "sec-lint-lite", "flow-lite", "contract-checker"]:
    v = pa[a]
    name, cls = LBL[a]
    an_rows.append(f"{name} & {cls} & {v['applicable_n']} & {v['detected']} & {v['score']:.0f}\\% \\\\")
tex = r"""\begin{table}[htbp]
\centering
\caption{Applicability matrix and results on the 25 oracle-valid real-corpus mutants.
Applicability is structural (language-determined): TypeScript mutants are analyzed
after esbuild transpilation; Python mutants natively. No analyzer matched the
mutated site in any mutant.}
\label{tab:realapplic}
\footnotesize
\begin{tabular}{@{}llrrr@{}}
\toprule
Analyzer & Class & Applicable $n$ & Detected & Score \\
\midrule
""" + "\n".join(an_rows) + r"""
\midrule
static union (6) & --- & 25 & 0 & 0\% \\
\bottomrule
\end{tabular}
\end{table}
"""
(PAPER / "tab_realapplic.tex").write_text(tex)
print("tab_realapplic.tex written")

# ---------------- 6. tab_realstats.tex (result summary, NEW) ----------------
fam = stats["family_scores"]
fam_line = " & ".join(
    f"{f} {fam[f]['n']}/{fam[f]['detected']}" for f in ["AUTH", "AZ", "INJ", "SCH", "PRT", "EXT"])
tex = r"""\begin{table}[htbp]
\centering
\caption{Real-corpus results summary (25 valid mutants; union detection 0/25).
Per-family cells show valid $n$ / detected. CI95 is the exact interval for the
union detection rate; clustered bootstrap intervals are $[0,0]$ by zero-invariance
across all 10 servers.}
\label{tab:realstats}
\footnotesize
\begin{tabular}{@{}lrr@{}}
\toprule
Metric & Value \\
\midrule
Instantiations attempted / oracle-valid / equivalent & 29 / 25 / 4 \\
Union detection (strict site matching) & 0/25 = 0\% (CI95 $[0.0, 13.7]$) \\
Minimum detectable true rate at 95\% & 11.3\% (see power note) \\
Families (valid $n$ / detected): """ + fam_line + r""" \\
Languages: TypeScript 19, Python 6 & 0/19, 0/6 \\
Servers (valid $n$): filesystem 3, desktop-cmdr.\ 2, kubernetes 7, db-server-xa 3, fetch 2, sqlite 1, git 1, everything 2, commands 2, filesystem-py 2 & 0 detected \\
Distinct GitHub projects & 6 (5 servers from the \code{servers} monorepo family) \\
\bottomrule
\end{tabular}
\end{table}
"""
(PAPER / "tab_realstats.tex").write_text(tex)
print("tab_realstats.tex written")
print("ALL TABLES DONE")
