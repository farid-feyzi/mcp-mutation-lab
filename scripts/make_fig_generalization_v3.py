"""Regenerate fig_generalization with the Semgrep row and corrected 26-mutant label.
Writes to all three artifact locations. English-only figure (DejaVu Sans).
"""
import json
import os
import shutil

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

RES = "/home/z/my-project/download/results"
OUTS = ["/home/z/my-project/download/figures",
        "/home/z/my-project/mcp-mutation-lab/scripts/paper_v2/figures",
        "/home/z/my-project/mcp-mutation-lab/download/paper-sources/figures"]

plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 11,
                     "axes.edgecolor": "#666666", "axes.linewidth": 0.8})
BLUE, RED = "#2563eb", "#dc2626"

def style_axes(ax):
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.grid(axis="y", linestyle="--", linewidth=0.5, alpha=0.25)
    ax.set_axisbelow(True)

gen = json.load(open(f"{RES}/cross_language.json"))
sgr = json.load(open(f"{RES}/semgrep_real.json"))
sgs = json.load(open(f"{RES}/semgrep_synthetic.json"))
pa = gen["generalization"]["per_analyzer"]

rows = [("sec-lint-lite", "SecLintLite"), ("flow-lite", "FlowLite"),
        ("contract-checker", "ContractChecker"), ("mcp-seclint", "MCP-SecLint"),
        ("bandit", "Bandit (real)"), ("eslint-security", "eslint-security (real)"),
        ("semgrep", "Semgrep (real, whole-tree)")]
dev, test = [], []
for k, _ in rows:
    if k == "semgrep":
        dev.append(round(sgs["summary"]["rate_primary"] * 100, 1))  # 1/49 = 2.0
        n_det = len(sgr["summary"]["detected_strict"])
        n_valid = sgr["summary"]["n_valid"]
        test.append(round(100.0 * n_det / n_valid, 1))  # 0/26 = 0.0
    else:
        dev.append(pa[k]["dev_score"] if pa[k]["dev_n"] else 0)
        test.append(pa[k]["test_score"])

fig, ax = plt.subplots(figsize=(6.9, 3.1), constrained_layout=True)
xs = range(len(rows))
w = 0.38
b1 = ax.bar([x - w / 2 for x in xs], dev, w, color=BLUE,
            label="dev: synthetic corpus (49 primary mutants)")
b2 = ax.bar([x + w / 2 for x in xs], test, w, color=RED,
            label="test: real corpus (26 valid mutants)")
for b in list(b1) + list(b2):
    v = b.get_height()
    if v > 0:
        ax.text(b.get_x() + b.get_width() / 2, v + 0.6, "%.1f" % v, ha="center", fontsize=8)
ax.set_xticks(list(xs))
ax.set_xticklabels([n for _, n in rows], rotation=14, ha="right", fontsize=9)
ax.set_ylabel("mutation score (%)")
ax.set_ylim(0, 32)
style_axes(ax)
ax.legend(frameon=False, loc="upper right", fontsize=8.5)
for o in OUTS:
    os.makedirs(o, exist_ok=True)
    fig.savefig(f"{o}/fig_generalization.png", dpi=200)
plt.close(fig)
print("fig_generalization.png written to", OUTS)
print("dev:", dev, "| test:", test)
