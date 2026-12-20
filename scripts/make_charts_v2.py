#!/usr/bin/env python3
"""Paper figures v2 (English) — extension experiments.

Generates: fig_generalization, fig_generation, fig_moduleb_v2, fig_matching,
fig_applicability from the extension-results JSONs. Same chart style as v1.
"""
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
RES = "/home/z/my-project/download/results"
OUT = os.path.join(HERE, "paper_v2", "figures")
os.makedirs(OUT, exist_ok=True)

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 11,
    "axes.edgecolor": "#666666",
    "axes.linewidth": 0.8,
})

BLUE = "#2563eb"
LIGHT = "#93c5fd"
RED = "#dc2626"
GREEN = "#16a34a"
GRAY = "#9ca3af"
AMBER = "#d97706"
VIOLET = "#7c3aed"
DARK = "#1e3a8a"

def style_axes(ax, xgrid=False, ygrid=True):
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    if xgrid:
        ax.grid(axis="x", linestyle="--", linewidth=0.5, alpha=0.25)
    if ygrid:
        ax.grid(axis="y", linestyle="--", linewidth=0.5, alpha=0.25)
    ax.set_axisbelow(True)

gen = json.load(open(f"{RES}/cross_language.json"))
llm = json.load(open(f"{RES}/llm_mutants.json"))
moduleb = json.load(open(f"{RES}/moduleb_results.json"))
rob = json.load(open(f"{RES}/robustness.json"))
qual = json.load(open(f"{RES}/operator_quality.json"))

# ---------------------------------------------- fig: generalization
pa = gen["generalization"]["per_analyzer"]
rows = [("sec-lint-lite", "SecLintLite"), ("flow-lite", "FlowLite"),
        ("contract-checker", "ContractChecker"), ("mcp-seclint", "MCP-SecLint"),
        ("bandit", "Bandit (real)"), ("eslint-security", "eslint-security (real)")]
fig, ax = plt.subplots(figsize=(6.6, 3.0), constrained_layout=True)
xs = range(len(rows))
dev = [pa[k]["dev_score"] if pa[k]["dev_n"] else 0 for k, _ in rows]
test = [pa[k]["test_score"] for k, _ in rows]
w = 0.38
b1 = ax.bar([x - w / 2 for x in xs], dev, w, color=BLUE, label="dev: synthetic corpus (49 mutants)")
b2 = ax.bar([x + w / 2 for x in xs], test, w, color=RED, label="test: real corpus (25 valid mutants)")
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
fig.savefig(f"{OUT}/fig_generalization.png", dpi=200)
plt.close(fig)

# ---------------------------------------------- fig: generation strategies
m = llm["metrics"]
strats = [("rule-based", "Rule-based\n(catalog)"), ("llm-direct", "LLM-direct"),
          ("hybrid", "Hybrid\n(LLM + engine)")]
yield_ = [m[s]["valid_yield_pct"] for s, _ in strats]
evas = [m[s]["analyzer_evasion_pct"] for s, _ in strats]
novel = [m[s]["novel_by_line_window"] / max(m[s]["valid"], 1) * 100 for s, _ in strats]
fig, ax = plt.subplots(figsize=(6.6, 3.0), constrained_layout=True)
xs = range(len(strats))
b1 = ax.bar([x - 0.27 for x in xs], yield_, 0.26, color=BLUE, label="valid yield (%)")
b2 = ax.bar(list(xs), evas, 0.26, color=AMBER, label="analyzer evasion (%)")
b3 = ax.bar([x + 0.27 for x in xs], novel, 0.26, color=VIOLET, label="novel sites (%)")
for bars in (b1, b2, b3):
    for b in bars:
        v = b.get_height()
        ax.text(b.get_x() + b.get_width() / 2, v + 1.5, "%.0f" % v, ha="center", fontsize=8.5)
ax.set_xticks(list(xs))
ax.set_xticklabels([n for _, n in strats], fontsize=9)
ax.set_ylim(0, 112)
ax.set_ylabel("percent")
style_axes(ax)
ax.legend(frameon=False, loc="upper center", ncol=3, fontsize=8.5)
fig.savefig(f"{OUT}/fig_generation.png", dpi=200)
plt.close(fig)

# ---------------------------------------------- fig: Module B v2
guards = {g["mode"]: g for g in moduleb["guards"]}
fig, axes = plt.subplots(1, 2, figsize=(6.8, 2.9), constrained_layout=True)
modes = ["strict_pin", "policy_pin"]
prec = [guards[m2]["precision"] for m2 in modes]
rec = [guards[m2]["recall"] for m2 in modes]
ax = axes[0]
xs = range(2)
b1 = ax.bar([x - 0.19 for x in xs], prec, 0.34, color=BLUE, label="precision")
b2 = ax.bar([x + 0.19 for x in xs], rec, 0.34, color=GREEN, label="recall")
for bars in (b1, b2):
    for b in bars:
        ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.5, "%.1f" % b.get_height(),
                ha="center", fontsize=8.5)
ax.set_xticks(list(xs)); ax.set_xticklabels(["strict pin", "policy pin"], fontsize=9)
ax.set_ylim(0, 112); ax.set_ylabel("percent")
style_axes(ax); ax.legend(frameon=False, fontsize=8.5, loc="lower right")
ax = axes[1]
fp = [guards[m2]["fp"] for m2 in modes]
fn = [guards[m2]["fn"] for m2 in modes]
b1 = ax.bar([x - 0.19 for x in xs], fp, 0.34, color=RED, label="false alarms")
b2 = ax.bar([x + 0.19 for x in xs], fn, 0.34, color=GRAY, label="missed attacks")
for bars in (b1, b2):
    for b in bars:
        ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 0.12, "%d" % b.get_height(),
                ha="center", fontsize=8.5)
ax.set_xticks(list(xs)); ax.set_xticklabels(["strict pin", "policy pin"], fontsize=9)
ax.set_ylim(0, 9.5); ax.set_ylabel("events (of 45)")
style_axes(ax); ax.legend(frameon=False, fontsize=8.5, loc="upper right")
fig.savefig(f"{OUT}/fig_moduleb_v2.png", dpi=200)
plt.close(fig)

# ---------------------------------------------- fig: matching sensitivity
sens = rob["matching_sensitivity"]
pols = ["P2", "P3", "P1", "P4"]
names = {"P1": "main protocol\n(fn or line$\\pm$6 or tool)", "P2": "function only",
         "P3": "line$\\pm$3 only", "P4": "file-level (loosest)"}
vals = [sens[p]["union"]["score"] for p in pols]
fig, ax = plt.subplots(figsize=(6.0, 2.7), constrained_layout=True)
bars = ax.bar(range(4), vals, 0.55,
              color=[VIOLET if p == "P1" else GRAY for p in pols])
for b in bars:
    ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 0.4, "%.1f" % b.get_height(),
            ha="center", fontsize=9)
ax.set_xticks(range(4))
ax.set_xticklabels([names[p] for p in pols], fontsize=8.5)
ax.set_ylim(0, 26)
ax.set_ylabel("union score (%)")
style_axes(ax)
fig.savefig(f"{OUT}/fig_matching.png", dpi=200)
plt.close(fig)

# ---------------------------------------------- fig: real-corpus applicability
fams = ["AUTH", "AZ", "INJ", "SCH", "PRT", "EXT"]
compat = []
inst = []
for fam in fams:
    ids = [op for op in qual["applicability"] if op.split("-")[0].startswith(fam) or (fam == "EXT" and op.startswith("EXT"))]
    c = [qual["applicability"][op]["servers_with_compatible_control"] for op in ids]
    i = [len(qual["applicability"][op]["instantiated_mutants"]) for op in ids]
    compat.append(sum(c) / max(len(c), 1))
    inst.append(sum(i))
fig, ax = plt.subplots(figsize=(6.0, 2.7), constrained_layout=True)
b1 = ax.bar([x - 0.19 for x in range(6)], compat, 0.34, color=BLUE,
            label="servers with compatible control (avg per operator)")
b2 = ax.bar([x + 0.19 for x in range(6)], inst, 0.34, color=AMBER,
            label="instantiated mutants (total)")
for bars in (b1, b2):
    for b in bars:
        ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 0.2, "%.0f" % b.get_height(),
                ha="center", fontsize=8.5)
ax.set_xticks(range(6)); ax.set_xticklabels(fams)
ax.set_ylim(0, 19)
ax.set_ylabel("count")
style_axes(ax)
ax.legend(frameon=False, fontsize=8, loc="upper left")
fig.savefig(f"{OUT}/fig_applicability.png", dpi=200)
plt.close(fig)

print("figures written:", os.listdir(OUT))
