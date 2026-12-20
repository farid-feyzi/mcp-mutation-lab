#!/usr/bin/env python3
"""Paper figures (English) for the mcp-mutation-lab full experiment.

Follows charts.md rules: no top/right spines, dashed 0.5pt grid at low
alpha, no internal chart titles (LaTeX captions carry them), frameless
legends placed outside the axes, value labels only where they matter.
"""
import json
import os
import subprocess

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.join("/home/z", "my-project", "mcp-mutation-lab")
OUT = os.path.join(HERE, "paper", "figures")
os.makedirs(OUT, exist_ok=True)

doc = json.load(open(os.path.join(LAB, "experiments/results/full/pilot_results.json")))
moduleb = json.load(open(os.path.join(LAB, "experiments/results/moduleb/moduleb_results.json")))

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 11,
    "axes.edgecolor": "#666666",
    "axes.linewidth": 0.8,
    "axes.labelcolor": "#222222",
    "text.color": "#222222",
    "xtick.color": "#444444",
    "ytick.color": "#444444",
})

BLUE = "#2563eb"
LIGHT = "#93c5fd"
RED = "#dc2626"
GREEN = "#16a34a"
GRAY = "#9ca3af"
AMBER = "#d97706"
VIOLET = "#7c3aed"

ANALYZERS = [
    ("mcp-seclint", "MCP-SecLint (real)", BLUE),
    ("sec-lint-lite", "SecLintLite (rules)", LIGHT),
    ("flow-lite", "FlowLite (data-flow)", GRAY),
    ("contract-checker", "ContractChecker (schema)", AMBER),
    ("dyn-probe", "DynProbe (dynamic ceiling)", RED),
]


def style_axes(ax, xgrid=False, ygrid=True):
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    if xgrid:
        ax.grid(axis="x", linestyle="--", linewidth=0.5, alpha=0.25)
    if ygrid:
        ax.grid(axis="y", linestyle="--", linewidth=0.5, alpha=0.25)
    ax.set_axisbelow(True)


# ------------------------------------------------ fig 1: scores with CIs
fig, ax = plt.subplots(figsize=(6.4, 3.0), constrained_layout=True)
labels, scores, los, his, colors = [], [], [], [], []
for aid, name, color in ANALYZERS:
    s = doc["metrics"]["per_analyzer"][aid]
    ci = doc["metrics"]["statistics"]["per_analyzer_ci95"][aid]["score_ci95"] or [0, 0]
    labels.append("%s  (%d/%d)" % (name, s["detected"], s["applicable_valid_mutants"]))
    scores.append(s["mutation_score"])
    los.append(scores[-1] - ci[0])
    his.append(ci[1] - scores[-1])
    colors.append(color)
union = doc["metrics"]["union"]
uci = doc["metrics"]["statistics"]["union_ci95"]
labels.append("Union of static analyzers  (%d/%d)" % (union["detected_by_any"],
                                                      union["valid_primary_mutants"]))
scores.append(union["overall_mutation_score"])
los.append(union["overall_mutation_score"] - uci[0])
his.append(uci[1] - union["overall_mutation_score"])
colors.append(VIOLET)
y = list(range(len(labels)))[::-1]
ax.errorbar(scores, y, xerr=[los, his], fmt="o", capsize=4,
            ecolor="#555555", elinewidth=1.2, markersize=7,
            markerfacecolor="none", markeredgecolor="#222222", zorder=3)
for yi, sc, color in zip(y, scores, colors):
    ax.plot([sc], [yi], "o", color=color, markersize=7, zorder=4)
    ax.annotate("%.1f%%" % sc, (sc, yi), xytext=(6, 4), textcoords="offset points",
                fontsize=9.5, color="#222222")
ax.set_yticks(y)
ax.set_yticklabels(labels, fontsize=10)
ax.set_xlabel("Mutation score (%) with bootstrap 95% CI", fontsize=10.5)
ax.set_xlim(-4, 104)
style_axes(ax, xgrid=True, ygrid=False)
fig.savefig(os.path.join(OUT, "fig_scores_ci.png"), dpi=300)
plt.close(fig)

# ------------------------------------------------ fig 2: family coverage
fig, ax = plt.subplots(figsize=(6.4, 2.9), constrained_layout=True)
fam = doc["metrics"]["union"]["family_scores"]
order = ["AUTH", "AZ", "INJ", "SCH", "PRT"]
names = ["AUTH (authentication)", "AZ (authorization)", "INJ (input & execution)",
         "SCH (tool contract)", "PRT (protocol)"]
total = [fam[f]["total"] for f in order]
detected = [fam[f]["detected"] for f in order]
survived = [t - d for t, d in zip(total, detected)]
y = list(range(len(order)))[::-1]
ax.barh(y, detected, height=0.55, color=GREEN, alpha=0.85, label="killed (detected)")
ax.barh(y, survived, height=0.55, left=detected, color="#e5e7eb", label="survived")
for yi, d, t, sc in zip(y, detected, total, [fam[f]["mutation_score"] for f in order]):
    ax.annotate("%d/%d  (%.0f%%)" % (d, t, sc), (t, yi), xytext=(-6, 0),
                textcoords="offset points", ha="right", va="center",
                fontsize=9.5, color="#222222")
ax.set_yticks(y)
ax.set_yticklabels(names, fontsize=10)
ax.set_xlabel("Primary valid mutants per operator family", fontsize=10.5)
ax.set_xlim(0, 15.5)
ax.legend(loc="lower left", bbox_to_anchor=(0, 1.02), ncol=2, frameon=False, fontsize=9.5)
style_axes(ax, xgrid=True, ygrid=False)
fig.savefig(os.path.join(OUT, "fig_family.png"), dpi=300)
plt.close(fig)

# ------------------------------------------------ fig 3: survivor reasons
fig, ax = plt.subplots(figsize=(6.4, 2.6), constrained_layout=True)
reasons = doc["metrics"]["survivor_reasons"]
items = sorted(reasons.items(), key=lambda kv: kv[1])
labels = [k for k, _ in items]
values = [v for _, v in items]
palette = {"Semantic Limitation": BLUE, "Missing Rule": RED,
           "Configuration Blind Spot": AMBER, "Runtime Dependency": VIOLET,
           "Incomplete Data Flow": GRAY, "Unclassified": GRAY}
colors = [palette.get(k, GRAY) for k in labels]
y = list(range(len(labels)))
ax.barh(y, values, height=0.6, color=colors, alpha=0.85)
for yi, v in zip(y, values):
    ax.annotate("%d" % v, (v, yi), xytext=(5, 0), textcoords="offset points",
                va="center", fontsize=9.5)
ax.set_yticks(y)
ax.set_yticklabels(labels, fontsize=10)
ax.set_xlabel("Survivor cases (mutant x analyzer pairs)", fontsize=10.5)
ax.set_xlim(0, max(values) * 1.15)
style_axes(ax, xgrid=True, ygrid=False)
fig.savefig(os.path.join(OUT, "fig_survivors.png"), dpi=300)
plt.close(fig)

# ------------------------------------------------ fig 4: coverage vs cost
fig, ax = plt.subplots(figsize=(6.4, 3.2), constrained_layout=True)
for aid, name, color in ANALYZERS:
    s = doc["metrics"]["per_analyzer"][aid]
    marker = "D" if aid == "dyn-probe" else "o"
    edge = "#222222" if aid == "dyn-probe" else color
    ax.scatter([s["avg_runtime_ms"]], [s["mutation_score"]], s=95, c=color,
               marker=marker, edgecolors=edge, linewidths=1.0, zorder=3, label=name)
    ax.annotate(name.split(" (")[0], (s["avg_runtime_ms"], s["mutation_score"]),
                xytext=(8, -3), textcoords="offset points", fontsize=9.5)
ax.set_xscale("log")
ax.set_xlabel("Average analysis runtime per mutant (ms, log scale)", fontsize=10.5)
ax.set_ylabel("Mutation score (%)", fontsize=10.5)
ax.set_ylim(-6, 106)
style_axes(ax, xgrid=True, ygrid=True)
fig.savefig(os.path.join(OUT, "fig_cost.png"), dpi=300)
plt.close(fig)

# ------------------------------------------------ fig 5: Module B guards
fig, ax = plt.subplots(figsize=(6.4, 2.7), constrained_layout=True)
guards = {g["mode"]: g for g in moduleb["guards"]}
modes = ["strict_pin", "policy_pin"]
mode_labels = ["strict pin", "policy pin"]
metrics = ["precision", "recall", "f1"]
colors_g = [BLUE, GREEN, AMBER]
width = 0.26
xs = range(len(metrics))
for i, (mode, label) in enumerate(zip(modes, mode_labels)):
    vals = [guards[mode][m] for m in metrics]
    ax.bar([x + (i - 1) * width for x in xs], vals, width=width,
           color=colors_g[i], alpha=0.9, label=label)
    for x, v in zip([x + (i - 1) * width for x in xs], vals):
        ax.annotate("%.1f" % v, (x, v), xytext=(0, 3), textcoords="offset points",
                    ha="center", fontsize=9)
ax.set_xticks(list(xs))
ax.set_xticklabels(["Precision", "Recall", "F1 (%)"], fontsize=10)
ax.set_ylim(0, 118)
ax.legend(loc="lower left", bbox_to_anchor=(0, 1.02), ncol=2, frameon=False, fontsize=9.5)
style_axes(ax)
fig.savefig(os.path.join(OUT, "fig_moduleb.png"), dpi=300)
plt.close(fig)

print("wrote 5 charts to", OUT)
for f in sorted(os.listdir(OUT)):
    print(" ", f)
