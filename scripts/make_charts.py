#!/usr/bin/env python3
"""Generate pilot result charts (English labels; Persian captions live in the report)."""
import json
import os

import matplotlib
import matplotlib.pyplot as plt
import numpy as np

ROOT = "/home/z/my-project/mcp-mutation-lab"
OUT = os.path.join(ROOT, "experiments/results/pilot/charts")
os.makedirs(OUT, exist_ok=True)

DOC = json.load(open(os.path.join(ROOT, "experiments/results/pilot/pilot_results.json")))

plt.rcParams.update({
    "font.sans-serif": ["DejaVu Sans"],
    "axes.unicode_minus": False,
    "figure.facecolor": "#FFFFFF",
    "axes.facecolor": "#FFFFFF",
    "axes.edgecolor": "#E5E7EB",
    "axes.linewidth": 0.8,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "axes.grid": False,
    "xtick.major.size": 0,
    "ytick.major.size": 0,
    "xtick.labelsize": 10,
    "ytick.labelsize": 10,
    "axes.titlesize": 15,
    "axes.titleweight": "bold",
    "axes.titlepad": 14,
    "legend.frameon": False,
    "legend.fontsize": 9,
    "figure.dpi": 200,
    "savefig.dpi": 200,
    "savefig.bbox": "tight",
    "savefig.facecolor": "#FFFFFF",
    "savefig.pad_inches": 0.25,
})

BLUE = "#2563EB"
CYAN = "#0891B2"
PURPLE = "#7C3AED"
AMBER = "#D97706"
RED = "#B91C1C"
GREEN = "#047857"
G900, G700, G500, G400, G300, G200 = "#111827", "#374151", "#6B7280", "#9CA3AF", "#D1D5DB", "#E5E7EB"

ANALYZERS = ["mcp-seclint", "sec-lint-lite", "flow-lite", "contract-checker"]
DISPLAY = {
    "mcp-seclint": "MCP-SecLint v1.6.1 (real)",
    "sec-lint-lite": "SecLintLite (rules)",
    "flow-lite": "FlowLite (data-flow)",
    "contract-checker": "ContractChecker (schema)",
}
FAMS = ["AUTH", "AZ", "INJ", "SCH", "PRT"]


def clean_axis(ax, grid=True):
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    if grid:
        ax.yaxis.grid(True, alpha=0.08, color=G300)
        ax.set_axisbelow(True)


# ---------------------------------------------------------------- chart 1
scores = [DOC["metrics"]["per_analyzer"][a]["mutation_score"] for a in ANALYZERS]
overall = DOC["metrics"]["union"]["overall_mutation_score"]
labels = [DISPLAY[a] for a in ANALYZERS] + ["Union (any analyzer)"]
values = scores + [overall]
colors = [G400, G400, G400, G400, BLUE]

fig, ax = plt.subplots(figsize=(8.2, 4.4))
y = np.arange(len(labels))[::-1]
bars = ax.barh(y, values, height=0.62, color=colors, edgecolor="none")
for yi, val in zip(y, values):
    ax.text(val + 1.5, yi, "%.1f%%" % val, va="center", ha="left", fontsize=10,
            color=G900 if val == overall else G700, fontweight="bold" if val == overall else "normal")
ax.set_yticks(y, labels)
ax.set_xlim(0, 100)
ax.set_xlabel("Mutation score over valid applicable mutants (%)")
ax.set_title("Mutation score per analyzer - pilot (23 valid primary mutants)")
clean_axis(ax, grid=False)
ax.xaxis.grid(True, alpha=0.08, color=G300)
ax.set_axisbelow(True)
fig.tight_layout()
fig.savefig(os.path.join(OUT, "01_analyzer_scores.png"))
plt.close(fig)

# ---------------------------------------------------------------- chart 2
# family x analyzer detection counts (only analyzers applicable by language)
fam_totals = {}
for m in DOC["mutants"]:
    if m.get("extension") or m["status"] != "VALID":
        continue
    fam_totals.setdefault(m["category"], {"total": 0, "by_analyzer": {a: 0 for a in ANALYZERS}})
    fam_totals[m["category"]]["total"] += 1
    for d in m["detections"]:
        fam_totals[m["category"]]["by_analyzer"].setdefault(d["analyzer"], 0)
        fam_totals[m["category"]]["by_analyzer"][d["analyzer"]] += 1
lang_of = {a: DOC["metrics"]["per_analyzer"][a]["language"] for a in ANALYZERS}
lang_of_server = {m["server"]: m["language"] for m in DOC["mutants"]}
applicable = {}
for m in DOC["mutants"]:
    if m.get("extension") or m["status"] != "VALID":
        continue
    for a in ANALYZERS:
        if lang_of[a] == m["language"]:
            applicable.setdefault(m["category"], {}).setdefault(a, 0)
            applicable[m["category"]][a] += 1

grid = np.zeros((len(FAMS), len(ANALYZERS)))
annot = [[""] * len(ANALYZERS) for _ in FAMS]
for i, fam in enumerate(FAMS):
    for j, a in enumerate(ANALYZERS):
        det = fam_totals.get(fam, {}).get("by_analyzer", {}).get(a, 0)
        app = applicable.get(fam, {}).get(a, 0)
        if app:
            grid[i, j] = det / app
            annot[i][j] = "%d/%d" % (det, app)
        else:
            grid[i, j] = np.nan
            annot[i][j] = "n/a"

fig, ax = plt.subplots(figsize=(8.4, 4.6))
cmap = matplotlib.colors.LinearSegmentedColormap.from_list("det", ["#FEF3C7", "#D1FAE5", "#6EE7B7"])
cmap.set_bad("#F1F5F9")
im = ax.imshow(grid, cmap=cmap, vmin=0, vmax=1, aspect="auto")
ax.set_xticks(range(len(ANALYZERS)), [DISPLAY[a] for a in ANALYZERS], rotation=12, ha="right")
ax.set_yticks(range(len(FAMS)), [f + " mutations" for f in FAMS])
for i in range(len(FAMS)):
    for j in range(len(ANALYZERS)):
        color = G900 if not np.isnan(grid[i, j]) else G400
        ax.text(j, i, annot[i][j], ha="center", va="center", fontsize=10, color=color,
                fontweight="bold" if annot[i][j] not in ("n/a", "0/0") else "normal")
ax.set_xticks(np.arange(-0.5, len(ANALYZERS), 1), minor=True)
ax.set_yticks(np.arange(-0.5, len(FAMS), 1), minor=True)
ax.grid(which="minor", color="#FFFFFF", linewidth=2.5)
ax.tick_params(which="minor", size=0)
ax.set_title("Detections per mutation family and analyzer (detected / valid applicable)")
cbar = fig.colorbar(im, ax=ax, shrink=0.8, pad=0.02)
cbar.set_ticks([0, 0.5, 1.0])
cbar.set_ticklabels(["0%", "50%", "100%"])
fig.tight_layout()
fig.savefig(os.path.join(OUT, "02_family_heatmap.png"))
plt.close(fig)

# ---------------------------------------------------------------- chart 3
fam_detected = [fam_totals[f]["total"] and DOC["metrics"]["union"]["family_scores"][f]["detected"] for f in FAMS]
fam_total = [fam_totals[f]["total"] for f in FAMS]
surv = [t - d for t, d in zip(fam_total, fam_detected)]

fig, ax = plt.subplots(figsize=(8.2, 4.4))
x = np.arange(len(FAMS))
b1 = ax.bar(x, fam_detected, width=0.56, color=GREEN, alpha=0.85, label="Killed (detected by >= 1 analyzer)")
b2 = ax.bar(x, surv, width=0.56, bottom=fam_detected, color=G200, label="Surviving mutants")
for xi, (d, s) in enumerate(zip(fam_detected, surv)):
    ax.text(xi, d + s + 0.12, "%d / %d" % (d, d + s), ha="center", va="bottom", fontsize=10, color=G900)
ax.set_xticks(x, FAMS)
ax.set_ylim(0, max(fam_total) * 1.22)
ax.set_ylabel("Valid primary mutants")
ax.set_title("Killed vs surviving mutants by operator family")
ax.legend(loc="upper right")
clean_axis(ax)
fig.tight_layout()
fig.savefig(os.path.join(OUT, "03_family_killed_survived.png"))
plt.close(fig)

# ---------------------------------------------------------------- chart 4
reasons = DOC["metrics"]["survivor_reasons"]
order = sorted(reasons.items(), key=lambda kv: kv[1])
labels_r = [k for k, _ in order]
values_r = [v for _, v in order]
fig, ax = plt.subplots(figsize=(8.2, 4.2))
y = np.arange(len(labels_r))
bars = ax.barh(y, values_r, height=0.6, color=G400, edgecolor="none")
bars[-1].set_color(RED)
bars[-1].set_alpha(0.75)
for yi, val in zip(y, values_r):
    ax.text(val + 0.12, yi, str(val), va="center", ha="left", fontsize=10, color=G700)
ax.set_yticks(y, labels_r)
ax.set_xlim(0, max(values_r) * 1.15)
ax.set_xlabel("Surviving (mutant x analyzer) pairs")
ax.set_title("Why mutants survive - root-cause classification")
clean_axis(ax, grid=False)
ax.xaxis.grid(True, alpha=0.08, color=G300)
ax.set_axisbelow(True)
fig.tight_layout()
fig.savefig(os.path.join(OUT, "04_survivor_reasons.png"))
plt.close(fig)

# ---------------------------------------------------------------- chart 5
per = DOC["metrics"]["per_analyzer"]
precision = [per[a]["precision"] or 0 for a in ANALYZERS]
recall = [per[a]["recall"] or 0 for a in ANALYZERS]
f1 = [per[a]["f1"] or 0 for a in ANALYZERS]
runtime = [per[a]["avg_runtime_ms"] for a in ANALYZERS]

fig, ax = plt.subplots(figsize=(8.6, 4.6))
x = np.arange(len(ANALYZERS))
w = 0.26
b1 = ax.bar(x - w, precision, w, color=BLUE, alpha=0.9, label="Precision")
b2 = ax.bar(x, recall, w, color=CYAN, alpha=0.9, label="Recall (= mutation score)")
b3 = ax.bar(x + w, f1, w, color=PURPLE, alpha=0.85, label="F1")
for bars_, vals in ((b1, precision), (b2, recall), (b3, f1)):
    for bar, val in zip(bars_, vals):
        ax.text(bar.get_x() + bar.get_width() / 2, val + 1.5, "%.0f" % val,
                ha="center", va="bottom", fontsize=9, color=G700)
ax.set_xticks(x, [DISPLAY[a] + "\n(%.0f ms avg)" % r for a, r in zip(ANALYZERS, runtime)])
ax.set_ylim(0, 112)
ax.set_ylabel("Score (%)")
ax.set_title("Precision / Recall / F1 per analyzer")
ax.legend(loc="upper right", ncol=3)
clean_axis(ax)
fig.tight_layout()
fig.savefig(os.path.join(OUT, "05_precision_recall_f1.png"))
plt.close(fig)

print("charts written to", OUT)
for name in sorted(os.listdir(OUT)):
    print(" -", name)
