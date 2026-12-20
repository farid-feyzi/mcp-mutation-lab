"""Statistical analysis v2: cluster bootstrap + power analysis.

Upgrades over v1 (stats.py):
1. Cluster bootstrap over SERVERS (resample the 5 servers with replacement,
   keep all mutants inside each sampled server) -> respects within-server
   dependence of mutants.
2. Cluster bootstrap over OPERATOR FAMILIES (same idea).
3. McNemar minimum detectable difference (MDD) at alpha=0.05 / power=0.80,
   reporting the smallest detectable score gap given the discordant count.
4. Exclusion bound: smallest between-analyzer score difference the data CAN
   rule out (i.e. the CI half-width of the paired difference).
All outputs go to download/results/stats_v2.json.
"""
import json
import math
import random
from pathlib import Path

FULL = json.load(open("/home/z/my-project/download/results/full_results.json"))
mutants = [m for m in FULL["mutants"] if m["status"] == "VALID" and not m["extension"]]
per_mutant = {m["id"]: {d["analyzer"] for d in m["detections"]} for m in mutants}

N_BOOT = 10000
SEED = 20261210
STATIC_IDS = {"mcp-seclint", "sec-lint-lite", "flow-lite", "contract-checker"}
ANALYZERS = ["mcp-seclint", "sec-lint-lite", "flow-lite", "contract-checker"]
LANG = {"mcp-seclint": "javascript", "sec-lint-lite": "python", "flow-lite": "python", "contract-checker": "python"}


def cluster_bootstrap(clusters_of, analyze_ids, seed=SEED, n_boot=N_BOOT):
    """clusters_of: list of lists of mutant ids (clusters). Resample clusters
    with replacement; score = mean over all mutants in the resampled multiset.
    Returns per-analyzer CI + union CI."""
    rng = random.Random(seed)
    flat = [mid for c in clusters_of for mid in c]
    n = len(flat)
    res = {a: [] for a in analyze_ids}
    res["union"] = []
    for _ in range(n_boot):
        picked = []
        for _c in range(len(clusters_of)):
            picked.append(clusters_of[rng.randrange(len(clusters_of))])
        picked = [mid for c in picked for mid in c]
        if not picked:
            continue
        for a in analyze_ids:
            hits = sum(1 for mid in picked if mid in per_mutant and a in per_mutant[mid]
                       and LANG[a] in ("*", mutants_by_id[mid]["language"]))
            app = sum(1 for mid in picked if LANG[a] in ("*", mutants_by_id[mid]["language"]))
            res[a].append(hits / app * 100 if app else 0.0)
        hits = sum(1 for mid in picked
                   if per_mutant.get(mid, set()) & (STATIC_IDS - {"mcp-seclint"} | {"mcp-seclint"})
                   and per_mutant[mid] & STATIC_IDS)
        # union over static analyzers applicable to the mutant's language
        hits = sum(1 for mid in picked
                   if per_mutant.get(mid, set()) & {a for a in STATIC_IDS
                                                    if LANG[a] in ("*", mutants_by_id[mid]["language"])})
        res["union"].append(hits / len(picked) * 100)
    out = {}
    for k, v in res.items():
        v.sort()
        lo = v[int(0.025 * len(v))]
        hi = v[min(len(v) - 1, int(0.975 * len(v)))]
        out[k] = [round(lo, 1), round(hi, 1)]
    return out


def mcnemar_mdd(n_discordant, alpha=0.05, power=0.80):
    """Minimum detectable discordant proportion p* among discordant pairs, or
    None when even perfect one-sided discordance is not significant
    (p_extreme = 2 * 0.5^n_d > alpha) => unattainable at this n_d."""
    if n_discordant == 0:
        return None
    p_extreme = min(1.0, 2.0 * (0.5 ** n_discordant))
    if p_extreme > alpha:
        return None  # significance unattainable regardless of imbalance
    z_a = 1.959964
    z_b = {0.80: 0.841621, 0.90: 1.281552}[power]
    p_star = 0.5 + (z_a + z_b) / (2 * math.sqrt(n_discordant))
    return round(min(1.0, p_star), 3)


mutants_by_id = {m["id"]: m for m in mutants}

# ---- clusters by server and by family
by_server, by_family = {}, {}
for m in mutants:
    by_server.setdefault(m["server"], []).append(m["id"])
    by_family.setdefault(m["category"], []).append(m["id"])

cluster_server = cluster_bootstrap(list(by_server.values()), ANALYZERS, seed=SEED)
cluster_family = cluster_bootstrap(list(by_family.values()), ANALYZERS, seed=SEED + 1)

# ---- per-analyzer iid bootstrap for comparison (v1 method)
rng = random.Random(SEED + 2)
iid = {}
for a in ANALYZERS:
    vec = [1 if a in per_mutant[m["id"]] else 0
           for m in mutants if LANG[a] in ("*", m["language"])]
    n = len(vec)
    means = sorted(sum(vec[rng.randrange(n)] for _ in range(n)) / n for _ in range(N_BOOT))
    iid[a] = {"n": n, "score": round(sum(vec) / n * 100, 1),
              "iid_ci95": [round(means[int(0.025 * N_BOOT)] * 100, 1),
                           round(means[min(N_BOOT - 1, int(0.975 * N_BOOT))] * 100), 1]}
    iid[a]["iid_ci95"] = [round(means[int(0.025 * N_BOOT)] * 100, 1),
                          round(means[min(N_BOOT - 1, int(0.975 * N_BOOT))] * 100, 1)]

# ---- union iid
vec = []
for m in mutants:
    app = {a for a in STATIC_IDS if LANG[a] in ("*", m["language"])}
    vec.append(1 if per_mutant[m["id"]] & app else 0)
n = len(vec)
means = sorted(sum(vec[rng.randrange(n)] for _ in range(n)) / n for _ in range(N_BOOT))
iid["union"] = {"n": n, "score": round(sum(vec) / n * 100, 1),
                "iid_ci95": [round(means[int(0.025 * N_BOOT)] * 100, 1),
                             round(means[min(N_BOOT - 1, int(0.975 * N_BOOT))] * 100, 1)]}

# ---- McNemar MDD + exclusion bounds for pairwise analyzer differences
pairwise = []
for i, a in enumerate(ANALYZERS):
    for b in ANALYZERS[i + 1:]:
        only_a = only_b = both = 0
        for m in mutants:
            langs = {LANG[a], LANG[b]}
            if any(l not in ("*", m["language"]) for l in langs):
                continue
            ha, hb = a in per_mutant[m["id"]], b in per_mutant[m["id"]]
            if ha and not hb:
                only_a += 1
            elif hb and not ha:
                only_b += 1
            elif ha and hb:
                both += 1
        n_d = only_a + only_b
        mdd = mcnemar_mdd(n_d)
        # smallest detectable absolute score gap on the common mutant set
        n_common = sum(1 for m in mutants
                       if all(l in ("*", m["language"]) for l in (LANG[a], LANG[b])))
        gap = round(2 * (mdd - 0.5) * n_d / n_common * 100, 1) if mdd else None
        if n_d == 0:
            gap = None
        pairwise.append({
            "pair": [a, b], "both_detected": both, "only_a": only_a, "only_b": only_b,
            "discordant": n_d, "mdd_discordant_p": mdd,
            "min_detectable_score_gap_pct": gap,
            "note": ("significance unattainable at this discordant count" if (n_d and not mdd)
                     else ("no discordant pairs observed" if n_d == 0 else
                           f"difference < {gap} pts undetectable in current sample")),
        })

# ---- server-level union scores (descriptive)
server_scores = {}
for srv, ids in by_server.items():
    hits = sum(1 for mid in ids if per_mutant[mid] & {a for a in STATIC_IDS
                                                      if LANG[a] in ("*", mutants_by_id[mid]["language"])})
    server_scores[srv] = {"n": len(ids), "union_detected": hits,
                          "score": round(hits / len(ids) * 100, 1)}

# ---- family-level union scores
family_scores = {}
for fam, ids in by_family.items():
    hits = sum(1 for mid in ids if per_mutant[mid] & {a for a in STATIC_IDS
                                                      if LANG[a] in ("*", mutants_by_id[mid]["language"])})
    family_scores[fam] = {"n": len(ids), "union_detected": hits,
                          "score": round(hits / len(ids) * 100, 1)}

out = {
    "method_notes": [
        "Cluster bootstrap: resample clusters (servers / operator families) with replacement, "
        "keep all mutants within each resampled cluster; 10,000 replicates, SEED 20261210.",
        "MCNemar MDD: minimum detectable discordant proportion at alpha=0.05, power=0.80, "
        "converted to the smallest detectable absolute mutation-score gap.",
        "iid bootstrap (v1 method) retained for comparability.",
    ],
    "n_valid_primary_mutants": len(mutants),
    "clusters_by_server": {k: sorted(v) for k, v in by_server.items()},
    "clusters_by_family": {k: sorted(v) for k, v in by_family.items()},
    "iid_bootstrap": iid,
    "cluster_bootstrap_by_server": cluster_server,
    "cluster_bootstrap_by_family": cluster_family,
    "server_level_scores": server_scores,
    "family_level_scores": family_scores,
    "mcnemar_power": pairwise,
}
Path("/home/z/my-project/download/results/stats_v2.json").write_text(json.dumps(out, indent=1))
print(json.dumps({k: out[k] for k in ["iid_bootstrap", "cluster_bootstrap_by_server",
                                      "cluster_bootstrap_by_family"]}, indent=1))
print("\nserver-level:", json.dumps(server_scores))
print("family-level:", json.dumps(family_scores))
print("\nMcNemar power:", json.dumps(pairwise, indent=1))
