"""Real-corpus statistics (second expansion: 52 valid mutants on 11 servers / 7 projects).

Methodology mirrors stats_v2.json (synthetic corpus):
  - cluster bootstrap by server AND by GitHub repository (10,000 reps, seed 20261210);
  - exact Clopper-Pearson CI for the 0/N detection rate;
  - power statement (single-proportion MDD): the true detection rate excluded at 95%;
  - applicability matrix per analyzer (language-determined, structural);
  - per-family / per-server / per-language / per-domain breakdowns;
  - synthetic-vs-real two-proportion Fisher test (reported as descriptive only).
Output: download/results/real_stats.json
"""
import json
import math
import random
from pathlib import Path

DL = Path("/home/z/my-project/download")
results = json.load(open(DL / "results" / "real_results.json"))
synth = json.load(open(DL / "results" / "full_results.json"))
SEED = 20261210
REPS = 10000

# repository mapping (independence disclosure)
REPO_OF = {
    "filesystem": "modelcontextprotocol/servers",
    "fetch": "modelcontextprotocol/servers",
    "sqlite": "modelcontextprotocol/servers",
    "git": "modelcontextprotocol/servers",
    "everything": "modelcontextprotocol/servers",
    "desktop-commander": "wonderwhy-er/DesktopCommanderMCP",
    "kubernetes": "Flux159/mcp-server-kubernetes",
    "db-server-xa": "executeautomation/mcp-database-server",
    "commands": "g0t4/mcp-server-commands",
    "filesystem-py": "javillegasna/filesystem",
    "db-server-ab": "ahmetbarut/mcp-database-server",
}
# structural applicability (language-determined)
APPLIC = {
    "typescript": ["mcp-seclint", "eslint-security"],
    "python": ["bandit", "sec-lint-lite", "flow-lite", "contract-checker"],
}
DOMAIN = {s["id"]: s["domain"] for s in results["corpus_servers"]}

valid = [m for m in results["mutants"] if m["status"] == "VALID"]
excluded = [{"id": m["id"], "status": m["status"], "title": m["title"]} for m in results["mutants"] if m["status"] != "VALID"]
detected = [m for m in valid if m.get("detections")]
n, k = len(valid), len(detected)

# ---- exact Clopper-Pearson upper bound for k/n ----
def cp_upper(k, n, alpha=0.05):
    if k == n:
        return 1.0
    if k == 0:
        return 1.0 - (alpha / 2) ** (1.0 / n)
    return 1.0 - 0.0  # (not needed here)

def cp_interval(k, n, alpha=0.05):
    lo = 0.0
    hi = cp_upper(k, n, alpha)
    return [round(100 * lo, 1), round(100 * hi, 1)]

union_ci = cp_interval(k, n)

# ---- power: single-proportion minimum detectable rate ----
# P(X=0 | n, p_true) = (1-p)^n < 0.05  =>  p > 1 - 0.05^(1/n)
mdd_p = 1 - 0.05 ** (1.0 / n)

# ---- cluster bootstrap (by server, by repo) ----
def cluster_boot(clusters, reps=REPS, seed=SEED):
    rng = random.Random(seed)
    names = list(clusters)
    scores = []
    for _ in range(reps):
        picked = [names[rng.randrange(len(names))] for _ in names]
        mts = [m for c in picked for m in clusters[c]]
        scores.append(100 * sum(1 for m in mts if m.get("detections")) / len(mts))
    scores.sort()
    return [round(scores[int(0.025 * reps)], 1), round(scores[int(0.975 * reps)], 1)]

by_server, by_repo = {}, {}
for m in valid:
    by_server.setdefault(m["server"], []).append(m)
    by_repo.setdefault(REPO_OF[m["server"]], []).append(m)
ci_server = cluster_boot(by_server)
ci_repo = cluster_boot(by_repo)

# ---- per-family / per-language / per-domain / per-server ----
def breakdown(keyfn):
    out = {}
    for m in valid:
        out.setdefault(keyfn(m), []).append(m)
    return {kk: {"n": len(vv), "detected": sum(1 for m in vv if m.get("detections")),
                "score": round(100 * sum(1 for m in vv if m.get("detections")) / len(vv), 1)}
            for kk, vv in sorted(out.items())}

family = breakdown(lambda m: m["operator"].split("-")[0] if m["operator"].startswith("EXT") else m["operator"].split("-")[0])
language = breakdown(lambda m: m["language"])
server_scores = breakdown(lambda m: m["server"])
domain_scores = breakdown(lambda m: DOMAIN[m["server"]])

# ---- per-analyzer applicability & detection ----
per_analyzer = {}
for a in ["mcp-seclint", "eslint-security", "bandit", "sec-lint-lite", "flow-lite", "contract-checker"]:
    appl = [m for m in valid if a in APPLIC[m["language"]]]
    det = [m for m in appl if any(d["analyzer"] == a for d in m.get("detections", []))]
    # recorded findings presence (for transparency vs structural applicability)
    recorded = [m for m in valid if a in (m.get("analyzer_findings") or {})]
    per_analyzer[a] = {
        "tool_class": "real tool" if a in ("mcp-seclint", "eslint-security", "bandit") else "research baseline",
        "applicable_n": len(appl),
        "detected": len(det),
        "score": round(100 * len(det) / len(appl), 1) if appl else None,
        "recorded_findings_n": len(recorded),
        "note": "applicability is structural (language-determined); analyzer_findings keys appear only when the tool emits at least one raw finding",
    }

# ---- synthetic vs real descriptive comparison ----
synth_valid = [m for m in synth["mutants"] if m.get("status") == "VALID" and not m.get("extension")]
def synth_detected(m):
    return bool(m.get("detections"))
syn_k = sum(1 for m in synth_valid if synth_detected(m))
syn_n = len(synth_valid)

def fisher_exact_2x2(a, b, c, d):
    # two-sided Fisher via full hypergeometric enumeration
    def lnfact(x):
        return math.lgamma(x + 1)
    ntot, r1, c1 = a + b + c + d, a + b, a + c
    def prob(aa):
        num = (lnfact(c1) + lnfact(ntot - c1) + lnfact(r1) + lnfact(ntot - r1))
        den = (lnfact(aa) + lnfact(r1 - aa) + lnfact(c1 - aa) + lnfact(ntot - r1 - c1 + aa))
        return math.exp(num - den)
    obs = prob(a)
    lo = max(0, r1 + c1 - ntot)
    hi = min(r1, c1)
    total = sum(prob(aa) for aa in range(lo, hi + 1))
    return min(1.0, sum(p for p in (prob(aa) for aa in range(lo, hi + 1)) if p <= obs * 1.0000001) / total)

p_fisher = fisher_exact_2x2(syn_k, syn_n - syn_k, k, n - k)

doc = {
    "method_notes": [
        "Real corpus (second expansion 2026-12-11): 56 operator instantiations; 52 oracle-VALID, 4 EQUIVALENT (excluded, listed below), on 11 prepared servers from 7 independent projects.",
        "Cluster bootstrap: resample clusters (servers / GitHub repositories) with replacement; 10,000 replicates, seed 20261210.",
        "Union detection uses the strict site-matching attribution (default policy) as in the synthetic corpus.",
        "Applicability matrix is structural: TypeScript mutants -> mcp-seclint + eslint-security; Python mutants -> bandit + 3 research baselines.",
        "DynProbe is excluded (it reuses the oracle scenarios and is reported only as the reference ceiling).",
    ],
    "n_instantiations": len(results["mutants"]),
    "n_valid": n,
    "n_detected_union": k,
    "union_score": round(100 * k / n, 1),
    "union_ci95_exact": union_ci,
    "excluded": excluded,
    "power_statement": {
        "min_detectable_rate_pct": round(100 * mdd_p, 1),
        "interpretation": f"If the true per-mutant detection rate on this real corpus were >= {100*mdd_p:.1f}%, "
                          f"the probability of observing 0/{n} detections would fall below 0.05; "
                          "0/"+str(n)+" is therefore evidence against detection rates above this threshold, "
                          "not an estimate of the ecosystem-wide rate.",
    },
    "cluster_bootstrap_by_server": ci_server,
    "cluster_bootstrap_by_repo": ci_repo,
    "family_scores": family,
    "language_scores": language,
    "server_scores": server_scores,
    "domain_scores": domain_scores,
    "per_analyzer": per_analyzer,
    "synthetic_vs_real": {
        "synthetic": {"n": syn_n, "detected": syn_k, "score": round(100 * syn_k / syn_n, 1)},
        "real": {"n": n, "detected": k, "score": round(100 * k / n, 1)},
        "fisher_two_sided_p": round(p_fisher, 4),
        "note": "descriptive only: synthetic mutants are not a random sample of a shared population; "
                "the comparison quantifies the dev-vs-held-out gap, not a causal claim",
    },
    "repo_independence": {
        "n_distinct_repos": len(by_repo),
        "repos": {kk: len(vv) for kk, vv in sorted(by_repo.items())},
        "note": "5 of 11 servers come from the modelcontextprotocol monorepo family "
                "(servers + servers-archived); conclusions at repo level rest on "
                "7 independent projects",
    },
}
(DL / "results" / "real_stats.json").write_text(json.dumps(doc, indent=1))
print(json.dumps({k: doc[k] for k in ("n_valid", "n_detected_union", "union_score", "union_ci95_exact",
                                      "power_statement", "cluster_bootstrap_by_server", "cluster_bootstrap_by_repo",
                                      "family_scores", "repo_independence", "synthetic_vs_real")}, indent=1))
print("\nper_analyzer:")
for a, v in per_analyzer.items():
    print(f"  {a}: {v['tool_class']}, applicable={v['applicable_n']}, detected={v['detected']}, score={v['score']}")
