"""Statistical analysis for mutation-based evaluation results.

- Percentile bootstrap 95% confidence intervals for mutation scores
  (per analyzer, for the analyzer union, and per operator family).
- Exact McNemar tests (binomial form) for pairwise analyzer comparison
  over the mutants both analyzers are applicable to.
"""
import math
import random

N_BOOT = 10000
SEED = 20261210


def bootstrap_ci(values, n_boot=N_BOOT, alpha=0.05, seed=SEED):
    """Percentile bootstrap CI (in %) for the mean of a 0/1 vector."""
    n = len(values)
    if n == 0:
        return None
    rng = random.Random(seed)
    means = []
    for _ in range(n_boot):
        total = 0
        for _ in range(n):
            total += values[rng.randrange(n)]
        means.append(total / n)
    means.sort()
    lo_idx = int((alpha / 2.0) * n_boot)
    hi_idx = min(n_boot - 1, int((1.0 - alpha / 2.0) * n_boot))
    return [round(means[lo_idx] * 100, 1), round(means[hi_idx] * 100, 1)]


def mcnemar_exact(b, c):
    """Two-sided exact McNemar test (binomial) over discordant counts.

    b = #mutants detected only by analyzer A, c = only by analyzer B.
    """
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(0, k + 1)) / (2.0 ** n)
    return min(1.0, 2.0 * tail)


def _detection_vectors(mutants, per_mutant, analyzers):
    """{analyzer_id: [0/1 per applicable primary mutant]} plus the STATIC
    union vector (dynamic reference ceiling excluded from the union)."""
    vectors = {a.analyzer_id: [] for a in analyzers}
    static_ids = {a.analyzer_id for a in analyzers if getattr(a, "kind", "") != "dynamic"}
    union = []
    for mutant in mutants:
        if mutant.get("status") != "VALID" or mutant.get("extension"):
            continue
        detections = {d["analyzer"] for d in per_mutant.get(mutant["id"], {}).get("detections", [])}
        union.append(1 if (detections & static_ids) else 0)
        for analyzer in analyzers:
            if analyzer.language not in ("*", mutant["language"]):
                continue
            vectors[analyzer.analyzer_id].append(1 if analyzer.analyzer_id in detections else 0)
    return vectors, union


def compute_statistics(mutants, metrics, analyzers, n_boot=N_BOOT):
    per_mutant = metrics.get("per_mutant", {})
    vectors, union_vector = _detection_vectors(mutants, per_mutant, analyzers)

    per_analyzer_ci = {}
    for aid, vector in vectors.items():
        per_analyzer_ci[aid] = {
            "n": len(vector),
            "detected": sum(vector),
            "score_ci95": bootstrap_ci(vector, n_boot=n_boot),
        }
    union_ci = bootstrap_ci(union_vector, n_boot=n_boot)

    # per-family bootstrap CIs over the static-union detection vector
    family_ci = {}
    families = {}
    static_ids = {a.analyzer_id for a in analyzers if getattr(a, "kind", "") != "dynamic"}
    for mutant in mutants:
        if mutant.get("status") != "VALID" or mutant.get("extension"):
            continue
        families.setdefault(mutant["category"], []).append(mutant["id"])
    for family, ids in families.items():
        vec = [1 if any(d["analyzer"] in static_ids
                       for d in per_mutant.get(mid, {}).get("detections", [])) else 0
               for mid in ids]
        family_ci[family] = {
            "n": len(vec), "detected": sum(vec),
            "score_ci95": bootstrap_ci(vec, n_boot=n_boot),
        }

    # pairwise exact McNemar between STATIC analyzers (dynamic ceiling
    # comparisons are trivially significant and excluded)
    pairwise = []
    static_analyzers = [a for a in analyzers if getattr(a, "kind", "") != "dynamic"]
    for i, a in enumerate(static_analyzers):
        for b in static_analyzers[i + 1:]:
            only_a = only_b = 0
            for mutant in mutants:
                if mutant.get("status") != "VALID" or mutant.get("extension"):
                    continue
                langs = {a.language, b.language}
                if any(lang not in ("*", mutant["language"]) for lang in langs):
                    continue
                det = {d["analyzer"] for d in per_mutant.get(mutant["id"], {}).get("detections", [])}
                hit_a, hit_b = a.analyzer_id in det, b.analyzer_id in det
                if hit_a and not hit_b:
                    only_a += 1
                elif hit_b and not hit_a:
                    only_b += 1
            if only_a + only_b == 0:
                continue
            pairwise.append({
                "analyzers": [a.analyzer_id, b.analyzer_id],
                "only_a": only_a, "only_b": only_b,
                "p_value": round(mcnemar_exact(only_a, only_b), 4),
            })
    pairwise.sort(key=lambda p: p["p_value"])
    return {
        "bootstrap_samples": n_boot,
        "per_analyzer_ci95": per_analyzer_ci,
        "union_ci95": union_ci,
        "family_ci95": family_ci,
        "mcnemar_pairwise": pairwise,
    }
