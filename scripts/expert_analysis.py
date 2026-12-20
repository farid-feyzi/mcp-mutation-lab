"""Expert-study analysis: Cohen's kappa (pairwise), Fleiss' kappa, ICC(2,1),
primary-endpoint bootstrap. Input: filled scoring_sheet.csv (see rubric.json).

Usage: python3 expert_analysis.py <filled_scoring.csv>
"""
import sys
from collections import defaultdict
from itertools import combinations

B, SEED = 10_000, 20261211


def fleiss_kappa(table):  # raters x items -> counts per category
    import math
    n_items = len(table)
    n_raters = sum(table[0].values())
    cats = set()
    for row in table:
        cats.update(row.keys())
    p = {c: sum(row.get(c, 0) for row in table) / (n_items * n_raters) for c in cats}
    pbar = sum(v ** 2 for v in p.values())
    pj = []
    for row in table:
        pj.append(sum(x * x - x for x in row.values()) / (n_raters * (n_raters - 1)))
    pbar_j = sum(pj) / n_items
    return (pbar_j - pbar) / (1 - pbar) if pbar_j != pbar else 1.0


def cohens_kappa(a, b):
    cats = sorted(set(a) | set(b))
    n = len(a)
    po = sum(x == y for x, y in zip(a, b)) / n
    pe = sum((a.count(c) / n) * (b.count(c) / n) for c in cats)
    return (po - pe) / (1 - pe) if pe != 1 else 1.0


def icc_2_1(scores):  # items x raters
    import statistics
    k = len(scores[0])
    n = len(scores)
    grand = statistics.mean(x for row in scores for x in row)
    col_means = [statistics.mean(row[j] for row in scores) for j in range(k)]
    ss_total = sum((x - grand) ** 2 for row in scores for x in row)
    ssr = sum((row[j] - col_means[j]) ** 2 for row in scores for j in range(k))
    msr = ssr / (k - 1)
    item_means = [statistics.mean(row) for row in scores]
    ssc = k * sum((m - grand) ** 2 for m in item_means)
    msc = ssc / (n - 1)
    sse = ss_total - ssr - ssc
    mse = sse / max(1, (k - 1) * (n - 1))
    den = msc + (k - 1) * mse + k * (msr - mse) / n
    if den == 0:
        return 1.0 if (msc - mse) > 0 else 0.0
    return (msc - mse) / den


def main(path):
    import csv
    rows = list(csv.DictReader(open(path)))
    per_q = defaultdict(lambda: defaultdict(list))  # question -> item -> list of answers
    likert = defaultdict(lambda: defaultdict(list))
    for r in rows:
        iid = r["item_id"]
        for q in ("Q1", "Q2", "Q3", "Q4"):
            if r[q]:
                per_q[q][iid].append(r[q].strip().upper()[0])
        for q in ("L1", "L2"):
            if r[q]:
                likert[q][iid].append(float(r[q]))

    raters = sorted({r["rater_id"] for r in rows})
    print(f"raters: {raters} | items: {len(set(r['item_id'] for r in rows))}")
    for q in ("Q1", "Q2", "Q3", "Q4"):
        items = {i: v for i, v in per_q[q].items() if len(v) >= 2}
        if not items:
            continue
        # pairwise Cohen's kappa between consecutive rater columns
        by_rater = defaultdict(dict)
        for r in rows:
            if r[q]:
                by_rater[r["rater_id"]][r["item_id"]] = r[q].strip().upper()[0]
        pairs = list(combinations(raters, 2))
        ks = []
        for a, b in pairs:
            common = [i for i in by_rater[a] if i in by_rater[b]]
            if common:
                ks.append(round(cohens_kappa([by_rater[a][i] for i in common],
                                              [by_rater[b][i] for i in common]), 3))
        # Fleiss kappa over fully-rated items
        n_raters = len(raters)
        table = []
        for i, votes in items.items():
            if len(votes) == n_raters:
                cnt = {"Y": votes.count("Y"), "N": votes.count("N")}
                table.append(cnt)
        fk = round(fleiss_kappa(table), 3) if table else None
        yes = sum(v.count("Y") for v in items.values())
        tot = sum(len(v) for v in items.values())
        print(f"{q}: yes {yes}/{tot} ({yes / tot:.1%}) | pairwise kappa {ks} | Fleiss {fk}")
    for q in ("L1", "L2"):
        mat = [likert[q][i] for i in sorted(likert[q]) if len(likert[q][i]) == len(raters)]
        if len(mat) > 2 and len(raters) > 1:
            print(f"{q}: ICC(2,1) = {icc_2_1(mat):.3f} on {len(mat)} fully-rated items")
        else:
            print(f"{q}: not enough fully-rated items for ICC")

    # primary endpoint bootstrap on Q3 (yes / total among mutant items, controls excluded)
    q3 = per_q["Q3"]
    ys = [1 if v == "Y" else 0 for v in [x for i in [x for x in q3 if not x.startswith("CTL")] for x in q3[i]]]
    if ys:
        import random
        rng = random.Random(SEED)
        boots = []
        for _ in range(B):
            boots.append(sum(rng.choice(ys) for _ in ys) / len(ys))
        boots.sort()
        est = sum(ys) / len(ys)
        print(f"PRIMARY Q3: {sum(ys)}/{len(ys)} = {est:.1%} "
              f"[bootstrap CI95 {boots[int(0.025*B)]:.1%}, {boots[int(0.975*B)-1]:.1%}]")
        print("criterion: point >= 0.70 and CI excludes 0.50 ->",
              "PASS" if est >= 0.70 and boots[int(0.025*B)] > 0.5 else "NOT MET")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "/home/z/my-project/download/results/scoring_sheet.csv")
