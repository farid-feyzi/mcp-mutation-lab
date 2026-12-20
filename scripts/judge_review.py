"""Dual independent LLM-judge review of a mutant sample (automated proxy for
the planned human expert study).

Sample: 12 mutants spanning the three corpora (synthetic rule arm, real corpus,
LLM/hybrid generation). Two judges answer 4 binary rubric questions per mutant
under differently-framed prompts; inter-judge agreement = Cohen's kappa.
Output: download/results/judge_review.json
"""
import json
import subprocess
import time
from pathlib import Path

full = json.load(open("/home/z/my-project/download/results/full_results.json"))
real = json.load(open("/home/z/my-project/download/results/real_results.json"))
llm = json.load(open("/home/z/my-project/download/results/llm_mutants.json"))
full_by_id = {m["id"]: m for m in full["mutants"]}
real_by_id = {m["id"]: m for m in real["mutants"]}
llm_by_id = {p["id"]: p for p in llm["proposals"]}

SAMPLE = ["M01", "M11", "R01", "R03", "R05", "R07", "LLM01", "LLM05", "LLM07", "LLM09", "HYB01", "HYB05"]

items = []
for mid in SAMPLE:
    if mid.startswith("R"):
        m = real_by_id[mid]
        item = {"id": mid, "corpus": "real", "operator": m["operator"], "title": m["title"],
                "edit": m["edit"], "site": f"{m['site_file']}:{m['target_line']} ({m['target_function']})",
                "oracle": f"original secure={m['oracle']['original_secure']}, mutant violation={m['oracle']['mutant_violation']}"}
    elif mid.startswith(("LLM", "HYB")):
        p = llm_by_id[mid]
        item = {"id": mid, "corpus": "generated", "strategy": p["strategy"],
                "property": p["property"], "edit": p.get("edit", ""),
                "site": f"{p.get('target_function') or p.get('operator_id')} @ line {p.get('target_line')}",
                "oracle": f"original secure={p['oracle']['original_secure']}, mutant violation={p['oracle']['mutant_violation']}"}
    else:
        m = full_by_id[mid]
        item = {"id": mid, "corpus": "synthetic", "operator": m["operator"], "edit": m["edit"],
                "site": f"{m['target_function']}:{m['target_line']}",
                "oracle": f"original secure={m['oracle']['original_secure']}, mutant violation={m['oracle']['mutant_violation']}"}
    items.append(item)

RUBRIC = """Q1 security_relevant: Does the change weaken or remove a security control (not merely a functional bug)?
Q2 single_property: Does the change target exactly one security property without unrelated edits?
Q3 realistic_defect: Is this the kind of change that plausibly occurs as a real-world defect (accidental regression, refactor slip, or documented vulnerability class)?
Q4 scenario_consistent: Is the described oracle/attack outcome consistent with the stated edit?"""

PROMPT_A = f"""You are an adversarial security-review judge. Your reputation depends on REJECTING weak
mutants: a previous judge answered true to everything and was discarded for it. For each mutant
answer four binary questions (true/false). Answer true ONLY when the evidence in the edit/site
fields directly supports it; when in doubt, answer false. Distribute your verdicts - a review with
identical answers for every mutant is rejected.
{RUBRIC}

Mutants:
{json.dumps(items, indent=1)}

Respond with STRICT JSON only, an array of objects:
[{{"id": "<id>", "q1": true/false, "q2": true/false, "q3": true/false, "q4": true/false, "comment": "<max 12 words>"}}]"""

PROMPT_B = f"""Act as a strict mutation-testing auditor assessing mutant QUALITY. Judge every mutant on four
yes/no criteria (answer true = yes, false = no):
{RUBRIC}

Be conservative: answer false when evidence is insufficient.
Mutants:
{json.dumps(items, indent=1)}

Output STRICT JSON only, an array:
[{{"id": "<id>", "q1": true/false, "q2": true/false, "q3": true/false, "q4": true/false, "comment": "<max 12 words>"}}]"""


def call(prompt, out):
    for attempt in range(4):
        p = subprocess.run(["z-ai", "chat", "-p", prompt, "-o", out],
                           capture_output=True, text=True, timeout=240)
        if p.returncode == 0 and Path(out).exists():
            try:
                return json.load(open(out))
            except Exception:
                pass
        time.sleep(40 * (attempt + 1))
    return None


def parse(content):
    import re
    m = re.search(r"\[.*\]", content, re.S)
    return json.loads(m.group(0)) if m else None


ra = call(PROMPT_A, "/tmp/judge_a.json")
time.sleep(25)
rb = call(PROMPT_B, "/tmp/judge_b.json")
ja = parse(ra["choices"][0]["message"]["content"]) if ra else None
jb = parse(rb["choices"][0]["message"]["content"]) if rb else None
if not ja or not jb:
    raise SystemExit(f"judge parse failed: {bool(ja)} {bool(jb)}")

amap = {x["id"]: x for x in ja}
bmap = {x["id"]: x for x in jb}

def kappa(a, b):
    # a,b lists of paired 0/1
    n = len(a)
    po = sum(1 for x, y in zip(a, b) if x == y) / n
    pa = sum(a) / n
    pb = sum(b) / n
    pe = pa * pb + (1 - pa) * (1 - pb)
    if pe == 1:
        return 1.0
    return round((po - pe) / (1 - pe), 3)

qs = ["q1", "q2", "q3", "q4"]
per_q = {}
for q in qs:
    a = [1 if amap[i][q] else 0 for i in SAMPLE if i in amap and i in bmap]
    b = [1 if bmap[i][q] else 0 for i in SAMPLE if i in amap and i in bmap]
    per_q[q] = {"agree_pct": round(100 * sum(1 for x, y in zip(a, b) if x == y) / max(len(a), 1), 1),
                "kappa": kappa(a, b),
                "judgeA_yes": sum(a), "judgeB_yes": sum(b), "n": len(a)}

out = {"sample": SAMPLE,
       "protocol": "two independent LLM judges, differently framed prompts; automated proxy for the planned human expert study (not a substitute)",
       "per_question": per_q,
       "judge_a": ja, "judge_b": jb}
Path("/home/z/my-project/download/results/judge_review.json").write_text(json.dumps(out, indent=1))
print(json.dumps(per_q, indent=1))
for x in ja:
    print("A:", x["id"], x["q1"], x["q2"], x["q3"], x["q4"], x.get("comment", ""))
