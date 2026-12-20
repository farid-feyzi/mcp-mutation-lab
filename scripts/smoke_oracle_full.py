#!/usr/bin/env python3
"""Oracle smoke test for the 26 extension mutants (subset for speed)."""
import json
import os
import sys
import time

ROOT = "/home/z/my-project/mcp-mutation-lab"
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "mutant_generator"))
sys.path.insert(0, os.path.join(ROOT, "execution"))
sys.path.insert(0, os.path.join(ROOT, "evaluators", "security_oracle"))
sys.path.insert(0, os.path.join(ROOT, "operators", "code"))

from generator import generate  # noqa: E402
from oracle import ScenarioRunner  # noqa: E402
from orchestrator import Workspace  # noqa: E402

PICK = ["M25", "M28", "M29", "M30", "M31", "M35", "M36", "M37", "M38", "M39",
        "M40", "M41", "M42", "M43", "M44", "M45", "M46", "M47", "M48", "M49", "M50"]

with open(os.path.join(ROOT, "experiments", "full.json"), encoding="utf-8") as fh:
    config = json.load(fh)
with open(os.path.join(ROOT, "corpus", "metadata", "corpus.json"), encoding="utf-8") as fh:
    corpus = json.load(fh)

out = "/tmp/smoke_mutants"
config = dict(config, mutations=[m for m in config["mutations"] if m["id"] in PICK])
mutants = generate(config, corpus, out)
mutants = [m for m in mutants if m["applied"] and m["build_ok"]]

work_root = "/tmp/smoke_oracle"
import shutil
shutil.rmtree(work_root, ignore_errors=True)
os.makedirs(work_root, exist_ok=True)
bad = 0
for m in mutants:
    server_cfg = next(s for s in corpus["servers"] if s["id"] == m["server"])
    original_file = os.path.join(ROOT, server_cfg["file"])
    mutant_file = os.path.join(ROOT, m["mutant_file"])
    runner = ScenarioRunner(lambda tag: Workspace(os.path.join(work_root, m["id"]), tag), corpus, out)
    t0 = time.perf_counter()
    try:
        result = runner.run(m["scenario"], m.get("scenario_params", {}), m["server"],
                            original_file, mutant_file)
    except Exception as exc:
        result = {"original_secure": False, "mutant_violation": False,
                  "evidence": "oracle error: %r" % exc}
    dt = (time.perf_counter() - t0) * 1000
    status = "VALID" if (result.get("original_secure") and result.get("mutant_violation")) else "CHECK"
    if status == "CHECK":
        bad += 1
    print("%s %-4s %-8s %-13s sec=%s vio=%s (%.0fms) %s" % (
        status, m["id"], m["operator"], m["server"],
        result.get("original_secure"), result.get("mutant_violation"), dt,
        (result.get("evidence") or "")[:90]))
print("needs attention: %d / %d" % (bad, len(mutants)))
