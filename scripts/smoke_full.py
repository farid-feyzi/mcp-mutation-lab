#!/usr/bin/env python3
"""Smoke test: generate the 26 extension mutants and check apply+build."""
import json
import os
import sys

ROOT = "/home/z/my-project/mcp-mutation-lab"
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "mutant_generator"))

from generator import generate  # noqa: E402

with open(os.path.join(ROOT, "experiments", "full.json"), encoding="utf-8") as fh:
    config = json.load(fh)
with open(os.path.join(ROOT, "corpus", "metadata", "corpus.json"), encoding="utf-8") as fh:
    corpus = json.load(fh)

out = "/tmp/smoke_mutants"
os.makedirs(out, exist_ok=True)
config = dict(config, mutations=[m for m in config["mutations"]
                                 if m["id"] >= "M25"])
mutants = generate(config, corpus, out)

applied = sum(1 for m in mutants if m["applied"])
built = sum(1 for m in mutants if m["build_ok"])
print("generated: %d | applied: %d | build_ok: %d" % (len(mutants), applied, built))
for m in mutants:
    flag = "OK " if (m["applied"] and m["build_ok"]) else "!! "
    print("%s %s %-8s %-14s %s" % (flag, m["id"], m["operator"], m["server"],
                                   (m["edit"] or m["build_error"] or m.get("reason", ""))[:70]))
