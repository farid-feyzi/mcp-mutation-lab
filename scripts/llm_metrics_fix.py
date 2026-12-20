"""Recompute generation-strategy metrics with line-window novelty from saved data."""
import json
from pathlib import Path

d = json.load(open("/home/z/my-project/download/results/llm_mutants.json"))
full = json.load(open("/home/z/my-project/download/results/full_results.json"))
full_by_id = {m["id"]: m for m in full["mutants"]}

rule_lines = {}
for p in d["proposals"]:
    if p["strategy"] == "rule-based" and p["status"] == "VALID":
        rule_lines.setdefault(p["server"], []).append(p.get("target_line"))

def novel(p):
    lines = rule_lines.get(p["server"], [])
    if p.get("target_line") is None or p.get("target_line", 0) <= 2:
        return None  # unattributable (diff-parse artifact)
    for line in lines:
        if line is not None and abs(p["target_line"] - line) <= 6:
            return False
    return True

metrics = {}
for strat in ("rule-based", "llm-direct", "hybrid"):
    rs = [p for p in d["proposals"] if p["strategy"] == strat and p.get("task")]
    valid = [p for p in rs if p["status"] == "VALID"]
    undet = [p for p in valid if not p.get("detections")]
    attrib = [p for p in valid if novel(p) is not None]
    novel_ids = [p["id"] for p in attrib if novel(p)]
    sites = {(p["server"], p.get("target_function") or p.get("operator_id") or "?") for p in valid}
    walls = [p.get("llm_wall_s") for p in rs if p.get("llm_wall_s") is not None]
    toks = [p.get("llm_tokens") for p in valid if p.get("llm_tokens")]
    metrics[strat] = {
        "proposals": len(rs),
        "applied_and_built": len([p for p in rs if p["status"] != "INVALID"]),
        "valid": len(valid),
        "valid_yield_pct": round(100 * len(valid) / max(len(rs), 1), 1),
        "semantic_diversity_sites": len(sites),
        "novel_by_line_window": len(novel_ids),
        "novel_ids": novel_ids,
        "novelty_note": "novel = changed-line window (+-6) does not overlap any same-server rule-arm site; unattributable mutants excluded",
        "analyzer_evasion_pct": round(100 * len(undet) / max(len(valid), 1), 1),
        "avg_wall_s": round(sum(walls) / max(len(walls), 1), 1) if walls else 0.0,
        "tokens_per_valid": round(sum(toks) / max(len(toks), 1)) if toks else 0,
    }

d["metrics"] = metrics
d["notes"] = [
    "identical oracle, analyzers and validity pipeline across arms",
    "LLM calls via z-ai CLI (GLM model, default sampling); prompts and raw responses archived under mcp-mutation-lab/experiments/results/llm/*.llm.json",
    "rule arm = the catalog operator instances already validated in the full run (M01/M11/M15/M16/M18/M36)",
]
Path("/home/z/my-project/download/results/llm_mutants.json").write_text(json.dumps(d, indent=1))
print(json.dumps(metrics, indent=1))
