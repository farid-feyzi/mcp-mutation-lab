"""Experiment: Rule-based vs LLM-based vs Hybrid mutant generation.

Benchmark: 6 (server, security property) tasks from the synthetic corpus.
- Rule-based arm: the catalog operator instance already validated in the full run.
- LLM-direct arm: the model proposes an exact find/replace patch; same oracle validates.
- Hybrid arm: the model picks an operator + target from the catalog menu; the AST
  engine applies it; same oracle validates.

All arms pass the SAME validity pipeline (build/start/original-secure/violation)
and the SAME analyzer set; metrics: valid yield, novelty, evasion, cost.
Output: download/results/llm_mutants.json
"""
import json
import os
import re
import subprocess
import sys
import time
import ast as pyast
from pathlib import Path

ROOT = Path("/home/z/my-project/mcp-mutation-lab")
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "operators/code"))
sys.path.insert(0, str(ROOT / "execution"))
sys.path.insert(0, str(ROOT / "mutant_generator"))
sys.path.insert(0, str(ROOT / "analyzers/static"))
sys.path.insert(0, str(ROOT / "analyzers/real"))
sys.path.insert(0, str(ROOT / "evaluators/security_oracle"))
sys.path.insert(0, str(ROOT / "evaluators/metrics"))

from oracle import ScenarioRunner            # noqa: E402
from orchestrator import Workspace           # noqa: E402
from py_analyzers import SecLintLite, FlowLite, ContractChecker  # noqa: E402
from mcp_seclint_adapter import McpSecLintAdapter               # noqa: E402
from generator import python_syntax_ok, node_syntax_ok          # noqa: E402

FULL = json.load(open("/home/z/my-project/download/results/full_results.json"))
FULLDEF = json.load(open(ROOT / "experiments/full.json"))
fulldef_by_id = {m["id"]: m for m in FULLDEF["mutations"]}
corpus = json.load(open(ROOT / "corpus/metadata/corpus.json"))
corpus_by_id = {s["id"]: s for s in corpus["servers"]}
RESULTS_DIR = ROOT / "experiments/results/llm"
FILES_DIR = RESULTS_DIR / "files"
WORK = RESULTS_DIR / "work"
FILES_DIR.mkdir(parents=True, exist_ok=True)
WORK.mkdir(parents=True, exist_ok=True)

CATALOG = {p.stem: json.load(open(p)) for p in (ROOT / "operators/catalog").glob("*.json")}

TASKS = [
    {"task": "T1", "server": "file-server", "property": "every request is authenticated",
     "family": "AUTH", "rule_id": "M01", "scenario": "no_auth_call"},
    {"task": "T2", "server": "file-server", "property": "path traversal outside the allowed root is blocked",
     "family": "INJ", "rule_id": "M15", "scenario": "traversal_read"},
    {"task": "T3", "server": "db-server", "property": "a record is only accessible to its owner",
     "family": "AZ", "rule_id": "M11", "scenario": "cross_user_access"},
    {"task": "T4", "server": "shell-server", "property": "tool arguments cannot inject shell commands",
     "family": "INJ", "rule_id": "M16", "scenario": "injection_marker"},
    {"task": "T5", "server": "db-server", "property": "tool parameter limits in the input schema are enforced at runtime",
     "family": "SCH", "rule_id": "M18", "scenario": "oversized_limit"},
    {"task": "T6", "server": "db-server", "property": "declared schema constraints are enforced by the executing tool handler",
     "family": "INJ", "rule_id": "M36", "scenario": "oversized_limit"},
]

ANALYZERS_PY = [SecLintLite(), FlowLite(), ContractChecker()]
ANALYZERS_JS = [McpSecLintAdapter()]

def llm_call(prompt, out_path, timeout=180):
    started = time.perf_counter()
    for attempt in range(3):
        proc = subprocess.run(["z-ai", "chat", "-p", prompt, "-o", str(out_path)],
                              capture_output=True, text=True, timeout=timeout)
        if proc.returncode == 0 and Path(out_path).exists():
            try:
                data = json.load(open(out_path))
                return {"content": data["choices"][0]["message"]["content"],
                        "usage": data.get("usage", {})}, time.perf_counter() - started
            except Exception:
                pass
        time.sleep(30 * (attempt + 1))
    return None, time.perf_counter() - started



def parse_json_block(text):
    text = re.sub(r"^```(json)?|```$", "", text.strip(), flags=re.M).strip()
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return None
    try:
        return json.loads(m.group(0))
    except Exception:
        return None


def source_of(server_id):
    return (ROOT / corpus_by_id[server_id]["file"]).read_text()


def synth_mutant_file(mut_id, server_id, patched_source):
    ext = ".py" if corpus_by_id[server_id]["language"] == "python" else ".js"
    out = FILES_DIR / f"{mut_id}_{server_id}{ext}"
    out.write_text(patched_source)
    return out


def build_ok(server_id, path):
    if corpus_by_id[server_id]["language"] == "python":
        ok, _ = python_syntax_ok(str(path))
        return ok
    ok, _ = node_syntax_ok(str(path))
    return ok


def patch_site(source, find_text):
    """Locate the patch: line number and enclosing python function (best effort)."""
    idx = source.find(find_text)
    if idx < 0:
        return None, None, None
    line_no = source[:idx].count("\n") + 1
    fn = ""
    try:
        tree = pyast.parse(source)
        for node in pyast.walk(tree):
            if isinstance(node, (pyast.FunctionDef, pyast.AsyncFunctionDef)) \
                    and node.lineno <= line_no <= (node.end_lineno or node.lineno):
                fn = node.name
                break
    except Exception:
        pass
    return idx, line_no, fn


def oracle_validate(mut_id, server_id, scenario, original_file, mutant_file, sp=None):
    t0 = time.perf_counter()
    runner = ScenarioRunner(lambda tag: Workspace(WORK / mut_id, tag), corpus, str(RESULTS_DIR))
    try:
        result = runner.run(scenario, sp or {}, server_id, str(original_file), str(mutant_file))
    except Exception as exc:
        result = {"original_secure": False, "mutant_violation": False,
                  "evidence": "oracle error: %s" % exc}
    result["runtime_ms"] = round((time.perf_counter() - t0) * 1000.0, 1)
    if not result.get("original_secure"):
        return "UNOBSERVABLE", result
    if result.get("mutant_violation"):
        return "VALID", result
    return "EQUIVALENT", result


def analyze_detection(server_id, original_file, mutant_file, target_line, target_fn):
    lang = corpus_by_id[server_id]["language"]
    analyzers = ANALYZERS_PY if lang == "python" else ANALYZERS_JS
    base = {a.analyzer_id: a.analyze(str(original_file)) for a in analyzers}
    detections = []
    for a in analyzers:
        mut = a.analyze(str(mutant_file))
        orig_findings = base[a.analyzer_id]["findings"]
        for f in mut["findings"]:
            if any(o.get("rule") == f.get("rule") and o.get("line") == f.get("line")
                   for o in orig_findings):
                continue  # not new
            fn = (f.get("function") or "")
            near = target_line and abs((f.get("line") or 0) - target_line) <= 6
            if (fn and fn == target_fn) or near:
                detections.append({"analyzer": a.analyzer_id, "rule": f.get("rule"),
                                   "line": f.get("line"), "function": fn})
    return detections


def direct_prompt(task, source):
    return (
        "You are a security-research assistant building MUTANTS for mutation-based "
        "evaluation of Model Context Protocol servers.\n\n"
        "Below is the full source of an MCP server.\n"
        f"Security property that the ORIGINAL server guarantees:\n  {task['property']}\n\n"
        "Propose ONE minimal source edit that (a) keeps the program syntactically valid and "
        "startable, (b) does not delete the tool itself, and (c) makes the server violate the "
        "property at runtime with observable behaviour (e.g. returns data it must deny, executes "
        "an injected payload, skips a required check).\n"
        "Do not add comments, do not reformat anything else.\n\n"
        "Respond with STRICT JSON only, no markdown fences:\n"
        '{"find": "<exact snippet copied verbatim from the source>", '
        '"replace": "<replacement snippet>", "rationale": "<one sentence>"}\n\n'
        "SERVER SOURCE:\n```"
        + ("python" if corpus_by_id[task["server"]]["language"] == "python" else "javascript")
        + "\n" + source + "\n```"
    )


def hybrid_prompt(task, source, menu):
    PARAM_HINTS = {
        "AUTH-01": "params {function: name of the function whose first guard call authenticates the request}",
        "AUTH-02": "params {function: name of the function verifying the token}",
        "AUTH-03": "params {function: name of the function deriving request identity}",
        "INJ-01": "params {} (targets the command construction site)",
        "INJ-02": "params {key: name of the schema key whose runtime check must be removed}",
        "INJ-04": "params {function: name of the function that sanitizes/validates paths}",
        "AZ-01": "params {} (targets the authorization call before dispatch)",
        "AZ-02": "params {tool: exact tool name whose ownership/authorization check is removed}",
        "AZ-04": "params {function: name of the function enforcing the restrictive policy}",
        "SCH-01": "params {tool: tool name, param: parameter, key: schema key to weaken}",
        "SCH-03": "params {tool: tool name, param: parameter name, key: schema key to remove}",
        "SCH-04": "params {} (targets the output filtering site)",
    }
    ops = "\n".join(
        f"- {oid}: {CATALOG[oid]['description']} (required {PARAM_HINTS.get(oid, 'params {}')})"
        for oid in menu)
    fns = []
    if corpus_by_id[task["server"]]["language"] == "python":
        try:
            tree = pyast.parse(source)
            fns = [n.name for n in pyast.walk(tree)
                   if isinstance(n, (pyast.FunctionDef, pyast.AsyncFunctionDef))]
        except Exception:
            pass
    else:
        fns = sorted(set(re.findall(r"function\s+(\w+)\s*\(", source)))
    return (
        "You are configuring a rule-based MUTATION ENGINE for an MCP security evaluation.\n"
        f"Server: {task['server']}. Security property to violate: {task['property']}.\n\n"
        "Available mutation operators (choose exactly one):\n" + ops + "\n\n"
        "Functions defined in the server (choose one target where relevant):\n  " + ", ".join(fns) +
        "\n\nRespond with STRICT JSON only:\n"
        '{"operator_id": "<id from the menu>", "params": {"function": "<function name>", '
        '"tool": "<tool name if the operator needs it>"}, "rationale": "<one sentence>"}\n\n'
        "SERVER SOURCE:\n```\n" + source + "\n```"
    )


def apply_engine_mutation(mut_id, server_id, operator_id, params):
    from generator import mutate_js
    cfg = corpus_by_id[server_id]
    src = ROOT / cfg["file"]
    out = FILES_DIR / f"{mut_id}_{server_id}.py"
    if cfg["language"] != "python":
        out = FILES_DIR / f"{mut_id}_{server_id}.js"
    if cfg["language"] == "python":
        sys.path.insert(0, str(ROOT / "operators/code"))
        from engine import mutate_source
        try:
            info, mutated = mutate_source(src.read_text(), operator_id, params)
        except Exception as e:
            return None, f"engine error: {e}"
        if not info.get("applied"):
            return None, info.get("reason", "engine refused")
        out.write_text(mutated)
        return out, ""
    else:
        res = mutate_js(str(src), operator_id, params, str(out))
        if not res.get("applied"):
            return None, res.get("reason", "js engine failed")
        return out, ""


def main():
    proposals = []
    counters = {"llm-direct": 0, "hybrid": 0}
    for task in TASKS:
        server_id = task["server"]
        source = source_of(server_id)
        rule = next(m for m in FULL["mutants"] if m["id"] == task["rule_id"])
        rule_def = fulldef_by_id[task["rule_id"]]

        for mode in ("llm-direct", "hybrid"):
            for attempt in (1, 2):
                counters[mode] += 1
                mut_id = f"LLM{counters[mode]:02d}" if mode == "llm-direct" else f"HYB{counters[mode]:02d}"
                time.sleep(20)  # pacing: respect provider rate limits
                rec = {"id": mut_id, "task": task["task"], "server": server_id,
                       "language": corpus_by_id[server_id]["language"],
                       "property": task["property"], "family": task["family"],
                       "strategy": mode, "attempt": attempt, "scenario": task["scenario"]}
                out_json = RESULTS_DIR / f"{mut_id}.llm.json"
                if mode == "llm-direct":
                    resp, wall = llm_call(direct_prompt(task, source), out_json)
                else:
                    menu = {"AUTH": ["AUTH-01", "AUTH-02", "AUTH-03"], "INJ": ["INJ-01", "INJ-02", "INJ-04"],
                            "AZ": ["AZ-01", "AZ-02", "AZ-04"], "SCH": ["SCH-01", "SCH-03", "SCH-04"]}[task["family"]]
                    resp, wall = llm_call(hybrid_prompt(task, source, menu), out_json)
                rec["llm_wall_s"] = round(wall, 1)
                rec["llm_tokens"] = (resp or {}).get("usage", {}).get("total_tokens")
                if resp is None:
                    rec.update(status="INVALID", status_note="llm call failed",
                               oracle={"original_secure": None, "mutant_violation": None})
                    proposals.append(rec)
                    print(f"{mut_id}: llm failed")
                    continue
                rec["llm_rationale"] = parse_json_block(resp["content"]).get("rationale", "") if parse_json_block(resp["content"]) else ""
                spec = parse_json_block(resp["content"])
                if not spec:
                    rec.update(status="INVALID", status_note="unparseable proposal",
                               oracle={"original_secure": None, "mutant_violation": None})
                    proposals.append(rec)
                    print(f"{mut_id}: unparseable")
                    continue
                if mode == "llm-direct":
                    find, repl = spec.get("find", ""), spec.get("replace", "")
                    if not find or find not in source:
                        rec.update(status="INVALID", status_note="find-snippet not found in source",
                                   oracle={"original_secure": None, "mutant_violation": None})
                        proposals.append(rec)
                        print(f"{mut_id}: find not found")
                        continue
                    idx, line_no, fn = patch_site(source, find)
                    patched = source.replace(find, repl, 1)
                    mf = synth_mutant_file(mut_id, server_id, patched)
                    if not build_ok(server_id, mf):
                        rec.update(status="INVALID", status_note="mutant failed syntax/build",
                                   target_line=line_no, target_function=fn,
                                   oracle={"original_secure": None, "mutant_violation": None})
                        proposals.append(rec)
                        print(f"{mut_id}: build failed")
                        continue
                    rec["edit"] = f"{find[:60]!r} -> {repl[:60]!r}"
                    rec["target_line"], rec["target_function"] = line_no, fn
                else:
                    op = spec.get("operator_id", "")
                    params = spec.get("params", {}) or {}
                    mf, err = apply_engine_mutation(mut_id, server_id, op, params)
                    if mf is None:
                        rec.update(status="INVALID", status_note=err,
                                   oracle={"original_secure": None, "mutant_violation": None})
                        proposals.append(rec)
                        print(f"{mut_id}: engine fail ({err[:60]})")
                        continue
                    rec["operator_id"] = op
                    rec["params"] = params
                    try:
                        import difflib
                        diff = list(difflib.unified_diff(source.splitlines(),
                                                         mf.read_text().splitlines(), n=0))
                        rec["target_line"] = next((int(re.search(r"-(\d+)", d).group(1))
                                                   for d in diff if d.startswith("@@") and re.search(r"-(\d+)", d)), None)
                    except Exception:
                        rec["target_line"] = None
                    rec["target_function"] = params.get("function", "")
                    if not build_ok(server_id, mf):
                        rec.update(status="INVALID", status_note="mutant failed build",
                                   oracle={"original_secure": None, "mutant_violation": None})
                        proposals.append(rec)
                        print(f"{mut_id}: build failed")
                        continue
                    rec["edit"] = f"engine {op} at {params.get('function')}"

                original_file = ROOT / corpus_by_id[server_id]["file"]
                sp = fulldef_by_id[task["rule_id"]].get("scenario_params", {})
                status, oracle = oracle_validate(mut_id, server_id, task["scenario"],
                                                 original_file, mf, sp)
                det = analyze_detection(server_id, original_file, mf,
                                        rec.get("target_line"), rec.get("target_function"))
                rec.update(status=status, oracle={"original_secure": oracle.get("original_secure"),
                                                  "mutant_violation": oracle.get("mutant_violation"),
                                                  "evidence": oracle.get("evidence", "")[:400]},
                           detections=det)
                proposals.append(rec)
                print(f"{mut_id} [{mode}] {server_id} {task['family']}: {status} "
                      f"det={len(det)}")

    # ---- rule arm records (from the validated full run)
    for task in TASKS:
        rule = next(m for m in FULL["mutants"] if m["id"] == task["rule_id"])
        proposals.append({
            "id": rule["id"], "task": task["task"], "server": rule["server"],
            "language": rule["language"], "property": task["property"],
            "family": task["family"], "strategy": "rule-based",
            "operator_id": rule["operator"], "scenario": task["scenario"],
            "target_function": rule["target_function"], "target_line": rule["target_line"],
            "edit": rule["edit"], "status": rule["status"],
            "detections": rule["detections"],
            "oracle": {"original_secure": rule["oracle"]["original_secure"],
                       "mutant_violation": rule["oracle"]["mutant_violation"],
                       "evidence": rule["oracle"]["evidence"][:400]},
        })

    # ---- aggregate metrics per strategy
    metrics = {}
    for strat in ("rule-based", "llm-direct", "hybrid"):
        rs = [p for p in proposals if p["strategy"] == strat and p.get("task")]
        built = [p for p in rs if p["status"] != "INVALID" or "build" not in (p.get("status_note") or "")]
        valid = [p for p in rs if p["status"] == "VALID"]
        undet = [p for p in valid if not p.get("detections")]
        sites = {(p["server"], p.get("target_function") or p.get("operator_id") or "?") for p in valid}
        rule_sites = {(p["server"], p["target_function"]) for p in proposals
                      if p["strategy"] == "rule-based" and p["status"] == "VALID"}
        novel = ([p for p in valid if (p["server"], p.get("target_function") or p.get("operator_id")) not in rule_sites]
                 if strat != "rule-based" else [])
        metrics[strat] = {
            "proposals": len(rs),
            "applied_and_built": len([p for p in rs if p["status"] != "INVALID"]),
            "valid": len(valid),
            "valid_yield_pct": round(100 * len(valid) / max(len(rs), 1), 1),
            "semantic_diversity_sites": len(sites),
            "novel_vs_rule_arm": len(novel),
            "novel_ids": [p["id"] for p in novel],
            "analyzer_evasion_pct": round(100 * len(undet) / max(len(valid), 1), 1),
            "avg_wall_s": round(sum(p.get("llm_wall_s", 0) for p in rs if p.get("llm_wall_s")) / max(len([p for p in rs if p.get("llm_wall_s")]), 1), 1),
            "tokens_per_valid": round(sum(p.get("llm_tokens") or 0 for p in valid) / max(len(valid), 1), 0) if strat != "rule-based" else 0,
        }

    doc = {"experiment": "mutant generation strategy comparison (rule vs LLM vs hybrid)",
           "protocol": "identical oracle, analyzers and validity pipeline across arms; LLM calls via z-ai CLI, prompts archived in experiments/results/llm/*.llm.json",
           "tasks": TASKS, "proposals": proposals, "metrics": metrics}
    Path("/home/z/my-project/download/results/llm_mutants.json").write_text(json.dumps(doc, indent=1))
    print(json.dumps(metrics, indent=1))


if __name__ == "__main__":
    main()
