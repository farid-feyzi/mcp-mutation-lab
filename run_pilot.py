#!/usr/bin/env python3
"""mcp-mutation-lab: experiment CLI (pilot and full runs).

Pipeline: generate mutants -> validate with the security oracle (ground
truth on both original and mutant) -> run analyzers (real MCP-SecLint plus
representative baselines plus the DynProbe dynamic reference ceiling) ->
compute metrics + bootstrap/McNemar statistics -> export results.

Usage:
    python3 run_pilot.py [experiments/<name>.json]
Defaults to experiments/pilot.json; results land in
experiments/results/<name>/.
"""
import json
import os
import shutil
import sys
import time
import traceback

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "operators", "code"))
sys.path.insert(0, os.path.join(ROOT, "execution"))
sys.path.insert(0, os.path.join(ROOT, "mutant_generator"))
sys.path.insert(0, os.path.join(ROOT, "analyzers", "static"))
sys.path.insert(0, os.path.join(ROOT, "analyzers", "real"))
sys.path.insert(0, os.path.join(ROOT, "analyzers", "dynamic"))
sys.path.insert(0, os.path.join(ROOT, "evaluators", "security_oracle"))
sys.path.insert(0, os.path.join(ROOT, "evaluators", "metrics"))
sys.path.insert(0, os.path.join(ROOT, "evaluators", "reports"))


def main():
    from generator import generate
    from oracle import ScenarioRunner
    from orchestrator import Workspace
    from py_analyzers import ContractChecker, FlowLite, SecLintLite
    from mcp_seclint_adapter import McpSecLintAdapter
    from dyn_probe import DynProbeAnalyzer, build_dyn_runs
    from metrics import evaluate, store_sqlite
    from stats import compute_statistics
    from export import build_results_doc, export_all

    config_name = sys.argv[1] if len(sys.argv) > 1 else "pilot"
    config_path = os.path.join(ROOT, "experiments", config_name + ".json")
    with open(config_path, "r", encoding="utf-8") as fh:
        config = json.load(fh)
    with open(os.path.join(ROOT, "corpus", "metadata", "corpus.json"), "r", encoding="utf-8") as fh:
        corpus = json.load(fh)

    results_dir = os.path.join(ROOT, "experiments", "results", config_name)
    work_root = os.path.join(results_dir, "work")
    shutil.rmtree(work_root, ignore_errors=True)
    os.makedirs(results_dir, exist_ok=True)
    os.makedirs(work_root, exist_ok=True)

    print("== mcp-mutation-lab: %s ==" % config_name)
    print("[1/6] generating mutants ...")
    mutants = generate(config, corpus, results_dir)
    print("      %d mutant records, %d built ok" % (
        len(mutants), sum(1 for m in mutants if m["build_ok"])))

    print("[2/6] running security oracle ...")
    oracle_results = {}
    for mutant in mutants:
        if not mutant["applied"] or not mutant["build_ok"]:
            mutant["status"] = "INVALID"
            mutant["status_note"] = mutant.get("build_error", "") or "mutation not applied"
            oracle_results[mutant["id"]] = {"original_secure": False, "mutant_violation": False,
                                            "evidence": "", "note": "build invalid"}
            print("      %s: INVALID (%s)" % (mutant["id"], mutant["status_note"][:60]))
            continue
        server_cfg = next(s for s in corpus["servers"] if s["id"] == mutant["server"])
        original_file = os.path.join(ROOT, server_cfg["file"])
        mutant_file = os.path.join(ROOT, mutant["mutant_file"])
        runner = ScenarioRunner(
            lambda tag: Workspace(os.path.join(work_root, mutant["id"]), tag), corpus, results_dir)
        t0 = time.perf_counter()
        try:
            result = runner.run(mutant["scenario"], mutant.get("scenario_params", {}),
                                mutant["server"], original_file, mutant_file)
        except Exception as exc:
            traceback.print_exc()
            result = {"original_secure": False, "mutant_violation": False,
                      "evidence": "oracle error: %s" % exc, "note": "ORACLE_ERROR"}
        result["runtime_ms"] = round((time.perf_counter() - t0) * 1000.0, 1)
        oracle_results[mutant["id"]] = result
        if result.get("note") == "ORACLE_MISSING":
            mutant["status"] = "UNOBSERVABLE"
            mutant["status_note"] = "oracle scenario missing"
        elif not result.get("original_secure"):
            mutant["status"] = "UNOBSERVABLE"
            mutant["status_note"] = "original server failed the secure baseline"
        elif result.get("mutant_violation"):
            mutant["status"] = "VALID"
            mutant["status_note"] = ""
        else:
            mutant["status"] = "EQUIVALENT"
            mutant["status_note"] = "no observable security impact"
        print("      %s: %s%s" % (mutant["id"], mutant["status"],
                                   (" - " + result.get("evidence", "")[:70]) if mutant["status"] == "VALID" else ""))

    print("[3/6] running analyzers on originals (baseline) ...")
    static_analyzers = [McpSecLintAdapter(), SecLintLite(), FlowLite(), ContractChecker()]
    baseline_runs = {}
    for server in corpus["servers"]:
        baseline_runs[server["id"]] = {"dyn-probe": {"analyzer": "dyn-probe",
                                                     "runtime_ms": 0.0, "findings": []}}
        path = os.path.join(ROOT, server["file"])
        for analyzer in static_analyzers:
            if analyzer.language != server["language"]:
                continue
            result = analyzer.analyze(path)
            baseline_runs[server["id"]][analyzer.analyzer_id] = result
        print("      %s: %s" % (server["id"], {k: len(v.get("findings", []))
                                               for k, v in baseline_runs[server["id"]].items()}))

    print("[4/6] running analyzers on mutants ...")
    analyzer_runs = {}
    for mutant in mutants:
        if not mutant["applied"] or not mutant["build_ok"]:
            continue
        analyzer_runs[mutant["id"]] = {}
        path = os.path.join(ROOT, mutant["mutant_file"])
        for analyzer in static_analyzers:
            if analyzer.language != mutant["language"]:
                continue
            try:
                analyzer_runs[mutant["id"]][analyzer.analyzer_id] = analyzer.analyze(path)
            except Exception as exc:
                analyzer_runs[mutant["id"]][analyzer.analyzer_id] = {
                    "analyzer": analyzer.analyzer_id, "runtime_ms": 0,
                    "findings": [{"rule": "analyzer-error", "severity": "warning", "line": 0,
                                  "function": "", "message": str(exc)[:200]}]}
    dyn_runs = build_dyn_runs(mutants, oracle_results)
    for mid, run in dyn_runs.items():
        analyzer_runs.setdefault(mid, {})["dyn-probe"] = run
    print("      done (%d mutant runs, %d dyn-probe runs)" % (len(analyzer_runs), len(dyn_runs)))

    print("[5/6] computing metrics + statistics ...")
    all_analyzers = static_analyzers + [DynProbeAnalyzer()]
    metrics = evaluate(mutants, analyzer_runs, baseline_runs, all_analyzers)
    metrics["statistics"] = compute_statistics(mutants, metrics, all_analyzers)

    print("[6/6] exporting ...")
    notes = [
        "Real tool under evaluation: MCP-SecLint v1.6.1 (npm package mcp-security-linter, "
        "ACM paper doi:10.1145/3806007.3810961), applied to the JavaScript corpus.",
        "SCAN-MCP (arXiv:2611.36552) has no public implementation at the time of running; "
        "FlowLite stands in as the representative data-flow baseline on the Python corpus.",
        "Representative analyzers (SecLintLite, FlowLite, ContractChecker) cover the Python "
        "corpus; MCP-SecLint only accepts JavaScript/TypeScript, so language scope is part of "
        "the applicability accounting.",
        "DynProbe is a targeted dynamic probing reference ceiling: it replays the oracle's "
        "validated attack scenarios, so its recall is 100% by construction and it is NOT an "
        "independent detector; its role is to price the cost of dynamic analysis "
        "(avg_runtime_ms) against static analyzers.",
        "Module B (runtime defenses: schema pinning / rug-pull / poisoning detection) is "
        "evaluated in moduleb/ as a separate prototype experiment.",
    ]
    doc = build_results_doc(config, corpus, mutants, oracle_results, analyzer_runs,
                            baseline_runs, metrics, notes)
    json_path = export_all(results_dir, doc)
    store_sqlite(os.path.join(results_dir, "pilot.db"), mutants, oracle_results,
                 analyzer_runs, baseline_runs, metrics)

    union = metrics["union"]
    stats = metrics["statistics"]
    print("\n== summary ==")
    print("valid primary mutants : %d" % union["valid_primary_mutants"])
    print("detected by any       : %d" % union["detected_by_any"])
    print("overall mutation score: %s%%  (95%% CI %s)" % (
        union["overall_mutation_score"], stats["union_ci95"]))
    for aid, s in metrics["per_analyzer"].items():
        if s["applicable_valid_mutants"]:
            ci = stats["per_analyzer_ci95"].get(aid, {}).get("score_ci95")
            print("  %-16s score=%s%% CI95=%s precision=%s f1=%s fp_base=%d fp_new=%d rt=%sms" %
                  (aid, s["mutation_score"], ci, s["precision"], s["f1"],
                   s["false_positives_baseline"], s["false_positives_new"],
                   s["avg_runtime_ms"]))
    print("mcnemar (top): %s" % json.dumps(stats["mcnemar_pairwise"][:3]))
    print("results: %s" % json_path)
    return doc


if __name__ == "__main__":
    main()
