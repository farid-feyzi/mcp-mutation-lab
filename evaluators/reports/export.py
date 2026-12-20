"""Result exports: pilot_results.json (dashboard/report input) + CSV tables."""
import csv
import json
import os
import time


def build_results_doc(config, corpus, mutants, oracle_results, analyzer_runs,
                      baseline_runs, metrics, notes):
    valid = [m for m in mutants if m.get("status") == "VALID" and not m.get("extension")]
    status_counts = {}
    for m in mutants:
        status_counts[m.get("status", "PENDING")] = status_counts.get(m.get("status", "PENDING"), 0) + 1
    survivor_reasons = {}
    for mid, record in metrics["per_mutant"].items():
        for detail in record.get("match_details", []):
            key = detail["survivor_reason"]
            survivor_reasons.setdefault(key, 0)
            survivor_reasons[key] += 1
    mutant_docs = []
    static_ids = {aid for aid, s in metrics["per_analyzer"].items() if s.get("kind") != "dynamic"}
    for m in mutants:
        all_detections = metrics["per_mutant"].get(m["id"], {}).get("detections", [])
        doc = {
            "id": m["id"],
            "operator": m["operator"],
            "variant": m.get("operator_variant", ""),
            "category": m["category"],
            "server": m["server"],
            "language": m["language"],
            "transport": m["transport"],
            "status": m.get("status", ""),
            "status_note": m.get("status_note", ""),
            "target_function": m.get("target_function", ""),
            "target_line": m.get("target_line", 0),
            "edit": m.get("edit", ""),
            "mutant_file": m.get("mutant_file", ""),
            "scenario": m.get("scenario", ""),
            "extension": m.get("extension", False),
            "expected_severity": m.get("expected_severity", ""),
            "oracle": oracle_results.get(m["id"], {}),
            "detections": [d for d in all_detections if d["analyzer"] in static_ids],
            "dynamic_detection": any(d["analyzer"] not in static_ids for d in all_detections),
            "survivor_reasons": [
                {"analyzer": d["analyzer"], "reason": d["survivor_reason"], "justification": d["justification"]}
                for d in metrics["per_mutant"].get(m["id"], {}).get("match_details", [])
            ],
        }
        mutant_docs.append(doc)
    return {
        "experiment": {
            "name": config.get("experiment", "mcp-mutation-lab pilot"),
            "note": config.get("protocol_note", ""),
            "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        },
        "notes": notes,
        "corpus": corpus["servers"],
        "mutants": mutant_docs,
        "metrics": {
            "per_analyzer": metrics["per_analyzer"],
            "union": metrics["union"],
            "union_with_dynamic": metrics.get("union_with_dynamic", {}),
            "statistics": metrics.get("statistics", {}),
            "status_counts": status_counts,
            "survivor_reasons": survivor_reasons,
            "valid_primary_mutants": len(valid),
        },
        "baseline_findings": {
            server: {aid: [f for f in result.get("findings", [])]
                     for aid, result in runs.items()}
            for server, runs in baseline_runs.items()
        },
    }


def export_all(results_dir, doc):
    os.makedirs(results_dir, exist_ok=True)
    json_path = os.path.join(results_dir, "pilot_results.json")
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, ensure_ascii=False)
    # CSV: mutant summary
    csv_path = os.path.join(results_dir, "mutants.csv")
    with open(csv_path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["id", "operator", "variant", "server", "language", "category",
                         "status", "detected_by", "edit"])
        for m in doc["mutants"]:
            detectors = ",".join(d["analyzer"] for d in m["detections"])
            writer.writerow([m["id"], m["operator"], m["variant"], m["server"], m["language"],
                             m["category"], m["status"], detectors or "-", m["edit"]])
    # CSV: analyzer metrics
    csv_path2 = os.path.join(results_dir, "analyzers.csv")
    with open(csv_path2, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["analyzer", "kind", "language", "valid_mutants", "detected",
                        "mutation_score", "precision", "recall", "f1", "fp_baseline",
                        "fp_new", "avg_runtime_ms", "severity_accuracy"])
        for aid, s in doc["metrics"]["per_analyzer"].items():
            writer.writerow([aid, s["kind"], s["language"], s["applicable_valid_mutants"],
                             s["detected"], s["mutation_score"], s["precision"], s["recall"],
                             s["f1"], s["false_positives_baseline"], s["false_positives_new"],
                             s["avg_runtime_ms"], s["severity_accuracy"]])
    return json_path
