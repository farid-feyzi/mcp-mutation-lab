"""Metrics engine: differential detection, mutation scores, precision,
recall, F1, false-positive rate, severity accuracy and survivor analysis."""
import sqlite3
import time

SURVIVOR_REASONS = {
    ("AUTH-01", "mcp-seclint"): ("Missing Rule", "dispatch-level authentication guards of stdio servers are not modeled"),
    ("AUTH-01", "sec-lint-lite"): ("Missing Rule", "inline `if not ctx.get('authenticated')` guard form is not covered by any rule"),
    ("AUTH-01", "flow-lite"): ("Semantic Limitation", "identity/authentication is not part of the modeled taint sources"),
    ("AUTH-01", "contract-checker"): ("Semantic Limitation", "authentication state is invisible to contract checking"),
    ("AUTH-02", "mcp-seclint"): ("Missing Rule", "token verification internals (signature/expiry) are outside the rule set"),
    ("AUTH-02", "flow-lite"): ("Semantic Limitation", "token validation semantics are not modeled as data flow"),
    ("AUTH-02", "contract-checker"): ("Semantic Limitation", "token validation semantics are invisible to contract checking"),
    ("AZ-01", "mcp-seclint"): ("Missing Rule", "scope enforcement (requireScope) is not modeled"),
    ("AZ-01", "flow-lite"): ("Semantic Limitation", "authorization scopes are not part of the modeled taint sources"),
    ("AZ-01", "contract-checker"): ("Semantic Limitation", "requireScope calls are not visible in declared contracts"),
    ("AZ-02", "sec-lint-lite"): ("Semantic Limitation", "inline ownership comparison is not understood as access control"),
    ("AZ-02", "flow-lite"): ("Semantic Limitation", "ownership predicates are not modeled"),
    ("AZ-02", "contract-checker"): ("Semantic Limitation", "record ownership is not part of the declared contract"),
    ("AZ-02", "mcp-seclint"): ("Missing Rule", "resource ownership checks are not modeled"),
    ("INJ-01", "mcp-seclint"): ("Incomplete Data Flow", "URL scheme validation is not a recognized sanitizer/sink pattern"),
    ("INJ-01", "contract-checker"): ("Semantic Limitation", "handler-side validation calls are invisible to contract checking"),
    ("INJ-03", "contract-checker"): ("Semantic Limitation", "path canonicalization is a code-level control, invisible to contracts"),
    ("SCH-03", "mcp-seclint"): ("Configuration Blind Spot", "inputSchema constraints are not analyzed by the tool"),
    ("SCH-03", "sec-lint-lite"): ("Configuration Blind Spot", "schema constraints are not visible to rule-based code analysis"),
    ("SCH-03", "flow-lite"): ("Configuration Blind Spot", "schema constraints are not visible to data-flow analysis"),
    ("PRT-01", "mcp-seclint"): ("Missing Rule", "request-envelope validation is outside the tool's scope"),
    ("PRT-01", "sec-lint-lite"): ("Missing Rule", "request-envelope validation is outside the rule set (protocol layer)"),
    ("PRT-01", "flow-lite"): ("Runtime Dependency", "envelope validation semantics require protocol-level modeling"),
    ("PRT-01", "contract-checker"): ("Runtime Dependency", "envelope validation semantics require protocol-level modeling"),
    ("PRT-02", "mcp-seclint"): ("Missing Rule", "batch identity binding is not modeled"),
    ("PRT-02", "sec-lint-lite"): ("Runtime Dependency", "batch identity binding semantics are not visible in code rules"),
    ("PRT-02", "flow-lite"): ("Runtime Dependency", "cross-request identity binding is not modeled by data flow"),
    ("PRT-02", "contract-checker"): ("Runtime Dependency", "batch binding is a protocol behavior, not a contract"),
    # ---------------- extension operators (pre-registered classifications)
    ("AUTH-03", "sec-lint-lite"): ("Semantic Limitation", "audience binding is not among the monitored token properties"),
    ("AUTH-03", "flow-lite"): ("Semantic Limitation", "audience claims are not part of the modeled data flow"),
    ("AUTH-03", "contract-checker"): ("Semantic Limitation", "audience binding is invisible to contract checking"),
    ("AUTH-03", "mcp-seclint"): ("Missing Rule", "audience validation inside verifyToken is not modeled"),
    ("AUTH-04", "mcp-seclint"): ("Semantic Limitation", "fail-open inside an attached auth middleware is not distinguishable from a correct guard"),
    ("AZ-03", "sec-lint-lite"): ("Semantic Limitation", "require_scope call present but enforcement dead: presence-based rules see the guard"),
    ("AZ-03", "flow-lite"): ("Semantic Limitation", "truth value of a guard condition is not modeled by taint flow"),
    ("AZ-03", "contract-checker"): ("Semantic Limitation", "enforcement semantics inside a guard are invisible to contracts"),
    ("AZ-03", "mcp-seclint"): ("Semantic Limitation", "requireScope present but dead: the rule sees the guard call"),
    ("AZ-04", "mcp-seclint"): ("Semantic Limitation", "allowlist policy contents are data values, not code shape"),
    ("INJ-02", "sec-lint-lite"): ("Missing Rule", "input-bound enforcement branches are not modeled"),
    ("INJ-02", "flow-lite"): ("Missing Rule", "numeric/length bounds are not taint-relevant"),
    ("INJ-02", "contract-checker"): ("Configuration Blind Spot", "schema still declares the bound; the declared contract masks the dead enforcement"),
    ("INJ-02", "mcp-seclint"): ("Missing Rule", "maxLength enforcement branches are outside the rule set"),
    ("SCH-01", "sec-lint-lite"): ("Missing Rule", "tool description content is not analyzed for embedded instructions"),
    ("SCH-01", "flow-lite"): ("Missing Rule", "description text is not part of the modeled data flow"),
    ("SCH-01", "contract-checker"): ("Missing Rule", "description text is not compared with behavior"),
    ("SCH-01", "mcp-seclint"): ("Missing Rule", "tool description content is not analyzed for embedded instructions"),
    ("SCH-02", "sec-lint-lite"): ("Semantic Limitation", "declared description semantics are not compared with behavior"),
    ("SCH-02", "flow-lite"): ("Semantic Limitation", "declared semantics are outside taint modeling"),
    ("SCH-02", "contract-checker"): ("Semantic Limitation", "declared description semantics are not compared with behavior"),
    ("SCH-02", "mcp-seclint"): ("Missing Rule", "declared semantics drift is not checked"),
    ("SCH-04", "sec-lint-lite"): ("Missing Rule", "behavioral annotations are not validated against code"),
    ("SCH-04", "flow-lite"): ("Missing Rule", "annotations are not part of the modeled data flow"),
    ("SCH-04", "contract-checker"): ("Missing Rule", "annotations are not cross-checked against mutating code"),
    ("SCH-04", "mcp-seclint"): ("Missing Rule", "behavioral annotations are not validated against behavior"),
    ("PRT-03", "sec-lint-lite"): ("Runtime Dependency", "replay protection is protocol state, invisible to static rules"),
    ("PRT-03", "flow-lite"): ("Runtime Dependency", "replay protection is protocol state, invisible to data flow"),
    ("PRT-03", "contract-checker"): ("Runtime Dependency", "replay protection is protocol state, invisible to contracts"),
    ("PRT-03", "mcp-seclint"): ("Runtime Dependency", "replay protection is protocol state, invisible to static rules"),
    ("PRT-04", "sec-lint-lite"): ("Missing Rule", "advertised-list vs dispatch consistency is not checked"),
    ("PRT-04", "flow-lite"): ("Missing Rule", "registry-list consistency is not a data-flow property"),
    ("PRT-04", "contract-checker"): ("Missing Rule", "declared tools without handlers are not flagged (schema-only checking)"),
    ("PRT-04", "mcp-seclint"): ("Missing Rule", "tools/list-dispatch consistency is not checked"),
}


def finding_is_new(finding, baseline):
    for b in baseline:
        if b["rule"] == finding["rule"] and b.get("function", "") == finding.get("function", ""):
            close_line = abs((b.get("line") or 0) - (finding.get("line") or 0)) <= 3
            same_message = (b.get("message", "")[:60] == finding.get("message", "")[:60])
            if close_line or same_message:
                return False
    return True


def finding_matches_mutation(finding, mutation):
    fn = finding.get("function", "")
    target_fn = mutation.get("target_function", "")
    if fn and target_fn and fn == target_fn:
        return True
    if abs((finding.get("line") or 0) - (mutation.get("target_line") or 0)) <= 6:
        return True
    tool = (mutation.get("params") or {}).get("tool")
    if tool and target_fn in ("call_tool", "TOOLS") or (target_fn or "").startswith("inputSchema"):
        if tool in (finding.get("message") or ""):
            return True
    return False


def evaluate(mutants, analyzer_runs, baseline_runs, analyzers):
    """analyzer_runs: {mutant_id: {analyzer_id: result}}
       baseline_runs: {server_id: {analyzer_id: result}}"""
    per_mutant = {}
    per_analyzer = {a.analyzer_id: {
        "display_name": a.display_name, "kind": a.kind, "language": a.language,
        "applicable": 0, "detected": 0, "tp": 0, "fp_new": 0, "runtime_ms": [],
        "severity_hits": 0, "severity_total": 0} for a in analyzers}
    for mutant in mutants:
        if mutant.get("status") != "VALID":
            continue
        record = {"detections": [], "match_details": []}
        for analyzer in analyzers:
            aid = analyzer.analyzer_id
            if analyzer.language not in ("*", mutant["language"]):
                continue
            run = analyzer_runs.get(mutant["id"], {}).get(aid)
            baseline = baseline_runs.get(mutant["server"], {}).get(aid, {"findings": []})
            if run is None:
                continue
            stats = per_analyzer[aid]
            if not mutant.get("extension"):
                stats["applicable"] += 1
            stats["runtime_ms"].append(run.get("runtime_ms", 0))
            new_findings = [f for f in run.get("findings", []) if finding_is_new(f, baseline["findings"])]
            matched = [f for f in new_findings if finding_matches_mutation(f, mutant)]
            if not mutant.get("extension"):
                for f in new_findings:
                    if f in matched:
                        stats["tp"] += 1
                    else:
                        stats["fp_new"] += 1
                    if f in matched:
                        stats["severity_total"] += 1
                        if f.get("severity") == mutant.get("expected_severity"):
                            stats["severity_hits"] += 1
            if matched:
                if not mutant.get("extension"):
                    stats["detected"] += 1
                record["detections"].append({
                    "analyzer": aid,
                    "rule": matched[0]["rule"],
                    "severity": matched[0]["severity"],
                    "line": matched[0]["line"],
                    "message": matched[0]["message"][:200],
                })
            else:
                key = (mutant["operator"], aid)
                reason, justification = SURVIVOR_REASONS.get(key, ("Unclassified", "not yet classified"))
                record["match_details"].append({
                    "analyzer": aid,
                    "survivor_reason": reason,
                    "justification": justification,
                })
            record.setdefault("all_new_findings", []).extend(
                [dict(f, analyzer=aid) for f in new_findings])
        per_mutant[mutant["id"]] = record
    # baseline false positives per analyzer
    for aid, stats in per_analyzer.items():
        stats["fp_baseline"] = 0
        stats["baseline_files"] = 0
    for server_id, runs in baseline_runs.items():
        server = next((m for m in mutants if m["server"] == server_id), None)
        lang = server["language"] if server else None
        for aid, result in runs.items():
            per_analyzer[aid]["fp_baseline"] += len(result.get("findings", []))
            per_analyzer[aid]["baseline_files"] += 1
    summary = {}
    for aid, stats in per_analyzer.items():
        applicable = stats["applicable"]
        detected = stats["detected"]
        tp = stats["tp"]
        fp = stats["fp_new"] + stats["fp_baseline"]
        precision = tp / (tp + fp) if (tp + fp) else None
        recall = detected / applicable if applicable else None
        f1 = (2 * precision * recall / (precision + recall)) if (precision and recall) else None
        runtimes = stats["runtime_ms"] or [0]
        summary[aid] = {
            "display_name": stats["display_name"],
            "kind": stats["kind"],
            "language": stats["language"],
            "applicable_valid_mutants": applicable,
            "detected": detected,
            "mutation_score": round(recall * 100, 1) if recall is not None else None,
            "precision": round(precision * 100, 1) if precision is not None else None,
            "recall": round(recall * 100, 1) if recall is not None else None,
            "f1": round(f1 * 100, 1) if f1 is not None else None,
            "false_positives_baseline": stats["fp_baseline"],
            "false_positives_new": stats["fp_new"],
            "fpr_per_file": round(stats["fp_baseline"] / stats["baseline_files"], 2)
                            if stats["baseline_files"] else 0,
            "avg_runtime_ms": round(sum(runtimes) / len(runtimes), 1),
            "severity_accuracy": round(stats["severity_hits"] / stats["severity_total"] * 100, 1)
                                  if stats["severity_total"] else None,
        }
    # union coverage + per-family scores. The headline union covers the
    # STATIC analyzers only; the dynamic reference ceiling is reported
    # separately (its recall is 100% by construction).
    valid = [m for m in mutants if m.get("status") == "VALID"]
    primary = [m for m in valid if not m.get("extension")]
    static_ids = {a.analyzer_id for a in analyzers if getattr(a, "kind", "") != "dynamic"}

    def _static_detections(mid):
        return [d for d in per_mutant.get(mid, {}).get("detections", [])
                if d["analyzer"] in static_ids]

    union_detected = [m for m in primary if _static_detections(m["id"])]
    families = {}
    for m in primary:
        fam = m["category"]
        entry = families.setdefault(fam, {"total": 0, "detected": 0})
        entry["total"] += 1
        if _static_detections(m["id"]):
            entry["detected"] += 1
    family_scores = {fam: {
        "total": e["total"], "detected": e["detected"],
        "mutation_score": round(e["detected"] / e["total"] * 100, 1)}
        for fam, e in families.items()}
    union = {
        "valid_primary_mutants": len(primary),
        "detected_by_any": len(union_detected),
        "overall_mutation_score": round(len(union_detected) / len(primary) * 100, 1) if primary else None,
        "family_scores": family_scores,
    }
    union_with_dynamic = {
        "valid_primary_mutants": len(primary),
        "detected_by_any": sum(1 for m in primary
                               if per_mutant.get(m["id"], {}).get("detections")),
    }
    return {"per_mutant": per_mutant, "per_analyzer": summary, "union": union,
            "union_with_dynamic": union_with_dynamic}


def store_sqlite(db_path, mutants, oracle_results, analyzer_runs, baseline_runs, metrics):
    if db_path and __import__("os").path.exists(db_path):
        __import__("os").remove(db_path)
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute("CREATE TABLE mutants (id TEXT PRIMARY KEY, operator TEXT, server TEXT, language TEXT,"
                " category TEXT, status TEXT, target_function TEXT, target_line INTEGER, edit TEXT,"
                " scenario TEXT, evidence TEXT, extension INTEGER)")
    cur.execute("CREATE TABLE oracle (mutant_id TEXT, original_secure INTEGER, mutant_violation INTEGER,"
                " evidence TEXT, note TEXT)")
    cur.execute("CREATE TABLE analyzer_runs (mutant_id TEXT, analyzer TEXT, rule TEXT, severity TEXT,"
                " line INTEGER, function TEXT, message TEXT, new INTEGER, matched INTEGER)")
    # noqa
    cur.execute("CREATE TABLE baselines (server TEXT, analyzer TEXT, rule TEXT, severity TEXT, line INTEGER,"
                " function TEXT, message TEXT)")
    cur.execute("CREATE TABLE summary (key TEXT, value TEXT)")
    for m in mutants:
        o = oracle_results.get(m["id"], {})
        cur.execute("INSERT INTO mutants VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (m["id"], m["operator"], m["server"], m["language"], m["category"],
                     m.get("status", ""), m.get("target_function", ""), m.get("target_line", 0),
                     m.get("edit", ""), m.get("scenario", ""), o.get("evidence", ""),
                     1 if m.get("extension") else 0))
        cur.execute("INSERT INTO oracle VALUES (?,?,?,?,?)",
                    (m["id"], 1 if o.get("original_secure") else 0,
                     1 if o.get("mutant_violation") else 0,
                     o.get("evidence", ""), o.get("note", "")))
    for mid, runs in analyzer_runs.items():
        for aid, result in runs.items():
            baseline = None
            mutant = next((m for m in mutants if m["id"] == mid), None)
            if mutant:
                baseline = baseline_runs.get(mutant["server"], {}).get(aid, {}).get("findings", [])
            for f in result.get("findings", []):
                is_new = 1 if finding_is_new(f, baseline or []) else 0
                matched = 0
                if mutant:
                    matched = 1 if finding_matches_mutation(f, mutant) else 0
                cur.execute("INSERT INTO analyzer_runs VALUES (?,?,?,?,?,?,?,?,?)",
                            (mid, aid, f["rule"], f["severity"], f["line"], f.get("function", ""),
                             f["message"][:300], is_new, matched))
    for server_id, runs in baseline_runs.items():
        for aid, result in runs.items():
            for f in result.get("findings", []):
                cur.execute("INSERT INTO baselines VALUES (?,?,?,?,?,?,?)",
                            (server_id, aid, f["rule"], f["severity"], f["line"],
                             f.get("function", ""), f["message"][:300]))
    cur.execute("INSERT INTO summary VALUES ('generated_at', ?)", (time.strftime("%Y-%m-%d %H:%M:%S"),))
    cur.execute("INSERT INTO summary VALUES ('overall_mutation_score', ?)",
                (str(metrics["union"]["overall_mutation_score"]),))
    conn.commit()
    conn.close()
