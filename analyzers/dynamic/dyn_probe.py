"""DynProbe: targeted dynamic probing baseline (reference ceiling).

DynProbe is NOT an independent detection technique: it re-runs the same
validated attack scenarios used by the security oracle and reports a finding
whenever the attack succeeds on the mutant while the original stays secure.
Its purpose in the evaluation is to quantify what *perfect knowledge* of the
attack surface buys (recall ceiling) and what it costs in execution time,
against which static analyzers can be compared.
"""

# Attack-class based severity assignment (independent of the expected
# severity recorded in the experiment config): compromise / execution
# classes are errors; contract and protocol integrity classes are warnings.
CATEGORY_SEVERITY = {"AUTH": "error", "AZ": "error", "INJ": "error", "EXT": "error",
                     "SCH": "warning", "PRT": "warning"}


class DynProbeAnalyzer(object):
    analyzer_id = "dyn-probe"
    display_name = "DynProbe (targeted dynamic probing, reference ceiling)"
    kind = "dynamic"
    language = "*"  # execution-based: applies to every language

    def finding_for(self, mutant, oracle_result):
        """Analyzer-format finding synthesized from a validated attack."""
        return {
            "rule": "dynamic-attack-succeeded",
            "severity": CATEGORY_SEVERITY.get(mutant.get("category"), "warning"),
            "line": mutant.get("target_line", 0),
            "function": mutant.get("target_function", ""),
            "message": ("attack scenario '%s' succeeded on mutant; original denied"
                        % mutant.get("scenario", ""))[:200],
        }


def build_dyn_runs(mutants, oracle_results):
    """{mutant_id: {"analyzer": ..., "runtime_ms": ..., "findings": [...]}}
    for every VALID mutant whose attack succeeded (original secure)."""
    probe = DynProbeAnalyzer()
    runs = {}
    for mutant in mutants:
        if mutant.get("status") != "VALID":
            continue
        result = oracle_results.get(mutant["id"], {})
        detected = bool(result.get("mutant_violation") and result.get("original_secure"))
        finding = probe.finding_for(mutant, result) if detected else None
        runs[mutant["id"]] = {
            "analyzer": probe.analyzer_id,
            "runtime_ms": round(result.get("runtime_ms", 0.0), 1),
            "findings": [finding] if finding else [],
            "detected": detected,
        }
    return runs
