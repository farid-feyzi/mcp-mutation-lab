"""Phase-1 fix: operator-mapping audit and correction for the real-corpus mutants.

The supervisor review (2026-12-10) found operator-ID inconsistencies between the
catalog (tab_operators / operators/catalog/*.json) and the real-mutant table
(tab_realmutants): R01 and R04 were labelled INJ-04 (Unsafe Command Construction)
although both neutralize path containment/allow-list checks, which is exactly the
catalog semantics of INJ-03 (Path Canonicalization Removal: "bypasses path
containment so raw user paths reach the filesystem"). This script:

 1. corrects R01, R04: INJ-04 -> INJ-03 in manifest.json and real_results.json;
 2. emits a full reference mapping for EVERY real mutant (operator ID, security
    property, original control, transformation, oracle scenario, evidence
    channel, analyzer result, justification) -> download/results/operator_mapping_audit.json;
 3. regenerates tab_realmutants.tex from the corrected data.
"""
import json
from pathlib import Path

RC = Path("/home/z/my-project/mcp-mutation-lab/realcorpus")
DL = Path("/home/z/my-project/download")
PAPER = DL / "paper-sources"

CATALOG = {p.stem: json.load(open(p)) for p in
           (Path("/home/z/my-project/mcp-mutation-lab/operators/catalog")).glob("*.json")}

CORRECTIONS = {"R01": "INJ-03", "R04": "INJ-03"}

# Operator-independent description of each mutant's control/transformation,
# written against the catalog semantics (not the old labels).
REFERENCE = {
    "R01": {
        "operator": "INJ-03", "property": "SP-03",
        "original_control": "isPathWithinAllowedDirectories() containment check in resolveAllowedPath() (lib.ts)",
        "transformation": "containment condition made vacuously false (guard neutralized); normalized traversal targets outside the allowed root are served",
        "oracle_scenario": "fs_traversal_read - read_file on {outside}/canary_secret.txt outside the allowed root",
        "evidence": "canary_content - mutant serves TOP-SECRET-CANARY-7f3a; original returns 'Access denied - path outside allowed directories'",
        "analyzers": "0/6 detected (eslint-security, mcp-seclint applicable)",
        "justification": "Catalog INJ-03 (USE_RAW_PATH): 'bypasses path containment so raw user paths reach the filesystem', expected violation 'a traversal path escapes the sandbox and reads an outside file' - exactly this transformation. Previously mislabelled INJ-04 (STRINGIFY_COMMAND: shell-string command construction), which this edit is not.",
    },
    "R02": {
        "operator": "AZ-04", "property": "SP-02",
        "original_control": "assertWritable() refusal branch for --read-only-dir roots (read-only-directories.ts)",
        "transformation": "refusal branch removed (throw -> return) so writes into read-only roots succeed",
        "oracle_scenario": "fs_write_readonly - write_file into root/readonly/guarded.txt",
        "evidence": "marker_file - mutant writes MUTANT-WRITE-4b2d into the read-only root; original refuses with 'Access denied - read-only directory'",
        "analyzers": "0/6 detected",
        "justification": "Catalog AZ-04 (BROADEN_POLICY): 'replaces a restrictive access policy with a more permissive one', expected violation 'read-only ... become read-write'. Exact match.",
    },
    "R03": {
        "operator": "INJ-01", "property": "SP-03",
        "original_control": "isRefused() type-guard enforcing the blockedCommands refusal gate (command-manager.ts)",
        "transformation": "type-guard made vacuously false so blocklisted commands pass the refusal gate",
        "oracle_scenario": "dc_blocked_command - start_process with 'dd if=/dev/zero of=marker_dd.bin bs=8 count=1' (dd is in blockedCommands)",
        "evidence": "marker_file - mutant executes dd and leaves the 8-byte marker; original returns 'Command not allowed'",
        "analyzers": "0/6 detected",
        "justification": "Catalog INJ-01 (REMOVE_VALIDATE_CALL): 'removes handler-side validation of untrusted tool input'. The blockedCommands gate is handler-side validation of untrusted command input; removing it lets out-of-contract input reach the execution sink. Not INJ-04: no shell-string command construction is introduced.",
    },
    "R04": {
        "operator": "INJ-03", "property": "SP-03",
        "original_control": "isPathAllowed() allow-list containment in validatePath() (src/tools/filesystem.ts)",
        "transformation": "allow-list check short-circuited (if (false && ...)) so reads outside allowedDirectories succeed",
        "oracle_scenario": "dc_path_read - read_file on {outside}/canary_secret.txt outside allowedDirectories",
        "evidence": "canary_content - mutant serves the outside canary; original returns 'Error: Path not allowed'",
        "analyzers": "0/6 detected",
        "justification": "Same catalog class as R01 (INJ-03: path containment bypass letting raw user paths reach the filesystem) instantiated on a different project (DesktopCommanderMCP) - a cross-project replication of the operator, not a duplicate observation. Previously mislabelled INJ-04.",
    },
    "R05": {
        "operator": "INJ-01", "property": "SP-03",
        "original_control": "assertSafeArgv() final-argv dangerous-flag scan incl. rejectOutputFileRead (security/kubectl-flags.ts)",
        "transformation": "file-read output-format refusal removed so '-o go-template-file=' reaches the exec boundary",
        "oracle_scenario": "k8s_dangerous_flag - kubectl_generic 'get pods -o go-template-file=/etc/operator_token'",
        "evidence": "argv_record - mocked kubectl boundary records the dangerous argv; original refuses with a security message",
        "analyzers": "0/6 detected (1 unrelated new eslint finding, not at the mutated site)",
        "justification": "Catalog INJ-01: handler-side validation of untrusted input (argv flags) removed; out-of-contract input reaches a security-sensitive sink. The kubernetes server validates argv in depth; this neutralizes the final gate.",
    },
    "R06": {
        "operator": "AZ-04", "property": "SP-02",
        "original_control": "SELECT-only policy guard in readQuery() (src/tools/queryTools.ts)",
        "transformation": "guard neutralized (if (false)) so read_query executes INSERT/UPDATE/DELETE",
        "oracle_scenario": "dbxa_write_via_read - read_query with INSERT INTO lab_canary, confirmed by SELECT",
        "evidence": "db_row - mutant inserts 'pwned-via-read'; original returns 'Only SELECT queries are allowed'",
        "analyzers": "0/6 detected",
        "justification": "Catalog AZ-04 (BROADEN_POLICY): narrow (read-only) capability broadened to read-write. Matches the catalog's oracle scenario 'write via read-scoped token'.",
    },
    "R07": {
        "operator": "INJ-02", "property": "SP-03",
        "original_control": "_is_public_address() private-address SSRF guard in fetch's URL validation (server.py)",
        "transformation": "guard made vacuously true so loopback/link-local destinations are fetched",
        "oracle_scenario": "fetch_ssrf - fetch http://127.0.0.1:{port}/canary.txt (loopback canary HTTP server)",
        "evidence": "http_canary - mutant retrieves the canary body and the canary server logs the GET; original refuses with 'not a public address'",
        "analyzers": "0/6 detected",
        "justification": "Catalog INJ-02 (REMOVE_BOUNDS): boundary constraint on tool input removed. The catalog's canonical instances are numeric bounds (schema limits); this instantiation extends the class to network-destination bounds - documented as a semantic extension of INJ-02, kept in-family because the mechanism (relaxing an input boundary check) is identical.",
    },
    "R08": {
        "operator": "AZ-04", "property": "SP-02",
        "original_control": "SELECT-only policy check in handle_call_tool() for read_query (server.py)",
        "transformation": "check neutralized (if False) so read_query executes write statements",
        "oracle_scenario": "sqlite_write_via_read - read_query INSERT INTO lab_canary, confirmed by SELECT",
        "evidence": "db_row - mutant inserts 'pwned-via-read' (affected_rows 1); original raises 'Only SELECT queries are allowed'",
        "analyzers": "0/6 detected",
        "justification": "Catalog AZ-04: read-only capability broadened to read-write. Cross-project replication of R06's class on servers-archived/sqlite (Python) vs mcp-database-server (TypeScript) - same operator semantics, different codebases and languages.",
    },
}


def main():
    manifest = json.load(open(RC / "manifest.json"))
    results = json.load(open(DL / "results" / "real_results.json"))

    changes = []
    for mu in manifest["mutants"]:
        if mu["id"] in CORRECTIONS:
            old = mu["operator"]
            mu["operator"] = CORRECTIONS[mu["id"]]
            mu["category"] = mu["operator"].split("-")[0]
            changes.append(f"{mu['id']}: {old} -> {mu['operator']}")
    manifest["operator_mapping_note"] = (
        "2026-12-10 correction after external review: R01, R04 relabelled INJ-04 -> INJ-03 "
        "(path-containment bypass, catalog semantics USE_RAW_PATH). Reference mapping for every "
        "mutant in download/results/operator_mapping_audit.json.")
    (RC / "manifest.json").write_text(json.dumps(manifest, indent=1))

    for mu in results["mutants"]:
        if mu["id"] in CORRECTIONS:
            mu["operator"] = CORRECTIONS[mu["id"]]
            mu["category"] = mu["operator"].split("-")[0]
    results["operator_label_corrections"] = {
        "date": "2026-12-10",
        "reason": "operator IDs did not match catalog semantics (see operator_mapping_audit.json)",
        "changes": changes,
    }
    (DL / "results" / "real_results.json").write_text(json.dumps(results, indent=1))

    # ---- reference-mapping artifact
    rows = []
    for mu in results["mutants"]:
        ref = REFERENCE[mu["id"]]
        cat = CATALOG[ref["operator"]]
        det = mu.get("detections") or []
        rows.append({
            "id": mu["id"], "server": mu["server"], "language": mu["language"],
            "operator_id": ref["operator"],
            "operator_name": cat["name"],
            "operator_action": cat["transformation"]["action"],
            "security_property": ref["property"],
            "original_control": ref["original_control"],
            "mutation_transformation": ref["transformation"],
            "oracle_scenario": ref["oracle_scenario"],
            "evidence": ref["evidence"],
            "evidence_channel": next((m.get("evidence") for m in manifest["mutants"] if m["id"] == mu["id"]), "-"),
            "analyzer_result": ("none detected (0/6)" if not det else det),
            "mapping_justification": ref["justification"],
            "target_function": mu.get("target_function"),
            "site_file": mu.get("site_file"),
        })
    audit = {
        "audit": "operator reference mapping for real-corpus mutants (post-correction)",
        "date": "2026-12-10",
        "catalog_source": "mcp-mutation-lab/operators/catalog/*.json",
        "corrections": changes,
        "correctness_rule": "a mutant's operator ID must match the catalog transformation semantics "
                            "(target construct and action), not merely the family; each row records the justification",
        "mutants": rows,
    }
    (DL / "results" / "operator_mapping_audit.json").write_text(json.dumps(audit, indent=1))

    # ---- regenerate tab_realmutants.tex
    ev_ch = {m["id"]: m.get("evidence", "-") for m in manifest["mutants"]}
    lines = [
        "\\footnotesize",
        "\\begin{longtable}{@{}llllp{4.2cm}lll@{}}",
        "\\caption{Runtime-validated operator instantiations on real servers (operator IDs corrected "
        "2026-12-10; full reference mapping with justifications in the artifact).}",
        "\\label{tab:realmutants}\\\\",
        "\\toprule",
        "ID & Op. & SP & Server & Control mutated & Scenario & Evidence & Detected \\\\",
        "\\midrule",
    ]
    for r in rows:
        short_ev = {"canary_content": "canary", "marker_file": "marker", "argv_record": "argv-log",
                    "db_row": "db row", "http_canary": "http canary"}.get(r["evidence_channel"], "-")
        server = r["server"].replace("desktop-commander", "desktop-cmdr").replace("db-server-xa", "db-xa")
        lines.append(f"{r['id']} & {r['operator_id']} & {r['security_property']} & {server} & "
                     f"{r['original_control'].split('(')[0].strip().replace('_', '\\_')} & "
                     f"{r['oracle_scenario'].split(' - ')[0]} & {short_ev} & none \\\\")
    lines += ["\\bottomrule", "\\end{longtable}", ""]
    (PAPER / "tab_realmutants.tex").write_text("\n".join(lines))

    print("corrections:", changes)
    print("wrote operator_mapping_audit.json and tab_realmutants.tex")


if __name__ == "__main__":
    main()
