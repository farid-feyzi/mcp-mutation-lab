"""Operator-quality metrics on the real corpus:
- Applicability: per operator, #real servers with a compatible control site
  (from the inventory scan) and #instantiated runtime mutants.
- Semantic Validity: share of instantiated mutants validated by the oracle.
- Realism: mapping of each operator family to documented real-world MCP
  weakness classes (CWE) with advisory anchors.
Output: download/results/operator_quality.json
"""
import json
from pathlib import Path

inv = json.load(open("/home/z/my-project/mcp-mutation-lab/corpus/real/inventory.json"))
real = json.load(open("/home/z/my-project/download/results/real_results.json"))
vm = json.load(open("/home/z/my-project/download/results/version_matrix.json"))

# operator family -> inventory control classes that constitute a compatible site
COMPAT = {
    "AUTH": ["auth-guard", "env-secret"],
    "AZ": ["scope-check", "ownership", "sql-construction", "path-validation"],
    "INJ": ["command-exec", "path-validation", "sql-construction", "schema-constraint"],
    "SCH": ["schema-constraint", "output-filter", "replay-registry"],
    "PRT": ["replay-registry"],
    "EXT": ["auth-guard", "env-secret"],
}
OPERATORS = ["AUTH-01", "AUTH-02", "AUTH-03", "AUTH-04", "AZ-01", "AZ-02", "AZ-03", "AZ-04",
             "INJ-01", "INJ-02", "INJ-03", "INJ-04", "SCH-01", "SCH-02", "SCH-03", "SCH-04",
             "PRT-01", "PRT-02", "PRT-03", "PRT-04", "EXT-TOK-01"]

servers = [s for s in inv if s["loc"] > 0]
# drop archived/postgres (loc 0) and reference-only servers from runtime applicability
runtime_servers = [s for s in servers if s["id"] not in ("postgres",)]

# per (server, family) instantiation recorded in the manifest
instantiated = {}
for mu in real["mutants"]:
    instantiated[(mu["server"], mu["category"])] = mu["id"]

applicability = {}
for op in OPERATORS:
    fam = op.split("-")[0] if not op.startswith("EXT") else "EXT"
    compat = [s["id"] for s in runtime_servers
              if set(COMPAT[fam]) & set(s["control_classes"])]
    inst = [m["id"] for m in real["mutants"] if m["operator"] == op]
    applicability[op] = {
        "servers_with_compatible_control": len(compat),
        "server_ids": compat,
        "instantiated_mutants": inst,
    }

n_instantiated = len(real["mutants"])
n_valid = sum(1 for m in real["mutants"] if m["status"] == "VALID")

REALISM = {
    "AUTH": {"cwe": ["CWE-287 (improper authentication)", "CWE-306 (missing authentication)"],
             "anchors": ["MCP servers delegating auth to transport; missing-guard defects in community servers",
                          "2026-07-28 authorization hardening (RFC 9207 iss checks)"]},
    "AZ": {"cwe": ["CWE-285 (improper authorization)", "CWE-284 (improper access control)",
                    "CWE-1220 (insufficient resource-level authorization)"],
            "anchors": ["SELECT-only policy guards in sqlite/postgres MCP servers",
                          "read-only directory enforcement in filesystem servers"]},
    "INJ": {"cwe": ["CWE-22 (path traversal)", "CWE-78 (OS command injection)", "CWE-918 (SSRF)",
                     "CWE-89 (SQL injection)"],
             "anchors": ["filesystem/desktop-commander allowed-directory guards; blockedCommands deny-lists",
                          "fetch server private-address SSRF guard (loopback/RFC1918 refusal by default)",
                          "kubectl dangerous-flag and argv scanners in MCP kubernetes servers"]},
    "SCH": {"cwe": ["CWE-20 (input validation)", "CWE-347 ( improper signature verification of tool manifests)"],
             "anchors": ["zod schema constraints on tool parameters; output truncation/redaction guards",
                          "tool poisoning advisories (invariant labs mcp-scan, tool-description injection)"]},
    "PRT": {"cwe": ["CWE-294 (authentication bypass by spoofing)", "CWE-837 (improper enforcement of single-use)"],
             "anchors": ["replay of tools/call ids; tool registry drift (rug-pull) advisories",
                          "2026-07-28 cacheable tools/list (ttlMs/cacheScope) heightens stale-manifest windows"]},
    "EXT": {"cwe": ["CWE-613 (insufficient token expiration)"],
             "anchors": ["token lifetime bounding; OAuth credential binding by issuer (2026-07-28)"]},
}

out = {
    "real_corpus_size": {"cloned_repos": 7, "servers_inventoried": len(inv),
                          "runtime_validated_servers": len(MANIFEST_IDS := {m["server"] for m in real["mutants"]})},
    "applicability": applicability,
    "semantic_validity": {"instantiated": n_instantiated, "valid": n_valid,
                           "rate_pct": round(100 * n_valid / max(n_instantiated, 1), 1),
                           "note": "Validity rate is over final instantiations; three specs required refinement (TS narrowing / defense-in-depth re-targeting) before validation."},
    "realism": REALISM,
    "detection_on_real_corpus": {
        aid: sum(1 for m in real["mutants"] if any(d["analyzer"] == aid for d in m["detections"]))
        for aid in ["mcp-seclint", "eslint-security", "bandit", "sec-lint-lite", "flow-lite", "contract-checker"]
    },
}
Path("/home/z/my-project/download/results/operator_quality.json").write_text(json.dumps(out, indent=1))
print(json.dumps({"instantiated": n_instantiated, "valid": n_valid,
                  "detection": out["detection_on_real_corpus"]}, indent=1))
for op, a in applicability.items():
    if a["instantiated_mutants"]:
        print(f"  {op:11s} compat={a['servers_with_compatible_control']:2d} instantiated={a['instantiated_mutants']}")
