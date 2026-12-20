"""Version pinning + protocol-profile dependence matrix.

Produces download/results/version_matrix.json:
1. Environment fingerprint (Python, Node, MCP SDKs, acorn, Git, transports).
2. Operator x protocol-profile dependence classification (2025-06-18 vs
   2026-07-28), based on the official 2026-07-28 changelog.
"""
import json
import subprocess
import sys
import importlib.metadata as md
from pathlib import Path

def ver(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout.strip()
    except Exception as e:
        return f"unavailable ({e.__class__.__name__})"

env = {
    "python": sys.version.split()[0],
    "node": ver(["node", "--version"]).splitlines()[0],
    "git": ver(["git", "--version"]),
    "mcp_python_sdk": md.version("mcp"),
    "fastmcp": md.version("fastmcp"),
    "acorn_js": "8.19.0",
    "mcp_security_linter": "1.6.1",
    "os": ver(["uname", "-sr"]),
    "transports_in_corpus": ["stdio (JSON-RPC, python+js servers)", "HTTP route surface (express-like, api servers)"],
}

PROFILES = {
    "2025-06-18": {
        "handshake": "initialize + notifications/initialized; session state on Streamable HTTP (Mcp-Session-Id)",
        "batching": "removed (single-request JSON-RPC)",
        "notifications": "ping, notifications/* on shared channel; resources/subscribe over GET-stream",
        "tool_list": "uncached per-connection tools/list",
        "authz": "OAuth 2.1 with protected-resource metadata (RFC 9728)",
        "errors": "implementation-defined server-error range",
    },
    "2026-07-28": {
        "handshake": "stateless core: no initialize; per-request protocol version in _meta (io.modelcontextprotocol/protocolVersion); UnsupportedProtocolVersionError; mandatory server/discover",
        "batching": "single-request JSON-RPC (unchanged)",
        "notifications": "ping/logging removed; subscriptions/listen stream; request-scoped notifications on the request's response stream",
        "tool_list": "cacheable CacheableResult with ttlMs and cacheScope (public|private)",
        "authz": "RFC 9207 iss validation, application_type in DCR, credential binding by issuer; DCR deprecated for CIMD",
        "errors": "-32020..-32099 reserved for MCP; renumbered error codes",
        "new_surface": "Multi Round-Trip Requests (InputRequiredResult), x-mcp-header tool parameters",
    },
}

# operator -> (dependence_class, rationale)
MATRIX = {
    "AUTH-01": ("independent", "AST-level removal of an auth guard; request authentication is required in both profiles."),
    "AUTH-02": ("independent", "Token signature/expiry checks are application logic, unchanged by spec revision."),
    "AUTH-03": ("independent", "Trust of client-supplied identity persists; 2026-07-28 moves identity to per-request _meta clientInfo, keeping the threat."),
    "AUTH-04": ("independent", "Fail-closed auth error handling is transport-independent."),
    "AZ-01": ("independent", "Authorization-before-execution is application logic."),
    "AZ-02": ("independent", "Per-record ownership checks are application logic."),
    "AZ-03": ("independent", "Condition-evaluation integrity is application logic."),
    "AZ-04": ("independent", "Policy broadening is application logic."),
    "INJ-01": ("independent", "Command injection controls are application logic."),
    "INJ-02": ("independent", "Runtime enforcement of schema constraints is application logic; inputSchema itself unchanged."),
    "INJ-03": ("independent", "SQL parameterization is application logic."),
    "INJ-04": ("independent", "Path traversal controls are application logic; Roots deprecation strengthens (paths arrive as tool arguments)."),
    "SCH-01": ("independent", "inputSchema constraints unchanged by revision."),
    "SCH-02": ("mechanism_relocated", "2026-07-28 requires resultType on every result (complete|input_required) and MRTR results; envelope validation control must track the new result shape."),
    "SCH-03": ("independent", "Unknown-tool rejection is dispatch logic in both profiles."),
    "SCH-04": ("independent", "Output filtering is application logic."),
    "PRT-01": ("mechanism_relocated", "Handshake state validation disappears in the stateless core; the control moves to per-request _meta protocolVersion checks + server/discover version negotiation."),
    "PRT-02": ("mechanism_relocated", "ping/logging removed, notifications restructured (subscriptions/listen; request-scoped notifications on response stream); the targeted control surface changes."),
    "PRT-03": ("preserved_heightened", "Replay guard remains server-side logic; with no session ids and no SSE resumability, clients re-issue new requests and duplicate replay becomes MORE realistic."),
    "PRT-04": ("preserved_heightened", "Registry consistency still required; cacheable tools/list (ttlMs, cacheScope=public) makes stale-manifest windows explicit and shared, heightening rug-pull risk."),
    "EXT-TOK-01": ("independent", "Token lifetime bounding is application/OAuth-library logic; 2026-07-28 authz hardening does not remove the threat."),
}

matrix = {op: {"class": cls, "rationale": why} for op, (cls, why) in MATRIX.items()}
counts = {}
for op, m in matrix.items():
    counts[m["class"]] = counts.get(m["class"], 0) + 1

out = {
    "environment": env,
    "corpus_protocol_profile": "2025-06-18",
    "profiles_compared": PROFILES,
    "operator_dependence_matrix": matrix,
    "class_counts": counts,
    "sources": [
        "https://modelcontextprotocol.io/specification/2026-07-28/changelog",
        "https://blog.modelcontextprotocol.io/posts/2026-07-28",
        "https://github.com/modelcontextprotocol/modelcontextprotocol/releases (tag 2026-07-28)",
    ],
}
Path("/home/z/my-project/download/results/version_matrix.json").write_text(json.dumps(out, indent=1))
print(json.dumps(counts))
for op, m in matrix.items():
    if m["class"] != "independent":
        print(f"  {op:12s} {m['class']}")
# also pin versions in the lab repo
Path("/home/z/my-project/mcp-mutation-lab/corpus/metadata/versions.json").write_text(
    json.dumps({"environment": env, "protocol_profile": "2025-06-18",
                "comparison": "download/results/version_matrix.json"}, indent=1))
print("saved download/results/version_matrix.json + lab versions.json")
