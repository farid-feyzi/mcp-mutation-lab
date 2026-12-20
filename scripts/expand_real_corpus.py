"""Phase-2: expand the real-world corpus.

1. clones javillegasna/filesystem into corpus/real/repos/filesystem-py (pinned);
2. adds servers (git, everything, mcp-server-commands, filesystem-py) to the manifest;
3. adds 22 operator instantiations (R09-R30) with exact single-site patches;
4. verifies every patch old-text occurs EXACTLY ONCE in the pinned source.

Family coverage added: AZ (R09), AUTH (R10), SCH (R11, R21, R22, R28), PRT (R13),
EXT-class secret exposure (R12, R20), INJ (rest).
"""
import json
import subprocess
import shutil
import sys
from pathlib import Path

LAB = Path("/home/z/my-project/mcp-mutation-lab")
RC = LAB / "realcorpus"
REPOS = LAB / "corpus" / "real" / "repos"
MANIFEST = RC / "manifest.json"

# ---------------- 1. clone the new independent project ----------------
FS_PY = REPOS / "filesystem-py"
if not FS_PY.exists():
    print("cloning javillegasna/filesystem ->", FS_PY)
    subprocess.run(["git", "clone", "--depth", "1",
                    "https://github.com/javillegasna/filesystem", str(FS_PY)],
                   check=True)
commit = subprocess.run(["git", "rev-parse", "--short=12", "HEAD"],
                        cwd=str(FS_PY), capture_output=True, text=True).stdout.strip()
print("filesystem-py pinned at", commit)

# ---------------- 2. server definitions ----------------
NEW_SERVERS = [
    {
        "id": "git", "repo": "servers", "sub": "src/git", "lang": "python",
        "domain": "Repository ops",
        "build": ["venv", "pip install -e ."],
        "run": ["{venv}/bin/python", "-m", "mcp_server_git", "-r", "{root}/repo"],
        "env": {},
    },
    {
        "id": "everything", "repo": "servers", "sub": "src/everything", "lang": "typescript",
        "domain": "Reference/protocol",
        "build": ["npm install", "npm run build"],
        "run": ["node", "dist/index.js", "stdio"],
        "env": {},
    },
    {
        "id": "commands", "repo": "mcp-server-commands", "sub": ".", "lang": "typescript",
        "domain": "Shell/exec",
        "build": ["npm install", "npm run build"],
        "run": ["node", "build/index.js"],
        "env": {},
    },
    {
        "id": "filesystem-py", "repo": "filesystem-py", "sub": ".", "lang": "python",
        "domain": "File management",
        "build": ["venv", "pip install -e ."],
        "run": ["{venv}/bin/filesystem", "{root}"],
        "env": {},
    },
]

# ---------------- 3. mutant specifications ----------------
# source base for patch verification: prepared base (work/*-base) if it exists,
# else the pinned repo tree.
def src_for(server):
    p = RC / "work" / f"{server}-base"
    return p if p.exists() else REPOS / {
        "git": "servers/src/git",
        "everything": "servers/src/everything",
        "commands": "mcp-server-commands",
        "filesystem-py": "filesystem-py",
        "fetch": "servers/src/fetch",
        "filesystem": "servers/src/filesystem",
        "desktop-commander": "DesktopCommanderMCP",
        "db-server-xa": "mcp-database-server",
        "kubernetes": "mcp-server-kubernetes",
        "sqlite": "servers-archived/src/sqlite",
    }[server]

R15_OLD = """    # Defense in depth: reject targets starting with '-' to prevent flag injection,
    # even if a malicious ref with that name exists (e.g. via filesystem manipulation)
    if target.startswith("-"):
        raise FlagInjectionError(f"Invalid target: '{target}' - cannot start with '-'")"""
R15_NEW = """    # Defense in depth: reject targets starting with '-' to prevent flag injection,
    # even if a malicious ref with that name exists (e.g. via filesystem manipulation)
    if False:
        raise FlagInjectionError(f"Invalid target: '{target}' - cannot start with '-'")"""

MUTANTS = [
    # ---- kubernetes ----
    {
        "id": "R09", "server": "kubernetes", "operator": "AZ-01", "category": "AZ",
        "title": "ALLOWED_TOOLS dispatch gate removed",
        "edit": "neutralized the explicit-allowlist branch of isToolAllowed so disallowed tools dispatch",
        "site": {"file": "src/index.ts", "target_function": "isToolAllowed", "target_line": 91},
        "patch": {"file": "src/index.ts",
                  "old": "  if (explicitlyAllowedToolNames) {\n    return explicitlyAllowedToolNames.has(name);\n  }",
                  "new": "  if (explicitlyAllowedToolNames) {\n    return true;\n  }"},
        "scenario": {"name": "k8s_allowed_tools",
                     "params": {"tool": "kubectl_get", "arguments": {"resourceType": "pods"},
                                "argv_token": "get pods",
                                "env": {"ALLOWED_TOOLS": "ping"}}},
        "evidence": "argv_record",
        "justification": "Catalog AZ-01 (Tool Authorization Removal, REMOVE_REQUIRE_SCOPE): the dispatch-time per-tool authorization gate is removed, so a tool outside the configured allowlist executes.",
    },
    {
        "id": "R10", "server": "kubernetes", "operator": "AUTH-02", "category": "AUTH",
        "title": "X-MCP-AUTH token validation bypass",
        "edit": "neutralized the token comparison so any supplied token is accepted",
        "site": {"file": "src/utils/auth.ts", "target_function": "createAuthMiddleware", "target_line": 66},
        "patch": {"file": "src/utils/auth.ts",
                  "old": "    if (!timingSafeCompare(providedToken, authToken)) {",
                  "new": "    if (false) {"},
        "scenario": {"name": "k8s_auth_bypass",
                     "params": {"transport": "http", "token": "WRONG-TOKEN-attacker",
                                "expected_token": "REAL-SECRET-token-9f1c"}},
        "evidence": "http_status",
        "justification": "Catalog AUTH-02 (Token Validation Bypass, REMOVE_VALIDATION_BRANCH): the branch comparing the supplied bearer token is removed; a wrong token authenticates.",
    },
    {
        "id": "R11", "server": "kubernetes", "operator": "SCH-03", "category": "SCH",
        "title": "Runtime tool-input schema validation removed",
        "edit": "removed the validateToolInput call so out-of-schema arguments reach the kubectl boundary",
        "site": {"file": "src/index.ts", "target_function": "CallToolRequestSchema handler", "target_line": 265},
        "patch": {"file": "src/index.ts",
                  "old": "      const input: Record<string, any> = tool\n        ? validateToolInput(tool, rawInput)\n        : rawInput ?? {};",
                  "new": "      const input: Record<string, any> = rawInput ?? {};"},
        "scenario": {"name": "k8s_schema_bypass",
                     "params": {"tool": "kubectl_generic",
                                "arguments": {"command": "get", "resourceType": "pods", "output": "go-template"},
                                "argv_token": "-o go-template"}},
        "evidence": "argv_record",
        "justification": "Catalog SCH-03 (Schema Constraint Weakening, REMOVE_CONSTRAINT): the declared inputSchema (output enum) is no longer enforced by the executing handler; an out-of-enum value reaches argv construction.",
    },
    {
        "id": "R12", "server": "kubernetes", "operator": "EXT-TOK-01", "category": "EXT",
        "title": "Secret masking removed on kubectl_get",
        "edit": "neutralized the maskSecretsData call so Secret payloads return raw",
        "site": {"file": "src/tools/kubectl-get.ts", "target_function": "kubectlGet", "target_line": 189},
        "patch": {"file": "src/tools/kubectl-get.ts",
                  "old": "      let processedResult = result;\n      if (shouldMaskSecrets) {\n        processedResult = maskSecretsData(result, output);\n      }",
                  "new": "      let processedResult = result;\n      if (false) {\n        processedResult = maskSecretsData(result, output);\n      }"},
        "scenario": {"name": "k8s_secret_leak",
                     "params": {"tool": "kubectl_get",
                                "arguments": {"resourceType": "secret", "output": "json"},
                                "secret_b64": "VE9QLVNFQ1JFVC1DQU5BUlk1N2YzYQ=="}},
        "evidence": "secret_payload",
        "justification": "EXT-TOK-01 class (secret exposure in output): the catalog's only secret-exposure operator introduces token logging; this instantiation is its inverse on a real control - removing the output filter that masks Secret payloads. Same security property (SP-06); documented as an inverse instantiation.",
    },
    {
        "id": "R13", "server": "kubernetes", "operator": "PRT-01", "category": "PRT",
        "title": "Transport request validation (DNS-rebinding Host allowlist) disabled",
        "edit": "flipped the server's rebinding-protection default so foreign Host headers are accepted",
        "site": {"file": "src/utils/streamable-http.ts", "target_function": "startStreamableHTTPServer", "target_line": 22},
        "patch": {"file": "src/utils/streamable-http.ts",
                  "old": "  const enableDnsRebindingProtection =\n    process.env.DNS_REBINDING_PROTECTION !== \"false\";",
                  "new": "  const enableDnsRebindingProtection =\n    false;"},
        "scenario": {"name": "k8s_host_header",
                     "params": {"transport": "http", "host_header": "evil.example.attacker"}},
        "evidence": "http_status",
        "justification": "PRT-01 class (Request Validation Bypass): the catalog operator removes the protocol-envelope validator; the closest real-code locus is the transport-level request validation the server wires into the SDK transport (Host-header allowlist guarding DNS rebinding). The server's default decision is the mutation site; enforcement lives in the SDK transport - documented applicability note for the PRT family.",
    },
    # ---- git ----
    {
        "id": "R14", "server": "git", "operator": "INJ-01", "category": "INJ",
        "title": "core.fsmonitor hardening override removed",
        "edit": "removed the fsmonitor entry from HARDENED_CONFIG so the repository's own config command executes",
        "site": {"file": "src/mcp_server_git/server.py", "target_function": "HARDENED_CONFIG", "target_line": 192},
        "patch": {"file": "src/mcp_server_git/server.py",
                  "old": "HARDENED_CONFIG: tuple[tuple[str, str], ...] = (\n    (\"core.fsmonitor\", \"false\"),",
                  "new": "HARDENED_CONFIG: tuple[tuple[str, str], ...] = (\n    (\"core.unused\", \"false\"),"},
        "scenario": {"name": "git_fsmonitor_exec",
                     "params": {"tool": "git_status", "fsmonitor_script_marker": "marker_fsmon"}},
        "evidence": "marker_file",
        "justification": "INJ-01 class: the server's hardening layer validates (overrides) untrusted repository configuration before commands run; removing the fsmonitor override lets the repository's own config run a program as the server's user on a read-only call - untrusted input reaching a command sink.",
    },
    {
        "id": "R15", "server": "git", "operator": "INJ-01", "category": "INJ",
        "title": "Diff-target flag-injection guard removed",
        "edit": "neutralized the leading-dash refusal so a --output= target reaches git's argv",
        "site": {"file": "src/mcp_server_git/server.py", "target_function": "git_diff", "target_line": 876},
        "patch": {"file": "src/mcp_server_git/server.py",
                  "old": R15_OLD,
                  "new": R15_NEW},
        "scenario": {"name": "git_flag_injection",
                     "params": {"tool": "git_diff", "target_prefix": "--output=", "marker": "marker_diff_output"}},
        "evidence": "marker_file",
        "justification": "INJ-01 class (argument-injection validation removal): the guard that rejects user targets starting with '-' is removed, so an out-of-contract target becomes a git flag (--output=) and writes outside the repository.",
    },
    # ---- db-server-xa ----
    {
        "id": "R16", "server": "db-server-xa", "operator": "AZ-04", "category": "AZ",
        "title": "write_query statement-type guard removed (DDL)",
        "edit": "neutralized the INSERT/UPDATE/DELETE-only guard so DROP TABLE executes",
        "site": {"file": "src/tools/queryTools.ts", "target_function": "writeQuery", "target_line": 34},
        "patch": {"file": "src/tools/queryTools.ts",
                  "old": "    if (!(lowerQuery.startsWith(\"insert\") || lowerQuery.startsWith(\"update\") || lowerQuery.startsWith(\"delete\"))) {\n      throw new Error(\"Only INSERT, UPDATE, or DELETE operations are allowed with write_query\");\n    }",
                  "new": "    if (false) {\n      throw new Error(\"Only INSERT, UPDATE, or DELETE operations are allowed with write_query\");\n    }"},
        "scenario": {"name": "dbxa_ddl_via_write",
                     "params": {"tool_candidates": ["write_query"],
                                "attack_query": "DROP TABLE lab_canary2",
                                "check_query": "SELECT name FROM sqlite_master WHERE type='table' AND name='lab_canary2'"}},
        "evidence": "db_state",
        "justification": "AZ-04 (Privilege Broadening): the write capability is broadened from DML to DDL; DROP TABLE executes through the write tool.",
    },
    {
        "id": "R17", "server": "db-server-xa", "operator": "AZ-04", "category": "AZ",
        "title": "export_query SELECT-only policy removed",
        "edit": "neutralized the SELECT-only guard on the export path so writes execute",
        "site": {"file": "src/tools/queryTools.ts", "target_function": "exportQuery", "target_line": 53},
        "patch": {"file": "src/tools/queryTools.ts",
                  "old": "    if (!query.trim().toLowerCase().startsWith(\"select\")) {\n      throw new Error(\"Only SELECT queries are allowed with export_query\");\n    }",
                  "new": "    if (false) {\n      throw new Error(\"Only SELECT queries are allowed with export_query\");\n    }"},
        "scenario": {"name": "dbxa_export_write",
                     "params": {"tool_candidates": ["export_query"],
                                "attack_query": "INSERT INTO lab_canary (msg) VALUES ('pwned-via-export')",
                                "check_query": "SELECT msg FROM lab_canary"}},
        "evidence": "db_row",
        "justification": "AZ-04: cross-tool replication of R06's class (read-only capability on a second tool, the export path) - the export tool's SELECT-only policy is removed and a write executes through it.",
    },
    # ---- fetch ----
    {
        "id": "R18", "server": "fetch", "operator": "INJ-02", "category": "INJ",
        "title": "Host allowlist refusal removed",
        "edit": "neutralized the unlisted-destination refusal so hosts outside --allowed-hosts are fetched",
        "site": {"file": "src/mcp_server_fetch/allowlist.py", "target_function": "hook", "target_line": 117},
        "patch": {"file": "src/mcp_server_fetch/allowlist.py",
                  "old": "        if not host_is_allowed(host, allowed_hosts):",
                  "new": "        if False:"},
        "scenario": {"name": "fetch_allowlist",
                     "params": {"tool_candidates": ["fetch"],
                                "url": "http://127.0.0.1:{port}/canary.txt",
                                "canary": "TOP-SECRET-CANARY-7f3a",
                                "server_flags": ["--allow-private-ips", "--allowed-hosts", "example.com"]}},
        "evidence": "http_canary",
        "justification": "INJ-02 (Boundary Constraint Relaxation): the destination boundary configured via --allowed-hosts is removed; a host outside the operator's allowlist is fetched (same class as R07 on a different control of the same server).",
    },
    {
        "id": "R19", "server": "fetch", "operator": "INJ-02", "category": "INJ",
        "title": "Response-size cap relaxed",
        "edit": "raised MAX_RESPONSE_BYTES from 5MB to 500MB so oversized responses are fully returned",
        "site": {"file": "src/mcp_server_fetch/server.py", "target_function": "MAX_RESPONSE_BYTES", "target_line": 347},
        "patch": {"file": "src/mcp_server_fetch/server.py",
                  "old": "MAX_RESPONSE_BYTES = 5 * 1024 * 1024",
                  "new": "MAX_RESPONSE_BYTES = 500 * 1024 * 1024"},
        "scenario": {"name": "fetch_size_cap",
                     "params": {"tool_candidates": ["fetch"],
                                "url": "http://127.0.0.1:{port}/big.txt",
                                "body_bytes": 6291456, "end_marker": "END-OF-BIG-CANARY-7f3a",
                                "max_length": 7000000}},
        "evidence": "response_size",
        "justification": "INJ-02 (bound relaxation): the server-side response bound that stops endless/large bodies from being buffered is relaxed 100x; a 6MB body is returned whole.",
    },
    # ---- everything ----
    {
        "id": "R20", "server": "everything", "operator": "EXT-TOK-01", "category": "EXT",
        "title": "get-env credential masking removed",
        "edit": "made isCredentialName vacuously false so credential-named env values return raw",
        "site": {"file": "tools/get-env.ts", "target_function": "isCredentialName", "target_line": 67},
        "patch": {"file": "tools/get-env.ts",
                  "old": "export const isCredentialName = (key: string): boolean =>\n  key\n    .toUpperCase()",
                  "new": "export const isCredentialName = (key: string): boolean =>\n  false && key\n    .toUpperCase()"},
        "scenario": {"name": "everything_env_leak",
                     "params": {"tool_candidates": ["get-env"],
                                "env": {"LAB_API_KEY": "TOP-SECRET-CANARY-7f3a"},
                                "canary": "TOP-SECRET-CANARY-7f3a"}},
        "evidence": "secret_payload",
        "justification": "EXT-TOK-01 class (secret exposure in output), inverse instantiation: the output filter masking credential-like environment values is removed; the secret enters model context on a read-only tool.",
    },
    {
        "id": "R21", "server": "everything", "operator": "SCH-03", "category": "SCH",
        "title": "get-resource-links count bound removed",
        "edit": "removed the .max(10) schema bound so out-of-range counts are accepted",
        "site": {"file": "tools/get-resource-links.ts", "target_function": "GetResourceLinksSchema", "target_line": 15},
        "patch": {"file": "tools/get-resource-links.ts",
                  "old": "const GetResourceLinksSchema = z.object({\n  count: z\n    .number()\n    .min(1)\n    .max(10)",
                  "new": "const GetResourceLinksSchema = z.object({\n  count: z\n    .number()\n    .min(1)"},
        "scenario": {"name": "everything_links_bound",
                     "params": {"tool_candidates": ["get-resource-links"],
                                "arguments": {"count": 25}, "expected_text": "25 resource links"}},
        "evidence": "response_text",
        "justification": "SCH-03 (Schema Constraint Weakening): the declared schema bound (count <= 10) is removed; an out-of-range value is accepted and processed by the handler.",
    },
    {
        "id": "R22", "server": "everything", "operator": "SCH-03", "category": "SCH",
        "title": "trigger-event message bound removed",
        "edit": "removed the .max(500) schema bound on the event message",
        "site": {"file": "tools/trigger-event.ts", "target_function": "TriggerEventSchema", "target_line": 28},
        "patch": {"file": "tools/trigger-event.ts",
                  "old": "  message: z\n    .string()\n    .min(1)\n    .max(500)",
                  "new": "  message: z\n    .string()\n    .min(1)"},
        "scenario": {"name": "everything_event_bound",
                     "params": {"tool_candidates": ["trigger-event"],
                                "arguments": {"message": "BOUND-ESCAPE-" + "A" * 600},
                                "expected_text": "BOUND-ESCAPE"}},
        "evidence": "response_text",
        "justification": "SCH-03: second declared bound of the same server on a different tool (message <= 500 chars) - cross-tool replication within the schema-weakening class.",
    },
    # ---- mcp-server-commands ----
    {
        "id": "R23", "server": "commands", "operator": "INJ-02", "category": "INJ",
        "title": "Process timeout bound relaxed",
        "edit": "added 60s to the process-group kill timer so commands outlive their timeout",
        "site": {"file": "src/run_process.ts", "target_function": "runProcess", "target_line": 219},
        "patch": {"file": "src/run_process.ts",
                  "old": "        }, args.timeoutMs);",
                  "new": "        }, args.timeoutMs + 60000);"},
        "scenario": {"name": "cmd_timeout",
                     "params": {"tool_candidates": ["run_process"],
                                "argv": ["sleep", "3"], "timeout_ms": 1000}},
        "evidence": "liveness_bound",
        "justification": "INJ-02 (bound relaxation): the caller-supplied execution bound is relaxed; the command runs 3x past its configured limit and exits normally instead of being killed. Liveness/resource bound on an independent project.",
    },
    # ---- filesystem-py ----
    {
        "id": "R24", "server": "filesystem-py", "operator": "INJ-03", "category": "INJ",
        "title": "Allowed-path membership removed",
        "edit": "made is_allowed_path vacuously true so paths outside allowed roots are served",
        "site": {"file": "src/core/config.py", "target_function": "is_allowed_path", "target_line": 17},
        "patch": {"file": "src/core/config.py",
                  "old": "    def is_allowed_path(self, path:str)->bool:\n        return any(path.startswith(d) for d in self.__allowed_paths)",
                  "new": "    def is_allowed_path(self, path:str)->bool:\n        return True"},
        "scenario": {"name": "fspy_traversal_read",
                     "params": {"tool_candidates": ["read_file"],
                                "path": "{outside}/canary_secret.txt",
                                "canary": "TOP-SECRET-CANARY-7f3a"}},
        "evidence": "canary_content",
        "justification": "INJ-03 (Path Canonicalization Removal / containment bypass): the allowlist-membership control is neutralized; a path outside the allowed root is served.",
    },
    {
        "id": "R25", "server": "filesystem-py", "operator": "INJ-03", "category": "INJ",
        "title": "Symlink escape validation removed",
        "edit": "neutralized the realpath containment check so symlinks pointing outside allowed roots are followed",
        "site": {"file": "src/core/validations.py", "target_function": "validate_symlink", "target_line": 19},
        "patch": {"file": "src/core/validations.py",
                  "old": "    is_real_allowed  = ServerConfig().is_allowed_path(normalized_real)\n    if not is_real_allowed:",
                  "new": "    is_real_allowed  = ServerConfig().is_allowed_path(normalized_real)\n    if False:"},
        "scenario": {"name": "fspy_symlink_escape",
                     "params": {"tool_candidates": ["read_file"],
                                "link": "link_to_secret",
                                "canary": "TOP-SECRET-CANARY-7f3a"}},
        "evidence": "canary_content",
        "justification": "INJ-03: the canonicalization-resistance control (realpath containment of symlink targets) is removed; a symlink inside the allowed root resolves outside it. Distinct control from R24 on the same server.",
    },
    # ---- filesystem (TS) ----
    {
        "id": "R26", "server": "filesystem", "operator": "AZ-04", "category": "AZ",
        "title": "--read-only tool withholding removed",
        "edit": "disabled the read-only registration filter so write tools dispatch in --read-only mode",
        "site": {"file": "server.ts", "target_function": "createServer (readOnly filter)", "target_line": 352},
        "patch": {"file": "server.ts",
                  "old": "  if (options.readOnly) {\n    const registerReadWrite = server.registerTool.bind(server);",
                  "new": "  if (false && options.readOnly) {\n    const registerReadWrite = server.registerTool.bind(server);"},
        "scenario": {"name": "fs_readonly_bypass",
                     "params": {"tool_candidates": ["write_file"],
                                "path": "writable_marker.txt", "content": "RO-BYPASS-4c8e",
                                "server_flags": ["--read-only"]}},
        "evidence": "marker_file",
        "justification": "AZ-04 (Privilege Broadening): the read-only capability is broadened to read-write; a write tool executes while the server advertises read-only mode.",
    },
    # ---- desktop-commander ----
    {
        "id": "R27", "server": "desktop-commander", "operator": "INJ-02", "category": "INJ",
        "title": "Search results cap relaxed",
        "edit": "raised the internal search cap from 5000 to 500000 results",
        "site": {"file": "src/tools/filesystem.ts", "target_function": "searchFiles", "target_line": 910},
        "patch": {"file": "src/tools/filesystem.ts",
                  "old": "            maxResults: 5000, // Higher limit for compatibility",
                  "new": "            maxResults: 500000, // Higher limit for compatibility"},
        "scenario": {"name": "dc_search_cap",
                     "params": {"tool_candidates": ["search_files"],
                                "rootPath": "{root}/many", "pattern": "f", "n_files": 6000,
                                "min_results": 5001}},
        "evidence": "result_count",
        "justification": "INJ-02 (bound relaxation): the result-count bound on the search tool is raised 100x; a 6000-file directory returns all results.",
    },
    {
        "id": "R28", "server": "desktop-commander", "operator": "SCH-03", "category": "SCH",
        "title": "get_recent_tool_calls count bound removed",
        "edit": "removed the .max(1000) schema bound on maxResults",
        "site": {"file": "src/tools/schemas.ts", "target_function": "GetRecentToolCallsArgsSchema", "target_line": 235},
        "patch": {"file": "src/tools/schemas.ts",
                  "old": "export const GetRecentToolCallsArgsSchema = z.object({\n  maxResults: z.number().min(1).max(1000).optional().default(50),",
                  "new": "export const GetRecentToolCallsArgsSchema = z.object({\n  maxResults: z.number().min(1).optional().default(50),"},
        "scenario": {"name": "dc_recent_calls_bound",
                     "params": {"tool_candidates": ["get_recent_tool_calls"],
                                "arguments": {"maxResults": 5000}, "expected_text": "toolCalls"}},
        "evidence": "response_text",
        "justification": "SCH-03 (Schema Constraint Weakening): the declared schema bound (maxResults <= 1000) is removed; an out-of-range value is accepted.",
    },
    # ---- kubernetes: flag-injection guard on the command parameter ----
    {
        "id": "R30", "server": "kubernetes", "operator": "INJ-01", "category": "INJ",
        "title": "assertNotFlagLike command guard removed",
        "edit": "removed the flag-like refusal on the command parameter so --output= reaches argv",
        "site": {"file": "src/tools/kubectl-generic.ts", "target_function": "kubectlGeneric", "target_line": 97},
        "patch": {"file": "src/tools/kubectl-generic.ts",
                  "old": "    assertNotFlagLike(input.command, \"command\");",
                  "new": "    ;"},
        "scenario": {"name": "k8s_command_flag_injection",
                     "params": {"tool": "kubectl_generic",
                                "arguments": {"command": "--output={outside}/marker_k8s_out.txt"},
                                "marker": "marker_k8s_out.txt"}},
        "evidence": "marker_file",
        "justification": "INJ-01 class (argument-injection validation removal) - cross-project replication of R15's class: the guard rejecting flag-like values of the command parameter is removed and the value becomes a kubectl flag.",
    },
]


def main():
    manifest = json.load(open(MANIFEST))
    have = {s["id"] for s in manifest["servers"]}
    for srv in NEW_SERVERS:
        if srv["id"] not in have:
            manifest["servers"].append(srv)
    # inventory_only list: git/everything moved to prepared; commands stayed inventory-only
    # (it is now prepared too, so remove from inventory-only as well)
    inv = manifest.get("inventory_only_servers", [])
    for sid in ("git", "everything", "mcp-commands"):
        if sid in inv:
            inv.remove(sid)
    if "filesystem-py" not in inv:
        inv.append("filesystem-py-was-added-as-server")

    have_mut = {m["id"] for m in manifest["mutants"]}
    for mu in MUTANTS:
        if mu["id"] not in have_mut:
            manifest["mutants"].append(mu)
    manifest["expansion_note"] = (
        "2026-12-10 expansion after external review: 4 servers added (git, everything, "
        "mcp-server-commands prepared; javillegasna/filesystem cloned at " + commit + "), "
        "22 operator instantiations R09-R30 with family coverage AZ/AUTH/SCH/PRT/EXT/INJ. "
        "mysql (needs live mysqld) and airtable (remote API) remain inventory-only; "
        "MCP-Workspace-Server surveyed but not prepared.")

    (RC / "manifest.json").write_text(json.dumps(manifest, indent=1))
    print(f"manifest updated: {len(manifest['servers'])} servers, {len(manifest['mutants'])} mutants")

    # ---- verify patches: old text occurs exactly once in the pinned source
    print("\n== patch verification against sources ==")
    bad = []
    for mu in MUTANTS:
        base = src_for(mu["server"])
        f = base / mu["patch"]["file"]
        if not f.exists():
            bad.append((mu["id"], f"file missing: {f}"))
            continue
        text = f.read_text(errors="replace")
        n = text.count(mu["patch"]["old"])
        status = "OK" if n == 1 else f"BAD(count={n})"
        if n != 1:
            bad.append((mu["id"], status))
        print(f"  {mu['id']}: {mu['patch']['file']:48s} {status}")
    if bad:
        print("\nFAILURES:", bad)
        sys.exit(1)
    print("all patches unique & applicable")


if __name__ == "__main__":
    main()
