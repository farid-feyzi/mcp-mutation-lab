"""Security-control inventory for real-world MCP servers.

Scans each candidate server's source tree for control-bearing code patterns
(auth guards, scope/ownership checks, path validation, command construction,
SQL construction, schema constraints, output filtering, replay/registry logic)
and writes lab/corpus/real/inventory.json with per-server metadata:
language, LOC, MCP SDK, tools, and located controls (file:line, class, snippet).
"""
import json
import re
import subprocess
from pathlib import Path

REPOS = Path("/home/z/my-project/mcp-mutation-lab/corpus/real/repos")

SERVERS = [
    # (server_id, repo, src_dir, language, domain)
    ("fetch",           "servers",           "src/fetch",   "python", "API/network"),
    ("git",             "servers",           "src/git",     "python", "Version control"),
    ("sqlite",          "servers-archived",  "src/sqlite",  "python", "Database"),
    ("postgres",        "servers-archived",  "src/postgres","python", "Database"),
    ("mysql-mcp",       "mysql_mcp_server",  "src",         "python", "Database"),
    ("filesystem",      "servers",           "src/filesystem", "typescript", "File management"),
    ("memory",          "servers",           "src/memory",  "typescript", "File management"),
    ("everything",      "servers",           "src/everything", "typescript", "Reference/demo"),
    ("puppeteer",       "servers-archived",  "src/puppeteer","typescript", "Browser"),
    ("slack",           "servers-archived",  "src/slack",   "typescript", "API integration"),
    ("github",          "servers-archived",  "src/github",  "typescript", "API integration"),
    ("gdrive",          "servers-archived",  "src/gdrive",  "typescript", "API integration"),
    ("desktop-commander","DesktopCommanderMCP", "src",      "typescript", "File+shell"),
    ("mcp-commands",    "mcp-server-commands", "src",      "typescript", "Shell"),
    ("kubernetes",      "mcp-server-kubernetes", "src",    "typescript", "Shell/cluster"),
    ("airtable",        "airtable-mcp-server", "src",      "typescript", "API integration"),
    ("db-server-xa",    "mcp-database-server", "src",      "typescript", "Database"),
]

PY_PATTERNS = [
    ("auth-guard",      r"(verify_token|check_auth|is_authenticated|authenticate|Bearer |token ==|token !=)"),
    ("scope-check",     r"(require_scope|has_scope|check_scope|scopes?\s*=|scope\s+in\s+)"),
    ("ownership",       r"(owner|user_id\s*==|user_id\s*!=|belongs_to|_for_user)"),
    ("path-validation", r"(os\.path\.|Path\(|resolve\(|realpath|abspath|commonpath|relpath|\.\./|starts with|startswith\()"),
    ("command-exec",    r"(subprocess|os\.system|Popen|shell\s*=\s*True|shlex|pipes)"),
    ("sql-construction",r"(execute\(|executemany\(|SELECT|INSERT|UPDATE|DELETE|readonly|read_only|isolation_level)"),
    ("schema-constraint",r"(Field\(|constr\(|min_length|max_length|pattern=|ge=|le=|Literal\[)"),
    ("output-filter",   r"(redact|sanitize|filter_output|strip_|escape|bleach|mask)"),
    ("replay-registry", r"(seen_ids|replay|dedup|cache|registry|tools\.list|list_tools)"),
    ("env-secret",      r"(os\.environ|getenv|API_KEY|SECRET|TOKEN)"),
]

JS_PATTERNS = [
    ("auth-guard",      r"(verifyToken|isAuthenticated|authenticate|Bearer |authorization|apiKey|API_KEY|token\s*===?|token\s*!==?)"),
    ("scope-check",     r"(hasScope|requireScope|checkScope|scopes?\s*:|scope\s*===?)"),
    ("ownership",       r"(owner|userId\s*===?|belongs|owned)"),
    ("path-validation", r"(path\.(resolve|normalize|join|relative|isAbsolute|basename)|allowedDirectories|validatePath|realpath|\.\./|startsWith\()"),
    ("command-exec",    r"(child_process|exec(Sync)?\(|spawn(Sync)?\(|shell:\s*true|execFile|allowlist|blockedCommand)"),
    ("sql-construction",r"(\.query\(|\.execute\(|SELECT |readonly|readOnly|read_only|readOnlyMode)"),
    ("schema-constraint",r"(z\.(object|string|number|enum)\(|\.min\(|\.max\(|\.regex\(|\.url\(|\.optional\()"),
    ("output-filter",   r"(redact|sanitize|escape|mask|truncate|filter)"),
    ("replay-registry", r"(seenIds|replay|dedup|cache|registry|listTools|tools\.list|listChanged)"),
    ("env-secret",      r"(process\.env|API_KEY|SECRET|TOKEN)"),
]

SKIP_DIRS = {"node_modules", ".git", "dist", "build", "vendor", "__pycache__", "tests", "test", "coverage"}

def iter_src(src_dir: Path, language):
    exts = (".py",) if language == "python" else (".ts", ".js", ".mts", ".cts")
    for p in sorted(src_dir.rglob("*")):
        if p.is_file() and p.suffix in exts and not any(s in p.parts for s in SKIP_DIRS):
            yield p

def loc(src_dir, language):
    n = 0
    for p in iter_src(src_dir, language):
        n += sum(1 for _ in open(p, errors="replace"))
    return n

def mcp_sdk(src_dir, language):
    txt = ""
    for p in list(iter_src(src_dir, language))[:20]:
        txt += open(p, errors="replace").read()
    if "@modelcontextprotocol/sdk" in txt or "McpServer" in txt or "zod" in txt:
        return "TypeScript MCP SDK" + (" (+zod)" if "zod" in txt else "")
    if "fastmcp" in txt:
        return "FastMCP"
    if "from mcp" in txt or "import mcp" in txt or "mcp.server" in txt:
        return "Python MCP SDK"
    return "raw JSON-RPC/custom"

def commit_of(repo):
    try:
        return subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                              capture_output=True, text=True, timeout=10).stdout.strip()[:12]
    except Exception:
        return None

inventory = []
for sid, repo, src, language, domain in SERVERS:
    rdir = REPOS / repo
    sdir = rdir / src
    if not sdir.exists():
        continue
    pats = PY_PATTERNS if language == "python" else JS_PATTERNS
    controls = []
    seen = set()
    for f in iter_src(sdir, language):
        lines = open(f, errors="replace").read().splitlines()
        for i, line in enumerate(lines, 1):
            for cls, pat in pats:
                if re.search(pat, line):
                    key = (cls, f.name)
                    rel = str(f.relative_to(rdir))
                    if key in seen:
                        continue
                    seen.add(key)
                    if len(controls) < 40:
                        controls.append({"class": cls, "file": rel, "line": i,
                                         "snippet": line.strip()[:120]})
    tools = []
    for f in iter_src(sdir, language):
        t = open(f, errors="replace").read()
        tools += re.findall(r'name:\s*["\']([a-z_]{3,40})["\']', t)
        tools += re.findall(r'@mcp\.tool\(\)\s*\ndef\s+(\w+)', t)
        tools += re.findall(r'@app\.tool\(\)\s*\ndef\s+(\w+)', t)
    inventory.append({
        "id": sid, "repo": repo, "repo_url": f"https://github.com/{repo}",
        "commit": commit_of(rdir), "source_dir": src, "language": language,
        "domain": domain, "loc": loc(sdir, language), "sdk": mcp_sdk(sdir, language),
        "tools_detected": sorted(set(t for t in tools if not t.startswith("_")))[:25],
        "control_classes": sorted(set(c["class"] for c in controls)),
        "controls": controls,
    })

out = Path("/home/z/my-project/mcp-mutation-lab/corpus/real/inventory.json")
out.write_text(json.dumps(inventory, indent=1))
print(f"{len(inventory)} servers inventoried -> {out}")
for s in inventory:
    print(f"{s['id']:18s} {s['language']:10s} LOC={s['loc']:6d} {s['domain']:16s} classes={','.join(s['control_classes'])[:90]}")
