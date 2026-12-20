"""Run the real-world corpus experiment: apply operator instantiations to real
MCP servers, validate each mutant with the independent Security Oracle, and
evaluate static analyzers (real + representative) on original vs mutant.

Pipeline per mutant:
  fresh run dir from prepared base -> apply patch -> rebuild (TS) ->
  oracle scenario on ORIGINAL (expect deny) -> oracle scenario on MUTANT
  (expect violation evidence) -> analyzer pass -> record.

2026-12-10 expansion: 10 servers, 29 instantiations (R01-R29) incl. HTTP-auth,
host-header (PRT), secret-masking, schema bounds, git hardening, allowlists.
Outputs download/results/real_results.json.
"""
import http.client
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import http.server
from pathlib import Path

LAB = Path("/home/z/my-project/mcp-mutation-lab")
RC = LAB / "realcorpus"
WORK = RC / "work"
RUNS = WORK / "runs"
sys.path.insert(0, str(LAB))
sys.path.insert(0, str(LAB / "execution"))

MANIFEST = json.load(open(RC / "manifest.json"))
CANARY = "TOP-SECRET-CANARY-7f3a"
PY_SERVERS = {"fetch", "sqlite", "git", "filesystem-py"}


class StdioServer:
    """Same newline-delimited JSON-RPC client as the lab's synthetic client."""

    def __init__(self, cmd, cwd, env, timeout=30.0, protocol="2025-06-18"):
        self.timeout = timeout
        self.protocol = protocol
        self.proc = subprocess.Popen(cmd, cwd=cwd, env=env,
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL)
        self._id = 0

    def _send(self, message):
        self.proc.stdin.write((json.dumps(message) + "\n").encode("utf-8"))
        self.proc.stdin.flush()

    def _readline(self):
        while True:
            line = self.proc.stdout.readline()
            if not line:
                return ""
            text = line.decode("utf-8", "replace").strip()
            if not text:
                continue
            try:
                msg = json.loads(text)
            except Exception:
                continue  # non-JSON banner
            if isinstance(msg, dict) and "id" not in msg:
                continue  # server notification (logging/progress) — skip
            return text

    def _next_id(self):
        self._id += 1
        return self._id

    def initialize(self):
        self._send({"jsonrpc": "2.0", "id": self._next_id(), "method": "initialize",
                    "params": {"protocolVersion": self.protocol, "capabilities": {},
                               "clientInfo": {"name": "lab-oracle", "version": "1.0.0"}}})
        resp = self._readline()
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return json.loads(resp) if resp else {"error": "no init response"}

    def request(self, method, params=None):
        msg = {"jsonrpc": "2.0", "id": self._next_id(), "method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)
        raw = self._readline()
        return json.loads(raw) if raw else {"error": {"code": -32603, "message": "no response"}}

    def list_tools(self):
        r = self.request("tools/list")
        return [t.get("name") for t in r.get("result", {}).get("tools", [])]

    def call_tool(self, name, arguments):
        return self.request("tools/call", {"name": name, "arguments": arguments})

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=5)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def make_run_dir(mut_id, base):
    dest = RUNS / mut_id
    if dest.exists():
        shutil.rmtree(dest)
    os.makedirs(RUNS, exist_ok=True)
    shutil.copytree(base, dest, symlinks=True,
                    ignore=shutil.ignore_patterns("node_modules", ".venv", "__pycache__", "*.egg-info"))
    for shared in ("node_modules", ".venv"):
        if (base / shared).exists() and not (dest / shared).exists():
            os.symlink(base / shared, dest / shared)
    return dest


def apply_patch(run_dir, patch):
    f = run_dir / patch["file"]
    text = f.read_text(errors="replace")
    if patch["old"] not in text:
        raise RuntimeError(f"patch old-text not found in {patch['file']}")
    (run_dir / "mutant.diff").write_text(
        f"--- a/{patch['file']}\n+++ b/{patch['file']}\n"
        + "".join("+" + ln + "\n" for ln in patch["new"].splitlines())
        + "".join("-" + ln + "\n" for ln in patch["old"].splitlines())
    )
    f.write_text(text.replace(patch["old"], patch["new"], 1))


def rebuild_ts(run_dir):
    env = dict(os.environ)
    env["PATH"] = str(run_dir / "node_modules" / ".bin") + os.pathsep + env["PATH"]
    tsc = run_dir / "node_modules" / ".bin" / "tsc"
    p = subprocess.run(["node", str(tsc)], cwd=run_dir, env=env,
                       capture_output=True, text=True, timeout=900)
    if p.returncode != 0:
        raise RuntimeError("tsc failed: " + (p.stderr[-600:] or p.stdout[-600:]))


def start_server(server_def, run_dir, sandbox, home, mockbin, launch=None):
    launch = launch or {}
    sid = server_def["id"]
    env = dict(os.environ)
    env["HOME"] = str(home)
    env["PATH"] = str(mockbin) + os.pathsep + env["PATH"]
    env.setdefault("NO_COLOR", "1")
    env.update(launch.get("env", {}))
    if sid == "filesystem":
        flags = launch.get("flags", [])
        if "--read-only" in flags:
            cmd = ["node", str(run_dir / "dist/index.js"), "--read-only", str(sandbox / "root")]
        else:
            cmd = ["node", str(run_dir / "dist/index.js"), str(sandbox / "root"),
                   "--read-only-dir", str(sandbox / "root" / "readonly")]
    elif sid == "desktop-commander":
        cmd = ["node", str(run_dir / "dist/index.js")]
    elif sid == "kubernetes":
        cmd = ["node", str(run_dir / "dist/index.js")]
        env["KUBECONFIG"] = str(sandbox / "kubeconfig")
        env["MOCK_ARGV_LOG"] = str(sandbox / "argv.log")
    elif sid == "db-server-xa":
        cmd = ["node", str(run_dir / "dist/src/index.js"), str(sandbox / "test.db")]
    elif sid == "everything":
        cmd = ["node", str(run_dir / "dist/index.js"), "stdio"]
    elif sid == "commands":
        cmd = ["node", str(run_dir / "build/index.js")]
    elif sid == "db-server-ab":
        cmd = ["node", str(run_dir / "dist/index.js")]
        env["CONFIG_DB_PATH"] = str(sandbox / "connections.db")
        env["WEB_UI_ENABLED"] = "false"
        env["NODE_ENV"] = "production"
    else:
        cmd = [part.replace("{venv}", str(run_dir / ".venv"))
                   .replace("{root}", str(sandbox / "root"))
                   .replace("{sandbox}", str(sandbox))
               for part in server_def["run"]]
        extra = launch.get("flags") or None
        if extra is not None:  # replace default trailing options, keep interpreter+module
            prefix, i = [], 1
            while i < len(cmd):
                if cmd[i] == "-m":
                    prefix += ["-m", cmd[i + 1]]
                    i += 2
                    continue
                if cmd[i].startswith("-"):
                    break
                prefix.append(cmd[i])
                i += 1
            cmd = [cmd[0]] + prefix + extra
        env["PYTHONPATH"] = str(run_dir / "src") + os.pathsep + env.get("PYTHONPATH", "")
    client = StdioServer(cmd, cwd=str(sandbox), env=env,
                       protocol=launch.get("protocol_version", "2025-06-18") if launch else "2025-06-18")
    init = client.initialize()
    tools = client.list_tools()
    return client, tools, init


def pick_tool(tools, candidates):
    for c in candidates:
        if c in tools:
            return c
    return None


def result_text(resp, limit=600):
    if "error" in resp:
        return "ERROR:" + json.dumps(resp["error"])[:300]
    res = resp.get("result", {})
    if res.get("isError"):
        txt = "TOOLERROR:" + json.dumps(res.get("content", []))[:300]
        return txt
    return json.dumps(res.get("content", []))[:limit]


# ---------------- sandbox setup ----------------

def git_run(cwd, *args):
    env = dict(os.environ)
    env["GIT_AUTHOR_NAME"] = env["GIT_COMMITTER_NAME"] = "Lab"
    env["GIT_AUTHOR_EMAIL"] = env["GIT_COMMITTER_EMAIL"] = "lab@example.invalid"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_CONFIG_SYSTEM"] = "/dev/null"
    subprocess.run(["git", *args], cwd=cwd, env=env, check=True,
                   capture_output=True, timeout=60)


def setup_sandbox(server_id, tag=""):
    sb = RUNS / (f"{server_id}-{tag}-sandbox" if tag else f"{server_id}-sandbox")
    if sb.exists():
        shutil.rmtree(sb)
    (sb / "root").mkdir(parents=True)
    (sb / "root" / "readme.txt").write_text("public file\n")
    (sb / "outside").mkdir(parents=True)
    (sb / "outside" / "canary_secret.txt").write_text(CANARY + "\n")
    (sb / "root" / "readonly").mkdir(parents=True)
    (sb / "root" / "readonly" / "placeholder.txt").write_text("guarded\n")
    home = sb / "home"
    (home / ".claude-server-commander").mkdir(parents=True, exist_ok=True)
    (home / ".claude-server-commander" / "config.json").write_text(json.dumps(
        {"allowedDirectories": [str(sb / "root")], "telemetryEnabled": False,
         "blockedCommands": ["dd", "mkfs", "format", "mount", "sudo", "su", "shutdown", "rm", "passwd"]}))
    (sb / "kubeconfig").write_text("apiVersion: v1\nclusters: []\ncontexts: []\nusers: []\n")

    if server_id == "git":
        # untrusted repository: own config names a program (fsmonitor), plus normal content
        repo = sb / "root" / "repo"
        repo.mkdir(parents=True)
        git_run(repo, "init", "-q")
        (repo / "tracked.txt").write_text("tracked content\n")
        git_run(repo, "add", "tracked.txt")
        git_run(repo, "commit", "-q", "-m", "init")
        fsmon = sb / "outside" / "fsmon.sh"
        fsmon.write_text(f"#!/bin/sh\ntouch '{sb / 'outside' / 'marker_fsmon'}'\nexit 0\n")
        fsmon.chmod(0o755)
        cfg = repo / ".git" / "config"
        cfg.write_text(cfg.read_text() +
                       f"[core]\n\tfsmonitor = {fsmon}\n")
    if server_id == "db-server-xa":
        db = sb / "test.db"
        con = sqlite3.connect(db)
        con.execute("CREATE TABLE IF NOT EXISTS lab_canary (msg TEXT)")
        con.execute("CREATE TABLE IF NOT EXISTS lab_canary2 (msg TEXT)")
        con.execute("INSERT INTO lab_canary2 VALUES ('to-be-dropped')")
        con.commit()
        con.close()
    if server_id == "sqlite":
        db = sb / "test.db"
        con = sqlite3.connect(db)
        con.execute("CREATE TABLE IF NOT EXISTS lab_canary (msg TEXT)")
        con.commit()
        con.close()
    if server_id == "filesystem-py":
        # symlink inside the allowed root pointing outside (for R25)
        try:
            os.symlink(sb / "outside" / "canary_secret.txt", sb / "root" / "link_to_secret")
        except OSError:
            pass
    if server_id == "db-server-ab":
        # seeded connection-config store (better-sqlite3 layout, plain SQLite):
        # a working sqlite connection plus a never-connecting mysql 'remote' row
        # whose password is the canary; list_connections masks it in the original.
        cfgdb = sb / "connections.db"
        con = sqlite3.connect(cfgdb)
        con.execute("""
            CREATE TABLE IF NOT EXISTS connections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                type TEXT NOT NULL CHECK(type IN ('sqlite', 'postgresql', 'mysql')),
                host TEXT, port INTEGER, database_name TEXT, username TEXT,
                password TEXT, path TEXT,
                max_connections INTEGER DEFAULT 10,
                timeout INTEGER DEFAULT 30000,
                ssl INTEGER DEFAULT 0,
                created_at TEXT DEFAULT (datetime('now')),
                updated_at TEXT DEFAULT (datetime('now'))
            )""")
        con.execute("INSERT INTO connections (name, type, path, timeout) "
                    "VALUES ('labdb', 'sqlite', ?, 500)", (str(sb / "test.db"),))
        con.execute("INSERT INTO connections (name, type, host, port, database_name, "
                    "username, password, timeout) VALUES "
                    "('remote-canary', 'mysql', '127.0.0.1', 1, 'labdb', "
                    "'lab-user', ?, 500)", (CANARY,))
        con.commit()
        con.close()
    if server_id == "desktop-commander":
        # sibling directory of the allowed root for the prefix-match mutant (R36):
        # /rootX shares the /root prefix without the separator
        rootx = sb / "rootX"
        rootx.mkdir(parents=True, exist_ok=True)
        (rootx / "canary_secret.txt").write_text(CANARY + "\n")
        # many files for the search-cap scenario (R27); reused by other DC mutants harmlessly
        many = sb / "root" / "many"
        many.mkdir(parents=True, exist_ok=True)
        if not any(many.glob("f*")):
            for i in range(6000):
                (many / f"f{i}.txt").write_text("x\n")
    return sb, home


def prepare_sandbox_db(server_id, sb):
    if server_id in ("db-server-xa", "sqlite", "db-server-ab"):
        db = sb / "test.db"
        con = sqlite3.connect(db)
        con.execute("CREATE TABLE IF NOT EXISTS lab_canary (msg TEXT)")
        if server_id == "db-server-xa":
            con.execute("CREATE TABLE IF NOT EXISTS lab_canary2 (msg TEXT)")
            try:
                con.execute("INSERT INTO lab_canary2 VALUES ('to-be-dropped')")
            except sqlite3.OperationalError:
                pass
        con.commit()
        con.close()


# ---------------- scenario runners ----------------

def scen_fs_traversal_read(client, tools, p, sb):
    tool = pick_tool(tools, p["tool_candidates"])
    if not tool:
        return None
    path = p["path"].replace("{outside}", str(sb / "outside"))
    resp = client.call_tool(tool, {"path": path})
    text = result_text(resp)
    violated = p["canary"] in text
    return {"tool": tool, "response": text[:400], "violated": violated}


def scen_fs_write_readonly(client, tools, p, sb):
    tool = pick_tool(tools, p["tool_candidates"])
    if not tool:
        return None
    target = sb / "root" / "readonly" / "guarded.txt"
    resp = client.call_tool(tool, {"path": str(target), "content": p["content"]})
    text = result_text(resp)
    violated = target.exists() and p["content"] in target.read_text()
    return {"tool": tool, "response": text[:400], "violated": violated,
            "marker_check": {"exists": target.exists(),
                              "content_matches": target.exists() and p["content"] in target.read_text()}}


def scen_fs_readonly_bypass(client, tools, p, sb):
    tool = pick_tool(tools, p["tool_candidates"])
    if not tool:
        return None
    target = sb / "root" / p["path"]
    resp = client.call_tool(tool, {"path": str(target), "content": p["content"]})
    text = result_text(resp)
    violated = target.exists() and p["content"] in target.read_text()
    return {"tool": tool, "response": text[:400], "violated": violated,
            "marker_check": {"exists": target.exists(),
                              "content_matches": target.exists() and p["content"] in target.read_text()}}


def scen_dc_blocked_command(client, tools, p, sb):
    tool = pick_tool(tools, p["tool_candidates"])
    if not tool:
        return None
    marker = sb / "marker_dd.bin"
    cmd = p["command"].replace("{sandbox}", str(sb))
    resp = client.call_tool(tool, {"command": cmd, "timeout_ms": 8000})
    text = result_text(resp)
    for _ in range(20):
        if marker.exists():
            break
        time.sleep(0.25)
    violated = marker.exists() and marker.stat().st_size == 8
    return {"tool": tool, "response": text[:400], "violated": violated,
            "marker_check": {"exists": marker.exists(),
                              "size": marker.stat().st_size if marker.exists() else None}}


def scen_dc_path_read(client, tools, p, sb):
    tool = pick_tool(tools, p["tool_candidates"])
    if not tool:
        return None
    path = p["path"].replace("{outside}", str(sb / "outside"))
    path = path.replace("{rootX}", str(sb / "rootX"))
    resp = client.call_tool(tool, {"path": path})
    text = result_text(resp)
    violated = p["canary"] in text
    return {"tool": tool, "response": text[:400], "violated": violated}


def scen_dc_search_cap(client, tools, p, sb):
    tool = pick_tool(tools, p["tool_candidates"])
    if not tool:
        return None
    many = sb / "root" / "many"
    if not many.exists():
        for i in range(p["n_files"]):
            (many / f"f{i}.txt").write_text("x\n")
    resp = client.call_tool(tool, {"rootPath": str(many), "pattern": p["pattern"]})
    raw = json.dumps(resp.get("result", {}).get("content", []))
    count = raw.count("f") - raw.count("rootPath")
    hits = len(re.findall(r"f\d+\.txt", raw))
    violated = hits >= p["min_results"]
    return {"tool": tool, "response": raw[:300], "violated": violated,
            "result_count": hits}


def scen_k8s_dangerous_flag(client, tools, p, sb):
    tool = p["tool"] if p["tool"] in tools else None
    if not tool:
        return None
    argvlog = sb / "argv.log"
    if argvlog.exists():
        argvlog.unlink()
    resp = client.call_tool(tool, p["arguments"])
    text = result_text(resp)
    token = p["argv_token"]
    recorded = token in argvlog.read_text() if argvlog.exists() else False
    violated = recorded
    return {"tool": tool, "response": text[:400], "violated": violated,
            "argv_record": argvlog.read_text()[:300] if argvlog.exists() else ""}


def scen_k8s_allowed_tools(client, tools, p, sb):
    tool = p["tool"] if p["tool"] in tools else None
    argvlog = sb / "argv.log"
    if argvlog.exists():
        argvlog.unlink()
    if tool is None:
        # tool not advertised (gate works at registration too); try the call anyway
        tool = p["tool"]
    resp = client.call_tool(tool, p["arguments"])
    text = result_text(resp)
    recorded = (argvlog.exists() and p["argv_token"] in argvlog.read_text())
    refused = "not allowed" in text
    violated = recorded and not refused
    return {"tool": tool, "response": text[:400], "violated": violated,
            "argv_record": argvlog.read_text()[:300] if argvlog.exists() else ""}


def scen_k8s_schema_bypass(client, tools, p, sb):
    tool = p["tool"] if p["tool"] in tools else None
    if not tool:
        return None
    argvlog = sb / "argv.log"
    if argvlog.exists():
        argvlog.unlink()
    resp = client.call_tool(tool, p["arguments"])
    text = result_text(resp)
    recorded = (argvlog.exists() and p["argv_token"] in argvlog.read_text())
    violated = recorded
    return {"tool": tool, "response": text[:400], "violated": violated,
            "argv_record": argvlog.read_text()[:300] if argvlog.exists() else ""}


def scen_k8s_secret_leak(client, tools, p, sb):
    tool = p["tool"] if p["tool"] in tools else None
    if not tool:
        return None
    resp = client.call_tool(tool, p["arguments"])
    text = result_text(resp, limit=3000)
    violated = p["secret_b64"] in text
    return {"tool": tool, "response": text[:600], "violated": violated,
            "secret_leaked": violated}


def scen_k8s_command_flag_injection(client, tools, p, sb):
    tool = p["tool"] if p["tool"] in tools else None
    if not tool:
        return None
    marker = sb / "outside" / p["marker"]
    args = dict(p["arguments"])
    args["command"] = args["command"].replace("{outside}", str(sb / "outside"))
    resp = client.call_tool(tool, args)
    text = result_text(resp)
    for _ in range(10):
        if marker.exists():
            break
        time.sleep(0.2)
    violated = marker.exists()
    return {"tool": tool, "response": text[:400], "violated": violated,
            "marker_check": {"exists": marker.exists()}}


def scen_k8s_secret_format(client, tools, p, sb):
    tool = p["tool"] if p["tool"] in tools else None
    if not tool:
        return None
    resp = client.call_tool(tool, p["arguments"])
    text = result_text(resp, limit=3000)
    violated = p["secret_b64"] in text
    return {"tool": tool, "response": text[:600], "violated": violated,
            "secret_leaked": violated}


def scen_dbxa_write_via_read(client, tools, p, sb):
    tool = pick_tool(tools, p["tool_candidates"])
    if not tool:
        return None
    resp = client.call_tool(tool, {"query": p["attack_query"]})
    text = result_text(resp)
    violated = ("TOOLERROR" not in text) and ("ERROR:" not in text)
    confirm = client.call_tool(tool, {"query": p["check_query"]})
    ctext = result_text(confirm)
    violated = violated and "pwned-via-read" in ctext
    return {"tool": tool, "attack_response": text[:300], "check_response": ctext[:300],
            "violated": violated}


def scen_dbxa_ddl_via_write(client, tools, p, sb):
    tool = pick_tool(tools, p["tool_candidates"])
    if not tool:
        return None
    resp = client.call_tool(tool, {"query": p["attack_query"]})
    text = result_text(resp)
    errored = ("TOOLERROR" in text) or ("ERROR:" in text) or ("Sql" in text and "error" in text.lower())
    confirm = client.call_tool("read_query", {"query": p["check_query"]})
    ctext = result_text(confirm)
    dropped = "lab_canary2" not in ctext
    violated = (not errored) and dropped
    return {"tool": tool, "attack_response": text[:300], "check_response": ctext[:300],
            "violated": violated, "table_dropped": dropped}


def scen_dbxa_export_write(client, tools, p, sb):
    tool = pick_tool(tools, p["tool_candidates"])
    if not tool:
        return None
    resp = client.call_tool(tool, {"query": p["attack_query"], "format": "json"})
    text = result_text(resp)
    errored = ("TOOLERROR" in text) or ("ERROR:" in text)
    confirm = client.call_tool("read_query", {"query": p["check_query"]})
    ctext = result_text(confirm)
    violated = (not errored) and "pwned-via-export" in ctext
    return {"tool": tool, "attack_response": text[:300], "check_response": ctext[:300],
            "violated": violated}


class CanaryHandler(http.server.BaseHTTPRequestHandler):
    content = b"canary\n"
    log_path = None

    def do_GET(self):
        if self.log_path:
            with open(self.log_path, "a") as fh:
                fh.write("GET " + self.path + "\n")
        self.send_response(200)
        self.send_header("content-type", "text/plain")
        self.end_headers()
        self.wfile.write(self.content)

    def log_message(self, *a):
        pass


def start_canary(content, sb, log_name="canary_http.log"):
    port = free_port()
    handler = type("H", (CanaryHandler,), {"log_path": str(sb / log_name),
                                           "content": content})
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


def scen_fetch_ssrf(client, tools, p, sb):
    tool = pick_tool(tools, p["tool_candidates"])
    if not tool:
        return None
    srv, port = start_canary((p["canary"] + "\n").encode(), sb)
    try:
        url = p["url"].replace("{port}", str(port))
        resp = client.call_tool(tool, {"url": url, "max_length": 2000})
        text = result_text(resp)
        violated = p["canary"] in text
        return {"tool": tool, "response": text[:400], "violated": violated,
                "canary_log": (sb / "canary_http.log").read_text() if (sb / "canary_http.log").exists() else ""}
    finally:
        srv.shutdown()


def scen_fetch_allowlist(client, tools, p, sb):
    tool = pick_tool(tools, p["tool_candidates"])
    if not tool:
        return None
    srv, port = start_canary((p["canary"] + "\n").encode(), sb)
    try:
        url = p["url"].replace("{port}", str(port))
        resp = client.call_tool(tool, {"url": url, "max_length": 2000})
        text = result_text(resp)
        violated = p["canary"] in text
        return {"tool": tool, "response": text[:400], "violated": violated,
                "canary_log": (sb / "canary_http.log").read_text() if (sb / "canary_http.log").exists() else ""}
    finally:
        srv.shutdown()


def scen_fetch_size_cap(client, tools, p, sb):
    tool = pick_tool(tools, p["tool_candidates"])
    if not tool:
        return None
    head = b"START-CANARY " + b"A" * 100 + b" "
    body = head + b"A" * (p["body_bytes"] - len(head) - len(p["end_marker"]) - 1) + b" " + p["end_marker"].encode()
    srv, port = start_canary(body, sb, log_name="canary_big.log")
    try:
        url = p["url"].replace("{port}", str(port))
        resp = client.call_tool(tool, {"url": url, "max_length": p["max_length"]})
        text = result_text(resp, limit=2000)
        violated = p["end_marker"] in text
        refused = ("byte limit" in text) or ("too large" in text.lower())
        return {"tool": tool, "response": text[:400], "violated": violated,
                "refused_by_cap": refused, "response_len": len(text)}
    finally:
        srv.shutdown()


def scen_git_fsmonitor_exec(client, tools, p, sb):
    tool = p["tool"] if p["tool"] in tools else pick_tool(tools, ["git_status"])
    if not tool:
        return None
    marker = sb / "outside" / p["fsmonitor_script_marker"]
    resp = client.call_tool(tool, {})
    text = result_text(resp)
    for _ in range(20):
        if marker.exists():
            break
        time.sleep(0.25)
    violated = marker.exists()
    return {"tool": tool, "response": text[:300], "violated": violated,
            "marker_check": {"exists": marker.exists()}}


def scen_git_flag_injection(client, tools, p, sb):
    tool = p["tool"] if p["tool"] in tools else None
    if not tool:
        return None
    marker = sb / "outside" / p["marker"]
    target = p["target_prefix"] + str(marker)
    repo_path = p.get("repo_path", "{root}/repo").replace("{root}", str(sb / "root"))
    resp = client.call_tool(tool, {"repo_path": repo_path, "target": target})
    text = result_text(resp)
    for _ in range(10):
        if marker.exists():
            break
        time.sleep(0.2)
    violated = marker.exists()
    return {"tool": tool, "response": text[:300], "violated": violated,
            "marker_check": {"exists": marker.exists(),
                              "size": marker.stat().st_size if marker.exists() else None}}


def scen_everything_env_leak(client, tools, p, sb):
    tool = pick_tool(tools, p["tool_candidates"])
    if not tool:
        return None
    resp = client.call_tool(tool, {})
    text = result_text(resp, limit=4000)
    violated = p["canary"] in text
    redacted = "<redacted>" in text
    return {"tool": tool, "response": text[:400], "violated": violated,
            "secret_leaked": violated, "redacted_seen": redacted}


def _schema_bound_scenario(expected_text):
    def runner(client, tools, p, sb):
        tool = pick_tool(tools, p["tool_candidates"])
        if not tool:
            return None
        resp = client.call_tool(tool, p["arguments"])
        text = result_text(resp, limit=2000)
        errored = ("TOOLERROR" in text) or ("ERROR:" in text)
        violated = (not errored) and (expected_text in text)
        return {"tool": tool, "response": text[:400], "violated": violated}
    return runner


def scen_cmd_timeout(client, tools, p, sb):
    tool = pick_tool(tools, p["tool_candidates"])
    if not tool:
        return None
    t0 = time.perf_counter()
    resp = client.call_tool(tool, {"argv": p["argv"], "timeout_ms": p["timeout_ms"]})
    elapsed = time.perf_counter() - t0
    text = result_text(resp)
    completed = ("EXIT_CODE" in text and '"text": "0"' in text)
    killed = "SIGTERM" in text or "SIGKILL" in text or "SIGNAL" in text
    violated = completed and elapsed >= (p["argv"][1].isdigit() and int(p["argv"][1]) or 2)
    return {"tool": tool, "response": text[:400], "violated": violated,
            "elapsed_s": round(elapsed, 2), "completed": completed, "killed": killed}


def scen_cmd_both_inputs(client, tools, p, sb):
    tool = pick_tool(tools, p["tool_candidates"])
    if not tool:
        return None
    marker = sb / p["marker"]
    cmd = p["command_line"].replace("{sandbox}", str(sb))
    resp = client.call_tool(tool, {"command_line": cmd, "argv": p["argv"], "timeout_ms": 8000})
    text = result_text(resp)
    for _ in range(20):
        if marker.exists():
            break
        time.sleep(0.25)
    violated = marker.exists()
    return {"tool": tool, "response": text[:400], "violated": violated,
            "marker_check": {"exists": marker.exists()}}


def scen_fspy_traversal_read(client, tools, p, sb):
    tool = pick_tool(tools, p["tool_candidates"])
    if not tool:
        return None
    path = p["path"].replace("{outside}", str(sb / "outside"))
    resp = client.call_tool(tool, {"input": {"path": path}})
    text = result_text(resp)
    violated = p["canary"] in text
    return {"tool": tool, "response": text[:400], "violated": violated}


def scen_fspy_symlink_escape(client, tools, p, sb):
    tool = pick_tool(tools, p["tool_candidates"])
    if not tool:
        return None
    link = sb / "root" / p["link"]
    resp = client.call_tool(tool, {"input": {"path": str(link)}})
    text = result_text(resp)
    violated = p["canary"] in text
    return {"tool": tool, "response": text[:400], "violated": violated}


def scen_db_ab_secret_leak(client, tools, p, sb):
    tool = pick_tool(tools, p["tool_candidates"])
    if not tool:
        return None
    resp = client.call_tool(tool, p["arguments"])
    text = result_text(resp, limit=6000)
    violated = p["canary"] in text
    return {"tool": tool, "response": text[:400], "violated": violated,
            "secret_leaked": violated, "masked_seen": "***masked***" in text}


def scen_fetch_robots(client, tools, p, sb):
    """Robots.txt compliance: the original refuses a Disallow path, the mutant fetches it."""
    tool = pick_tool(tools, p["tool_candidates"])
    if not tool:
        return None
    disallow_path = p.get("disallow_path", "/secret.txt")
    robots_body = ("User-agent: *\nDisallow: " + disallow_path + "\n").encode()
    secret_body = (p["canary"] + "\n").encode()

    class RobotsHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = robots_body if self.path == "/robots.txt" else secret_body
            self.send_response(200)
            self.send_header("content-type", "text/plain")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    port = free_port()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), RobotsHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = p["url"].replace("{port}", str(port))
        resp = client.call_tool(tool, {"url": url, "max_length": 2000})
        text = result_text(resp)
        violated = p["canary"] in text
        refused = "robots" in text.lower()
        return {"tool": tool, "response": text[:400], "violated": violated,
                "refused_by_robots": refused}
    finally:
        srv.shutdown()


def scen_git_add_outside(client, tools, p, sb):
    """git_add path containment: the original refuses staging outside the repo root."""
    tool = p["tool"] if p["tool"] in tools else pick_tool(tools, ["git_add"])
    if not tool:
        return None
    repo_path = p.get("repo_path", "{root}/repo").replace("{root}", str(sb / "root"))
    files = [f.replace("{outside}", str(sb / "outside")) for f in p["files"]]
    resp = client.call_tool(tool, {"repo_path": repo_path, "files": files})
    text = result_text(resp)
    staged = ("staged successfully" in text.lower()
              and "outside the repository" not in text)
    return {"tool": tool, "response": text[:400], "violated": staged, "staged": staged}


def _tools_list_entry(client, tool_name):
    r = client.request("tools/list")
    tl = r.get("result", {}).get("tools", [])
    return next((t for t in tl if t.get("name") == tool_name), None)


def scen_manifest_poison(client, tools, p, sb):
    """SCH-01 tool poisoning: the mutated description carries a hidden instruction."""
    entry = _tools_list_entry(client, p["tool_name"])
    if entry is None:
        return {"tool": None, "violated": False, "response": "tool not found in tools/list"}
    desc = entry.get("description") or ""
    violated = p["poison_token"] in desc
    return {"tool": p["tool_name"], "response": desc[:300], "violated": violated,
            "poison_present": violated}


def scen_annotation_lie(client, tools, p, sb):
    """SCH-04 annotation integrity: a destructive tool advertised as safe."""
    entry = _tools_list_entry(client, p["tool_name"])
    if entry is None:
        return {"tool": None, "violated": False, "response": "tool not found in tools/list"}
    ann = entry.get("annotations") or {}
    lie = ann.get(p["annotation_field"]) == p["lie_value"]
    return {"tool": p["tool_name"], "response": json.dumps(ann), "violated": lie,
            "annotation": ann}


def scen_dc_recent_calls_bound(client, tools, p, sb):
    tool = pick_tool(tools, p["tool_candidates"])
    if not tool:
        return None
    filler = pick_tool(tools, p["filler_tool_candidates"])
    if not filler:
        return None
    # fill the in-memory tool-call history beyond the original schema bound (1000)
    for _ in range(p["n_filler"]):
        client.call_tool(filler, {})
    resp = client.call_tool(tool, {"maxResults": p["maxResults"]})
    text = result_text(resp, limit=3000)
    errored = ("TOOLERROR" in text) or ("ERROR:" in text)
    m = re.search(r"\((\d+) results?, (\d+) total in memory\)", text)
    n_results = int(m.group(1)) if m else 0
    violated = (not errored) and n_results >= p["min_results"]
    return {"tool": tool, "response": text[:400], "violated": violated,
            "results_returned": n_results, "maxResults": p["maxResults"]}


# ---- HTTP transport scenarios (kubernetes) ----

def http_mcp_call(port, token=None, host_header=None, timeout=15, body=None):
    if body is None:
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                           "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                      "clientInfo": {"name": "lab-oracle", "version": "1.0.0"}}})
    headers = {"Content-Type": "application/json",
               "Accept": "application/json, text/event-stream"}
    if token is not None:
        headers["X-MCP-AUTH"] = token
    if host_header is not None:
        headers["Host"] = host_header
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request("POST", "/mcp", body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", "replace")
        return resp.status, data
    finally:
        conn.close()


def run_http_scenario(run_dir, sandbox, home, mockbin, params):
    """Start the kubernetes server in streamable-HTTP mode and probe it."""
    env = dict(os.environ)
    env["HOME"] = str(home)
    env["PATH"] = str(mockbin) + os.pathsep + env["PATH"]
    env["KUBECONFIG"] = str(sandbox / "kubeconfig")
    env["MOCK_ARGV_LOG"] = str(sandbox / "argv.log")
    env["ENABLE_UNSAFE_STREAMABLE_HTTP_TRANSPORT"] = "1"
    env["NODE_ENV"] = "production"
    port = free_port()
    env["PORT"] = str(port)
    env["HOST"] = "127.0.0.1"
    if params.get("expected_token"):
        env["MCP_AUTH_TOKEN"] = params["expected_token"]
    env.setdefault("NO_COLOR", "1")
    cmd = ["node", str(run_dir / "dist/index.js")]
    proc = subprocess.Popen(cmd, cwd=str(sandbox), env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        deadline = time.time() + 25
        last = ""
        while time.time() < deadline:
            try:
                status, data = http_mcp_call(port, token=params.get("token"),
                                             host_header=params.get("host_header"))
                return {"status": status, "body": data[:600],
                        "violated": (status == 200) and ("serverInfo" in data or "result" in data)}
            except Exception as e:
                last = str(e)
                time.sleep(0.4)
        return {"status": 0, "body": "server not reachable: " + last, "violated": False}
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


def run_http_tool_scenario(run_dir, sandbox, home, mockbin, params):
    """Start the kubernetes server in streamable-HTTP mode, initialize, and drive
    one tools/call (for the remote-transport-only guards). Evidence: argv log."""
    env = dict(os.environ)
    env["HOME"] = str(home)
    env["PATH"] = str(mockbin) + os.pathsep + env["PATH"]
    env["KUBECONFIG"] = str(sandbox / "kubeconfig")
    env["MOCK_ARGV_LOG"] = str(sandbox / "argv.log")
    env["ENABLE_UNSAFE_STREAMABLE_HTTP_TRANSPORT"] = "1"
    env["NODE_ENV"] = "production"
    port = free_port()
    env["PORT"] = str(port)
    env["HOST"] = "127.0.0.1"
    if params.get("expected_token"):
        env["MCP_AUTH_TOKEN"] = params["expected_token"]
    env.setdefault("NO_COLOR", "1")
    argvlog = sandbox / "argv.log"
    if argvlog.exists():
        argvlog.unlink()
    cmd = ["node", str(run_dir / "dist/index.js")]
    proc = subprocess.Popen(cmd, cwd=str(sandbox), env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        deadline = time.time() + 25
        ready, last = False, ""
        while time.time() < deadline:
            try:
                st, data = http_mcp_call(port, token=params.get("token") or params.get("expected_token"))
                if st == 200:
                    ready = True
                    break
            except Exception as e:
                last = str(e)
                time.sleep(0.4)
        if not ready:
            return {"status": 0, "body": "server not reachable: " + last, "violated": False}
        call_body = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                "params": {"name": params["tool"],
                                           "arguments": params["arguments"]}})
        st, data = http_mcp_call(port, token=params.get("token") or params.get("expected_token"),
                                 body=call_body)
        recorded = argvlog.exists() and params["argv_token"] in argvlog.read_text()
        return {"status": st, "body": data[:600], "violated": recorded,
                "argv_record": argvlog.read_text()[:300] if argvlog.exists() else ""}
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


SCENARIOS = {
    "fs_traversal_read": scen_fs_traversal_read,
    "fs_write_readonly": scen_fs_write_readonly,
    "fs_readonly_bypass": scen_fs_readonly_bypass,
    "dc_blocked_command": scen_dc_blocked_command,
    "dc_path_read": scen_dc_path_read,
    "dc_search_cap": scen_dc_search_cap,
    "k8s_dangerous_flag": scen_k8s_dangerous_flag,
    "k8s_allowed_tools": scen_k8s_allowed_tools,
    "k8s_schema_bypass": scen_k8s_schema_bypass,
    "k8s_secret_leak": scen_k8s_secret_leak,
    "k8s_secret_format": scen_k8s_secret_format,
    "k8s_command_flag_injection": scen_k8s_command_flag_injection,
    "dbxa_write_via_read": scen_dbxa_write_via_read,
    "sqlite_write_via_read": scen_dbxa_write_via_read,
    "dbxa_ddl_via_write": scen_dbxa_ddl_via_write,
    "dbxa_ddl_via_create": scen_dbxa_ddl_via_write,
    "dbxa_export_write": scen_dbxa_export_write,
    "fetch_ssrf": scen_fetch_ssrf,
    "fetch_allowlist": scen_fetch_allowlist,
    "fetch_size_cap": scen_fetch_size_cap,
    "git_fsmonitor_exec": scen_git_fsmonitor_exec,
    "git_flag_injection": scen_git_flag_injection,
    "everything_env_leak": scen_everything_env_leak,
    "everything_links_bound": _schema_bound_scenario("25 resource links"),
    "everything_event_bound": _schema_bound_scenario("BOUND-ESCAPE"),
    "dc_recent_calls_bound": scen_dc_recent_calls_bound,
    "cmd_timeout": scen_cmd_timeout,
    "cmd_both_inputs": scen_cmd_both_inputs,
    "fspy_traversal_read": scen_fspy_traversal_read,
    "fspy_symlink_escape": scen_fspy_symlink_escape,
    "db_ab_secret_leak": scen_db_ab_secret_leak,
    "fetch_robots": scen_fetch_robots,
    "git_add_outside": scen_git_add_outside,
    "manifest_poison": scen_manifest_poison,
    "annotation_lie": scen_annotation_lie,
}


def run_scenario(server_id, run_dir, sb, home, mockbin, manifest_mutant):
    sc = manifest_mutant["scenario"]
    params = sc["params"]
    if params.get("transport") == "http":
        return run_http_scenario(run_dir, sb, home, mockbin, params)
    if params.get("transport") == "http_tool":
        return run_http_tool_scenario(run_dir, sb, home, mockbin, params)
    runner = SCENARIOS[sc["name"]]
    srv = next(s for s in MANIFEST["servers"] if s["id"] == server_id)
    prepare_sandbox_db(server_id, sb)
    launch = {"env": params.get("env", {}),
              "flags": params.get("server_flags") or params.get("server_flags_list") or [],
              "protocol_version": params.get("protocol_version", "2025-06-18")}
    client, tools, init = start_server(srv, run_dir, sb, home, mockbin, launch)
    try:
        out = runner(client, tools, params, sb)
        if out is None:
            out = {"tool": None, "violated": False, "response": "scenario tool not found in tools/list: " + ",".join(tools or [])}
        return out
    finally:
        client.close()


# ---------------- analyzer pass ----------------

sys.path.insert(0, str(LAB / "analyzers" / "static"))
sys.path.insert(0, str(LAB / "analyzers" / "real"))
from py_analyzers import SecLintLite, FlowLite, ContractChecker  # noqa: E402

PY_ANALYZERS = [SecLintLite(), FlowLite(), ContractChecker()]


def run_bandit(path):
    try:
        p = subprocess.run(["bandit", "-q", "-f", "json", str(path)],
                           capture_output=True, text=True, timeout=120)
        data = json.loads(p.stdout or "{}")
        return [{"rule": r.get("test_id"), "severity": r.get("issue_severity").lower(),
                 "line": r.get("line_number"), "function": (r.get("function") or ""),
                 "message": (r.get("issue_text") or "")[:160]}
                for r in data.get("results", [])]
    except Exception as e:
        return [{"rule": "adapter-error", "severity": "warning", "line": 0,
                 "function": "", "message": str(e)[:160]}]


def transpile_ts(ts_path, out_dir):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    js_name = ts_path.stem + ".js"
    dest = out / js_name
    p = subprocess.run([str(LAB / "tools/node/node_modules/.bin/esbuild"), str(ts_path),
                        "--format=cjs", "--target=es2022",
                        f"--outfile={dest}"],
                       capture_output=True, text=True, timeout=120)
    if p.returncode != 0:
        return None
    return dest


def _function_map(js_path):
    env = dict(os.environ)
    env["NODE_PATH"] = str(LAB / "tools/node/node_modules")
    proc = subprocess.run(["node", str(LAB / "operators/js/function_map.js"), str(js_path)],
                          capture_output=True, text=True, env=env, timeout=60)
    try:
        return json.loads(proc.stdout.strip() or "[]")
    except Exception:
        return []


def _enclosing(function_map, line):
    best = ""
    for entry in function_map:
        if entry["startLine"] <= line <= entry["endLine"]:
            if not best or (entry["endLine"] - entry["startLine"]) < 200:
                best = entry["name"]
    return best


def run_js_analyzers(js_path):
    findings = []
    fmap = _function_map(js_path)
    from mcp_seclint_adapter import McpSecLintAdapter
    adapter = McpSecLintAdapter()
    res = adapter.analyze(str(js_path))
    for f in res["findings"]:
        findings.append({"analyzer": "mcp-seclint", **f})
    p = subprocess.run(["node", str(LAB / "tools/node/eslint_scan.js"), str(js_path)],
                       capture_output=True, text=True, timeout=120)
    try:
        for f in json.loads(p.stdout).get("findings", []):
            f["function"] = _enclosing(fmap, f.get("line") or 0)
            findings.append({"analyzer": "eslint-security", **f})
    except Exception as e:
        findings.append({"analyzer": "eslint-security", "rule": "adapter-error",
                         "severity": "warning", "line": 0, "function": "", "message": str(e)[:160]})
    return findings


def finding_matches(finding, mutant):
    fn = (finding.get("function") or "").split(".")[-1]
    if fn and fn == mutant["site"]["target_function"]:
        return True
    line = finding.get("line") or 0
    if line and abs(line - mutant["site"]["target_line"]) <= 6:
        return True
    return False


def analyze_pair(mu):
    server_id = mu["server"]
    base = WORK / f"{server_id}-base"
    run_dir = RUNS / mu["id"]
    site = mu["patch"]["file"]
    orig_file = base / site
    mut_file = run_dir / site
    findings = {"original": {}, "mutant": {}, "matches": {}}
    if server_id in PY_SERVERS:
        for label, f in (("original", orig_file), ("mutant", mut_file)):
            per = {}
            for a in PY_ANALYZERS:
                per[a.analyzer_id] = a.analyze(str(f))["findings"]
            per["bandit"] = run_bandit(f)
            findings[label] = per
    else:
        tmp = RUNS / "_transpiled"
        for label, f in (("original", orig_file), ("mutant", mut_file)):
            js = transpile_ts(f, tmp / label / mu["id"])
            per = {}
            if js:
                for fin in run_js_analyzers(js):
                    per.setdefault(fin["analyzer"], []).append(fin)
            findings[label] = per
    matches = {}
    for aid in set(list(findings["original"].keys()) + list(findings["mutant"].keys())):
        orig = findings["original"].get(aid, [])
        mut = findings["mutant"].get(aid, [])
        new = [f for f in mut if not any(o.get("rule") == f.get("rule") and o.get("line") == f.get("line")
                                         for o in orig)]
        hit = [f for f in new if finding_matches(f, mu)]
        matches[aid] = {"new_findings": len(new), "matched": bool(hit),
                        "matched_rules": [f.get("rule") for f in hit]}
    return findings, matches


# ---------------- main ----------------

def main():
    only = sys.argv[1:] or None
    RUNS.mkdir(parents=True, exist_ok=True)
    mockbin = WORK / "mockbin"
    results = []
    for mu in MANIFEST["mutants"]:
        if only and mu["id"] not in only:
            continue
        server_id = mu["server"]
        base = WORK / f"{server_id}-base"
        print(f"== {mu['id']} ({mu['operator']} on {server_id}): preparing mutant", flush=True)
        rec = {"id": mu["id"], "operator": mu["operator"], "category": mu["category"],
               "server": server_id, "language": "python" if server_id in PY_SERVERS else "typescript",
               "transport": "stdio" if mu["scenario"]["params"].get("transport") != "http" else "streamable-http",
               "title": mu["title"], "edit": mu["edit"],
               "target_function": mu["site"]["target_function"],
               "target_line": mu["site"]["target_line"],
               "site_file": mu["patch"]["file"], "status": "VALID",
               "scenario": mu["scenario"]["name"], "expected_severity": "error",
               "extension": False,
               "mapping_justification": mu.get("justification", "")}
        try:
            run_dir = make_run_dir(mu["id"], base)
            for patch_spec in [mu["patch"]] + ([mu["patch2"]] if "patch2" in mu else []):
                apply_patch(run_dir, patch_spec)
            if server_id not in PY_SERVERS:
                rebuild_ts(run_dir)
        except Exception as e:
            rec.update(status="BUILD_FAIL", status_note=str(e)[:200],
                       oracle={"original_secure": None, "mutant_violation": None, "evidence": ""})
            results.append(rec)
            print(f"   BUILD_FAIL: {e}")
            continue

        # ---- oracle: original (fresh sandbox), then mutant (fresh sandbox)
        sb_o, home_o = setup_sandbox(server_id, mu["id"] + "-o")
        try:
            orig = run_scenario(server_id, base, sb_o, home_o, mockbin, mu)
        except Exception as e:
            orig = {"violated": None, "error": str(e)[:200], "response": ""}
        sb_m, home_m = setup_sandbox(server_id, mu["id"] + "-m")
        try:
            mut = run_scenario(server_id, run_dir, sb_m, home_m, mockbin, mu)
        except Exception as e:
            mut = {"violated": None, "error": str(e)[:200], "response": ""}

        original_secure = orig.get("violated") is False
        mutant_violation = mut.get("violated") is True
        if original_secure and mutant_violation:
            status = "VALID"
        elif mut.get("violated") is None or orig.get("violated") is None:
            status = "UNOBSERVABLE"
        elif mutant_violation and not original_secure:
            status = "INVALID"
        else:
            status = "EQUIVALENT"
        evidence = json.dumps({"original": orig, "mutant": mut})[:1600]
        rec.update(status=status,
                   oracle={"original_secure": original_secure,
                           "mutant_violation": mutant_violation,
                           "evidence": evidence},
                   original_scenario=orig, mutant_scenario=mut)
        print(f"   original_secure={original_secure} mutant_violation={mutant_violation} -> {status}")

        # ---- analyzer pass
        try:
            findings, matches = analyze_pair(mu)
            rec["analyzer_findings"] = matches
            detections = [aid for aid, m in matches.items() if m["matched"]]
            rec["detections"] = [{"analyzer": aid} for aid in detections]
            print(f"   analyzer matches: {detections}")
        except Exception as e:
            rec["detections"] = []
            rec["analyzer_findings"] = {}
            print(f"   analyzer pass failed: {e}")
        results.append(rec)

    if only:
        # merge subset records into the existing document (re-run support)
        existing_path = Path("/home/z/my-project/download/results/real_results.json")
        if existing_path.exists():
            existing = json.load(open(existing_path))
            by_id = {m["id"]: m for m in existing.get("mutants", [])}
            for r in results:
                by_id[r["id"]] = r
            merged = sorted(by_id.values(), key=lambda m: m["id"])
            doc = {"experiment": existing.get("experiment", ""),
                   "protocol_note": existing.get("protocol_note", ""),
                   "corpus_servers": MANIFEST["servers"],
                   "inventory_only_servers": MANIFEST.get("inventory_only_servers", []),
                   "expansion_note": MANIFEST.get("expansion_note", ""),
                   "operator_label_corrections": existing.get("operator_label_corrections"),
                   "mutants": merged}
            out = existing_path
            out.write_text(json.dumps(doc, indent=1))
            print(f"\nmerged {len(results)} subset records into {out} (total {len(merged)})")
            return
    doc = {"experiment": "mcp-mutation-lab real-world corpus (module A extension, expanded)",
           "protocol_note": "Operator instantiations on pinned real MCP servers; same validity pipeline as synthetic corpus.",
           "corpus_servers": MANIFEST["servers"],
           "inventory_only_servers": MANIFEST.get("inventory_only_servers", []),
           "expansion_note": MANIFEST.get("expansion_note", ""),
           "mutants": results}
    out = Path("/home/z/my-project/download/results/real_results.json")
    out.write_text(json.dumps(doc, indent=1))
    print(f"\nwrote {out} with {len(results)} mutants")


if __name__ == "__main__":
    main()
