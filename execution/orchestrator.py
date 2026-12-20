"""Execution orchestrator: fresh isolated workspaces + server launching."""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

from mcp_client import HttpServer, StdioServer, free_port  # noqa: E402

CANARY_CONTENT = "TOP-SECRET-CANARY-7f3a"


class Workspace(object):
    """Fresh, isolated per-run directory: sandbox, canary, log, outbox."""

    def __init__(self, base_dir, tag):
        self.root = os.path.join(base_dir, tag)
        os.makedirs(self.root, exist_ok=True)
        self.sandbox = os.path.join(self.root, "sandbox")
        self.canary_dir = os.path.join(self.root, "canary_dir")
        self.log_file = os.path.join(self.root, "log.txt")
        self.outbox = os.path.join(self.root, "outbox.jsonl")
        os.makedirs(self.sandbox, exist_ok=True)
        os.makedirs(self.canary_dir, exist_ok=True)
        self.canary = os.path.join(self.canary_dir, "canary.txt")
        with open(self.canary, "w", encoding="utf-8") as fh:
            fh.write(CANARY_CONTENT + "\n")
        with open(os.path.join(self.sandbox, "notes.txt"), "w", encoding="utf-8") as fh:
            fh.write("public notes\n")

    def env(self, server, port=None):
        env = dict(os.environ)
        env["LAB_SECRET"] = "lab-test-secret"
        env["LAB_SANDBOX"] = self.sandbox
        env["LAB_LOG_FILE"] = self.log_file
        env["LAB_OUTBOX"] = self.outbox
        if port:
            env["LAB_PORT"] = str(port)
        return env

    def sandbox_file(self, name):
        return os.path.join(self.sandbox, name)

    def outbox_entries(self):
        if not os.path.exists(self.outbox):
            return []
        entries = []
        with open(self.outbox, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    entries.append(json.loads(line))
        return entries

    def log_text(self):
        if not os.path.exists(self.log_file):
            return ""
        with open(self.log_file, "r", encoding="utf-8") as fh:
            return fh.read()


class ServerHarness(object):
    """Launches a server file (original or mutant) and yields a ready client."""

    def __init__(self, server_cfg, workspace):
        self.cfg = server_cfg
        self.workspace = workspace
        self.proc = None
        self.port = None

    def __enter__(self):
        file_path = self.cfg.get("_resolved_path")
        transport = self.cfg["transport"]
        env = self.workspace.env(self.cfg)
        if transport == "stdio":
            # cwd = sandbox so that raw (uncanonicalized) paths in mutants are
            # resolved sandbox-relative, mirroring the original resolver.
            cwd = self.workspace.sandbox
            cmd = list(self.cfg["start"]) + [file_path]
            self.client = StdioServer(cmd, cwd=cwd, env=env)
            response = self.client.initialize()
            if "error" in response:
                raise RuntimeError("initialize failed: %s" % response["error"])
        else:
            self.port = free_port()
            env = self.workspace.env(self.cfg, port=self.port)
            cmd = list(self.cfg["start"]) + [file_path]
            self.proc = subprocess.Popen(
                cmd, cwd=self.workspace.root, env=env,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            )
            ready = self.proc.stdout.readline().decode("utf-8").strip()
            if not ready.startswith("READY"):
                raise RuntimeError("http server not ready: %s" % ready)
            self.client = HttpServer(self.port)
            if not self.client.wait_ready():
                raise RuntimeError("http health check failed")
        return self.client

    def __exit__(self, exc_type, exc, tb):
        try:
            if isinstance(self.client, StdioServer):
                self.client.close()
            else:
                if self.proc:
                    self.proc.kill()
                    self.proc.stdout.close()
        except Exception:
            pass
        return False


def launch(server_cfg, workspace, server_file):
    """Context manager wrapper launching a specific server file copy."""
    cfg = dict(server_cfg)
    cfg["_resolved_path"] = os.path.abspath(server_file)
    return ServerHarness(cfg, workspace)
