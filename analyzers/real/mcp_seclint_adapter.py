"""Adapter for the REAL MCP-SecLint analyzer (npm: mcp-security-linter).

Runs the actual published tool (v1.6.1) against JS corpus files, parses its
JSON findings and enriches them with enclosing-function names using our own
acorn-based function map (MCP-SecLint reports file/line/column only).
"""
import json
import os
import re
import subprocess
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
NODE_MODULES = os.path.join(ROOT, "tools", "node", "node_modules")
CLI = os.path.join(NODE_MODULES, "mcp-security-linter", "src", "cli.js")
FUNCTION_MAP = os.path.join(ROOT, "operators", "js", "function_map.js")


class McpSecLintAdapter(object):
    analyzer_id = "mcp-seclint"
    display_name = "MCP-SecLint v1.6.1 (real, npm mcp-security-linter)"
    kind = "real"
    language = "javascript"

    def analyze(self, path):
        started = time.perf_counter()
        scan_dir = tempfile.mkdtemp(prefix="seclint_scan_")
        target = os.path.join(scan_dir, os.path.basename(path))
        with open(path, "r", encoding="utf-8") as fh:
            content = fh.read()
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(content)
        env = dict(os.environ)
        env["NODE_PATH"] = NODE_MODULES
        proc = subprocess.run(
            ["node", CLI, scan_dir, "--format", "json"],
            capture_output=True, text=True, env=env, timeout=120,
        )
        findings = []
        try:
            payload = json.loads(proc.stdout)
            function_map = self._function_map(path)
            for item in payload.get("findings", []):
                location = item.get("location", {})
                line = location.get("line", 0)
                findings.append({
                    "rule": item.get("ruleId", "unknown"),
                    "severity": item.get("level", "warning"),
                    "line": line,
                    "function": self._enclosing(function_map, line),
                    "message": item.get("message", ""),
                })
        except Exception:
            findings.append({"rule": "adapter-error", "severity": "warning", "line": 0,
                             "function": "", "message": proc.stdout[-200:]})
        finally:
            for name in os.listdir(scan_dir):
                os.unlink(os.path.join(scan_dir, name))
            os.rmdir(scan_dir)
        runtime_ms = (time.perf_counter() - started) * 1000.0
        return {"analyzer": self.analyzer_id, "runtime_ms": runtime_ms, "findings": findings}

    def _function_map(self, path):
        env = dict(os.environ)
        env["NODE_PATH"] = NODE_MODULES
        proc = subprocess.run(["node", FUNCTION_MAP, path],
                               capture_output=True, text=True, env=env, timeout=60)
        try:
            return json.loads(proc.stdout.strip() or "[]")
        except Exception:
            return []

    @staticmethod
    def _enclosing(function_map, line):
        best = ""
        for entry in function_map:
            if entry["startLine"] <= line <= entry["endLine"]:
                if not best or (entry["endLine"] - entry["startLine"]) < 100:
                    best = entry["name"]
        return best
