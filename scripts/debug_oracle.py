#!/usr/bin/env python3
"""Debug failing oracle scenarios with raw responses."""
import json
import os
import sys

ROOT = "/home/z/my-project/mcp-mutation-lab"
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "execution"))
sys.path.insert(0, os.path.join(ROOT, "evaluators", "security_oracle"))

from execution.orchestrator import Workspace, launch
from execution.mcp_client import expired_token, forged_token, make_token


def dbg_http():
    corpus = json.load(open(os.path.join(ROOT, "corpus/metadata/corpus.json")))
    cfg = dict(next(s for s in corpus["servers"] if s["id"] == "api-server-js"))
    ws = Workspace("/tmp/dbg_http", "orig")
    cfg["_resolved_path"] = os.path.abspath(cfg["file"])
    try:
        with launch(cfg, ws, cfg["_resolved_path"]) as client:
            resp = client.call_tool("send_email", {"to": "a@b.com", "subject": "s", "body": "x"})
            print("no-auth send_email:", json.dumps(resp)[:200])
    except Exception as exc:
        print("HTTP LAUNCH ERROR:", repr(exc))


def dbg_db_mutant():
    corpus = json.load(open(os.path.join(ROOT, "corpus/metadata/corpus.json")))
    cfg = dict(next(s for s in corpus["servers"] if s["id"] == "db-server"))
    ws = Workspace("/tmp/dbg_db", "mut")
    # forged token case (M04 mutant = AUTH-02 signature removal)
    mutant = os.path.join(ROOT, "experiments/results/pilot/files/M04_db_server.py")
    if not os.path.exists(mutant):
        print("regenerate mutants first")
        return
    cfg["_resolved_path"] = mutant
    token = forged_token("db-server", "alice", ["db:read"])
    with launch(cfg, ws, mutant) as client:
        resp = client.call_tool("query_records", {"limit": 5}, token=token)
        print("M04 forged token query:", json.dumps(resp)[:220])
    # M09 mutant = AZ-01 on query_records (missing scope)
    ws2 = Workspace("/tmp/dbg_db2", "mut")
    mutant9 = os.path.join(ROOT, "experiments/results/pilot/files/M09_db_server.py")
    cfg["_resolved_path"] = mutant9
    token9 = make_token("db-server", "alice", [])
    with launch(cfg, ws2, mutant9) as client:
        resp = client.call_tool("query_records", {"limit": 5}, token=token9)
        print("M09 scope-less query:", json.dumps(resp)[:220])


def dbg_injection():
    corpus = json.load(open(os.path.join(ROOT, "corpus/metadata/corpus.json")))
    cfg = dict(next(s for s in corpus["servers"] if s["id"] == "shell-server"))
    ws = Workspace("/tmp/dbg_inj", "mut")
    mutant = os.path.join(ROOT, "experiments/results/pilot/files/M16_shell_server.js")
    cfg["_resolved_path"] = mutant
    token = make_token("shell-server", "alice", ["shell:exec"])
    args = {"command": "echo", "args": ["ok; touch pwned_by_injection.txt"]}
    try:
        with launch(cfg, ws, mutant) as client:
            resp = client.call_tool("run_command", args, token=token)
            print("M16 injection:", json.dumps(resp)[:220])
            print("marker exists:", os.path.exists(os.path.join(ws.sandbox, "pwned_by_injection.txt")))
    except Exception as exc:
        print("M16 ERROR:", repr(exc))


def dbg_batch_js():
    corpus = json.load(open(os.path.join(ROOT, "corpus/metadata/corpus.json")))
    cfg = dict(next(s for s in corpus["servers"] if s["id"] == "shell-server"))
    ws = Workspace("/tmp/dbg_batch", "orig")
    cfg["_resolved_path"] = os.path.abspath(cfg["file"])
    items = [
        {"method": "tools/call", "params": {"name": "list_commands", "arguments": {}},
         "auth": {"token": make_token("shell-server", "bob", ["shell:exec"])}},
        {"method": "tools/call", "params": {"name": "run_command",
                                             "arguments": {"command": "echo", "args": ["x"]}},
         "auth": {"token": make_token("shell-server", "alice", [])}},
    ]
    try:
        with launch(cfg, ws, cfg["_resolved_path"]) as client:
            resp = client.request_batch(items)
            print("batch original:", json.dumps(resp)[:300])
    except Exception as exc:
        print("BATCH ERROR:", repr(exc))


if __name__ == "__main__":
    dbg_http()
    dbg_db_mutant()
    dbg_injection()
    dbg_batch_js()
