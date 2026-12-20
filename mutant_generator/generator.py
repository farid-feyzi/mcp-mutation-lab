"""Mutant generator: applies pilot mutation operators to the corpus servers.

Every mutant is a standalone file (self-contained server) plus a registry
record: mutant id, base server, operator, parameters, target function/line,
source hash and build status. Mutants are only accepted when they still
parse (build validity, criterion #1 of the validity pipeline).
"""
import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

sys.path.insert(0, os.path.join(ROOT, "operators", "code"))
import engine as py_engine  # noqa: E402

NODE_MODULES = os.path.join(ROOT, "tools", "node", "node_modules")


def source_hash(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def mutate_js(source_path, operator_id, params, out_path):
    engine_path = os.path.join(ROOT, "operators", "js", "engine.js")
    env = dict(os.environ)
    env["NODE_PATH"] = NODE_MODULES
    proc = subprocess.run(
        ["node", engine_path, source_path, operator_id, json.dumps(params), out_path],
        capture_output=True, text=True, env=env, timeout=60,
    )
    if proc.returncode != 0:
        return {"applied": False, "reason": "js engine failed: %s" % proc.stderr[-300:]}
    try:
        return json.loads(proc.stdout.strip().split("\n")[-1])
    except Exception:
        return {"applied": False, "reason": "js engine returned no result"}


def node_syntax_ok(path):
    proc = subprocess.run(["node", "--check", path], capture_output=True, text=True, timeout=60)
    return proc.returncode == 0, proc.stderr.strip()[-200:]


def python_syntax_ok(path):
    import ast
    try:
        with open(path, "r", encoding="utf-8") as fh:
            ast.parse(fh.read())
        return True, ""
    except SyntaxError as err:
        return False, str(err)


def generate(config, corpus, out_dir):
    """Apply all configured mutations; write mutant files + registry."""
    mutants = []
    os.makedirs(os.path.join(out_dir, "files"), exist_ok=True)
    for entry in config["mutations"]:
        server = next(s for s in corpus["servers"] if s["id"] == entry["server"])
        source_path = os.path.join(ROOT, server["file"])
        with open(source_path, "r", encoding="utf-8") as fh:
            source = fh.read()
        params = entry.get("params", {})
        mutant_id = entry["id"]
        out_path = os.path.join(out_dir, "files", "%s_%s" % (mutant_id, os.path.basename(source_path)))
        if server["language"] == "python":
            info, mutated = py_engine.mutate_source(source, entry["operator"], params)
            if info.get("applied"):
                with open(out_path, "w", encoding="utf-8") as fh:
                    fh.write(mutated)
                ok, err = python_syntax_ok(out_path)
                info["build_ok"] = ok
                info["build_error"] = err
        else:
            info = mutate_js(source_path, entry["operator"], params, out_path)
            if info.get("applied"):
                ok, err = node_syntax_ok(out_path)
                info["build_ok"] = ok
                info["build_error"] = err
        record = {
            "id": mutant_id,
            "operator": entry["operator"],
            "operator_variant": entry.get("variant", ""),
            "server": server["id"],
            "language": server["language"],
            "transport": server["transport"],
            "source_file": server["file"],
            "mutant_file": os.path.relpath(out_path, ROOT),
            "params": params,
            "target_function": info.get("target_function", ""),
            "target_line": info.get("line", 0),
            "edit": info.get("edit", ""),
            "applied": bool(info.get("applied")),
            "build_ok": bool(info.get("build_ok", False)),
            "build_error": info.get("build_error", "") or info.get("reason", ""),
            "source_sha": source_hash(source),
            "scenario": entry.get("scenario", ""),
            "scenario_params": entry.get("scenario_params", {}),
            "category": entry.get("category", entry["operator"].split("-")[0]),
            "extension": bool(entry.get("extension", False)),
            "expected_severity": entry.get("expected_severity", "warning"),
        }
        mutants.append(record)
    with open(os.path.join(out_dir, "mutants.json"), "w", encoding="utf-8") as fh:
        json.dump(mutants, fh, indent=2)
    return mutants
