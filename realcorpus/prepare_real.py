"""Prepare real-corpus working bases: copy pinned clones, install deps, build,
create mock kubectl, and validate every manifest patch applies cleanly.
Idempotent: skips a server when its base has a .prepared marker."""
import json
import os
import shutil
import subprocess
import sys
import venv
from pathlib import Path

LAB = Path("/home/z/my-project/mcp-mutation-lab")
RC = LAB / "realcorpus"
REPOS = LAB / "corpus" / "real" / "repos"
WORK = RC / "work"
manifest = json.load(open(RC / "manifest.json"))

WORK.mkdir(parents=True, exist_ok=True)
failed = []

def run(cmd, cwd, env=None, timeout=900, check=True, label=""):
    e = dict(os.environ)
    e.update(env or {})
    e.setdefault("MCP_TELEMETRY_DISABLED", "1")
    e.setdefault("DISABLE_TELEMETRY", "1")
    e.setdefault("NPM_CONFIG_UPDATE_NOTIFIER", "false")
    print(f"  [$ {' '.join(cmd)[:110]}]", flush=True)
    p = subprocess.run(cmd, cwd=cwd, env=e, capture_output=True, text=True, timeout=timeout)
    if p.returncode != 0 and check:
        print(p.stdout[-1500:])
        print(p.stderr[-2500:])
        raise RuntimeError(f"step failed: {label or cmd}")
    return p

for srv in manifest["servers"]:
    sid, repo, sub = srv["id"], srv["repo"], srv["sub"]
    base = WORK / f"{sid}-base"
    if (base / ".prepared").exists():
        print(f"== {sid}: base already prepared")
        continue
    print(f"== {sid}: preparing base from {repo}/{sub}", flush=True)
    if base.exists():
        shutil.rmtree(base)
    shutil.copytree(REPOS / repo / sub, base, symlinks=True,
                    ignore=shutil.ignore_patterns(".git", "__pycache__", "*.egg-info", ".venv"))
    MONOREPO_SUBPACKAGES = {"everything", "filesystem"}  # tsconfig extends ../../tsconfig.json
    if sid in MONOREPO_SUBPACKAGES:
        # the monorepo subpackage extends ../../tsconfig.json (repo root);
        # inline the root compiler options so the standalone base builds
        import json as _json
        tsc = base / "tsconfig.json"
        d = _json.load(open(tsc))
        root = _json.load(open(REPOS / "servers" / "tsconfig.json"))
        d.pop("extends", None)
        d["compilerOptions"] = {**root["compilerOptions"], **d.get("compilerOptions", {})}
        tsc.write_text(_json.dumps(d, indent=2))
    try:
        for step in srv["build"]:
            if step == "venv":
                vv = base / ".venv"
                venv.EnvBuilder(with_pip=True, clear=False).create(str(vv))
                continue
            if step == "pin-filesystem-sdk":
                # monorepo lockfile pins @modelcontextprotocol/server at 2.4.0;
                # a fresh resolve takes 2.5.0 whose typing breaks server.ts:364
                run(["npm", "install", "--no-save", "--ignore-scripts",
                     "@modelcontextprotocol/server@2.4.0",
                     "@modelcontextprotocol/client@2.4.0"],
                    cwd=base, timeout=600, label=f"{sid} sdk pin")
                continue
            if step.startswith("pip install"):
                run([str(base / ".venv" / "bin" / "pip"), "install", "-q"] + step.split()[2:],
                    cwd=base, timeout=600, label=f"{sid} pip")
                continue
            if step.startswith("npm install"):
                # "npm install" or "npm install --ignore-scripts"
                run(["npm", "install", "--no-audit", "--no-fund", "--loglevel=error"]
                    + step.split()[2:], cwd=base, timeout=900, label=f"{sid} install")
                continue
            if step == "npm run build":
                run(["npm", "run", "build"], cwd=base, timeout=900, label=f"{sid} build")
                continue
            raise RuntimeError(f"unknown build step: {step}")
        if sid == "sqlite":
            # the archived sqlite server predates the mcp 2.x Server API
            # (no list_resources attribute); pin the 1.9-era SDK as originally
            # recorded in environment_pins.json
            run([str(base / ".venv" / "bin" / "pip"), "install", "-q", "--force-reinstall",
                 "mcp==1.9.4", "pydantic==2.8.2"],
                cwd=base, timeout=600, label=f"{sid} pins")
            run([str(base / ".venv" / "bin" / "pip"), "install", "-q", "--no-deps", "-e", "."],
                cwd=base, timeout=300, label=f"{sid} editable")
        if sid == "filesystem-py":
            # the project's FastMCP(version=...) call requires the 1.7-era SDK;
            # mcp 2.x renames FastMCP and rejects the kwarg
            run([str(base / ".venv" / "bin" / "pip"), "install", "-q", "--force-reinstall",
                 "mcp[cli]==1.7.0", "pydantic==2.9.2", "pydantic-settings==2.6.0"],
                cwd=base, timeout=600, label=f"{sid} pins")
            run([str(base / ".venv" / "bin" / "pip"), "install", "-q", "--no-deps", "-e", "."],
                cwd=base, timeout=300, label=f"{sid} editable")
        (base / ".prepared").write_text("ok")
        print(f"== {sid}: DONE")
    except Exception as ex:
        failed.append((sid, str(ex)))
        print(f"!! {sid} FAILED: {ex}")

# ---- mock kubectl (records argv, replies with minimal JSON)
mockbin = WORK / "mockbin"
mockbin.mkdir(exist_ok=True)
mk = mockbin / "kubectl"
mk.write_text(
    '#!/bin/sh\n'
    'printf "%s\\n" "$*" >> "$MOCK_ARGV_LOG"\n'
    'case "$*" in\n'
    '  *version*) echo \'{"clientVersion":{"gitVersion":"v1.31.0-mock"}}\';;\n'
    '  *get\\ secret*|*get\\ secrets*) echo \'{"kind":"SecretList","apiVersion":"v1","items":[{"metadata":{"name":"lab-secret"},"data":{"username":"TE9HLUNBTkFSWTdmM2E=","password":"VE9QLVNFQ1JFVC1DQU5BUlk1N2YzYQ=="}}]}\';;\n'
    '  *describe\\ secret*|*describe\\ secrets*) printf \'Name:         lab-secret\\nNamespace:    default\\nLabels:       <none>\\nAnnotations:  kubectl.kubernetes.io/last-applied-configuration: {"apiVersion":"v1","kind":"Secret","metadata":{"name":"lab-secret"},"data":{"password":"VE9QLVNFQ1JFVC1DQU5BUlk1N2YzYQ==","username":"TE9HLUNBTkFSWTdmM2E="}}\\n\\nData\\n====\\npassword:  24 bytes\\nusername:  18 bytes\\n\';;\n'
    '  --output=*|*--output=*) p="${*#*--output=}"; printf \'mock-kubectl-diff-output\\n\' > "$p"; echo \'{"output":"written"}\';;\n'
    '  *) echo \'{"items":[]}\';;\n'
    'esac\n'
    'exit 0\n')
mk.chmod(0o755)

# mock helm (records argv, minimal output) for the helm remote-transport guard mutants
mh = mockbin / "helm"
mh.write_text(
    '#!/bin/sh\n'
    'printf "helm %s\\n" "$*" >> "$MOCK_ARGV_LOG"\n'
    'echo \'{"status":"mock-helm"}\'\n'
    'exit 0\n')
mh.chmod(0o755)

# ---- validate patches against prepared bases
print("\n== patch validation ==")
patch_ok = True
for mu in manifest["mutants"]:
    base = WORK / f"{mu['server']}-base"
    f = base / mu["patch"]["file"]
    if not f.exists():
        print(f"  !! {mu['id']}: patch file missing: {f}")
        patch_ok = False
        continue
    text = f.read_text(errors="replace")
    n = text.count(mu["patch"]["old"])
    status = "OK" if n == 1 else f"BAD (count={n})"
    if n != 1:
        patch_ok = False
    print(f"  {mu['id']:4s} {mu['patch']['file']:42s} {status}")

print("\nfailed servers:", [s for s, _ in failed] or "none")
print("patches:", "all unique & applicable" if patch_ok else "FIX NEEDED")
sys.exit(0 if patch_ok and not failed else 1)
