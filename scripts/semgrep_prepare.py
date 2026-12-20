"""Rebuild the real-corpus original and mutant source trees for the Semgrep study.

Clones were prepared separately (7 pinned repos). This script:
  1. checks out each repo at its pinned commit;
  2. builds a source base tree per server (no node_modules/.git/build outputs);
  3. for every manifest mutant with status VALID, copies the base tree and
     applies the manifest patch(es) exactly as run_real.apply_patch does;
  4. verifies each patch old-string occurs EXACTLY ONCE in the target file.

Output: /tmp/semgrep-rl/work/<server>-base and /tmp/semgrep-rl/runs/<mutant-id>.
"""
import json
import shutil
import sys
from pathlib import Path

RL = Path("/tmp/semgrep-rl")
REPOS = RL / "repos"
WORK = RL / "work"
RUNS = RL / "runs"
MANIFEST = json.load(open("/home/z/my-project/mcp-mutation-lab/realcorpus/manifest.json"))
RESULTS = json.load(open("/home/z/my-project/download/results/real_results.json"))

REPO_MAP = {
    "servers": (REPOS / "servers", "e849e7cd1967"),
    "DesktopCommanderMCP": (REPOS / "DesktopCommanderMCP", "d8a8b1198ce7"),
    "mcp-server-kubernetes": (REPOS / "mcp-server-kubernetes", "cbf5acd8b468"),
    "mcp-database-server": (REPOS / "exec-db", "d6afa4be08eb"),
    "servers-archived": (REPOS / "servers-archived", "9be4674d1ddf"),
    "mcp-server-commands": (REPOS / "mcp-server-commands", "bc62283f43f8"),
    "filesystem-py": (REPOS / "filesystem-py", "a34ef2055e9d"),
    "ahmet-db": (REPOS / "ahmet-db", "4d235fa76e0a"),
}

PY_SERVERS = {"fetch", "sqlite", "git", "filesystem-py"}
SUB = {
    "filesystem": ("servers", "src/filesystem"),
    "desktop-commander": ("DesktopCommanderMCP", "."),
    "kubernetes": ("mcp-server-kubernetes", "."),
    "db-server-xa": ("mcp-database-server", "."),
    "fetch": ("servers", "src/fetch"),
    "sqlite": ("servers-archived", "src/sqlite"),
    "git": ("servers", "src/git"),
    "everything": ("servers", "src/everything"),
    "commands": ("mcp-server-commands", "."),
    "filesystem-py": ("filesystem-py", "."),
    "db-server-ab": ("ahmet-db", "."),
}

IGNORE = shutil.ignore_patterns(".git", "__pycache__", "*.egg-info", ".venv",
                                "node_modules", ".npm")


def sh(cmd, cwd):
    import subprocess
    p = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, timeout=300)
    if p.returncode != 0:
        raise RuntimeError(f"{cmd} failed: {p.stderr[-300:]}")
    return p.stdout.strip()


def apply_patch(run_dir, patch):
    f = run_dir / patch["file"]
    text = f.read_text(errors="replace")
    n = text.count(patch["old"])
    if n != 1:
        raise RuntimeError(f"patch old-text occurs {n}x (want 1) in {patch['file']}")
    f.write_text(text.replace(patch["old"], patch["new"], 1))
    return n


def main():
    # 1. checkout pins (git status not needed; clones are fresh)
    for repo, (d, commit) in REPO_MAP.items():
        sh(["git", "checkout", "-q", commit], d)
        cur = sh(["git", "rev-parse", "--short=12", "HEAD"], d)
        assert cur == commit, f"{repo}: HEAD {cur} != pin {commit}"
        print(f"[pin] {repo} @ {commit} OK")

    # 2. base trees
    for srv in MANIFEST["servers"]:
        sid = srv["id"]
        repo_key, sub = SUB[sid]
        src = REPO_MAP[repo_key][0] / (sub if sub != "." else "")
        base = WORK / f"{sid}-base"
        if base.exists():
            shutil.rmtree(base)
        base.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(src, base, symlinks=True, ignore=IGNORE)
        n_files = sum(1 for p in base.rglob("*") if p.is_file())
        print(f"[base] {sid}: {n_files} files from {repo_key}/{sub}")

    # 3. mutant trees
    valid = {m["id"] for m in RESULTS["mutants"] if m["status"] == "VALID"}
    for mu in MANIFEST["mutants"]:
        if mu["id"] not in valid:
            continue
        base = WORK / f"{mu['server']}-base"
        run_dir = RUNS / mu["id"]
        if run_dir.exists():
            shutil.rmtree(run_dir)
        shutil.copytree(base, run_dir, symlinks=True, ignore=IGNORE)
        patches = [mu["patch"]] + ([mu["patch2"]] if "patch2" in mu else [])
        for p in patches:
            apply_patch(run_dir, p)
        print(f"[mutant] {mu['id']} ({mu['operator']} on {mu['server']}) patched "
              f"({len(patches)} edit(s)) at {mu['patch']['file']}:{mu['site']['target_line']}")
    print(f"rebuilt {len(valid)} VALID mutant trees at {RUNS}")


if __name__ == "__main__":
    sys.exit(main())
