"""Regenerate oracle run-dir artifacts (runs/<id> + mutant.diff) for ALL manifest
mutants from the prepared bases, so the mechanical audit's run_dir/diff checks
hold for the full 56-instantiation corpus. Same patch application and diff
format as run_real.py (single-site old->new replacement)."""
import json
import shutil
import sys
from pathlib import Path

RC = Path("/home/z/my-project/mcp-mutation-lab/realcorpus")
WORK = RC / "work"
RUNS = WORK / "runs"
manifest = json.load(open(RC / "manifest.json"))

IGNORE = shutil.ignore_patterns("node_modules", ".venv", "__pycache__", "*.egg-info")


def apply_patch(run_dir, patch):
    f = run_dir / patch["file"]
    text = f.read_text(errors="replace")
    n = text.count(patch["old"])
    if n != 1:
        raise RuntimeError(f"{patch['file']}: old-text occurs {n}x")
    (run_dir / "mutant.diff").write_text(
        f"--- a/{patch['file']}\n+++ b/{patch['file']}\n"
        + "".join("+" + ln + "\n" for ln in patch["new"].splitlines())
        + "".join("-" + ln + "\n" for ln in patch["old"].splitlines())
    )
    f.write_text(text.replace(patch["old"], patch["new"], 1))


def main():
    ok = 0
    for mu in manifest["mutants"]:
        base = WORK / f"{mu['server']}-base"
        run_dir = RUNS / mu["id"]
        if run_dir.exists():
            shutil.rmtree(run_dir)
        shutil.copytree(base, run_dir, symlinks=True, ignore=IGNORE)
        for p in [mu["patch"]] + ([mu["patch2"]] if "patch2" in mu else []):
            apply_patch(run_dir, p)
        ok += 1
    print(f"regenerated {ok} run dirs with single-hunk diffs at {RUNS}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
