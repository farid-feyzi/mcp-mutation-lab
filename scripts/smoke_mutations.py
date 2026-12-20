#!/usr/bin/env python3
"""Quick smoke test: apply the pilot operators and show the resulting diffs."""
import difflib
import os
import sys

ROOT = "/home/z/my-project/mcp-mutation-lab"
sys.path.insert(0, os.path.join(ROOT, "operators", "code"))
import engine  # noqa: E402

CASES = [
    ("corpus/original/python/file_server.py", "AUTH-01", {}),
    ("corpus/original/python/file_server.py", "AZ-01", {"tool": "write_file"}),
    ("corpus/original/python/file_server.py", "INJ-03", {"tool": "read_file"}),
    ("corpus/original/python/file_server.py", "PRT-01", {}),
    ("corpus/original/python/db_server.py", "AUTH-02", {"step": "signature"}),
    ("corpus/original/python/db_server.py", "AUTH-02", {"step": "expiry"}),
    ("corpus/original/python/db_server.py", "AZ-02", {"tool": "get_record"}),
    ("corpus/original/python/db_server.py", "SCH-03", {"tool": "query_records", "param": "limit", "key": "maximum"}),
    ("corpus/original/python/db_server.py", "PRT-02", {}),
    ("corpus/original/python/api_server.py", "INJ-01", {"calls": ["validate_url"]}),
    ("corpus/original/python/api_server.py", "SCH-03", {"tool": "send_email", "param": "to", "key": "pattern"}),
]


def main():
    for path, op, params in CASES:
        with open(os.path.join(ROOT, path), "r", encoding="utf-8") as fh:
            source = fh.read()
        info, mutated = engine.mutate_source(source, op, params)
        status = "OK " if info.get("applied") else "FAIL"
        print("=== %s %s %s %s" % (status, path.split("/")[-1], op, params or ""))
        if info.get("applied"):
            diff = list(difflib.unified_diff(source.splitlines(), mutated.splitlines(),
                                             lineterm="", n=1))
            print("   line %s: %s" % (info.get("line"), info.get("edit")))
            for line in diff[2:]:
                print("   " + line)
        else:
            print("   reason: %s" % info.get("reason"))


if __name__ == "__main__":
    main()
