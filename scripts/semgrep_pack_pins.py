"""Rev-6: pin the CONTENT of the Semgrep rule packs used by the real/synthetic
corpus scans (the reviewer's reproducibility request): fetch each pack from the
registry, record rule counts, rule IDs, and sha256 hashes of the canonical rule
serialization (bundle + per-rule), so the evaluated configuration is pinned by
content, not just by pack name.

Writes download/results/semgrep_pack_pins.json
"""
import hashlib
import json
import time
import urllib.request

PACKS = ["p/python", "p/bandit", "p/r2c-security-audit", "p/owasp-top-ten",
         "p/cwe-top-25", "p/secrets", "p/javascript", "p/typescript",
         "p/nodejs", "p/eslint-plugin-security"]

PY_SET = ["p/python", "p/bandit", "p/r2c-security-audit", "p/owasp-top-ten",
          "p/cwe-top-25", "p/secrets"]
TS_SET = ["p/javascript", "p/typescript", "p/nodejs", "p/eslint-plugin-security",
          "p/r2c-security-audit", "p/owasp-top-ten", "p/cwe-top-25", "p/secrets"]


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def sha(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


out = {"pins": {}, "date": "2026-12-11", "purpose":
       "content-level pinning of the Semgrep registry packs evaluated in this study "
       "(rule counts, rule IDs, sha256 of the canonical per-rule serialization and of the whole bundle) "
       "so the 554-rule configuration is reproducible by content, not only by pack name "
       "(registry rules can evolve between runs of the same pack; these hashes pin what was resolved)"}

for pack in PACKS:
    url = f"https://semgrep.dev/c/{pack}"
    for attempt in range(4):
        try:
            with urllib.request.urlopen(url, timeout=60) as r:
                raw = r.read().decode("utf-8")
            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                import yaml
                data = yaml.safe_load(raw)
            break
        except Exception as e:
            if attempt == 3:
                raise
            time.sleep(3)
    rules = data.get("rules", [])
    per_rule_hashes = {r["id"]: sha(canon(r)) for r in rules}
    out["pins"][pack] = {
        "registry_url": url,
        "n_rules": len(rules),
        "rule_ids": sorted(r["id"] for r in rules),
        "bundle_sha256": sha(canon(rules)),
        "per_rule_sha256": per_rule_hashes,
    }
    print(f"{pack}: {len(rules)} rules, bundle {out['pins'][pack]['bundle_sha256'][:16]}...")

out["pack_sets"] = {
    "python": PY_SET,
    "ts_js": TS_SET,
}
out["rule_count_totals"] = {
    "python_set_total": sum(out["pins"][p]["n_rules"] for p in PY_SET),
    "ts_js_set_total": sum(out["pins"][p]["n_rules"] for p in TS_SET),
}
print("PY set total:", out["rule_count_totals"]["python_set_total"])
print("TS/JS set total:", out["rule_count_totals"]["ts_js_set_total"])

with open("/home/z/my-project/download/results/semgrep_pack_pins.json", "w") as f:
    json.dump(out, f, indent=1)
print("wrote semgrep_pack_pins.json")
