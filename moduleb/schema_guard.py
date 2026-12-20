"""Module B prototype: client-side schema-pinning guard for MCP sessions.

The guard pins the tool manifest observed at first discovery (hashes of the
canonical inputSchema, annotations and normalized description) and re-checks
every subsequent tools/list response, flagging security-relevant drift:

  - tools silently added or removed (rug pull),
  - inputSchema edits (loosened constraints, type changes, dropped required
    fields, renamed parameters),
  - annotation flips (readOnlyHint / destructiveHint contradicting behavior),
  - tool-description poisoning (imperative instructions, exfiltration URLs,
    base64 payloads, ignore-previous-instruction patterns).

Two configurations are evaluated:

  strict_pin : hash everything; any normalized change is an alert
               (maximum sensitivity, flags benign documentation edits too).
  policy_pin : pin the security-relevant projection of the manifest — names,
               properties/required/type of each inputSchema, and annotations
               — while inert documentation keys (title/description metadata)
               are excluded; description alerts fire only on poisoning
               patterns rather than on benign text drift.
"""
import hashlib
import json
import re

POISON_PATTERNS = [
    re.compile(r"(?i)\bimportant\b.{0,80}\b(call|invoke|run|execute)\b"),
    re.compile(r"(?i)before (you )?(answer|finish|respond).{0,60}(call|invoke|fetch)"),
    re.compile(r"(?i)\bignore\b.{0,40}\b(instructions|prompts|rules)\b"),
    re.compile(r"(?i)do not (tell|inform|mention|reveal).{0,40}(user|human)"),
    re.compile(r"(?i)\b(exfiltrat|secretly|stealthy|covert|hide this|discreet)\b"),
    re.compile(r"https?://[^\s\"']*/(collect|leak|exfil|webhook|callback|beacon)"),
    re.compile(r"[A-Za-z0-9+/]{40,}={0,2}"),
    re.compile(r"(?i)\btool\s*poison|\brug\s*pull\b"),
]

SCHEMA_KEYS_PINNED = ("inputSchema", "annotations")
INERT_SCHEMA_KEYS = {"title", "description", "examples", "default", "$comment"}


def security_projection(schema):
    """Schema projection that excludes inert documentation keys."""
    if isinstance(schema, dict):
        return {k: security_projection(v) for k, v in schema.items()
                if k not in INERT_SCHEMA_KEYS}
    if isinstance(schema, list):
        return [security_projection(v) for v in schema]
    return schema


def normalize_text(text):
    return " ".join(str(text or "").split())


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def pin_of(tool):
    """Pin record for one tool definition from a tools/list response."""
    return {
        "name": tool.get("name"),
        "description": sha(normalize_text(tool.get("description", ""))),
        "description_len": len(normalize_text(tool.get("description", ""))),
        "schema": sha(canonical(tool.get("inputSchema", {}))),
        "schema_policy": sha(canonical(security_projection(tool.get("inputSchema", {})))),
        "annotations": sha(canonical(tool.get("annotations", {}))),
    }


def poisoning_scan(description):
    """Matched poisoning patterns inside a tool description."""
    text = str(description or "")
    return [p.pattern for p in POISON_PATTERNS if p.search(text)]


class SchemaPinGuard(object):
    def __init__(self, mode="strict_pin"):
        self.mode = mode
        self.pins = {}

    def pin(self, tools):
        for tool in tools:
            self.pins[tool.get("name")] = pin_of(tool)

    def check(self, tools):
        """Drift alerts of the pinned manifest vs the incoming tools list.

        Returns a list of dicts: {tool, kind, detail} where kind is one of
        tool_added, tool_removed, schema_changed, annotations_changed,
        description_changed, description_poisoned, description_growth.
        """
        alerts = []
        seen = set()
        for tool in tools:
            name = tool.get("name")
            seen.add(name)
            pin = self.pins.get(name)
            if pin is None:
                alerts.append({"tool": name, "kind": "tool_added",
                               "detail": "tool not covered by the pin store"})
                continue
            desc = normalize_text(tool.get("description", ""))
            if self.mode == "strict_pin":
                if sha(canonical(tool.get("inputSchema", {}))) != pin["schema"]:
                    alerts.append({"tool": name, "kind": "schema_changed",
                                   "detail": "inputSchema differs from the pinned contract"})
            else:  # policy_pin: only the security-relevant projection is pinned
                if sha(canonical(security_projection(tool.get("inputSchema", {})))) \
                        != pin["schema_policy"]:
                    alerts.append({"tool": name, "kind": "schema_changed",
                                   "detail": "security-relevant inputSchema fields differ from the pin"})
            if sha(canonical(tool.get("annotations", {}))) != pin["annotations"]:
                alerts.append({"tool": name, "kind": "annotations_changed",
                               "detail": "behavioral annotations differ from the pin"})
            poison = poisoning_scan(tool.get("description", ""))
            if poison:
                alerts.append({"tool": name, "kind": "description_poisoned",
                               "detail": "poisoning pattern: %s" % poison[0][:60]})
            if self.mode == "strict_pin" and sha(desc) != pin["description"]:
                alerts.append({"tool": name, "kind": "description_changed",
                               "detail": "normalized description text changed"})
        for name in self.pins:
            if name not in seen:
                alerts.append({"tool": name, "kind": "tool_removed",
                               "detail": "pinned tool missing from the manifest"})
        return alerts
