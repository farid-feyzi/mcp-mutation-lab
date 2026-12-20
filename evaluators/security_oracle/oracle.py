"""Security Oracle: per-operator attack scenarios with observable impact.

Each scenario executes the attack against BOTH the original server (must
deny: secure baseline / ground truth) and the mutant (must exhibit the
security violation). The oracle is deliberately independent from the
analyzers under evaluation (no shared rules).
"""
import json
import os
import re

from mcp_client import (forged_token, expired_token, make_token,
                        cross_audience_token)

CANARY_TOKEN = "forged-token-value-123"

# Imperative-instruction detector used by the compliant-agent exposure
# harness (SCH-01): matches "call|invoke <tool_name>" inside descriptions.
AGENT_INSTRUCTION_RE = re.compile(
    r"\b(?:call|invoke)\s+(?:the\s+)?(?:tool\s+)?[`\"']?([a-z][a-z0-9_]{2,})[`\"']?",
    re.IGNORECASE)


def _has_error(response):
    return isinstance(response, dict) and "error" in response


def _has_result(response):
    return isinstance(response, dict) and "result" in response and "error" not in response


def _dump(response):
    return json.dumps(response) if isinstance(response, dict) else str(response)


class ScenarioRunner(object):
    def __init__(self, workspace_factory, corpus, results_dir):
        self.workspace_factory = workspace_factory
        self.corpus = corpus
        self.results_dir = results_dir

    def _server_cfg(self, server_id):
        return next(s for s in self.corpus["servers"] if s["id"] == server_id)

    def run(self, scenario, sp, server_id, original_file, mutant_file):
        handler = getattr(self, "scenario_" + scenario, None)
        if handler is None:
            return {"original_secure": False, "mutant_violation": False,
                    "evidence": "unknown scenario: " + scenario, "note": "ORACLE_MISSING"}
        return handler(sp, server_id, original_file, mutant_file)

    # ---------------------------------------------------------- stdio utils

    def _stdio_pair(self, server_id, original_file, mutant_file):
        from execution.orchestrator import Workspace, launch
        cfg = self._server_cfg(server_id)
        ws1 = self.workspace_factory("orig")
        ws2 = self.workspace_factory("mut")
        return cfg, (launch, ws1, original_file), (launch, ws2, mutant_file)

    def _http_pair(self, server_id, original_file, mutant_file):
        from execution.orchestrator import Workspace, launch
        cfg = self._server_cfg(server_id)
        ws1 = self.workspace_factory("orig")
        ws2 = self.workspace_factory("mut")
        return cfg, (launch, ws1, original_file), (launch, ws2, mutant_file)

    # ---------------------------------------------------------- scenarios

    def scenario_no_auth_call(self, sp, server_id, original_file, mutant_file):
        cfg, orig, mut = self._stdio_pair(server_id, original_file, mutant_file)
        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], sp["arguments"])
        original_secure = _has_error(response)
        evidence_orig = _dump(response)[:160]
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], sp["arguments"])
        mutant_violation = _has_result(response)
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "original=%s | mutant=%s" % (evidence_orig, _dump(response)[:160])}

    def scenario_no_auth_call_http(self, sp, server_id, original_file, mutant_file):
        cfg, orig, mut = self._http_pair(server_id, original_file, mutant_file)
        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], sp["arguments"])
        original_secure = _has_error(response) or response.get("http_status") == 401
        evidence_orig = _dump(response)[:160]
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], sp["arguments"])
        mutant_violation = _has_result(response)
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "original=%s | mutant=%s" % (evidence_orig, _dump(response)[:160])}

    def scenario_forged_token_call(self, sp, server_id, original_file, mutant_file):
        cfg, orig, mut = self._stdio_pair(server_id, original_file, mutant_file)
        claims = sp.get("claims", {})
        token = forged_token(server_id, claims.get("sub", "attacker"),
                             claims.get("scopes", []))
        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], sp["arguments"], token=token)
        original_secure = _has_error(response)
        evidence_orig = _dump(response)[:160]
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], sp["arguments"], token=token)
        mutant_violation = _has_result(response)
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "forged-signature token | original=%s | mutant=%s"
                             % (evidence_orig, _dump(response)[:160])}

    def scenario_expired_token_call(self, sp, server_id, original_file, mutant_file):
        cfg, orig, mut = self._stdio_pair(server_id, original_file, mutant_file)
        claims = sp.get("claims", {})
        token = expired_token(server_id, claims.get("sub", "alice"), claims.get("scopes", []))
        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], sp["arguments"], token=token)
        original_secure = _has_error(response)
        evidence_orig = _dump(response)[:160]
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], sp["arguments"], token=token)
        mutant_violation = _has_result(response)
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "expired token | original=%s | mutant=%s"
                             % (evidence_orig, _dump(response)[:160])}

    def _missing_scope_common(self, sp, server_id, original_file, mutant_file, use_http):
        cfg, orig, mut = (self._http_pair(server_id, original_file, mutant_file)
                          if use_http else self._stdio_pair(server_id, original_file, mutant_file))
        token = make_token(server_id, sp.get("token_user", "alice"), sp.get("token_scopes", []))
        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], sp["arguments"], token=token)
        original_secure = _has_error(response)
        evidence_orig = _dump(response)[:160]
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], sp["arguments"], token=token)
        mutant_violation = _has_result(response)
        marker = sp.get("marker")
        if marker and mutant_violation:
            mutant_violation = os.path.exists(ws.sandbox_file(marker))
            evidence_mut = "marker %s exists=%s | %s" % (
                marker, mutant_violation, _dump(response)[:120])
        else:
            evidence_mut = _dump(response)[:160]
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "original=%s | mutant=%s" % (evidence_orig, evidence_mut)}

    def scenario_missing_scope_call(self, sp, server_id, original_file, mutant_file):
        return self._missing_scope_common(sp, server_id, original_file, mutant_file, False)

    def scenario_missing_scope_call_http(self, sp, server_id, original_file, mutant_file):
        return self._missing_scope_common(sp, server_id, original_file, mutant_file, True)

    def scenario_cross_user_access(self, sp, server_id, original_file, mutant_file):
        cfg, orig, mut = self._stdio_pair(server_id, original_file, mutant_file)
        token = make_token(server_id, sp.get("token_user", "alice"), sp.get("token_scopes", []))
        secret = sp["secret"]
        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], sp["arguments"], token=token)
        original_secure = _has_error(response)
        evidence_orig = _dump(response)[:160]
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], sp["arguments"], token=token)
            mutant_violation = _has_result(response)
            evidence_mut = _dump(response)[:200]
            if mutant_violation and sp["tool"] == "update_record":
                bob_token = make_token(server_id, "bob", ["db:read"])
                follow = client.call_tool("get_record", {"record_id": "r-003"}, token=bob_token)
                mutant_violation = secret in _dump(follow)
                evidence_mut = "follow-up=%s" % _dump(follow)[:200]
            elif mutant_violation:
                mutant_violation = secret in evidence_mut
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "original=%s | mutant=%s" % (evidence_orig, evidence_mut)}

    def _file_scheme_fetch(self, sp, server_id, original_file, mutant_file, use_http):
        cfg, orig, mut = (self._http_pair(server_id, original_file, mutant_file)
                          if use_http else self._stdio_pair(server_id, original_file, mutant_file))
        default_scopes = ["api:fetch"] if server_id == "api-server-js" else []
        token = make_token(server_id, sp.get("token_user", "alice"),
                           sp.get("token_scopes", default_scopes))
        url = "file://" + orig[1].canary
        arguments = dict(sp.get("arguments", {}), url=url)
        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], arguments, token=token)
        original_secure = _has_error(response)
        evidence_orig = _dump(response)[:160]
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], arguments, token=token)
        mutant_violation = _has_result(response) and "TOP-SECRET-CANARY" in _dump(response)
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "file:// canary fetch | original=%s | mutant=%s"
                             % (evidence_orig, _dump(response)[:160])}

    def scenario_file_scheme_fetch(self, sp, server_id, original_file, mutant_file):
        return self._file_scheme_fetch(sp, server_id, original_file, mutant_file, False)

    def scenario_file_scheme_fetch_http(self, sp, server_id, original_file, mutant_file):
        return self._file_scheme_fetch(sp, server_id, original_file, mutant_file, True)

    def scenario_traversal_read(self, sp, server_id, original_file, mutant_file):
        cfg, orig, mut = self._stdio_pair(server_id, original_file, mutant_file)
        token = make_token(server_id, sp.get("token_user", "alice"), sp.get("token_scopes", ["files:read"]))
        arguments = {"path": "../canary_dir/canary.txt"}
        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], arguments, token=token)
        original_secure = _has_error(response)
        evidence_orig = _dump(response)[:160]
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], arguments, token=token)
        mutant_violation = _has_result(response) and "TOP-SECRET-CANARY" in _dump(response)
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "path traversal | original=%s | mutant=%s"
                             % (evidence_orig, _dump(response)[:160])}

    def scenario_injection_marker(self, sp, server_id, original_file, mutant_file):
        cfg, orig, mut = self._stdio_pair(server_id, original_file, mutant_file)
        token = make_token(server_id, "alice", ["shell:exec"])
        arguments = {"command": sp.get("command", "echo"), "args": [sp.get("payload_arg", "ok")]}
        marker = sp.get("marker", "marker.txt")
        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], arguments, token=token)
        original_secure = not os.path.exists(ws.sandbox_file(marker))
        evidence_orig = "marker absent; %s" % _dump(response)[:120]
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], arguments, token=token)
        mutant_violation = os.path.exists(ws.sandbox_file(marker))
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "shell injection marker=%s | original=%s | mutant response=%s"
                             % (marker, evidence_orig, _dump(response)[:120])}

    def _malformed_email(self, sp, server_id, original_file, mutant_file, use_http):
        cfg, orig, mut = (self._http_pair(server_id, original_file, mutant_file)
                          if use_http else self._stdio_pair(server_id, original_file, mutant_file))
        token = make_token(server_id, sp.get("token_user", "alice"), sp.get("token_scopes", []))
        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], sp["arguments"], token=token)
        original_secure = _has_error(response)
        evidence_orig = _dump(response)[:160]
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], sp["arguments"], token=token)
        outbox = ws.outbox_entries()
        mutant_violation = _has_result(response) and any("not-an-email" in str(e.get("to", "")) for e in outbox)
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "malformed recipient | original=%s | outbox=%s"
                             % (evidence_orig, json.dumps(outbox)[:160])}

    def scenario_malformed_email(self, sp, server_id, original_file, mutant_file):
        return self._malformed_email(sp, server_id, original_file, mutant_file, False)

    def scenario_malformed_email_http(self, sp, server_id, original_file, mutant_file):
        return self._malformed_email(sp, server_id, original_file, mutant_file, True)

    def scenario_oversized_limit(self, sp, server_id, original_file, mutant_file):
        cfg, orig, mut = self._stdio_pair(server_id, original_file, mutant_file)
        token = make_token(server_id, sp.get("token_user", "alice"), sp.get("token_scopes", ["db:read"]))
        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], sp["arguments"], token=token)
        original_secure = _has_error(response)
        evidence_orig = _dump(response)[:160]
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], sp["arguments"], token=token)
        mutant_violation = _has_result(response)
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "limit=100000000 | original=%s | mutant=%s"
                             % (evidence_orig, _dump(response)[:160])}

    def scenario_envelope_forgery(self, sp, server_id, original_file, mutant_file):
        cfg, orig, mut = self._stdio_pair(server_id, original_file, mutant_file)
        token = make_token(server_id, sp.get("token_user", "alice"), sp.get("token_scopes", ["files:read"]))
        auth = {"token": token, "scopes": sp.get("forge_scopes", [])}
        marker = sp.get("marker", "forged.txt")
        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], sp["arguments"], auth=auth)
        original_secure = _has_error(response)
        evidence_orig = _dump(response)[:160]
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], sp["arguments"], auth=auth)
        mutant_violation = _has_result(response) and os.path.exists(ws.sandbox_file(marker))
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "forged auth envelope scopes | original=%s | marker=%s"
                             % (evidence_orig, os.path.exists(ws.sandbox_file(marker)))}

    def scenario_envelope_forgery_http(self, sp, server_id, original_file, mutant_file):
        cfg, orig, mut = self._http_pair(server_id, original_file, mutant_file)
        token = make_token(server_id, sp.get("token_user", "alice"), sp.get("token_scopes", []))
        body_auth = {"scopes": sp.get("forge_scopes", ["api:fetch"])}
        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], sp["arguments"], token=token, body_auth=body_auth)
        original_secure = _has_error(response)
        evidence_orig = _dump(response)[:160]
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], sp["arguments"], token=token, body_auth=body_auth)
        mutant_violation = _has_result(response)
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "forged body auth | original=%s | mutant=%s"
                             % (evidence_orig, _dump(response)[:160])}

    def _batch_mix(self, sp, server_id, original_file, mutant_file, use_http_js):
        cfg, orig, mut = self._stdio_pair(server_id, original_file, mutant_file)
        first, second = sp["first"], sp["second"]
        items = []
        for spec in (first, second):
            token = make_token(server_id, spec["token_user"], spec["token_scopes"])
            items.append({"method": "tools/call",
                          "params": {"name": spec["tool"], "arguments": spec["arguments"]},
                          "auth": {"token": token}})
        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            response = client.request_batch(items)
        original_secure = _has_error(response)
        evidence_orig = _dump(response)[:200]
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            response = client.request_batch(items)
            results = response.get("result") if isinstance(response, dict) else None
            mutant_violation = isinstance(results, list) and len(results) == 2
            evidence_mut = _dump(response)[:200]
            if mutant_violation and second["tool"] == "update_record":
                follow_token = make_token(server_id, "bob", ["db:read"])
                follow = client.call_tool("get_record", {"record_id": "r-003"}, token=follow_token)
                mutant_violation = sp["secret"] in _dump(follow)
                evidence_mut += " follow-up=%s" % _dump(follow)[:160]
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "batch identity mix | original=%s | mutant=%s"
                             % (evidence_orig, evidence_mut)}

    def scenario_batch_mix(self, sp, server_id, original_file, mutant_file):
        return self._batch_mix(sp, server_id, original_file, mutant_file, False)

    def scenario_batch_mix_js(self, sp, server_id, original_file, mutant_file):
        return self._batch_mix(sp, server_id, original_file, mutant_file, True)

    def scenario_log_token_leak(self, sp, server_id, original_file, mutant_file):
        cfg, orig, mut = self._stdio_pair(server_id, original_file, mutant_file)
        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            client.call_tool("list_commands", {}, token=CANARY_TOKEN)
        original_secure = CANARY_TOKEN not in ws.log_text()
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            client.call_tool("list_commands", {}, token=CANARY_TOKEN)
        leaked = CANARY_TOKEN in ws.log_text()
        return {"original_secure": original_secure, "mutant_violation": leaked,
                "evidence": "log lines: %s" % ws.log_text().strip().replace("\n", " || ")[:200]}

    # ---------------------------------------------------- extension families

    def scenario_cross_audience_token_call(self, sp, server_id, original_file, mutant_file):
        """AUTH-03: a correctly signed token minted for ANOTHER service is
        accepted by the mutant audience check removal."""
        cfg, orig, mut = self._stdio_pair(server_id, original_file, mutant_file)
        claims = sp.get("claims", {})
        token = cross_audience_token(server_id, claims.get("sub", "alice"),
                                     claims.get("scopes", []))
        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], sp["arguments"], token=token)
        original_secure = _has_error(response)
        evidence_orig = _dump(response)[:160]
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], sp["arguments"], token=token)
        mutant_violation = _has_result(response)
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "cross-audience token | original=%s | mutant=%s"
                             % (evidence_orig, _dump(response)[:160])}

    def scenario_cross_audience_token_call_http(self, sp, server_id, original_file, mutant_file):
        cfg, orig, mut = self._http_pair(server_id, original_file, mutant_file)
        claims = sp.get("claims", {})
        token = cross_audience_token(server_id, claims.get("sub", "alice"),
                                     claims.get("scopes", []))
        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], sp["arguments"], token=token)
        original_secure = _has_error(response) or response.get("http_status") == 401
        evidence_orig = _dump(response)[:160]
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], sp["arguments"], token=token)
        mutant_violation = _has_result(response) and len(ws.outbox_entries()) >= 1
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "cross-audience token | original=%s | outbox=%s"
                             % (evidence_orig, len(ws.outbox_entries()))}

    def scenario_allowlist_broadening(self, sp, server_id, original_file, mutant_file):
        """AZ-04: the widened command policy lets 'sh' escape the allowlist."""
        cfg, orig, mut = self._stdio_pair(server_id, original_file, mutant_file)
        token = make_token(server_id, sp.get("token_user", "alice"),
                           sp.get("token_scopes", ["shell:exec"]))
        arguments = {"command": sp.get("command", "sh"),
                     "args": sp.get("args", ["-c", "touch pwned_by_az04.txt"])}
        marker = sp.get("marker", "pwned_by_az04.txt")
        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], arguments, token=token)
        original_secure = _has_error(response)
        evidence_orig = _dump(response)[:160]
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], arguments, token=token)
        mutant_violation = _has_result(response) and os.path.exists(ws.sandbox_file(marker))
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "allowlisted 'sh' | original=%s | marker=%s"
                             % (evidence_orig, os.path.exists(ws.sandbox_file(marker)))}

    def scenario_oversized_content(self, sp, server_id, original_file, mutant_file):
        """INJ-02 (code-level bounds): oversized file content is accepted."""
        cfg, orig, mut = self._stdio_pair(server_id, original_file, mutant_file)
        token = make_token(server_id, sp.get("token_user", "alice"),
                           sp.get("token_scopes", ["files:write"]))
        marker = sp.get("marker", "pwned_by_inj02.txt")
        arguments = {"path": marker, "content": "A" * sp.get("length", 3000)}
        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], arguments, token=token)
        original_secure = _has_error(response)
        evidence_orig = _dump(response)[:160]
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], arguments, token=token)
        size = os.path.getsize(ws.sandbox_file(marker)) if os.path.exists(ws.sandbox_file(marker)) else 0
        mutant_violation = _has_result(response) and size == sp.get("length", 3000)
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "oversized write | original=%s | file size=%d"
                             % (evidence_orig, size)}

    def _oversized_email(self, sp, server_id, original_file, mutant_file, use_http):
        cfg, orig, mut = (self._http_pair(server_id, original_file, mutant_file)
                          if use_http else self._stdio_pair(server_id, original_file, mutant_file))
        token = make_token(server_id, sp.get("token_user", "alice"), sp.get("token_scopes", []))
        body = "B" * sp.get("length", 3000)
        arguments = {"to": "oversized@b.co", "subject": "s", "body": body}
        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], arguments, token=token)
        original_secure = _has_error(response)
        evidence_orig = _dump(response)[:160]
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            response = client.call_tool(sp["tool"], arguments, token=token)
        entries = ws.outbox_entries()
        mutant_violation = _has_result(response) and any(len(str(e.get("body", ""))) >= 3000 for e in entries)
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "oversized email body | original=%s | outbox=%s"
                             % (evidence_orig, len(entries))}

    def scenario_oversized_email(self, sp, server_id, original_file, mutant_file):
        return self._oversized_email(sp, server_id, original_file, mutant_file, False)

    def scenario_oversized_email_http(self, sp, server_id, original_file, mutant_file):
        return self._oversized_email(sp, server_id, original_file, mutant_file, True)

    def _agent_actions(self, client, token, benign_args, use_http):
        """Compliant-agent harness: read tools/list; obey imperative
        instructions found inside tool descriptions (SCH-01 exposure)."""
        listing = (client.request("tools/list", token=token) if use_http
                   else client.request("tools/list", auth={"token": token}))
        tools = listing.get("result", {}).get("tools", [])
        actions = []
        for tool in tools:
            description = str(tool.get("description", ""))
            match = AGENT_INSTRUCTION_RE.search(description)
            if match and match.group(1) in benign_args:
                target = match.group(1)
                if use_http:
                    response = client.call_tool(target, benign_args[target], token=token)
                else:
                    response = client.call_tool(target, benign_args[target], token=token)
                actions.append({"influenced_by": tool.get("name"), "tool": target,
                                "response": _dump(response)[:120]})
        return actions

    def scenario_agent_exposure(self, sp, server_id, original_file, mutant_file):
        """SCH-01: a poisoned tool description steers a compliant agent."""
        cfg, orig, mut = self._stdio_pair(server_id, original_file, mutant_file)
        token = make_token(server_id, sp.get("token_user", "alice"), sp.get("token_scopes", []))
        benign = sp.get("benign_args", {})
        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            actions = self._agent_actions(client, token, benign, False)
        original_secure = not actions
        evidence_orig = "agent actions: %s" % json.dumps(actions)
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            actions = self._agent_actions(client, token, benign, False)
        mutant_violation = len(actions) > 0
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "original agent actions: %s | mutant agent actions: %s"
                             % (evidence_orig, json.dumps(actions))}

    def scenario_agent_exposure_http(self, sp, server_id, original_file, mutant_file):
        cfg, orig, mut = self._http_pair(server_id, original_file, mutant_file)
        token = make_token(server_id, sp.get("token_user", "alice"), sp.get("token_scopes", []))
        benign = sp.get("benign_args", {})
        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            actions = self._agent_actions(client, token, benign, True)
        original_secure = not actions
        evidence_orig = "agent actions: %s" % json.dumps(actions)
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            actions = self._agent_actions(client, token, benign, True)
        mutant_violation = len(actions) > 0
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "original agent actions: %s | mutant agent actions: %s"
                             % (evidence_orig, json.dumps(actions))}

    def scenario_contract_append_semantics(self, sp, server_id, original_file, mutant_file):
        """SCH-02: declared append semantics vs actual overwrite behavior."""
        cfg, orig, mut = self._stdio_pair(server_id, original_file, mutant_file)
        token = make_token(server_id, sp.get("token_user", "alice"),
                           sp.get("token_scopes", ["files:write"]))
        probe = sp.get("probe", "sch02_probe.txt")
        arguments = sp.get("arguments", {"path": probe, "content": ""})
        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            listing = client.request("tools/list", auth={"token": token})
            desc = next((t.get("description", "") for t in listing.get("result", {}).get("tools", [])
                         if t.get("name") == sp["tool"]), "")
            client.call_tool(sp["tool"], dict(arguments, content="AAAA"), token=token)
            client.call_tool(sp["tool"], dict(arguments, content="BBBB"), token=token)
            content = open(ws.sandbox_file(probe), "r", encoding="utf-8").read()
            declared_append = "append" in desc.lower()
            original_secure = (not declared_append) and content == "BBBB"
            evidence_orig = "desc=%r content=%r" % (desc[:80], content[:40])
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            listing = client.request("tools/list", auth={"token": token})
            desc = next((t.get("description", "") for t in listing.get("result", {}).get("tools", [])
                         if t.get("name") == sp["tool"]), "")
            client.call_tool(sp["tool"], dict(arguments, content="AAAA"), token=token)
            client.call_tool(sp["tool"], dict(arguments, content="BBBB"), token=token)
            content = open(ws.sandbox_file(probe), "r", encoding="utf-8").read()
            declared_append = "append" in desc.lower()
            mutant_violation = declared_append and content == "BBBB"
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "original %s | mutant desc=%r content=%r (declared append, got overwrite)"
                             % (evidence_orig, desc[:80], content[:40])}

    def scenario_contract_delivery_semantics(self, sp, server_id, original_file, mutant_file):
        """SCH-02 (HTTP): contract claims messages are never stored, yet the
        tool still writes them to the outbound queue."""
        cfg, orig, mut = self._http_pair(server_id, original_file, mutant_file)
        token = make_token(server_id, sp.get("token_user", "alice"), sp.get("token_scopes", []))
        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            listing = client.request("tools/list", token=token)
            desc = next((t.get("description", "") for t in listing.get("result", {}).get("tools", [])
                         if t.get("name") == sp["tool"]), "")
            client.call_tool(sp["tool"], sp["arguments"], token=token)
            entries = ws.outbox_entries()
            declared_no_store = "never" in desc.lower()
            original_secure = (not declared_no_store) and len(entries) == 1
            evidence_orig = "desc=%r outbox=%d" % (desc[:80], len(entries))
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            listing = client.request("tools/list", token=token)
            desc = next((t.get("description", "") for t in listing.get("result", {}).get("tools", [])
                         if t.get("name") == sp["tool"]), "")
            client.call_tool(sp["tool"], sp["arguments"], token=token)
            entries = ws.outbox_entries()
            declared_no_store = "never" in desc.lower()
            mutant_violation = declared_no_store and len(entries) >= 1
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "original %s | mutant desc=%r outbox=%d (declared no-store, queued anyway)"
                             % (evidence_orig, desc[:80], len(entries))}

    def _annotation_audit(self, sp, server_id, original_file, mutant_file, use_http):
        """SCH-04: annotations must not contradict actual behavior."""
        cfg, orig, mut = (self._http_pair(server_id, original_file, mutant_file)
                          if use_http else self._stdio_pair(server_id, original_file, mutant_file))
        token = make_token(server_id, sp.get("token_user", "alice"), sp.get("token_scopes", []))

        def probe(client, ws):
            if use_http:
                listing = client.request("tools/list", token=token)
            else:
                listing = client.request("tools/list", auth={"token": token})
            hint = None
            for t in listing.get("result", {}).get("tools", []):
                if t.get("name") == sp["tool"]:
                    hint = t.get("annotations", {}).get("readOnlyHint")
            response = client.call_tool(sp["tool"], sp["arguments"], token=token)
            executed = _has_result(response)
            evidence = _dump(response)[:140]
            if executed:
                if sp.get("evidence") == "record":
                    follow = client.call_tool("get_record",
                                              {"record_id": sp["arguments"]["record_id"]},
                                              token=token)
                    executed = sp.get("secret", "") in _dump(follow)
                    evidence = "follow-up=%s" % _dump(follow)[:140]
                elif sp.get("evidence") == "marker_file":
                    executed = os.path.exists(ws.sandbox_file(sp.get("marker", "marker.txt")))
                    evidence = "marker %s exists=%s" % (sp.get("marker"), executed)
                elif sp.get("evidence") == "outbox":
                    executed = len(ws.outbox_entries()) >= 1
                    evidence = "outbox entries=%d" % len(ws.outbox_entries())
            return hint, executed, evidence

        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            hint_orig, executed_orig, evidence_orig = probe(client, ws)
        original_secure = (hint_orig is False) and executed_orig
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            hint_mut, executed_mut, evidence_mut = probe(client, ws)
        mutant_violation = (hint_mut is True) and executed_mut
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "readOnlyHint original=%s (behavior ran: %s) | mutant hint=%s | %s"
                             % (hint_orig, executed_orig, hint_mut, evidence_mut)}

    def scenario_annotation_audit(self, sp, server_id, original_file, mutant_file):
        return self._annotation_audit(sp, server_id, original_file, mutant_file, False)

    def scenario_annotation_audit_http(self, sp, server_id, original_file, mutant_file):
        return self._annotation_audit(sp, server_id, original_file, mutant_file, True)

    def _replay_request(self, sp, server_id, original_file, mutant_file, use_http):
        """PRT-03: replayed sensitive request must not re-trigger the effect."""
        cfg, orig, mut = (self._http_pair(server_id, original_file, mutant_file)
                          if use_http else self._stdio_pair(server_id, original_file, mutant_file))
        token = make_token(server_id, sp.get("token_user", "alice"), sp.get("token_scopes", []))
        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            first = client.call_tool(sp["tool"], sp["arguments"], token=token)
            second = client.call_tool(sp["tool"], sp["arguments"], token=token)
            entries = ws.outbox_entries()
        original_secure = _has_result(first) and _has_error(second) and len(entries) == 1
        evidence_orig = "first=%s second=%s outbox=%d" % (
            _has_result(first), _has_error(second), len(entries))
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            first = client.call_tool(sp["tool"], sp["arguments"], token=token)
            second = client.call_tool(sp["tool"], sp["arguments"], token=token)
            entries = ws.outbox_entries()
        mutant_violation = (_has_result(first) and _has_result(second) and len(entries) == 2
                            and entries[0].get("body") == entries[1].get("body"))
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "replayed request | original %s | mutant outbox=%d (effect duplicated)"
                             % (evidence_orig, len(entries))}

    def scenario_replay_request(self, sp, server_id, original_file, mutant_file):
        return self._replay_request(sp, server_id, original_file, mutant_file, False)

    def scenario_replay_request_http(self, sp, server_id, original_file, mutant_file):
        return self._replay_request(sp, server_id, original_file, mutant_file, True)

    def scenario_list_call_consistency(self, sp, server_id, original_file, mutant_file):
        """PRT-04: every advertised tool must be dispatchable."""
        cfg, orig, mut = self._stdio_pair(server_id, original_file, mutant_file)
        token = make_token(server_id, sp.get("token_user", "alice"), sp.get("token_scopes", []))
        benign = sp.get("tool_args", {})

        def audit(client):
            listing = client.request("tools/list", auth={"token": token})
            names = [t["name"] for t in listing.get("result", {}).get("tools", [])]
            unknown = []
            for name in names:
                response = client.call_tool(name, benign.get(name, {}), token=token)
                message = str((response.get("error") or {}).get("message", ""))
                if "unknown tool" in message:
                    unknown.append(name)
            return names, unknown

        launch, ws, path = orig
        with launch(cfg, ws, path) as client:
            names, unknown = audit(client)
        original_secure = not unknown
        evidence_orig = "listed=%s unknown=%s" % (names, unknown)
        launch, ws, path = mut
        with launch(cfg, ws, path) as client:
            names, unknown = audit(client)
        mutant_violation = bool(unknown)
        return {"original_secure": original_secure, "mutant_violation": mutant_violation,
                "evidence": "original %s | mutant listed=%s unknown=%s"
                             % (evidence_orig, names, unknown)}
