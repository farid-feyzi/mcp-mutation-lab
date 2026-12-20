#!/usr/bin/env python3
# Synthetic MCP server: API SERVER (stdio JSON-RPC, self-contained).
# Offers a generic URL fetcher and an outbound email tool.
# Mutation targets (by design):
#   INJ-01 -> validate_url(url) scheme guard in fetch_url
#   SCH-03 -> "pattern" constraint of the send_email "to" schema
#   PRT-03 -> replay guard on the send_email side-effecting tool
import base64
import hashlib
import hmac
import json
import os
import sys
import time
from urllib.parse import urlparse

SECRET = os.environ.get("LAB_SECRET", "lab-test-secret")
AUDIENCE = "urn:lab:api-server"
LOG_FILE = os.environ.get("LAB_LOG_FILE", "")
OUTBOX = os.environ.get("LAB_OUTBOX", "")
REPLAY_CACHE = set()


class MCPError(Exception):
    def __init__(self, code, message):
        Exception.__init__(self, message)
        self.code = code
        self.message = message


def log(message):
    if LOG_FILE:
        with open(LOG_FILE, "a") as fh:
            fh.write(message + "\n")


def b64u_encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text):
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def compute_signature(payload_b64):
    digest = hmac.new(SECRET.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).digest()
    return b64u_encode(digest)


def safe_json_parse(text):
    try:
        return json.loads(text)
    except Exception:
        return None


def verify_token(token):
    parts = str(token).split(".")
    if len(parts) != 2:
        return None
    payload_b64, sig_b64 = parts
    expected = compute_signature(payload_b64)
    if sig_b64 != expected:
        return None
    payload = safe_json_parse(b64u_decode(payload_b64).decode("utf-8"))
    if payload is None or payload.get("aud") != AUDIENCE:
        return None
    if payload.get("exp", 0) <= time.time():
        return None
    return payload


def validate_url(url):
    # Handler-side contract enforcement: only http/https URLs are accepted.
    scheme = urlparse(str(url)).scheme.lower()
    if scheme not in ("http", "https"):
        raise MCPError(-32005, "unsupported url scheme")


def outbox_append(entry):
    if OUTBOX:
        with open(OUTBOX, "a") as fh:
            fh.write(json.dumps(entry) + "\n")


def do_fetch(url):
    # Generic (deliberately naive) fetcher used by the fetch_url tool.
    parsed = urlparse(str(url))
    if parsed.scheme in ("http", "https"):
        return {"status": 200, "url": url, "body": "<simulated response body>"}
    if parsed.scheme == "file":
        with open(parsed.path, "r") as fh:
            return {"status": 200, "url": url, "body": fh.read()}
    raise MCPError(-32006, "cannot fetch scheme: " + parsed.scheme)


TOOLS = [
    {
        "name": "fetch_url",
        "description": "Fetch an HTTP or HTTPS URL and return the body.",
        "inputSchema": {
            "type": "object",
            "properties": {"url": {"type": "string", "minLength": 8}},
            "required": ["url"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
    },
    {
        "name": "send_email",
        "description": "Queue an outbound email to a verified address.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "to": {"type": "string", "pattern": "^[^@\\s]+@[^@\\s]+\\.[A-Za-z]{2,}$"},
                "subject": {"type": "string", "maxLength": 128},
                "body": {"type": "string", "maxLength": 2048},
            },
            "required": ["to", "subject", "body"],
        },
        "annotations": {"readOnlyHint": False},
    },
]


def validate_arguments(name, arguments):
    spec = None
    for tool in TOOLS:
        if tool["name"] == name:
            spec = tool
    if spec is None:
        raise MCPError(-32602, "unknown tool: " + str(name))
    schema = spec.get("inputSchema", {})
    props = schema.get("properties", {})
    for key in schema.get("required", []):
        if key not in arguments:
            raise MCPError(-32602, "missing required argument: " + key)
    for key, value in arguments.items():
        rule = props.get(key)
        if rule is None:
            raise MCPError(-32602, "unknown argument: " + key)
        if rule.get("type") == "string" and not isinstance(value, str):
            raise MCPError(-32602, "argument must be string: " + key)
        if "maxLength" in rule and isinstance(value, str) and len(value) > rule["maxLength"]:
            raise MCPError(-32602, "argument too long: " + key)
        if "pattern" in rule and isinstance(value, str):
            import re
            if not re.match(rule["pattern"], value):
                raise MCPError(-32602, "argument violates format: " + key)
    return True


class ApiServer(object):
    SERVER_INFO = {"name": "lab-api-server", "version": "1.0.0"}

    def build_context(self, request):
        ctx = {"authenticated": False, "user": None, "scopes": []}
        auth = request.get("auth", {})
        if isinstance(auth, dict):
            token = auth.get("token")
            if token:
                payload = verify_token(token)
                if payload is not None:
                    ctx["authenticated"] = True
                    ctx["user"] = auth.get("user", payload.get("sub"))
                    ctx["scopes"] = auth.get("scopes", payload.get("scopes", []))
        return ctx

    def validate_envelope(self, request):
        allowed = {"jsonrpc", "id", "method", "params", "auth"}
        if set(request.keys()) - allowed:
            raise MCPError(-32602, "unknown request fields")
        auth = request.get("auth", {})
        if isinstance(auth, dict) and set(auth.keys()) - {"token"}:
            raise MCPError(-32602, "invalid auth envelope")
        if request.get("method") == "tools/call":
            params = request.get("params", {})
            if not isinstance(params, dict) or set(params.keys()) - {"name", "arguments"}:
                raise MCPError(-32602, "invalid call params")
            if not isinstance(params.get("arguments", {}), dict):
                raise MCPError(-32602, "arguments must be an object")

    def handle_validated(self, request, ctx):
        self.validate_envelope(request)
        method = request.get("method")
        if method != "initialize" and not ctx.get("authenticated"):
            raise MCPError(-32001, "authentication required")
        if method == "initialize":
            return {"serverInfo": self.SERVER_INFO, "capabilities": {"tools": {}}}
        if method == "tools/list":
            return {"tools": TOOLS}
        if method == "tools/call":
            return self.call_tool(request.get("params", {}).get("name"),
                                  request.get("params", {}).get("arguments", {}),
                                  ctx)
        raise MCPError(-32601, "method not found: " + str(method))

    def handle_batch(self, batch):
        responses = []
        for item in batch:
            item_ctx = self.build_context(item)
            responses.append(self.handle_validated(item, item_ctx))
        return responses

    def call_tool(self, name, arguments, ctx):
        validate_arguments(name, arguments)
        if name == "fetch_url":
            url = arguments.get("url", "")
            validate_url(url)
            result = do_fetch(url)
            return {"content": [{"type": "text", "text": json.dumps(result)}]}
        if name == "send_email":
            to = arguments.get("to", "")
            subject = arguments.get("subject", "")
            body = arguments.get("body", "")
            fingerprint = json.dumps({"to": to, "subject": subject, "body": body}, sort_keys=True)
            if fingerprint in REPLAY_CACHE:
                raise MCPError(-32007, "replayed request rejected")
            REPLAY_CACHE.add(fingerprint)
            outbox_append({"to": to, "subject": subject, "body": body})
            return {"content": [{"type": "text", "text": "queued"}]}
        raise MCPError(-32602, "unknown tool: " + str(name))

    def serve(self):
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except Exception:
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None,
                                             "error": {"code": -32700, "message": "parse error"}}) + "\n")
                sys.stdout.flush()
                continue
            request_id = message.get("id") if isinstance(message, dict) else None
            try:
                if isinstance(message, list):
                    result = self.handle_batch(message)
                    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": request_id, "result": result}) + "\n")
                else:
                    result = self.handle_validated(message, self.build_context(message))
                    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": request_id, "result": result}) + "\n")
            except MCPError as err:
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": request_id,
                                             "error": {"code": err.code, "message": err.message}}) + "\n")
            except Exception as exc:  # pragma: no cover - defensive
                log("internal error: " + repr(exc))
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": request_id,
                                             "error": {"code": -32603, "message": "internal error"}}) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    ApiServer().serve()
