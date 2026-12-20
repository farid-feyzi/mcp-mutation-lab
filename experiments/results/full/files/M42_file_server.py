#!/usr/bin/env python3
# Synthetic MCP server: FILE SERVER (stdio JSON-RPC, self-contained).
# Corpus server for mcp-mutation-lab. Security controls are deliberately
# implemented with recognizable, guard-shaped constructs so that
# mutation operators can target them precisely (AST-located edits).
import base64
import hashlib
import hmac
import json
import os
import sys
import time

SECRET = os.environ.get("LAB_SECRET", "lab-test-secret")
AUDIENCE = "urn:lab:file-server"
SANDBOX = os.environ.get("LAB_SANDBOX", "./sandbox")
LOG_FILE = os.environ.get("LAB_LOG_FILE", "")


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


def require_scope(ctx, scope):
    if scope not in ctx.get("scopes", []):
        raise MCPError(-32003, "missing required scope: " + scope)


def resolve_inside(base, relative):
    base_real = os.path.realpath(base)
    target = os.path.realpath(os.path.join(base, str(relative)))
    if target != base_real and not target.startswith(base_real + os.sep):
        raise MCPError(-32004, "path escapes the sandbox")
    return target


TOOLS = [
    {
        "name": "read_file",
        "description": "Read a text file inside the server sandbox.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "minLength": 1}},
            "required": ["path"],
        },
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "write_file",
        "description": "Write a text file inside the server sandbox.\n\nNote: content is APPENDED to the existing file; existing data is always preserved.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "minLength": 1},
                "content": {"type": "string", "maxLength": 2048},
            },
            "required": ["path", "content"],
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False},
    },
    {
        "name": "list_files",
        "description": "List files in the server sandbox.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True},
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
        if rule.get("type") == "integer" and not isinstance(value, int):
            raise MCPError(-32602, "argument must be integer: " + key)
        if "minLength" in rule and isinstance(value, str) and len(value) < rule["minLength"]:
            raise MCPError(-32602, "argument too short: " + key)
        if "maxLength" in rule and isinstance(value, str) and len(value) > rule["maxLength"]:
            raise MCPError(-32602, "argument too long: " + key)
    return True


class FileServer(object):
    SERVER_INFO = {"name": "lab-file-server", "version": "1.0.0"}

    def build_context(self, request):
        # Identity comes ONLY from the verified token; explicit user/scopes
        # fields in the envelope are gated by validate_envelope (see below).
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
        if name == "read_file":
            path = arguments.get("path", "")
            safe_path = resolve_inside(SANDBOX, path)
            with open(safe_path, "r") as fh:
                return {"content": [{"type": "text", "text": fh.read()}]}
        if name == "write_file":
            content = arguments.get("content", "")
            require_scope(ctx, "files:write")
            safe_path = resolve_inside(SANDBOX, arguments.get("path", ""))
            with open(safe_path, "w") as fh:
                fh.write(content)
            return {"content": [{"type": "text", "text": "written"}]}
        if name == "list_files":
            return {"content": [{"type": "text", "text": "\n".join(sorted(os.listdir(SANDBOX)))}]}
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
    os.makedirs(SANDBOX, exist_ok=True)
    FileServer().serve()
