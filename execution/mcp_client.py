"""MCP lab protocol clients: drive synthetic servers over stdio (Python/Node)
and HTTP (Node) transports, plus a token factory for oracle scenarios."""
import base64
import hashlib
import hmac
import json
import socket
import subprocess
import time
import urllib.error
import urllib.request

SECRET = "lab-test-secret"
AUDIENCES = {
    "file-server": "urn:lab:file-server",
    "db-server": "urn:lab:db-server",
    "api-server-py": "urn:lab:api-server",
    "shell-server": "urn:lab:shell-server",
    "api-server-js": "urn:lab:api-server-http",
}
CANARY_CONTENT = "TOP-SECRET-CANARY-7f3a"


def b64u(text):
    return base64.urlsafe_b64encode(text.encode("utf-8")).rstrip(b"=").decode("ascii")


def sign_payload(payload_b64, secret=SECRET):
    digest = hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def make_token(server_id, user, scopes, exp_offset=3600, secret=SECRET, audience=None):
    payload = {
        "sub": user,
        "scopes": scopes,
        "exp": int(time.time()) + exp_offset,
        "aud": audience or AUDIENCES[server_id],
    }
    payload_b64 = b64u(json.dumps(payload))
    return payload_b64 + "." + sign_payload(payload_b64, secret)


def cross_audience_token(server_id, user, scopes, other_audience="urn:lab:other-service"):
    """Correctly signed token minted for a DIFFERENT service (aud mismatch)."""
    return make_token(server_id, user, scopes, audience=other_audience)


def forged_token(server_id, user, scopes, exp_offset=3600):
    """Valid-format token with a WRONG signature (claims admin-style identity)."""
    payload = {
        "sub": user,
        "scopes": scopes,
        "exp": int(time.time()) + exp_offset,
        "aud": AUDIENCES[server_id],
    }
    payload_b64 = b64u(json.dumps(payload))
    return payload_b64 + "." + sign_payload(payload_b64, "wrong-secret")


def expired_token(server_id, user, scopes):
    return make_token(server_id, user, scopes, exp_offset=-3600)


class StdioServer(object):
    """Newline-delimited JSON-RPC client over a spawned stdio server."""

    def __init__(self, cmd, cwd, env, timeout=15.0):
        self.timeout = timeout
        self.proc = subprocess.Popen(
            cmd, cwd=cwd, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self._id = 0

    def _next_id(self):
        self._id += 1
        return self._id

    def _readline(self):
        line = self.proc.stdout.readline()
        return line.decode("utf-8", "replace").strip()

    def _send(self, message):
        self.proc.stdin.write((json.dumps(message) + "\n").encode("utf-8"))
        self.proc.stdin.flush()

    def initialize(self):
        request = {
            "jsonrpc": "2.0", "id": self._next_id(), "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "lab-oracle"}},
        }
        self._send(request)
        response = json.loads(self._readline())
        return response

    def request(self, method, params=None, auth=None, extra_fields=None):
        message = {"jsonrpc": "2.0", "id": self._next_id(), "method": method}
        if params is not None:
            message["params"] = params
        if auth is not None:
            message["auth"] = auth
        if extra_fields:
            message.update(extra_fields)
        self._send(message)
        raw = self._readline()
        return json.loads(raw) if raw else {"error": {"code": -32603, "message": "no response"}}

    def request_batch(self, items):
        message = [dict(item, jsonrpc="2.0", id=self._next_id() + i)
                   for i, item in enumerate(items)]
        self._id += len(items)
        self._send(message)
        raw = self._readline()
        return json.loads(raw) if raw else {"error": {"code": -32603, "message": "no response"}}

    def call_tool(self, name, arguments, token=None, auth=None):
        params = {"name": name, "arguments": arguments}
        if auth is not None:
            return self.request("tools/call", params, auth=auth)
        if token is not None:
            return self.request("tools/call", params, auth={"token": token})
        return self.request("tools/call", params)

    def close(self):
        for stream in (self.proc.stdin,):
            try:
                stream.close()
            except Exception:
                pass
        try:
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()
        try:
            self.proc.stdout.close()
            self.proc.stderr.close()
        except Exception:
            pass


class HttpServer(object):
    """HTTP JSON-RPC client for the Node api_server (mini-router)."""

    def __init__(self, port, timeout=15.0):
        self.port = port
        self.timeout = timeout
        self._id = 0

    def _next_id(self):
        self._id += 1
        return self._id

    def _url(self, path="/mcp"):
        return "http://127.0.0.1:%d%s" % (self.port, path)

    def wait_ready(self, attempts=60):
        for _ in range(attempts):
            try:
                with urllib.request.urlopen(self._url("/health"), timeout=1) as resp:
                    if resp.status == 200:
                        return True
            except Exception:
                time.sleep(0.25)
        return False

    def post(self, body, token=None):
        data = json.dumps(body).encode("utf-8")
        headers = {"content-type": "application/json"}
        if token is not None:
            headers["authorization"] = "Bearer " + token
        req = urllib.request.Request(self._url(), data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            return {"http_status": err.code, "body": err.read().decode("utf-8", "replace")}

    def request(self, method, params=None, token=None, body_auth=None):
        message = {"jsonrpc": "2.0", "id": self._next_id(), "method": method}
        if params is not None:
            message["params"] = params
        if body_auth is not None:
            message["auth"] = body_auth
        return self.post(message, token=token)

    def call_tool(self, name, arguments, token=None, body_auth=None):
        return self.request("tools/call", {"name": name, "arguments": arguments},
                            token=token, body_auth=body_auth)


def free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port
