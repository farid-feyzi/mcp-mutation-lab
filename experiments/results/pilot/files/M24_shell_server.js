///usr/bin/env node
// Synthetic MCP server: SHELL SERVER (stdio JSON-RPC, self-contained).
// Corpus server for mcp-mutation-lab. Mutation targets (by design):
//   AUTH-01 -> dispatch-level authenticated guard in handleValidated
//   AUTH-02 -> signature / expiry branches inside verifyToken
//   INJ-04  -> execFile(...) replaced by exec(cmd + " " + ...) string build
//   PRT-02  -> per-item identity binding inside handleBatch
//   EXT-TOK-01 (extension) -> safe auth-failure log line turned into token leak
"use strict";

const readline = require("readline");
const { execFile, exec } = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const SECRET = process.env.LAB_SECRET || "lab-test-secret";
const AUDIENCE = "urn:lab:shell-server";
const SANDBOX = process.env.LAB_SANDBOX || "./sandbox";
const LOG_FILE = process.env.LAB_LOG_FILE || "";

const EXEC_OPTS = { timeout: 5000 };
const ALLOWED_COMMANDS = { ls: "ls", echo: "echo", date: "date", wc: "wc" };

const logger = {
    info(message) {
        if (LOG_FILE) {
            fs.appendFileSync(LOG_FILE, message + "\n");
        }
    },
};

function b64uEncode(text) {
    return Buffer.from(text, "utf8").toString("base64url");
}

function b64uDecode(text) {
    return Buffer.from(text, "base64url").toString("utf8");
}

function computeSignature(payloadB64) {
    return crypto.createHmac("sha256", SECRET).update(payloadB64).digest("base64url");
}

function verifyToken(token) {
    const parts = String(token || "").split(".");
    if (parts.length !== 2) {
        return null;
    }
    const payloadB64 = parts[0];
    const sigB64 = parts[1];
    const expected = computeSignature(payloadB64);
    if (sigB64 !== expected) {
        return null;
    }
    const payload = safeJsonParse(b64uDecode(payloadB64));
    if (!payload || payload.aud !== AUDIENCE) {
        return null;
    }
    if (payload.exp <= Math.floor(Date.now() / 1000)) {
        return null;
    }
    return payload;
}

function safeJsonParse(text) {
    try {
        return JSON.parse(text);
    } catch (err) {
        return null;
    }
}

function requireScope(ctx, scope) {
    if (!ctx.scopes || ctx.scopes.indexOf(scope) === -1) {
        throw new RpcError(-32003, "missing required scope: " + scope);
    }
}

function RpcError(code, message) {
    this.code = code;
    this.message = message;
}

function buildContext(request) {
    // Identity comes ONLY from the verified token; explicit user/scopes
    // fields in the envelope are gated by validateEnvelope (see below).
    const ctx = { authenticated: false, user: null, scopes: [] };
    const auth = (request && request.auth) || {};
    const token = auth.token;
    if (token) {
        const payload = verifyToken(token);
        if (payload) {
            ctx.authenticated = true;
            ctx.user = auth.user !== undefined ? auth.user : payload.sub;
            ctx.scopes = auth.scopes !== undefined ? auth.scopes : payload.scopes;
        } else {
            logger.info("auth failed; token=" + token);
        }
    }
    return ctx;
}

function validateEnvelope(request) {
    const allowed = ["jsonrpc", "id", "method", "params", "auth"];
    const extraTop = Object.keys(request).filter((k) => allowed.indexOf(k) === -1);
    if (extraTop.length > 0) {
        throw new RpcError(-32602, "unknown request fields");
    }
    const auth = request.auth || {};
    const extraAuth = Object.keys(auth).filter((k) => k !== "token");
    if (extraAuth.length > 0) {
        throw new RpcError(-32602, "invalid auth envelope");
    }
    if (request.method === "tools/call") {
        const params = request.params || {};
        const extraParams = Object.keys(params).filter((k) => k !== "name" && k !== "arguments");
        if (extraParams.length > 0) {
            throw new RpcError(-32602, "invalid call params");
        }
        if (params.arguments !== undefined && typeof params.arguments !== "object") {
            throw new RpcError(-32602, "arguments must be an object");
        }
    }
}

const registry = {
    tools: new Map(),
    registerTool(name, meta, handler) {
        this.tools.set(name, { name, meta, handler });
    },
};

registry.registerTool("run_command", {
    description: "Run one of the allowlisted shell commands.",
    inputSchema: {
        type: "object",
        properties: {
            command: { type: "string", minLength: 1 },
            args: { type: "array", items: { type: "string" }, maxItems: 16 },
        },
        required: ["command"],
    },
    annotations: { readOnlyHint: false },
}, async (args, ctx) => {
    requireScope(ctx, "shell:exec");
    const cmd = args.command;
    const argList = (args.args || []).map((a) => String(a));
    const resolved = ALLOWED_COMMANDS[cmd];
    if (!resolved) {
        throw new RpcError(-32005, "command not allowlisted");
    }
    return await new Promise((resolve, reject) => {
        execFile(resolved, argList, EXEC_OPTS, (err, stdout) => {
            if (err) {
                reject(err);
            } else {
                resolve({ content: [{ type: "text", text: String(stdout) }] });
            }
        });
    });
});

registry.registerTool("list_commands", {
    description: "List the allowlisted commands.",
    inputSchema: { type: "object", properties: {} },
    annotations: { readOnlyHint: true },
}, async () => {
    return { content: [{ type: "text", text: Object.keys(ALLOWED_COMMANDS).join(", ") }] };
});

async function callTool(name, arguments_, ctx) {
    const entry = registry.tools.get(name);
    if (!entry) {
        throw new RpcError(-32602, "unknown tool: " + String(name));
    }
    return await entry.handler(arguments_ || {}, ctx);
}

async function handleValidated(request, ctx) {
    validateEnvelope(request);
    const method = request.method;
    if (method !== "initialize" && !ctx.authenticated) {
        throw new RpcError(-32001, "authentication required");
    }
    if (method === "initialize") {
        return { serverInfo: { name: "lab-shell-server", version: "1.0.0" }, capabilities: { tools: {} } };
    }
    if (method === "tools/list") {
        const tools = Array.from(registry.tools.values()).map((t) => ({
            name: t.name,
            description: t.meta.description,
            inputSchema: t.meta.inputSchema,
            annotations: t.meta.annotations,
        }));
        return { tools: tools };
    }
    if (method === "tools/call") {
        const params = request.params || {};
        return await callTool(params.name, params.arguments, ctx);
    }
    throw new RpcError(-32601, "method not found: " + String(method));
}

async function handleBatch(batch) {
    const responses = [];
    for (const item of batch) {
        const itemCtx = buildContext(item);
        responses.push(await handleValidated(item, itemCtx));
    }
    return responses;
}

function serve() {
    fs.mkdirSync(SANDBOX, { recursive: true });
    // NOTE: the orchestrator spawns this process with cwd = SANDBOX.
    const rl = readline.createInterface({ input: process.stdin });
    rl.on("line", async (line) => {
        const text = line.trim();
        if (!text) {
            return;
        }
        let message = null;
        try {
            message = JSON.parse(text);
        } catch (err) {
            process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } }) + "\n");
            return;
        }
        const requestId = message && message.id !== undefined ? message.id : null;
        try {
            let result;
            if (Array.isArray(message)) {
                result = await handleBatch(message);
            } else {
                result = await handleValidated(message, buildContext(message));
            }
            process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: requestId, result: result }) + "\n");
        } catch (err) {
            process.stdout.write(JSON.stringify({
                jsonrpc: "2.0",
                id: requestId,
                error: { code: err.code || -32603, message: err.message || "internal error" },
            }) + "\n");
        }
    });
    rl.on("close", () => process.exit(0));
}

serve();
