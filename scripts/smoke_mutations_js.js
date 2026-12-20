#!/usr/bin/env node
// Smoke test: apply JS operators and print diffs.
"use strict";
const fs = require("fs");
const { execFileSync } = require("child_process");

const ROOT = "/home/z/my-project/mcp-mutation-lab";
const ENGINE = ROOT + "/operators/js/engine.js";
const NODE_MODULES = ROOT + "/tools/node/node_modules";

const CASES = [
  ["corpus/original/javascript/shell_server.js", "AUTH-01", {}],
  ["corpus/original/javascript/shell_server.js", "AUTH-02", { step: "signature" }],
  ["corpus/original/javascript/shell_server.js", "AUTH-02", { step: "expiry" }],
  ["corpus/original/javascript/shell_server.js", "INJ-04", {}],
  ["corpus/original/javascript/shell_server.js", "PRT-02", {}],
  ["corpus/original/javascript/shell_server.js", "EXT-TOK-01", {}],
  ["corpus/original/javascript/api_server.js", "AUTH-01", { form: "route", route: "/mcp", middleware: "authMiddleware" }],
  ["corpus/original/javascript/api_server.js", "AZ-01", { tool: "fetch_url" }],
  ["corpus/original/javascript/api_server.js", "INJ-01", { call: "validateUrlScheme", tool: "fetch_url" }],
  ["corpus/original/javascript/api_server.js", "SCH-03", { tool: "send_email", param: "to", key: "pattern" }],
  ["corpus/original/javascript/api_server.js", "PRT-01", {}],
];

const env = Object.assign({}, process.env, { NODE_PATH: NODE_MODULES });
for (const [path, op, params] of CASES) {
  const out = "/tmp/mutant_smoke_" + op + ".js";
  const stdout = execFileSync("node", [ENGINE, ROOT + "/" + path, op, JSON.stringify(params), out],
                              { env, encoding: "utf8" });
  const result = JSON.parse(stdout.trim().split("\n").pop());
  const source = fs.readFileSync(ROOT + "/" + path, "utf8");
  console.log("=== %s %s %s -> %s", result.applied ? "OK " : "FAIL", path.split("/").pop(), op, JSON.stringify(params));
  if (result.applied) {
    const mutated = fs.readFileSync(out, "utf8");
    const a = source.split("\n");
    const b = mutated.split("\n");
    // naive diff: print changed region around target line
    console.log("   line " + result.line + ": " + result.edit);
    let printed = 0;
    for (let i = 0; i < Math.max(a.length, b.length) && printed < 6; i++) {
      if (a[i] !== (b[i] || "")) {
        if (a[i] !== undefined) console.log("   - " + a[i]);
        if (b[i] !== undefined && b[i] !== a[i]) console.log("   + " + b[i]);
        printed++;
      }
    }
  } else {
    console.log("   reason: " + (result.reason || "?"));
  }
}
