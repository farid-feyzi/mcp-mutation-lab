#!/usr/bin/env node
// Function map for a JS source file (acorn): [{name, startLine, endLine}]
"use strict";

const fs = require("fs");
const acorn = require("acorn");

function walk(node, visitor) {
    if (!node || typeof node.type !== "string") {
        return;
    }
    visitor(node);
    for (const key of Object.keys(node)) {
        if (key === "type" || key === "start" || key === "end" || key === "loc") {
            continue;
        }
        const value = node[key];
        if (Array.isArray(value)) {
            value.forEach((item) => walk(item, visitor));
        } else if (value && typeof value === "object" && typeof value.type === "string") {
            walk(value, visitor);
        }
    }
}

const raw = fs.readFileSync(process.argv[2], "utf8");
const source = raw.replace(/^#!/, "//"); // keep byte offsets stable
const ast = acorn.parse(source, { ecmaVersion: 2022, locations: true });
const functions = [];
walk(ast, (node) => {
    if ((node.type === "FunctionDeclaration" || node.type === "FunctionExpression" ||
         node.type === "ArrowFunctionExpression") && node.id && node.id.name) {
        functions.push({
            name: node.id.name,
            startLine: node.loc.start.line,
            endLine: node.loc.end.line,
        });
    }
});
process.stdout.write(JSON.stringify(functions));
