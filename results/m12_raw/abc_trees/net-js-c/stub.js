// Minimal MCP-shaped harness: registerTool(tool, cb) records the handler.
const REGISTRY = [];
const app = { registerTool: (name, cb) => REGISTRY.push({ name, cb }) };
module.exports = { app, REGISTRY };
