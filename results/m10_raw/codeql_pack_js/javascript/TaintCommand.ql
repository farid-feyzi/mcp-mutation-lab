/**
 * @name mcp/js/taintcommand
 * @description MCP tool input flows to a command-execution sink.
 * @kind problem
 * @problem.severity error
 * @id mcp/js/taintcommand
 */
import javascript
import semmle.javascript.dataflow.TaintTracking

class McpTaintTaintCommandConfig extends TaintTracking::Configuration {
  McpTaintTaintCommandConfig() { this = "mcp-js-taint-command" }

  override predicate isSource(DataFlow::Node source) {
    exists(Parameter param, Function cb, CallExpr c |
      c.getCalleeName() in ["registerTool", "tool", "setRequestHandler"] and
      cb = c.getAnArgument() and
      cb instanceof Function and
      param.getParent() = cb and
      param.getName() in ["args", "params", "request", "req", "extra",
                          "input", "payload"] and
      source = DataFlow::parameterNode(param)
    )
  }

  override predicate isSink(DataFlow::Node sink) {
    exists(CallExpr c |
      c.getCalleeName() in ["exec", "execSync", "execFile", "execFileSync",
                            "spawn", "spawnSync", "system", "popen",
                            "execa", "execaSync"] and
      sink = DataFlow::exprNode(c.getAnArgument())
    )
  }
}

from McpTaintTaintCommandConfig cfg, DataFlow::Node source, DataFlow::Node sink
where cfg.hasFlow(source, sink)
select sink.asExpr(), "MCP tool input flows to a command-execution sink."
