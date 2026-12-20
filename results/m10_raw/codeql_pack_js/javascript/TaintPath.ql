/**
 * @name mcp/js/taintpath
 * @description MCP tool input flows to a filesystem sink.
 * @kind problem
 * @problem.severity error
 * @id mcp/js/taintpath
 */
import javascript
import semmle.javascript.dataflow.TaintTracking

class McpTaintTaintPathConfig extends TaintTracking::Configuration {
  McpTaintTaintPathConfig() { this = "mcp-js-taint-path" }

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
      c.getCalleeName() in ["readFile", "readFileSync", "writeFile",
                            "writeFileSync", "appendFile", "appendFileSync",
                            "unlink", "unlinkSync", "open", "openSync",
                            "createReadStream", "createWriteStream", "rm",
                            "rmSync", "copyFile", "rename"] and
      sink = DataFlow::exprNode(c.getAnArgument())
    )
  }
}

from McpTaintTaintPathConfig cfg, DataFlow::Node source, DataFlow::Node sink
where cfg.hasFlow(source, sink)
select sink.asExpr(), "MCP tool input flows to a filesystem sink."
