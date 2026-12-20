/**
 * @name mcp/js/taintnetwork
 * @description MCP tool input flows to a network sink.
 * @kind problem
 * @problem.severity error
 * @id mcp/js/taintnetwork
 */
import javascript
import semmle.javascript.dataflow.TaintTracking

class McpTaintTaintNetworkConfig extends TaintTracking::Configuration {
  McpTaintTaintNetworkConfig() { this = "mcp-js-taint-network" }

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
      (
        c.getCalleeName() = "fetch"
        or
        (c.getCalleeName() in ["get", "post", "put", "delete", "head",
                              "request"] and
         c.getReceiver() instanceof VarAccess and
         c.getReceiver().(VarAccess).getVariable().getName()
           in ["axios", "http", "https", "rpc", "agent"])
      ) and
      sink = DataFlow::exprNode(c.getAnArgument())
    )
  }
}

from McpTaintTaintNetworkConfig cfg, DataFlow::Node source, DataFlow::Node sink
where cfg.hasFlow(source, sink)
select sink.asExpr(), "MCP tool input flows to a network sink."
