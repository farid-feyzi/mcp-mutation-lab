/**
 * mcp/py/taint-network (MCP-aware pack v2.1)
 * Tool-input parameters flowing from the MCP dispatch boundary
 * (@mcp.tool() / @server.call_tool() decorated handlers) to a network
 * sink.
 * @name mcp/py/taint-network
 * @description MCP tool input flows to a network sink.
 * @kind problem
 * @problem.severity error
 * @id mcp/py/taint-network
 */
import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking

module McpPyTaintNetworkConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) {
    exists(Name use, Function f, ControlFlowNode n |
      use.getId() in ["arguments", "args", "params", "request", "req",
                      "url", "query", "content"] and
      use.getVariable().getScope() = f and
      f.getADecorator().(Call).getFunc().(Attribute).getName()
        in ["tool", "call_tool"] and
      py_flow_bb_node(n, use, _, _) and
      source.asCfgNode() = n
    )
  }

  predicate isSink(DataFlow::Node sink) {
    exists(Call c, Expr arg, ControlFlowNode n |
      c.getFunc().(Attribute).getName() in ["get", "post", "put", "delete",
                                            "patch", "head", "request",
                                            "urlopen"] and
      arg = c.getAnArg() and
      py_flow_bb_node(n, arg, _, _) and
      sink.asCfgNode() = n
    )
  }
}

module McpPyTaintNetworkFlow = TaintTracking::Global<McpPyTaintNetworkConfig>;

from DataFlow::Node source, DataFlow::Node sink, Expr arg
where
  McpPyTaintNetworkFlow::flow(source, sink) and
  py_flow_bb_node(sink.asCfgNode(), arg, _, _)
select arg, "MCP tool input flows to a network sink."
