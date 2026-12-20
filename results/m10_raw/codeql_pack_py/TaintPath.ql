/**
 * mcp/py/taint-path (MCP-aware pack v2.1)
 * Tool-input parameters flowing from the MCP dispatch boundary to a
 * filesystem sink.
 * @name mcp/py/taint-path
 * @description MCP tool input flows to a filesystem sink.
 * @kind problem
 * @problem.severity error
 * @id mcp/py/taint-path
 */
import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking

module McpPyTaintPathConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) {
    exists(Name use, Function f, ControlFlowNode n |
      use.getId() in ["arguments", "args", "params", "request", "req",
                      "path", "file_path", "filename", "name"] and
      use.getVariable().getScope() = f and
      f.getADecorator().(Call).getFunc().(Attribute).getName()
        in ["tool", "call_tool"] and
      py_flow_bb_node(n, use, _, _) and
      source.asCfgNode() = n
    )
  }

  predicate isSink(DataFlow::Node sink) {
    exists(Call c, Expr arg, ControlFlowNode n |
      (
        c.getFunc().(Name).getId() in ["open", "remove", "unlink", "rename",
                                       "rmdir", "mkdir"]
        or
        c.getFunc().(Attribute).getName() in ["read_text", "write_text",
                                              "read_bytes", "write_bytes"]
      ) and
      arg = c.getAnArg() and
      py_flow_bb_node(n, arg, _, _) and
      sink.asCfgNode() = n
    )
  }
}

module McpPyTaintPathFlow = TaintTracking::Global<McpPyTaintPathConfig>;

from DataFlow::Node source, DataFlow::Node sink, Expr arg
where
  McpPyTaintPathFlow::flow(source, sink) and
  py_flow_bb_node(sink.asCfgNode(), arg, _, _)
select arg, "MCP tool input flows to a filesystem sink."
