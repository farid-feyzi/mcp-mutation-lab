/**
 * @name mcp/js/secret-in-log
 * @description Secret-named value passed to a logging call.
 * @kind problem
 * @problem.severity warning
 * @id mcp/js/secret-in-log
 */
import javascript

from CallExpr c, Expr arg
where
  arg = c.getAnArgument() and
  arg.(VarAccess).getVariable().getName().regexpMatch(
    "(?i).*(token|secret|api_?key|password|signature|credential).*") and
  c.getCalleeName() in ["log", "info", "debug", "error", "warning", "warn"]
select c, "Secret-named value passed to a logging call ($@).", arg, "logged value"
