/**
 * @name mcp/js/weak-token-comparison
 * @description Weak token comparison against a string literal.
 * @kind problem
 * @problem.severity error
 * @id mcp/js/weak-token-comparison
 */
import javascript

from EqualityTest eq, StringLiteral lit, VarAccess v
where
  lit = eq.getAnOperand() and
  v = eq.getAnOperand() and
  v.getVariable().getName().regexpMatch(
    "(?i).*(token|secret|api_?key|password|signature|credential|authkey).*")
select eq, "Weak token comparison against a string literal ($@).", v, "compared variable"