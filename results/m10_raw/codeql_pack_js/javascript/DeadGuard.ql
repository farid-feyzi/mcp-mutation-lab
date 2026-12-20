/**
 * mcp/js/dead-guard (MCP-aware pack v2.1)
 *
 * Dead security guard: a boolean literal is conjoined into the guard
 * condition of an if statement (either operand position), with a
 * non-literal conjunct. Bare boolean-literal guards (`if (false)`) are
 * deliberately NOT matched by this query: they are the Semgrep
 * MCP-001 rule's territory in the calibrated pack pair.
 *
 * Calibration targets (M8 tab_rules): R01 R04 R26 R29 R34.
 * @name mcp/js/dead-guard
 * @description Dead security guard: boolean literal forced into a guard condition.
 * @kind problem
 * @problem.severity error
 * @id mcp/js/dead-guard
 */
import javascript

from IfStmt ifs, BooleanLiteral lit, Expr other
where
  (
    ifs.getCondition() instanceof LogAndExpr or
    ifs.getCondition() instanceof LogOrExpr
  ) and
  lit = ifs.getCondition().(BinaryExpr).getAnOperand() and
  other = ifs.getCondition().(BinaryExpr).getAnOperand() and
  other != lit and
  not other instanceof BooleanLiteral
select ifs, "Dead security guard: boolean literal forced into a guard condition ($@).",
  ifs.getCondition(), "condition"
