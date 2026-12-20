/**
 * mcp/py/dead-guard (MCP-aware pack v2.1)
 *
 * Dead security guard (Python): a boolean literal conjoined into an
 * if guard (either operand position) with a non-literal conjunct.
 * Bare-literal guards are the Semgrep MCP-001-py rule's territory.
 *
 * Calibration target (M8 tab_rules): R34 (`False and not all(...)`).
 * @name mcp/py/dead-guard
 * @description Dead security guard: boolean literal in a guard condition.
 * @kind problem
 * @problem.severity error
 * @id mcp/py/dead-guard
 */
import python

from If ifs, BoolExpr cond, Expr lit, Expr other
where
  cond = ifs.getTest() and
  lit instanceof Name and
  lit.(Name).getId().regexpMatch("(?i)^(True|False)$") and
  not (other instanceof Name and
       other.(Name).getId().regexpMatch("(?i)^(True|False)$")) and
  (
    cond.getValue(0) = lit and cond.getValue(1) = other
    or
    cond.getValue(0) = other and cond.getValue(1) = lit
  )
select ifs, "Dead security guard: boolean literal forced into a guard condition."
