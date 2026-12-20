/**
 * mcp/js/jwt-alg-none (MCP-aware pack v2.1)
 * JWT alg=none acceptance: "none" in an accepted-algorithms array, or a
 * header alg compared equal to "none".
 * @name mcp/js/jwt-alg-none
 * @description JWT alg=none acceptance.
 * @kind problem
 * @problem.severity error
 * @id mcp/js/jwt-alg-none
 */
import javascript

from Expr e
where
  exists(Property p, StringLiteral s |
    p.getName() = "algorithms" and
    p.getInit() = e and
    s = e.(ArrayExpr).getAnElement() and
    s.getValue() = "none"
  )
  or
  (
    e instanceof EqualityTest and
    exists(StringLiteral s |
      e.(EqualityTest).getAnOperand() = s and
      s.getValue() = "none" and
      e.(EqualityTest).getAnOperand().(PropAccess).getPropertyName() = "alg"
    )
  )
select e, "JWT alg=none accepted."
