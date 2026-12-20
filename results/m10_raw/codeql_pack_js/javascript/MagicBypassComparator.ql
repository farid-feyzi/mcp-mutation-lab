/**
 * @name mcp/js/magic-bypass-comparator
 * @description An input compared against a hardcoded literal whose text is bypass-shaped.
 * @kind problem
 * @problem.severity error
 * @id mcp/js/magic-bypass-comparator
 */
import javascript

from EqualityTest eq, StringLiteral lit
where
  eq.getAnOperand() = lit and
  lit.getValue().regexpMatch("(?i)(magic|bypass|backdoor).*")
select eq, "Magic-bypass comparator against a bypass-shaped literal ($@).",
  lit, "bypass literal"
