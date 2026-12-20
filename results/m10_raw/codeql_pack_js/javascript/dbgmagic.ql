/**
 * @name dbg-magic
 * @description s
 * @kind problem
 * @problem.severity warning
 * @id dbg/magic
 */
import javascript

from StringLiteral lit
where
  lit.getValue() = "MAGIC-BYPASS-1"
select lit, "EXACT"
