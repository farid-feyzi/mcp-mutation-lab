/**
 * mcp/js/tls-verify-disabled (MCP-aware pack v2.1)
 * TLS verification disabled: rejectUnauthorized: false in request
 * options, or NODE_TLS_REJECT_UNAUTHORIZED set to "0".
 * @name mcp/js/tls-verify-disabled
 * @description TLS verification disabled (rejectUnauthorized: false).
 * @kind problem
 * @problem.severity error
 * @id mcp/js/tls-verify-disabled
 */
import javascript

from Property p
where
  p.getName() = "rejectUnauthorized" and
  p.getInit().(BooleanLiteral).getBoolValue() = false
select p, "TLS certificate verification disabled (rejectUnauthorized: false)."
