/**
 * mcp/py/tls-verify-disabled (MCP-aware pack v2.1)
 * TLS verification disabled: verify=False in requests/httpx calls.
 * @name mcp/py/tls-verify-disabled
 * @description TLS verification disabled (verify=False).
 * @kind problem
 * @problem.severity error
 * @id mcp/py/tls-verify-disabled
 */
import python

from Keyword kw
where
  kw.getArg() = "verify" and
  kw.getValue().(Name).getId() = "False"
select kw, "TLS verification disabled (verify=False)."
