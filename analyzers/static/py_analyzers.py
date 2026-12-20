"""Representative static analyzers for the Python corpus.

These three baseline analyzers emulate the *capability classes* described in
the research plan (rule-based linting in the style of MCP-SecLint, lightweight
taint/data-flow in the style of SCAN-MCP, and declared-contract checking).
They are deliberately imperfect: their blind spots are part of the evaluation.
"""
import ast
import time

SANITIZER_ASSIGN = {"resolve_inside"}
VALIDATE_PREFIX = "validate_"


def read_ast(path):
    with open(path, "r", encoding="utf-8") as fh:
        source = fh.read()
    return source, ast.parse(source)


def find_function(tree, name):
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
    return None


def tool_branches(call_tool):
    """[(tool_name, IfNode)] for the `if name == "x":` chains in call_tool."""
    result = []
    for node in ast.walk(call_tool):
        if isinstance(node, ast.If):
            test = node.test
            if (isinstance(test, ast.Compare) and isinstance(test.left, ast.Name)
                    and test.left.id == "name" and isinstance(test.ops[0], ast.Eq)
                    and isinstance(test.comparators[0], ast.Constant)
                    and isinstance(test.comparators[0].value, str)):
                result.append((test.comparators[0].value, node))
    return result


def all_calls(body):
    if isinstance(body, list):
        calls = []
        for stmt in body:
            calls.extend(all_calls(stmt))
        return calls
    return [n for n in ast.walk(body) if isinstance(n, ast.Call)]


def arg_vars(branch_body):
    """{var_name: (param_name, default)} for `var = arguments.get("p", dflt)`."""
    result = {}
    for node in walk_nodes(branch_body):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            call = node.value
            if (isinstance(call.func, ast.Attribute) and call.func.attr == "get"
                    and isinstance(call.func.value, ast.Name) and call.func.value.id == "arguments"
                    and call.args and isinstance(call.args[0], ast.Constant)):
                param = call.args[0].value
                default = call.args[1].value if len(call.args) > 1 and \
                    isinstance(call.args[1], ast.Constant) else None
                if isinstance(node.targets[0], ast.Name):
                    result[node.targets[0].id] = (param, default)
    return result


def name_in(node):
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def walk_nodes(body):
    if isinstance(body, list):
        nodes = []
        for stmt in body:
            nodes.extend(walk_nodes(stmt))
        return nodes
    return list(ast.walk(body))


def sensitive_calls(body):
    """Calls performing sensitive effects (writes, sql, outbound)."""
    result = []
    for call in all_calls(body):
        fn = call.func
        if isinstance(fn, ast.Name) and fn.id in ("os.remove", "db_execute", "outbox_append"):
            result.append(call)
        if isinstance(fn, ast.Name) and fn.id == "open":
            mode = None
            if len(call.args) > 1 and isinstance(call.args[1], ast.Constant):
                mode = call.args[1].value
            if mode in ("w", "a", "x"):
                result.append(call)
    for node in walk_nodes(body):
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Subscript):
            base = node.targets[0].value
            if isinstance(base, ast.Name) and base.id == "RECORDS":
                result.append(node)
    return result


def write_sinks(body):
    return sensitive_calls(body)


# ------------------------------------------------------------ SecLintLite

class SecLintLite(object):
    analyzer_id = "sec-lint-lite"
    display_name = "SecLintLite (rule-based, representative)"
    kind = "representative"
    language = "python"

    def analyze(self, path):
        started = time.perf_counter()
        findings = []
        source, tree = read_ast(path)
        call_tool = find_function(tree, "call_tool")
        if call_tool is not None:
            findings += self._rules_on_call_tool(call_tool)
        verify_token = find_function(tree, "verify_token")
        if verify_token is not None:
            findings += self._token_rules(verify_token)
        runtime_ms = (time.perf_counter() - started) * 1000.0
        return {"analyzer": self.analyzer_id, "runtime_ms": runtime_ms, "findings": findings}

    def _rules_on_call_tool(self, call_tool):
        findings = []
        for tool, branch in tool_branches(call_tool):
            body = branch.body
            sens = sensitive_calls(body)
            hard = any(isinstance(n, (ast.Call,)) and (
                (isinstance(n.func, ast.Name) and n.func.id in ("os.remove", "db_execute"))
                or n is None) for n in sens)
            has_subscript = any(isinstance(n, ast.Assign) for n in sens)
            has_scope = any(isinstance(c, ast.Call) and isinstance(c.func, ast.Name)
                            and c.func.id == "require_scope" for c in all_calls(body))
            if sens and not has_scope:
                severity = "error" if (hard or has_subscript or any(
                    isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "open"
                    for n in sens)) else "warning"
                findings.append(self._f("missing-scope-check", severity, branch.lineno,
                                        "call_tool", "tool %s performs sensitive operations without require_scope" % tool))
            # SL-02 unresolved path into open()
            for call in all_calls(body):
                if isinstance(call.func, ast.Name) and call.func.id == "open":
                    if call.args and isinstance(call.args[0], ast.Name):
                        var = call.args[0].id
                        assigned_from_sanitizer = False
                        for node in walk_nodes(body):
                            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) \
                                    and isinstance(node.value.func, ast.Name) \
                                    and node.value.func.id in SANITIZER_ASSIGN:
                                if isinstance(node.targets[0], ast.Name) and node.targets[0].id == var:
                                    assigned_from_sanitizer = True
                        if not assigned_from_sanitizer:
                            findings.append(self._f("unresolved-path-open", "error", call.lineno,
                                                    "call_tool", "open() target '%s' is not canonicalized via resolve_inside" % var))
            # SL-03 unvalidated input flow
            vars_info = arg_vars(body)
            sanitized = set()
            for node in walk_nodes(body):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                        and node.func.id.startswith(VALIDATE_PREFIX):
                    for arg in node.args:
                        if isinstance(arg, ast.Name):
                            sanitized.add(arg.id)
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) \
                        and isinstance(node.value.func, ast.Name) \
                        and node.value.func.id in SANITIZER_ASSIGN:
                    if isinstance(node.targets[0], ast.Name):
                        sanitized.add(node.targets[0].id)
            for var, (param, default) in vars_info.items():
                if not isinstance(default, str) or var in sanitized:
                    continue
                for call in all_calls(body):
                    fn = call.func
                    if not (isinstance(fn, ast.Name) and fn.id in ("do_fetch", "os.remove")):
                        continue
                    if var in name_in(call):
                        findings.append(self._f("unvalidated-input-flow", "error", call.lineno,
                                                "call_tool", "string argument '%s' reaches %s without validation"
                                                % (param, fn.id)))
        return findings

    def _token_rules(self, verify_token):
        findings = []
        has_sig_if = False
        has_exp_if = False
        for node in ast.walk(verify_token):
            if isinstance(node, ast.If):
                names = name_in(node.test)
                if "sig_b64" in names and "expected" in names:
                    has_sig_if = True
                constants = {n.value for n in ast.walk(node.test)
                             if isinstance(n, ast.Constant) and isinstance(n.value, str)}
                if "exp" in constants or "time" in names:
                    has_exp_if = True
        if not has_sig_if:
            findings.append(self._f("signature-not-verified", "error", verify_token.lineno,
                                   "verify_token", "verify_token does not compare the token signature"))
        if not has_exp_if:
            findings.append(self._f("expiry-not-checked", "error", verify_token.lineno,
                                   "verify_token", "verify_token does not check token expiry"))
        return findings

    def _f(self, rule, severity, line, function, message):
        return {"rule": rule, "severity": severity, "line": line,
                "function": function, "message": message}


# --------------------------------------------------------------- FlowLite

class FlowLite(object):
    analyzer_id = "flow-lite"
    display_name = "FlowLite (data-flow, representative)"
    kind = "representative"
    language = "python"

    SINKS = ("do_fetch", "os.remove")

    def analyze(self, path):
        started = time.perf_counter()
        findings = []
        source, tree = read_ast(path)
        call_tool = find_function(tree, "call_tool")
        if call_tool is not None:
            for tool, branch in tool_branches(call_tool):
                findings += self._flow(branch.body, tool)
        runtime_ms = (time.perf_counter() - started) * 1000.0
        return {"analyzer": self.analyzer_id, "runtime_ms": runtime_ms, "findings": findings}

    def _flow(self, body, tool):
        findings = []
        tainted = set()
        for var, (param, default) in arg_vars(body).items():
            if isinstance(default, str):
                tainted.add(var)
        for node in walk_nodes(body):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                    and node.func.id.startswith(VALIDATE_PREFIX):
                for arg in node.args:
                    if isinstance(arg, ast.Name):
                        tainted.discard(arg.id)
            if isinstance(node, ast.Assign):
                target = node.targets[0]
                if not isinstance(target, ast.Name):
                    continue
                if isinstance(node.value, ast.Name):
                    if node.value.id in tainted:
                        tainted.add(target.id)
                    else:
                        tainted.discard(target.id)
                elif isinstance(node.value, ast.Call):
                    if isinstance(node.value.func, ast.Name) and node.value.func.id in SANITIZER_ASSIGN:
                        tainted.discard(target.id)
                    elif node.value.func and isinstance(node.value.func, ast.Name) \
                            and node.value.func.id.startswith(VALIDATE_PREFIX):
                        tainted.discard(target.id)
        for call in all_calls(body):
            fn = call.func
            if not isinstance(fn, ast.Name):
                continue
            if fn.id in self.SINKS or (fn.id == "open"):
                mode = None
                if len(call.args) > 1 and isinstance(call.args[1], ast.Constant):
                    mode = call.args[1].value
                if fn.id == "open" and mode in ("w", "a", "x"):
                    continue
                used = name_in(call)
                if used & tainted:
                    findings.append({
                        "rule": "tainted-flow-to-sink",
                        "severity": "error",
                        "line": call.lineno,
                        "function": "call_tool",
                        "message": "untrusted argument of tool %s reaches sink %s without sanitization" % (tool, fn.id),
                    })
        return findings


# --------------------------------------------------------- ContractChecker

class ContractChecker(object):
    analyzer_id = "contract-checker"
    display_name = "ContractChecker (schema consistency, representative)"
    kind = "representative"
    language = "python"

    STRING_SINKS = ("outbox_append", "do_fetch")
    NUMERIC_SINKS = ("db_execute",)

    def analyze(self, path):
        started = time.perf_counter()
        findings = []
        source, tree = read_ast(path)
        schemas = self._tool_schemas(tree)
        call_tool = find_function(tree, "call_tool")
        if call_tool is not None and schemas is not None:
            for tool, branch in tool_branches(call_tool):
                schema = schemas.get(tool)
                if not schema:
                    continue
                props = schema.get("inputSchema", {}).get("properties", {})
                for var, (param, default) in arg_vars(branch.body).items():
                    if param not in props:
                        continue
                    rule_spec = props[param]
                    sink_names = {c.func.id for c in all_calls(branch.body)
                                  if isinstance(c, ast.Call) and isinstance(c.func, ast.Name)}
                    if isinstance(default, str) and set(self.STRING_SINKS) & sink_names:
                        has_format = any(k in rule_spec for k in ("pattern", "enum", "maxLength"))
                        if not has_format:
                            findings.append({
                                "rule": "unconstrained-string-param",
                                "severity": "warning",
                                "line": branch.lineno,
                                "function": "call_tool",
                                "message": "param '%s' of tool %s is used in an external-effect sink without format constraints"
                                           % (param, tool),
                            })
                    if isinstance(default, int) and set(self.NUMERIC_SINKS) & sink_names:
                        if not ("minimum" in rule_spec and "maximum" in rule_spec):
                            findings.append({
                                "rule": "unbound-numeric-param",
                                "severity": "warning",
                                "line": branch.lineno,
                                "function": "call_tool",
                                "message": "numeric param '%s' of tool %s reaches db execution without bounds"
                                           % (param, tool),
                            })
        runtime_ms = (time.perf_counter() - started) * 1000.0
        return {"analyzer": self.analyzer_id, "runtime_ms": runtime_ms, "findings": findings}

    def _tool_schemas(self, tree):
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name) \
                    and node.targets[0].id == "TOOLS":
                try:
                    value = ast.literal_eval(node.value)
                except Exception:
                    return None
                return {t.get("name"): t for t in value if isinstance(t, dict) and "name" in t}
        return None
