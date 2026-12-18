"""Built-in deterministic rules (no external tool needed, works on Windows too).

Python AST rules for common vulnerabilities, bugs, error-handling problems and code smells,
a secrets detector (regex), and an offline advisory list for dependency pins.
These complement Bandit / Semgrep / Ruff / pip-audit / Gitleaks; the scanner merges duplicates.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

from .mapping import info

SQL_RX = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE|REPLACE|CREATE|DROP)\b.*\b(FROM|INTO|SET|TABLE|WHERE)\b", re.I | re.S)
SECRET_NAME_RX = re.compile(r"(secret|passw(or)?d|passwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|token|credential)", re.I)
PLACEHOLDER_RX = re.compile(r"^(changeme|change-me|xxx+|<.*>|\$\{.*\}|your[-_ ].*|example|dummy|test|none|null|\*+)$", re.I)
AWS_KEY_RX = re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")
PRIVATE_KEY_RX = re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")
SECURITY_CONTEXT_RX = re.compile(r"(token|secret|password|passwd|session|nonce|salt|otp|key|csrf|auth)", re.I)
AUTH_WORDS_RX = re.compile(r"(admin|auth|permission|role|is_staff|superuser|owner|logged|allowed)", re.I)

# Offline sample advisories (pip-audit is used when installed and online; this list keeps the demo working offline).
ADVISORIES = {
    "flask": [("0.12.3", "CVE-2018-1000656", "major", "Flask before 0.12.3 can be made to use a lot of memory (denial of service) with crafted JSON.")],
    "requests": [("2.20.0", "CVE-2018-18074", "major", "requests before 2.20.0 sends the Authorization header to a different host after an HTTPS-to-HTTP redirect.")],
    "pyyaml": [("5.4", "CVE-2020-14343", "critical", "PyYAML before 5.4 allows arbitrary code execution when processing untrusted YAML with full_load/load.")],
    "jinja2": [("2.10.1", "CVE-2019-10906", "major", "Jinja2 before 2.10.1 has a sandbox escape via str.format_map.")],
    "urllib3": [("1.24.2", "CVE-2019-11324", "major", "urllib3 before 1.24.2 mishandles certain certificate validation cases.")],
}


def _finding(rule, category, severity, title, path, start, end, lines, cwe=None, why=None, fix=None):
    meta = info(cwe)
    evidence = "\n".join(lines[start - 1:end]).strip() if lines else ""
    return {
        "category": category, "severity": severity, "title": title, "file_path": path,
        "start_line": start, "end_line": end, "evidence": evidence[:800],
        "explanation": why or meta.get("why", ""), "rule_id": rule, "cwe": cwe,
        "owasp": meta.get("owasp") or None, "suggested_fix": fix or meta.get("fix", ""), "source": "builtin",
    }


def _name(node) -> str:
    """Dotted name of a call target: subprocess.run, cursor.execute, eval ..."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_name(node.value)}.{node.attr}"
    if isinstance(node, ast.Call):
        return _name(node.func)
    return ""


def _is_dynamic_str(node) -> bool:
    """True when a string is built at runtime (f-string, +, %, .format) - i.e. may contain input."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return not (isinstance(node.left, ast.Constant) and isinstance(node.right, ast.Constant))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


def _const_str(node) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
    if isinstance(node, ast.BinOp):
        return _const_str(node.left) + _const_str(node.right)
    return ""


def _kw(call: ast.Call, name: str):
    return next((k.value for k in call.keywords if k.arg == name), None)


def _is_true(node) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _depth(node, level=0) -> int:
    deepest = level
    for child in ast.iter_child_nodes(node):
        inc = 1 if isinstance(child, (ast.If, ast.For, ast.While, ast.Try, ast.With, ast.AsyncFor, ast.AsyncWith)) else 0
        deepest = max(deepest, _depth(child, level + inc))
    return deepest


def scan_python(path: str, text: str) -> list[dict]:
    try:
        tree = ast.parse(text)
    except SyntaxError as e:
        lines = text.splitlines()
        ln = e.lineno or 1
        return [_finding("CG-PY-SYNTAX", "error", "major", "Syntax error: file cannot be parsed", path, ln, ln, lines,
                         why=f"Python cannot parse this file ({e.msg}), so it will fail at import time.",
                         fix="Fix the syntax error.")]
    lines = text.splitlines()
    is_test = "/test" in f"/{path}" or Path(path).name.startswith("test_")
    out: list[dict] = []
    F = lambda *a, **k: out.append(_finding(*a, lines=lines, **k))  # noqa: E731

    for fn in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
        params = {a.arg for a in fn.args.args + fn.args.kwonlyargs}
        sql_vars: dict[str, int] = {}  # variable -> line where an SQL string was built dynamically
        join_vars: dict[str, int] = {}  # variable -> line where os.path.join used a parameter
        conns: dict[str, int] = {}
        closed: set[str] = set()
        returned: set[str] = set()
        assigned: dict[str, int] = {}
        used: set[str] = set()
        for node in ast.walk(fn):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                var, val = node.targets[0].id, node.value
                assigned.setdefault(var, node.lineno)
                if _is_dynamic_str(val) and SQL_RX.search(_const_str(val)):
                    sql_vars[var] = node.lineno
                if isinstance(val, ast.Call) and _name(val.func) == "os.path.join" and any(
                        isinstance(a, ast.Name) and a.id in params for a in val.args):
                    join_vars[var] = node.lineno
                if isinstance(val, ast.Call) and re.search(r"(connect|get_connection|getconn)$|^open$", _name(val.func)):
                    conns[var] = node.lineno
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                used.add(node.id)
            if isinstance(node, ast.Return) and isinstance(node.value, ast.Name):
                returned.add(node.value.id)
            if isinstance(node, ast.With):
                for item in node.items:
                    if isinstance(item.optional_vars, ast.Name):
                        closed.add(item.optional_vars.id)
            if isinstance(node, ast.Call):
                name = _name(node.func)
                if name.endswith(".close") and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    closed.add(node.func.value.id)
                if name.split(".")[-1] in ("execute", "executemany", "executescript") and node.args:
                    a0 = node.args[0]
                    if _is_dynamic_str(a0) and SQL_RX.search(_const_str(a0)):
                        F("CG-PY-SQLI", "vulnerability", "critical", "SQL injection: query built from input",
                          path, node.lineno, node.lineno, cwe="CWE-89")
                    elif isinstance(a0, ast.Name) and a0.id in sql_vars:
                        F("CG-PY-SQLI", "vulnerability", "critical", "SQL injection: query built from input",
                          path, sql_vars[a0.id], node.lineno, cwe="CWE-89")
                if name in ("open", "send_file", "io.open", "flask.send_file") and node.args and \
                        isinstance(node.args[0], ast.Name) and node.args[0].id in join_vars:
                    F("CG-PY-PATH", "vulnerability", "major", "Path traversal: file path built from a parameter",
                      path, join_vars[node.args[0].id], node.lineno, cwe="CWE-22")
            if isinstance(node, ast.Compare) and any(isinstance(o, (ast.Eq, ast.NotEq)) for o in node.ops):
                sides = [node.left, *node.comparators]
                text_sides = " ".join(ast.unparse(x) for x in sides)
                if re.search(r"(hash|password|passwd|digest|signature|token|hmac)", text_sides, re.I) and not any(
                        isinstance(x, ast.Constant) for x in sides):
                    F("CG-PY-TIMING", "vulnerability", "minor", "Secret compared with == (timing attack)",
                      path, node.lineno, node.lineno, cwe="CWE-208")
        for var, ln in conns.items():
            if var not in closed and var not in returned:
                kind = "File" if "open(" in lines[ln - 1] else "Database connection"
                F("CG-PY-LEAK", "bug", "minor", f"{kind} '{var}' is never closed",
                  path, fn.lineno if kind != "File" else ln, fn.end_lineno or ln, cwe="CWE-404",
                  why=None if kind != "File" else "The file is opened but never closed, so the handle leaks until garbage collection.",
                  fix=None if kind != "File" else "Use 'with open(path) as fh:' so the file is always closed.")
        # off-by-one: for i in range(..., len(x) + 1) and then x[i]
        for loop in [n for n in ast.walk(fn) if isinstance(n, ast.For)]:
            it = loop.iter
            if isinstance(it, ast.Call) and _name(it.func) == "range" and it.args:
                stop = it.args[-1] if len(it.args) > 1 else it.args[0]
                if isinstance(stop, ast.BinOp) and isinstance(stop.op, ast.Add) and isinstance(stop.left, ast.Call) \
                        and _name(stop.left.func) == "len" and isinstance(stop.right, ast.Constant) and stop.right.value == 1:
                    seq = ast.unparse(stop.left.args[0]) if stop.left.args else ""
                    F("CG-PY-OFFBYONE", "bug", "major", f"Off-by-one: loop goes past the end of {seq}",
                      path, loop.lineno, loop.end_lineno or loop.lineno,
                      why=f"range(..., len({seq}) + 1) produces an index equal to len({seq}), so {seq}[i] raises IndexError "
                          f"(and starting at 1 skips the first item).",
                      fix=f"Iterate directly: for item in {seq}: ... (or use range(len({seq}))).")
        # unreachable code after return/raise
        for body in [getattr(n, "body", None) for n in ast.walk(fn)] + [getattr(n, "orelse", None) for n in ast.walk(fn)]:
            if isinstance(body, list):
                for i, stmt in enumerate(body[:-1]):
                    if isinstance(stmt, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
                        dead = body[i + 1]
                        F("CG-PY-UNREACH", "code_smell", "info", "Unreachable code after return", path,
                          dead.lineno, body[-1].end_lineno or dead.lineno,
                          why="These statements can never run because the function has already returned.",
                          fix="Remove the dead code or move it before the return.")
                        break
        for var, ln in assigned.items():
            if var not in used and not var.startswith("_") and var not in returned:
                F("CG-PY-UNUSED", "code_smell", "info", f"Unused local variable '{var}'", path, ln, ln,
                  why="The variable is assigned but never used; it is dead code or a forgotten step.",
                  fix=f"Remove '{var}' or use it as intended.")
        # mutable default arguments
        for d in fn.args.defaults + [d for d in fn.args.kw_defaults if d is not None]:
            if isinstance(d, (ast.List, ast.Dict, ast.Set)):
                F("CG-PY-MUTDEF", "bug", "minor", f"Mutable default argument in {fn.name}()", path, fn.lineno, fn.lineno,
                  why="The default list/dict is created once and shared between calls, so data leaks from one call to the next.",
                  fix="Use None as the default and create the list inside the function: tags = tags if tags is not None else [].")
        # complexity / size smells
        length = (fn.end_lineno or fn.lineno) - fn.lineno + 1
        nargs = len(fn.args.args) + len(fn.args.kwonlyargs)
        depth = _depth(fn)
        reasons = [r for r, bad in [(f"{length} lines long", length > 40), (f"{nargs} parameters", nargs > 6),
                                    (f"nesting depth {depth}", depth > 4)] if bad]
        if reasons:
            F("CG-PY-COMPLEX", "code_smell", "info", f"Function {fn.name}() is too complex ({', '.join(reasons)})",
              path, fn.lineno, fn.end_lineno or fn.lineno,
              why="Long, deeply nested functions with many parameters are hard to read, test and change safely.",
              fix="Split it into smaller functions and group related parameters into an object or dataclass.")

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _name(node.func)
            short = name.split(".")[-1]
            line = node.lineno
            shell = _kw(node, "shell")
            if name.startswith("subprocess.") and _is_true(shell) and node.args and not isinstance(node.args[0], ast.Constant):
                F("CG-PY-CMDI", "vulnerability", "critical", "OS command injection: shell=True with dynamic command",
                  path, line, line, cwe="CWE-78")
            elif name in ("os.system", "os.popen") and node.args and not isinstance(node.args[0], ast.Constant):
                F("CG-PY-CMDI", "vulnerability", "critical", f"OS command injection via {name}", path, line, line, cwe="CWE-78")
            elif name in ("eval", "exec") and node.args and not isinstance(node.args[0], ast.Constant):
                F("CG-PY-EVAL", "vulnerability", "critical", f"Code injection: {name}() on dynamic input", path, line, line, cwe="CWE-95")
            elif name in ("pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads", "dill.loads"):
                F("CG-PY-PICKLE", "vulnerability", "critical", "Unsafe deserialisation with pickle", path, line, line, cwe="CWE-502")
            elif name == "yaml.load":
                loader = _kw(node, "Loader")
                if loader is None or "Safe" not in ast.unparse(loader):
                    F("CG-PY-YAML", "vulnerability", "major", "yaml.load without SafeLoader", path, line, line, cwe="CWE-20")
            elif name in ("hashlib.md5", "hashlib.sha1") or (name == "hashlib.new" and node.args and
                                                              _const_str(node.args[0]).lower() in ("md5", "sha1")):
                ctx = ast.get_source_segment(text, node) or ""
                func = next((f.name for f in ast.walk(tree) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))
                             and f.lineno <= line <= (f.end_lineno or f.lineno)), "")
                if re.search(r"passw", ctx + func, re.I):
                    F("CG-PY-WEAKHASH", "vulnerability", "major", "Weak hash (MD5/SHA-1) used for passwords",
                      path, line, line, cwe="CWE-328")
                else:
                    F("CG-PY-WEAKHASH", "vulnerability", "minor", "Weak hash algorithm (MD5/SHA-1)", path, line, line, cwe="CWE-327")
            elif name.startswith("random.") and short in ("choice", "choices", "randint", "random", "randrange", "getrandbits", "sample"):
                func = next((f for f in ast.walk(tree) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))
                             and f.lineno <= line <= (f.end_lineno or f.lineno)), None)
                if func and SECURITY_CONTEXT_RX.search(func.name):
                    F("CG-PY-RANDOM", "vulnerability", "major", "Security token generated with the random module",
                      path, line, line, cwe="CWE-330")
            elif short in ("get", "post", "put", "patch", "delete", "request") and name.startswith(("requests.", "httpx.", "session.")):
                if isinstance(_kw(node, "verify"), ast.Constant) and _kw(node, "verify").value is False:
                    F("CG-PY-TLS", "vulnerability", "major", "TLS certificate verification disabled (verify=False)",
                      path, line, line, cwe="CWE-295")
            elif short == "run" and _is_true(_kw(node, "debug")):
                host = _kw(node, "host")
                exposed = isinstance(host, ast.Constant) and host.value == "0.0.0.0"
                F("CG-PY-DEBUG", "vulnerability", "major",
                  "Debug server enabled" + (" on all network interfaces" if exposed else ""), path, line, line, cwe="CWE-489")
            elif name == "tempfile.mktemp":
                F("CG-PY-TEMPFILE", "vulnerability", "minor", "Insecure temporary file (tempfile.mktemp)", path, line, line, cwe="CWE-377")
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Call) \
                and isinstance(node.func.value.func, ast.Attribute) and node.func.value.func.attr == "get" \
                and len(node.func.value.args) == 1:
            key = ast.unparse(node.func.value.args[0])
            F("CG-PY-NONE", "bug", "major", f"Possible None dereference: .get({key}) result used directly",
              path, node.lineno, node.lineno,
              why=f".get({key}) returns None when the key is missing, and calling .{node.func.attr}() on None raises AttributeError.",
              fix=f"Check for None first or give a default: value = obj.get({key}) or \"\".")
        if isinstance(node, ast.Compare) and any(isinstance(o, (ast.Is, ast.IsNot)) for o in node.ops) and any(
                isinstance(c, ast.Constant) and isinstance(c.value, (str, int, float)) and not isinstance(c.value, bool)
                for c in node.comparators):
            F("CG-PY-ISLITERAL", "bug", "minor", "Identity comparison with a literal ('is' instead of '==')",
              path, node.lineno, node.lineno,
              why="'is' checks object identity, not value; it can be False even when the strings are equal.",
              fix="Use == to compare values.")
        if isinstance(node, ast.Global):
            F("CG-PY-GLOBAL", "code_smell", "info", f"Global variable modified: {', '.join(node.names)}", path,
              node.lineno, node.lineno, why="Mutating module globals makes code hard to test and is not thread-safe.",
              fix="Keep state in an object, a database or pass it as a parameter.")
        if isinstance(node, ast.Call) and _name(node.func) == "print" and not is_test and not path.endswith(("__main__.py", "cli.py")):
            F("CG-PY-PRINT", "code_smell", "info", "print() used for logging in library code", path, node.lineno, node.lineno,
              why="print output is not structured, has no level and is easily lost in production.",
              fix="Use the logging module, e.g. logger.info(...).")
        if isinstance(node, ast.Assert) and not is_test:
            src = ast.get_source_segment(text, node) or ""
            if AUTH_WORDS_RX.search(src):
                F("CG-PY-ASSERT", "vulnerability", "major", "assert used for an authorisation check", path,
                  node.lineno, node.lineno, cwe="CWE-703")
        elif isinstance(node, ast.ExceptHandler):
            broad = node.type is None or (isinstance(node.type, ast.Name) and node.type.id in ("Exception", "BaseException"))
            silent = all(isinstance(b, (ast.Pass, ast.Continue)) or
                         (isinstance(b, ast.Expr) and isinstance(b.value, ast.Constant)) for b in node.body)
            if broad and silent:
                F("CG-PY-EXCEPT", "error", "minor", "Exception silently swallowed (broad except with pass)", path,
                  node.lineno, node.body[-1].end_lineno or node.lineno, cwe="CWE-396")
        elif isinstance(node, ast.Compare):
            if any(isinstance(o, (ast.Eq, ast.NotEq)) for o in node.ops) and any(
                    isinstance(c, ast.Constant) and c.value is None for c in [node.left, *node.comparators]):
                F("CG-PY-NONECMP", "code_smell", "info", "Comparison to None with == or !=", path, node.lineno, node.lineno,
                  why="== None can be overridden by __eq__ and is not idiomatic Python.", fix="Use 'is None' / 'is not None'.")
        elif isinstance(node, ast.Assign) and not is_test:
            # module/class level DEBUG = True
            if any(isinstance(t, ast.Name) and t.id.upper() == "DEBUG" for t in node.targets) and _is_true(node.value):
                F("CG-PY-DEBUGCFG", "vulnerability", "minor", "Debug mode enabled in configuration", path,
                  node.lineno, node.lineno, cwe="CWE-489")
    # unused imports (module level)
    imported = {}
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)) and not path.endswith("__init__.py"):
            for a in node.names:
                if a.name != "*":
                    imported[(a.asname or a.name).split(".")[0]] = node.lineno
    loaded = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | \
             {n.value.id for n in ast.walk(tree) if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)}
    for name, ln in imported.items():
        if name not in loaded and f"'{name}'" not in text and f"\"{name}\"" not in text:
            F("CG-PY-UNUSEDIMPORT", "code_smell", "info", f"Unused import '{name}'", path, ln, ln,
              why="The module is imported but never used.", fix=f"Remove 'import {name}'.")
    # TODO / FIXME comments
    for i, line in enumerate(lines, 1):
        if re.search(r"#\s*(TODO|FIXME|XXX|HACK)\b", line):
            F("CG-PY-TODO", "code_smell", "info", "Unfinished work marked TODO/FIXME", path, i, i,
              why="Known missing behaviour is left in the code.", fix="Finish the work or track it in an issue and remove the comment.")
    return out


def scan_secrets(path: str, text: str) -> list[dict]:
    """Hard-coded secrets in any file (values are masked in the report, never logged)."""
    out = []
    lines = text.splitlines()
    for i, line in enumerate(lines, 1):
        if AWS_KEY_RX.search(line):
            out.append(_finding("CG-SECRET-AWS", "vulnerability", "critical", "Hard-coded AWS access key", path, i, i, lines, cwe="CWE-798"))
            continue
        if PRIVATE_KEY_RX.search(line):
            out.append(_finding("CG-SECRET-PEM", "vulnerability", "critical", "Private key committed to the repository", path, i, i, lines, cwe="CWE-798"))
            continue
        m = re.match(r"""\s*([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*["']([^"'\s]{8,})["']""", line)
        if m and SECRET_NAME_RX.search(m.group(1)) and not PLACEHOLDER_RX.match(m.group(2)) \
                and not re.search(r"(os\.environ|getenv|_FILE$|_PATH$|_URL$|_DIR$|NAME$)", line):
            out.append(_finding("CG-SECRET-GENERIC", "vulnerability", "critical", f"Hard-coded secret in '{m.group(1)}'",
                                path, i, i, lines, cwe="CWE-798"))
    return out


def _version_tuple(v: str):
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.\-]", v)[:4])


def scan_requirements(path: str, text: str) -> list[dict]:
    out = []
    lines = text.splitlines()
    for i, line in enumerate(lines, 1):
        m = re.match(r"\s*([A-Za-z0-9_.-]+)\s*==\s*([0-9][^\s;#]*)", line)
        if not m:
            continue
        pkg, ver = m.group(1).lower(), m.group(2)
        for fixed, cve, sev, desc in ADVISORIES.get(pkg, []):
            if _version_tuple(ver) < _version_tuple(fixed):
                out.append(_finding(f"CG-DEP-{cve}", "vulnerability", sev, f"Vulnerable dependency {m.group(1)} {ver} ({cve})",
                                    path, i, i, lines, cwe="CWE-1395",
                                    why=f"{desc} Fixed in {fixed}.",
                                    fix=f"Upgrade {m.group(1)} to {fixed} or later in {Path(path).name}."))
    return out
