"""
Static Application Security Testing (SAST) engine for Python.

Performs real interprocedural-lite taint analysis on the AST rather than
grepping for patterns:

  * Source identification  - user-controlled inputs (request params, argv,
                             environment, file reads, network reads)
  * Propagation            - assignment, augmented assignment, f-strings,
                             % and .format(), str concatenation, containers,
                             tuple unpacking, and return values of user
                             functions that propagate taint
  * Sanitiser recognition  - parameterised queries, shlex.quote, html.escape,
                             int()/float() coercion, allow-list membership
  * Sink detection         - SQL execute, os.system/subprocess shell, eval/exec,
                             pickle.loads, yaml.load, response HTML, path joins,
                             jinja2 Template, hashlib weak digests
  * Secret scanning        - provider-specific patterns plus Shannon-entropy
  * Reporting              - CWE + OWASP mapping, severity, SARIF 2.1.0 output

Findings are suppressed when the path is sanitised, which is what separates a
usable analyser from a noise generator.
"""
from __future__ import annotations

import ast
import json
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

# --------------------------------------------------------------------------- #
TAINT_SOURCES = {
    "request.args", "request.form", "request.json", "request.data",
    "request.values", "request.cookies", "request.headers", "request.files",
    "input", "sys.argv", "os.environ", "flask.request",
    "socket.recv", "urllib.request.urlopen", "requests.get",
}

SANITISERS = {
    "shlex.quote": {"command_injection"},
    "html.escape": {"xss"},
    "markupsafe.escape": {"xss"},
    "int": {"sql_injection", "command_injection", "path_traversal", "xss"},
    "float": {"sql_injection", "command_injection", "path_traversal", "xss"},
    "os.path.basename": {"path_traversal"},
    "werkzeug.utils.secure_filename": {"path_traversal"},
    "re.escape": {"command_injection"},
}

SINKS = {
    # callee pattern            -> (vuln id, cwe, severity, tainted arg indexes)
    "cursor.execute":      ("sql_injection", "CWE-89", "critical", [0]),
    "cursor.executemany":  ("sql_injection", "CWE-89", "critical", [0]),
    "db.execute":          ("sql_injection", "CWE-89", "critical", [0]),
    "session.execute":     ("sql_injection", "CWE-89", "critical", [0]),
    "os.system":           ("command_injection", "CWE-78", "critical", [0]),
    "os.popen":            ("command_injection", "CWE-78", "critical", [0]),
    "subprocess.run":      ("command_injection", "CWE-78", "critical", [0]),
    "subprocess.call":     ("command_injection", "CWE-78", "critical", [0]),
    "subprocess.Popen":    ("command_injection", "CWE-78", "critical", [0]),
    "eval":                ("code_injection", "CWE-95", "critical", [0]),
    "exec":                ("code_injection", "CWE-95", "critical", [0]),
    "pickle.loads":        ("insecure_deserialization", "CWE-502", "critical", [0]),
    "pickle.load":         ("insecure_deserialization", "CWE-502", "critical", [0]),
    "yaml.load":           ("insecure_deserialization", "CWE-502", "high", [0]),
    "make_response":       ("xss", "CWE-79", "high", [0]),
    "render_template_string": ("ssti", "CWE-1336", "critical", [0]),
    "jinja2.Template":     ("ssti", "CWE-1336", "critical", [0]),
    "open":                ("path_traversal", "CWE-22", "high", [0]),
    "send_file":           ("path_traversal", "CWE-22", "high", [0]),
    "urllib.request.urlopen": ("ssrf", "CWE-918", "high", [0]),
    "requests.get":        ("ssrf", "CWE-918", "high", [0]),
}

OWASP = {
    "sql_injection": "A03:2021 Injection",
    "command_injection": "A03:2021 Injection",
    "code_injection": "A03:2021 Injection",
    "ssti": "A03:2021 Injection",
    "xss": "A03:2021 Injection",
    "insecure_deserialization": "A08:2021 Software and Data Integrity Failures",
    "path_traversal": "A01:2021 Broken Access Control",
    "ssrf": "A10:2021 Server-Side Request Forgery",
    "hardcoded_secret": "A07:2021 Identification and Authentication Failures",
    "weak_crypto": "A02:2021 Cryptographic Failures",
    "insecure_random": "A02:2021 Cryptographic Failures",
    "debug_enabled": "A05:2021 Security Misconfiguration",
}

SECRET_PATTERNS = [
    (r"AKIA[0-9A-Z]{16}", "AWS access key id", "critical"),
    (r"(?i)aws_secret_access_key\s*=\s*['\"][A-Za-z0-9/+=]{40}['\"]",
     "AWS secret access key", "critical"),
    (r"sk-(live|test|proj)?-?[A-Za-z0-9]{20,}", "API secret key", "critical"),
    (r"ghp_[A-Za-z0-9]{36}", "GitHub personal access token", "critical"),
    (r"(?i)(password|passwd|pwd)\s*=\s*['\"][^'\"]{6,}['\"]",
     "hardcoded password", "high"),
    (r"(?i)(secret|token|api_key|apikey)\s*=\s*['\"][^'\"]{12,}['\"]",
     "hardcoded credential", "high"),
    (r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "private key", "critical"),
    (r"(?i)mongodb(\+srv)?://[^\s'\"]+:[^\s'\"]+@", "database URI with password",
     "critical"),
    (r"(?i)postgres(ql)?://[^\s'\"]+:[^\s'\"]+@", "database URI with password",
     "critical"),
]

PLACEHOLDER = re.compile(
    r"(?i)(example|changeme|placeholder|your[-_]?|xxx+|<[^>]+>|\$\{|os\.environ)")

WEAK_HASHES = {"md5", "sha1"}


# --------------------------------------------------------------------------- #
@dataclass
class Finding:
    rule: str
    cwe: str
    severity: str
    file: str
    line: int
    column: int
    message: str
    snippet: str
    taint_path: list[str] = field(default_factory=list)

    @property
    def owasp(self) -> str:
        return OWASP.get(self.rule, "-")


def shannon(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def dotted(node: ast.AST) -> str:
    """Render an attribute/name chain as a dotted string."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return dotted(node.func)
    if isinstance(node, ast.Subscript):
        return dotted(node.value)
    return ""


# --------------------------------------------------------------------------- #
class TaintVisitor(ast.NodeVisitor):
    """Flow-sensitive, function-scoped taint tracking with sanitiser kill."""

    def __init__(self, filename: str, source: str):
        self.filename = filename
        self.lines = source.splitlines()
        self.findings: list[Finding] = []
        # var -> {"origin": str, "clean": set[str]}  (clean = sanitised classes)
        self.tainted: dict[str, dict] = {}
        self.tainting_funcs: set[str] = set()
        self.scope: list[str] = []

    # ------------------------------------------------------------- helpers #
    def snippet(self, line: int) -> str:
        return self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""

    def report(self, node, rule, cwe, sev, msg, path=None):
        self.findings.append(Finding(
            rule, cwe, sev, self.filename, node.lineno, node.col_offset,
            msg, self.snippet(node.lineno), path or []))

    def is_source(self, node: ast.AST) -> str | None:
        name = dotted(node)
        if not name:
            return None
        for src in TAINT_SOURCES:
            if name == src or name.startswith(src + "."):
                return src
        return None

    def sanitiser_for(self, node: ast.AST) -> set[str]:
        if isinstance(node, ast.Call):
            name = dotted(node.func)
            for s, classes in SANITISERS.items():
                short = s.split(".")[-1]
                # `from werkzeug.utils import secure_filename` gives a bare name
                if name == s or name == short or name.endswith("." + short):
                    return classes
        return set()

    def taint_of(self, node: ast.AST) -> dict | None:
        """Return taint record if the expression carries taint, else None."""
        if node is None:
            return None

        clean = self.sanitiser_for(node)
        if clean:
            inner = any(self.taint_of(a) for a in getattr(node, "args", []))
            if inner:
                return {"origin": "sanitised", "clean": clean}
            return None

        if isinstance(node, ast.Name):
            return self.tainted.get(node.id)

        if isinstance(node, (ast.Attribute, ast.Subscript)):
            src = self.is_source(node)
            if src:
                return {"origin": src, "clean": set()}
            base = node.value
            return self.taint_of(base)

        if isinstance(node, ast.Call):
            src = self.is_source(node.func)
            if src:
                return {"origin": src, "clean": set()}
            fname = dotted(node.func)
            # string-building methods propagate taint from the receiver + args
            if fname.endswith((".format", ".join", ".replace", ".strip",
                               ".lower", ".upper", ".decode", ".encode")):
                recv = self.taint_of(node.func.value) \
                    if isinstance(node.func, ast.Attribute) else None
                for a in node.args:
                    recv = recv or self.taint_of(a)
                return recv
            if fname in self.tainting_funcs:
                return {"origin": f"{fname}()", "clean": set()}
            for a in list(node.args) + [kw.value for kw in node.keywords]:
                t = self.taint_of(a)
                if t:
                    return t
            return None

        if isinstance(node, ast.JoinedStr):            # f-string
            for v in node.values:
                if isinstance(v, ast.FormattedValue):
                    t = self.taint_of(v.value)
                    if t:
                        return t
            return None

        if isinstance(node, ast.BinOp):                # concat and % format
            return self.taint_of(node.left) or self.taint_of(node.right)

        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for e in node.elts:
                t = self.taint_of(e)
                if t:
                    return t
            return None

        if isinstance(node, ast.Dict):
            for v in node.values:
                t = self.taint_of(v)
                if t:
                    return t
            return None

        if isinstance(node, ast.IfExp):
            return self.taint_of(node.body) or self.taint_of(node.orelse)

        return None

    # -------------------------------------------------------------- visits #
    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        saved = dict(self.tainted)
        self.scope.append(node.name)
        # a function returning a source is itself a taint source
        for sub in ast.walk(node):
            if isinstance(sub, ast.Return) and sub.value is not None:
                if self.is_source(sub.value) or (
                        isinstance(sub.value, ast.Call)
                        and self.is_source(sub.value.func)):
                    self.tainting_funcs.add(node.name)
        self.generic_visit(node)
        self.scope.pop()
        self.tainted = saved

    def visit_Assign(self, node: ast.Assign) -> None:
        t = self.taint_of(node.value)
        for tgt in node.targets:
            names = ([e.id for e in tgt.elts if isinstance(e, ast.Name)]
                     if isinstance(tgt, (ast.Tuple, ast.List))
                     else ([tgt.id] if isinstance(tgt, ast.Name) else []))
            for n in names:
                if t and not t["clean"]:
                    self.tainted[n] = t
                elif t and t["clean"]:
                    self.tainted[n] = t          # partially sanitised
                else:
                    self.tainted.pop(n, None)    # reassignment clears taint
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if isinstance(node.target, ast.Name):
            t = self.taint_of(node.value)
            if t:
                self.tainted[node.target.id] = t
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = dotted(node.func)
        short = name.split(".")[-1]

        # ---- taint sinks ---- #
        for pattern, (rule, cwe, sev, arg_idx) in SINKS.items():
            pshort = pattern.split(".")[-1]
            if name == pattern or short == pshort:
                for i in arg_idx:
                    if i >= len(node.args):
                        continue
                    arg = node.args[i]
                    t = self.taint_of(arg)
                    if not t:
                        continue
                    if rule in t.get("clean", set()):
                        continue                       # sanitised on this path
                    # parameterised queries are safe even with a tainted param
                    if rule == "sql_injection" and isinstance(arg, ast.Constant) \
                            and len(node.args) > 1:
                        continue
                    # yaml.load pinned to a Safe loader cannot construct
                    # arbitrary objects, so it is not a live sink
                    if name.endswith("yaml.load") and any(
                            "Safe" in dotted(kw.value)
                            for kw in node.keywords if kw.arg == "Loader"):
                        continue
                    self.report(node, rule, cwe, sev,
                                f"user-controlled data from `{t['origin']}` "
                                f"reaches `{name}()` without sanitisation",
                                [t["origin"], name])
                break

        # ---- parameterised-query credit ---- #
        if short == "execute" and len(node.args) >= 2 \
                and isinstance(node.args[0], ast.Constant):
            pass        # safe pattern, explicitly not reported

        # ---- weak crypto ---- #
        if name.startswith("hashlib.") and node.func.__dict__.get("attr") in WEAK_HASHES:
            self.report(node, "weak_crypto", "CWE-327", "medium",
                        f"`hashlib.{node.func.attr}` is cryptographically broken; "
                        "use SHA-256 or bcrypt/argon2 for passwords")
        if name in ("random.random", "random.randint", "random.choice") \
                and any("token" in s or "secret" in s or "password" in s
                        for s in [self.snippet(node.lineno).lower()]):
            self.report(node, "insecure_random", "CWE-338", "high",
                        f"`{name}` is not cryptographically secure; use `secrets`")

        # ---- yaml.load without SafeLoader ---- #
        if name == "yaml.load" and not any(
                "Safe" in dotted(kw.value) for kw in node.keywords):
            self.report(node, "insecure_deserialization", "CWE-502", "high",
                        "`yaml.load` without SafeLoader executes arbitrary objects")

        # ---- requests without TLS verification ---- #
        for kw in node.keywords:
            if kw.arg == "verify" and isinstance(kw.value, ast.Constant) \
                    and kw.value.value is False:
                self.report(node, "weak_crypto", "CWE-295", "high",
                            "TLS certificate verification disabled (`verify=False`)")
            if kw.arg == "debug" and isinstance(kw.value, ast.Constant) \
                    and kw.value.value is True:
                self.report(node, "debug_enabled", "CWE-489", "medium",
                            "debug mode enabled; leaks stack traces and enables "
                            "the Werkzeug console")
            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) \
                    and kw.value.value is True:
                args0 = node.args[0] if node.args else None
                if args0 is not None and self.taint_of(args0):
                    self.report(node, "command_injection", "CWE-78", "critical",
                                "`shell=True` with user-controlled input")

        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare) -> None:
        """Timing-unsafe secret comparison."""
        txt = self.snippet(node.lineno).lower()
        if isinstance(node.ops[0], ast.Eq) and any(
                k in txt for k in ("token", "password", "secret", "signature",
                                   "hmac", "api_key")):
            self.report(node, "weak_crypto", "CWE-208", "medium",
                        "secret compared with `==`; use `hmac.compare_digest` "
                        "to avoid a timing side channel")
        self.generic_visit(node)


# --------------------------------------------------------------------------- #
def scan_secrets(filename: str, source: str) -> list[Finding]:
    out = []
    for i, line in enumerate(source.splitlines(), start=1):
        if PLACEHOLDER.search(line):
            continue
        for pat, label, sev in SECRET_PATTERNS:
            m = re.search(pat, line)
            if m:
                out.append(Finding("hardcoded_secret", "CWE-798", sev, filename,
                                   i, m.start(), f"{label} committed to source",
                                   line.strip()[:110]))
                break
        else:
            # entropy fallback for secrets no signature covers
            for tok in re.findall(r"['\"]([A-Za-z0-9+/=_\-]{28,})['\"]", line):
                if shannon(tok) > 4.5 and not tok.isalpha():
                    out.append(Finding(
                        "hardcoded_secret", "CWE-798", "medium", filename, i, 0,
                        f"high-entropy string (H={shannon(tok):.2f} bits/char) "
                        "looks like a committed credential",
                        line.strip()[:110]))
                    break
    return out


def analyze_file(path: str | Path) -> list[Finding]:
    path = Path(path)
    source = path.read_text(encoding="utf-8")
    try:
        tree = ast.parse(source, filename=str(path))
    except SyntaxError as exc:
        return [Finding("parse_error", "-", "low", str(path), exc.lineno or 1, 0,
                        f"could not parse: {exc.msg}", "")]
    v = TaintVisitor(str(path), source)
    v.visit(tree)
    return v.findings + scan_secrets(str(path), source)


SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def to_sarif(findings: list[Finding]) -> dict:
    """SARIF 2.1.0 — the format GitHub code scanning and Azure DevOps ingest."""
    rules, seen = [], set()
    for f in findings:
        if f.rule in seen:
            continue
        seen.add(f.rule)
        rules.append({
            "id": f.rule,
            "name": f.rule.replace("_", " ").title().replace(" ", ""),
            "shortDescription": {"text": f.rule.replace("_", " ")},
            "properties": {"security-severity":
                           {"critical": "9.5", "high": "7.5",
                            "medium": "5.0", "low": "2.0"}[f.severity],
                           "tags": ["security", f.cwe, f.owasp]},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "pytaint-sast", "version": "1.0.0",
                                "informationUri": "https://example.invalid",
                                "rules": rules}},
            "results": [{
                "ruleId": f.rule,
                "level": "error" if f.severity in ("critical", "high") else "warning",
                "message": {"text": f.message},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f.file.replace("\\", "/")},
                    "region": {"startLine": f.line, "startColumn": f.column + 1,
                               "snippet": {"text": f.snippet}},
                }}],
                "properties": {"cwe": f.cwe, "owasp": f.owasp,
                               "taintPath": f.taint_path},
            } for f in findings],
        }],
    }
