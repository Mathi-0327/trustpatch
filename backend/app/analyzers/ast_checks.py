"""Built-in Python AST static analyzer (never executes submitted code)."""

import ast
import re
import time
from pathlib import Path

from app.analyzers.base import Analyzer, extract_snippet, find_enclosing_function
from app.domain.models import AnalyzerResult, RawFinding

_SECRET_VAR_RE = re.compile(
    r"(?i)^.*(api[_-]?key|secret|token|passwd|password|pwd|private[_-]?key|access[_-]?key).*$"
)
_HASH_NAMES = {"md5", "sha1"}
_RANDOM_FUNCS = {"randint", "randrange", "choice", "choices", "random", "sample"}
_REQUEST_METHODS = {"get", "post", "put", "delete", "patch", "head", "request"}


def _is_dynamic_string_expr(node: ast.AST) -> bool:
    """Return True if AST node builds a string dynamically via f-string, %, .format, or +."""
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr == "format":
            return True
    return False


def _call_name(node: ast.Call) -> tuple[str | None, str]:
    """Return (receiver_name, func_attr_or_name) for a Call AST node."""
    func = node.func
    if isinstance(func, ast.Name):
        return None, func.id
    if isinstance(func, ast.Attribute):
        recv = func.value.id if isinstance(func.value, ast.Name) else None
        return recv, func.attr
    return None, ""


def _keyword_arg(node: ast.Call, name: str) -> ast.AST | None:
    for kw in node.keywords:
        if kw.arg == name:
            return kw.value
    return None


class _AstVisitor(ast.NodeVisitor):
    """Collect security findings purely from Python AST nodes."""

    def __init__(self, source_code: str, tree: ast.AST) -> None:
        self.source_code = source_code
        self.tree = tree
        self.findings: list[RawFinding] = []
        self._dynamic_str_vars: list[dict[str, int]] = [{}]

    def _emit(
        self,
        rule_id: str,
        node: ast.AST,
        message: str,
        severity: str,
        confidence: str,
        cwe: str,
    ) -> None:
        line = int(getattr(node, "lineno", 1) or 1)
        end_line = int(getattr(node, "end_lineno", line) or line)
        self.findings.append(
            RawFinding(
                rule_id=rule_id,
                source_tool="ast",
                line=line,
                end_line=end_line,
                message=message,
                severity=severity,
                confidence=confidence,
                cwe=cwe,
                snippet=extract_snippet(self.source_code, line, end_line),
                enclosing_function=find_enclosing_function(self.tree, line),
            )
        )

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._dynamic_str_vars.append({})
        self.generic_visit(node)
        self._dynamic_str_vars.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._dynamic_str_vars.append({})
        self.generic_visit(node)
        self._dynamic_str_vars.pop()

    def visit_Assign(self, node: ast.Assign) -> None:
        # Track dynamic string assignments for AST-001 SQLi correlation
        if _is_dynamic_string_expr(node.value):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    self._dynamic_str_vars[-1][tgt.id] = int(getattr(node, "lineno", 1))
        elif isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            val = node.value.value
            if len(val) >= 8:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name) and _SECRET_VAR_RE.match(tgt.id):
                        self._emit(
                            "AST-002",
                            node,
                            f"Hard-coded credential or secret assigned to '{tgt.id}'",
                            "critical",
                            "high",
                            "CWE-798",
                        )
        self.generic_visit(node)

    def visit_Try(self, node: ast.Try) -> None:
        for handler in node.handlers:
            if handler.type is None and len(handler.body) == 1:
                stmt = handler.body[0]
                is_swallow = isinstance(stmt, (ast.Pass, ast.Continue)) or (
                    isinstance(stmt, ast.Expr)
                    and isinstance(stmt.value, ast.Constant)
                    and stmt.value.value is Ellipsis
                )
                if is_swallow:
                    self._emit(
                        "AST-005",
                        handler,
                        "Bare except swallows exceptions silently",
                        "info",
                        "medium",
                        "CWE-390",
                    )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:  # noqa: C901
        recv, fn = _call_name(node)

        # AST-001: SQL injection via .execute / .executemany
        if fn in {"execute", "executemany"} and node.args:
            arg0 = node.args[0]
            if _is_dynamic_string_expr(arg0):
                self._emit(
                    "AST-001",
                    node,
                    "SQL query built dynamically via string formatting or concatenation",
                    "high",
                    "medium",
                    "CWE-89",
                )
            elif isinstance(arg0, ast.Name):
                for scope in reversed(self._dynamic_str_vars):
                    if arg0.id in scope:
                        # Emit at the dynamic SQL construction line to align with Bandit B608
                        src_line = scope[arg0.id]
                        self.findings.append(
                            RawFinding(
                                rule_id="AST-001",
                                source_tool="ast",
                                line=src_line,
                                end_line=src_line,
                                message="SQL query built dynamically and passed to execute()",
                                severity="high",
                                confidence="medium",
                                cwe="CWE-89",
                                snippet=extract_snippet(self.source_code, src_line, src_line),
                                enclosing_function=find_enclosing_function(self.tree, src_line),
                            )
                        )
                        break

        # AST-003: weak hashes hashlib.md5 / sha1 / new("md5"|"sha1")
        if recv == "hashlib" and (
            fn in _HASH_NAMES
            or (
                fn == "new"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and str(node.args[0].value).lower() in _HASH_NAMES
            )
        ):
            self._emit(
                "AST-003", node, f"Weak hash function hashlib.{fn}", "high", "high", "CWE-327"
            )

        # AST-004: subprocess(..., shell=True) or os.system / os.popen
        if recv == "subprocess":
            shell_kw = _keyword_arg(node, "shell")
            if isinstance(shell_kw, ast.Constant) and shell_kw.value is True:
                self._emit(
                    "AST-004",
                    node,
                    "Subprocess invoked with shell=True",
                    "critical",
                    "high",
                    "CWE-78",
                )
        elif recv == "os" and fn in {"system", "popen"}:
            self._emit(
                "AST-004", node, f"OS command execution via os.{fn}", "critical", "high", "CWE-78"
            )

        # AST-006 / AST-007: eval() / exec()
        if recv is None and fn == "eval":
            self._emit("AST-006", node, "Use of eval() on dynamic input", "high", "high", "CWE-95")
        if recv is None and fn == "exec":
            self._emit("AST-007", node, "Use of exec() on dynamic code", "high", "medium", "CWE-95")

        # AST-008: pickle.load / loads
        if recv == "pickle" and fn in {"load", "loads"}:
            self._emit(
                "AST-008",
                node,
                f"Unsafe deserialization with pickle.{fn}",
                "high",
                "high",
                "CWE-502",
            )

        # AST-009: yaml.load without SafeLoader / CSafeLoader
        if recv == "yaml" and fn == "load":
            loader = _keyword_arg(node, "Loader")
            safe_loader = (
                isinstance(loader, ast.Attribute) and loader.attr in {"SafeLoader", "CSafeLoader"}
            ) or (isinstance(loader, ast.Name) and loader.id in {"SafeLoader", "CSafeLoader"})
            if not safe_loader:
                self._emit(
                    "AST-009",
                    node,
                    "Unsafe yaml.load() without SafeLoader",
                    "high",
                    "high",
                    "CWE-502",
                )

        # AST-010: random module
        if recv == "random" and fn in _RANDOM_FUNCS:
            self._emit(
                "AST-010",
                node,
                "Standard pseudo-random generator used where secrets may be needed",
                "medium",
                "low",
                "CWE-330",
            )

        # AST-011: requests.*(..., verify=False)
        if recv == "requests" and fn in _REQUEST_METHODS:
            verify_kw = _keyword_arg(node, "verify")
            if isinstance(verify_kw, ast.Constant) and verify_kw.value is False:
                self._emit(
                    "AST-011",
                    node,
                    "TLS certificate verification disabled (verify=False)",
                    "high",
                    "high",
                    "CWE-295",
                )

        # AST-012: Flask app.run(..., debug=True)
        if fn == "run":
            debug_kw = _keyword_arg(node, "debug")
            if isinstance(debug_kw, ast.Constant) and debug_kw.value is True:
                self._emit(
                    "AST-012",
                    node,
                    "Flask application launched with debug=True",
                    "high",
                    "medium",
                    "CWE-489",
                )

        # AST-013: open() with dynamic concatenation / f-string
        if recv is None and fn == "open" and node.args and _is_dynamic_string_expr(node.args[0]):
            self._emit(
                "AST-013",
                node,
                "File path constructed dynamically in open() (potential path traversal)",
                "high",
                "medium",
                "CWE-22",
            )

        # AST-014: render_template_string with dynamic string
        if fn == "render_template_string" and node.args and _is_dynamic_string_expr(node.args[0]):
            self._emit(
                "AST-014",
                node,
                "render_template_string called with dynamically constructed template",
                "high",
                "high",
                "CWE-79",
            )

        self.generic_visit(node)


class AstAnalyzer(Analyzer):
    """Built-in Python AST analyzer guaranteeing offline detection baseline."""

    name = "ast"

    async def analyze(
        self,
        file_path: Path,
        source_code: str,
        parsed_ast: ast.AST | None = None,
    ) -> tuple[list[RawFinding], AnalyzerResult]:
        _ = file_path
        start = time.perf_counter()
        tree = parsed_ast
        if tree is None:
            try:
                tree = ast.parse(source_code)
            except SyntaxError as exc:
                elapsed = int((time.perf_counter() - start) * 1000)
                line = int(exc.lineno or 1)
                return [
                    RawFinding(
                        rule_id="AST-PARSE",
                        source_tool=self.name,
                        line=line,
                        end_line=line,
                        message=f"Could not parse Python syntax: {exc.msg}",
                        severity="info",
                        confidence="high",
                        cwe="CWE-0",
                        snippet=extract_snippet(source_code, line, line),
                        enclosing_function="<module>",
                    )
                ], AnalyzerResult(
                    name=self.name,
                    version="1.0",
                    ok=True,
                    findings_count=1,
                    ms=elapsed,
                    warning=f"Python syntax error on line {line}; AST checks skipped",
                )

        visitor = _AstVisitor(source_code, tree)
        visitor.visit(tree)
        elapsed = int((time.perf_counter() - start) * 1000)
        return visitor.findings, AnalyzerResult(
            name=self.name,
            version="1.0",
            ok=True,
            findings_count=len(visitor.findings),
            ms=elapsed,
        )
