"""Universal syntax, bracket, string, keyword-typo, and code-error static analyzer."""

import ast
import builtins
import difflib
import re
import time
from dataclasses import dataclass
from pathlib import Path

from app.analyzers.base import Analyzer, extract_snippet, find_enclosing_function
from app.analyzers.multi_lang import find_generic_enclosing_function
from app.domain.models import AnalyzerResult, RawFinding

_BRACKET_PAIRS = {"(": ")", "[": "]", "{": "}"}
_CLOSING_TO_OPEN = {")": "(", "]": "[", "}": "{"}

_BUILTIN_NAMES = frozenset(dir(builtins))

# High-confidence misspelled keywords and core built-ins per language family
_COMMON_TYPOS: dict[str, tuple[str, set[str] | None]] = {
    "improt": ("import", None),
    "imoprt": ("import", None),
    "impot": ("import", None),
    "impotr": ("import", None),
    "exprot": ("export", {"javascript", "typescript"}),
    "exoprt": ("export", {"javascript", "typescript"}),
    "retun": ("return", None),
    "reutrn": ("return", None),
    "retrun": ("return", None),
    "retunr": ("return", None),
    "functon": ("function", {"javascript", "typescript", "php"}),
    "fucntion": ("function", {"javascript", "typescript", "php"}),
    "funtion": ("function", {"javascript", "typescript", "php"}),
    "funciton": ("function", {"javascript", "typescript", "php"}),
    "fnction": ("function", {"javascript", "typescript", "php"}),
    "constt": ("const", {"javascript", "typescript", "c", "cpp", "rust", "go"}),
    "cosnt": ("const", {"javascript", "typescript", "c", "cpp", "rust", "go"}),
    "conzt": ("const", {"javascript", "typescript", "c", "cpp", "rust", "go"}),
    "whlie": ("while", None),
    "whiel": ("while", None),
    "esle": ("else", None),
    "eliff": ("elif", {"python"}),
    "treu": (
        "true",
        {"javascript", "typescript", "java", "go", "c", "cpp", "csharp", "php", "rust", "ruby"},
    ),
    "flase": (
        "false",
        {"javascript", "typescript", "java", "go", "c", "cpp", "csharp", "php", "rust", "ruby"},
    ),
    "ture": ("True", {"python"}),
    "fasle": ("False", {"python"}),
    "pritn": ("print", {"python", "ruby", "php"}),
    "prnit": ("print", {"python", "ruby", "php"}),
    "pirnt": ("print", {"python", "ruby", "php"}),
    "ptint": ("print", {"python", "ruby", "php"}),
    "consol": ("console", {"javascript", "typescript"}),
    "conosle": ("console", {"javascript", "typescript"}),
    "consle": ("console", {"javascript", "typescript"}),
    "pubilc": ("public", {"java", "csharp", "php", "cpp"}),
    "publc": ("public", {"java", "csharp", "php", "cpp"}),
    "pbulic": ("public", {"java", "csharp", "php", "cpp"}),
    "privte": ("private", {"java", "csharp", "php", "cpp", "typescript"}),
    "priavte": ("private", {"java", "csharp", "php", "cpp", "typescript"}),
    "statc": ("static", {"java", "csharp", "c", "cpp", "php"}),
    "sttaic": ("static", {"java", "csharp", "c", "cpp", "php"}),
    "strcut": ("struct", {"c", "cpp", "go", "rust", "csharp"}),
    "stuct": ("struct", {"c", "cpp", "go", "rust", "csharp"}),
    "packge": ("package", {"java", "go"}),
    "pakage": ("package", {"java", "go"}),
    "inculde": ("include", {"c", "cpp", "php"}),
    "inlcude": ("include", {"c", "cpp", "php"}),
    "pritnf": ("printf", {"c", "cpp", "php", "go"}),
    "pirntf": ("printf", {"c", "cpp", "php", "go"}),
    "excep": ("except", {"python"}),
    "excpet": ("except", {"python"}),
    "finallly": ("finally", {"python", "javascript", "typescript", "java", "csharp", "php"}),
    "fianlly": ("finally", {"python", "javascript", "typescript", "java", "csharp", "php"}),
    "asycn": ("async", {"python", "javascript", "typescript", "csharp", "rust"}),
    "awiat": ("await", {"python", "javascript", "typescript", "csharp", "rust"}),
    "swicth": ("switch", {"javascript", "typescript", "java", "go", "c", "cpp", "csharp", "php"}),
    "defualt": ("default", {"javascript", "typescript", "java", "go", "c", "cpp", "csharp", "php"}),
    "lamdba": ("lambda", {"python"}),
    "assret": ("assert", {"python", "java", "c", "cpp", "rust"}),
    "contiune": ("continue", None),
    "conitnue": ("continue", None),
    "breka": ("break", None),
    "viod": ("void", {"java", "c", "cpp", "csharp", "javascript", "typescript"}),
    "strign": ("string", {"typescript", "go", "cpp", "csharp"}),
    "clss": ("class", None),
}

_KEYWORDS_BY_LANG: dict[str, tuple[str, ...]] = {
    "python": (
        "import",
        "from",
        "def",
        "return",
        "class",
        "elif",
        "else",
        "while",
        "for",
        "except",
        "finally",
        "async",
        "await",
        "raise",
        "assert",
        "yield",
        "continue",
        "break",
        "lambda",
        "global",
        "nonlocal",
        "print",
    ),
    "javascript": (
        "function",
        "const",
        "return",
        "import",
        "export",
        "switch",
        "default",
        "while",
        "async",
        "await",
        "continue",
        "break",
        "catch",
        "finally",
        "throw",
        "class",
    ),
    "typescript": (
        "function",
        "const",
        "return",
        "import",
        "export",
        "interface",
        "switch",
        "default",
        "while",
        "async",
        "await",
        "continue",
        "break",
        "catch",
        "finally",
        "throw",
        "class",
    ),
    "java": (
        "public",
        "private",
        "protected",
        "static",
        "class",
        "package",
        "import",
        "return",
        "switch",
        "default",
        "while",
        "finally",
        "continue",
        "break",
    ),
    "go": (
        "package",
        "import",
        "func",
        "return",
        "struct",
        "interface",
        "switch",
        "default",
        "defer",
    ),
    "c": (
        "include",
        "return",
        "struct",
        "typedef",
        "switch",
        "default",
        "while",
        "continue",
        "break",
    ),
    "cpp": (
        "include",
        "return",
        "struct",
        "class",
        "namespace",
        "template",
        "switch",
        "default",
        "while",
        "continue",
        "break",
    ),
}

_SAFE_ENGLISH_WORDS = frozenset(
    {
        "form",
        "from",
        "count",
        "cost",
        "name",
        "data",
        "item",
        "list",
        "dict",
        "info",
        "port",
        "line",
        "file",
        "path",
        "host",
        "user",
        "pass",
        "test",
        "text",
        "code",
        "type",
        "node",
        "next",
        "prev",
        "last",
        "self",
        "true",
        "false",
        "none",
        "null",
        "main",
        "init",
        "args",
        "func",
        "call",
        "char",
        "word",
        "part",
        "vars",
        "vals",
        "keys",
    }
)

_PY_HEADER_RE = re.compile(
    r"^\s*(?:async\s+def|def|class|if|elif|else|for|async\s+for|while|try|except|finally|with|async\s+with)\b"
)


@dataclass(slots=True)
class _BracketItem:
    ch: str
    line: int
    col: int


def _edit_distance_1(a: str, b: str) -> bool:
    """Return True if strings differ by 1 insertion, deletion, substitution, or adjacent swap."""
    if a == b:
        return False
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        diffs = [i for i in range(la) if a[i] != b[i]]
        if len(diffs) == 1:
            return True
        if len(diffs) == 2:
            i, j = diffs
            return j == i + 1 and a[i] == b[j] and a[j] == b[i]
        return False
    short, long_s = (a, b) if la < lb else (b, a)
    i = j = 0
    skipped = False
    while i < len(short) and j < len(long_s):
        if short[i] != long_s[j]:
            if skipped:
                return False
            skipped = True
            j += 1
        else:
            i += 1
            j += 1
    return True


def _strip_strings_and_comments(line: str, language: str) -> str:
    """Replace string literal contents and line comments with spaces for safe token checks."""
    out: list[str] = []
    i = 0
    n = len(line)
    in_quote: str | None = None
    hash_comment = language in {"python", "ruby", "shell", "yaml"}
    slash_comment = language in {
        "javascript",
        "typescript",
        "java",
        "go",
        "c",
        "cpp",
        "csharp",
        "php",
        "rust",
    }
    while i < n:
        ch = line[i]
        if in_quote is not None:
            if ch == "\\" and i + 1 < n:
                out.append("  ")
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            out.append(" ")
            i += 1
            continue
        if hash_comment and ch == "#":
            break
        if slash_comment and ch == "/" and i + 1 < n and line[i + 1] == "/":
            break
        if language == "sql" and ch == "-" and i + 1 < n and line[i + 1] == "-":
            break
        if ch in ('"', "'", "`"):
            in_quote = ch
            out.append(" ")
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _scan_brackets_and_strings(
    source_code: str,
    language: str,
    fn_lookup: list[str],
) -> list[RawFinding]:
    """Check balanced (), [], {} and unclosed strings/block comments across all languages."""
    findings: list[RawFinding] = []
    lines = source_code.splitlines()
    stack: list[_BracketItem] = []
    in_block_comment = False
    block_comment_start = 1
    in_triple_quote: str | None = None

    hash_comment = language in {"python", "ruby", "shell", "yaml"}
    slash_comment = language in {
        "javascript",
        "typescript",
        "java",
        "go",
        "c",
        "cpp",
        "csharp",
        "php",
        "rust",
    }

    for line_no, line in enumerate(lines, start=1):
        i = 0
        n = len(line)
        in_quote: str | None = None
        quote_start_col = 0

        while i < n:
            ch = line[i]

            if in_block_comment:
                if ch == "*" and i + 1 < n and line[i + 1] == "/":
                    in_block_comment = False
                    i += 2
                    continue
                i += 1
                continue

            if in_triple_quote is not None:
                if line.startswith(in_triple_quote, i):
                    in_triple_quote = None
                    i += 3
                    continue
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                i += 1
                continue

            if in_quote is not None:
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == in_quote:
                    in_quote = None
                i += 1
                continue

            # Comments
            if hash_comment and ch == "#":
                break
            if slash_comment and ch == "/" and i + 1 < n:
                if line[i + 1] == "/":
                    break
                if line[i + 1] == "*":
                    in_block_comment = True
                    block_comment_start = line_no
                    i += 2
                    continue
            if language == "sql" and ch == "-" and i + 1 < n and line[i + 1] == "-":
                break

            # Triple quotes in Python
            if language == "python" and (line.startswith('"""', i) or line.startswith("'''", i)):
                in_triple_quote = line[i : i + 3]
                i += 3
                continue

            # Single-line quotes (backticks can span multiple lines)
            if ch in ('"', "'"):
                in_quote = ch
                quote_start_col = i + 1
                i += 1
                continue

            # Brackets
            if ch in _BRACKET_PAIRS:
                stack.append(_BracketItem(ch=ch, line=line_no, col=i + 1))
            elif ch in _CLOSING_TO_OPEN:
                expected_open = _CLOSING_TO_OPEN[ch]
                if not stack:
                    findings.append(
                        RawFinding(
                            rule_id="ERR-BRACKET-001",
                            source_tool="syntax",
                            line=line_no,
                            end_line=line_no,
                            message=f"Unexpected closing '{ch}' with no matching '{expected_open}'",
                            severity="high",
                            confidence="high",
                            cwe="CWE-710",
                            snippet=line.strip(),
                            enclosing_function=fn_lookup[line_no - 1],
                        )
                    )
                elif stack[-1].ch != expected_open:
                    top = stack.pop()
                    exp_close = _BRACKET_PAIRS[top.ch]
                    findings.append(
                        RawFinding(
                            rule_id="ERR-BRACKET-001",
                            source_tool="syntax",
                            line=line_no,
                            end_line=line_no,
                            message=(
                                f"Mismatched bracket: expected '{exp_close}' to close "
                                f"'{top.ch}' from line {top.line}, found '{ch}'"
                            ),
                            severity="high",
                            confidence="high",
                            cwe="CWE-710",
                            snippet=line.strip(),
                            enclosing_function=fn_lookup[line_no - 1],
                        )
                    )
                else:
                    stack.pop()
            i += 1

        if in_quote is not None and not line.rstrip().endswith("\\"):
            findings.append(
                RawFinding(
                    rule_id="ERR-STRING-001",
                    source_tool="syntax",
                    line=line_no,
                    end_line=line_no,
                    message=(
                        f"Unclosed string literal ({in_quote}) starting at column {quote_start_col}"
                    ),
                    severity="high",
                    confidence="high",
                    cwe="CWE-710",
                    snippet=line.strip(),
                    enclosing_function=fn_lookup[line_no - 1],
                )
            )

    if in_block_comment:
        findings.append(
            RawFinding(
                rule_id="ERR-SYNTAX-001",
                source_tool="syntax",
                line=block_comment_start,
                end_line=block_comment_start,
                message=f"Unclosed block comment '/*' opened on line {block_comment_start}",
                severity="high",
                confidence="high",
                cwe="CWE-710",
                snippet=extract_snippet(source_code, block_comment_start),
                enclosing_function=fn_lookup[block_comment_start - 1],
            )
        )

    for unclosed in stack:
        exp_close = _BRACKET_PAIRS[unclosed.ch]
        findings.append(
            RawFinding(
                rule_id="ERR-BRACKET-001",
                source_tool="syntax",
                line=unclosed.line,
                end_line=unclosed.line,
                message=(
                    f"Unclosed '{unclosed.ch}' on line {unclosed.line} — missing '{exp_close}'"
                ),
                severity="high",
                confidence="high",
                cwe="CWE-710",
                snippet=extract_snippet(source_code, unclosed.line),
                enclosing_function=fn_lookup[unclosed.line - 1],
            )
        )

    return findings


def _scan_keyword_typos(
    source_code: str,
    language: str,
    fn_lookup: list[str],
) -> list[RawFinding]:
    """Detect misspelled keywords and core built-in typos cleanly."""
    findings: list[RawFinding] = []
    lines = source_code.splitlines()
    lang_keywords = _KEYWORDS_BY_LANG.get(language, ())

    for line_no, raw_line in enumerate(lines, start=1):
        code_only = _strip_strings_and_comments(raw_line, language)
        stripped = code_only.strip()
        if not stripped:
            continue

        emitted_this_line = False

        # Context-specific keyword typos (safe against variable-name false positives)
        if language == "python":
            if re.match(r"^\s*form\s+[A-Za-z_][A-Za-z0-9_.]*\s+import\b", code_only):
                findings.append(
                    RawFinding(
                        rule_id="ERR-KEYWORD-001",
                        source_tool="syntax",
                        line=line_no,
                        end_line=line_no,
                        message="Misspelled keyword 'form' -> did you mean 'from'?",
                        severity="high",
                        confidence="high",
                        cwe="CWE-710",
                        snippet=raw_line.strip(),
                        enclosing_function=fn_lookup[line_no - 1],
                    )
                )
                emitted_this_line = True
            elif re.match(r"^\s*fro\s+[A-Za-z_][A-Za-z0-9_]*\s+in\b", code_only):
                findings.append(
                    RawFinding(
                        rule_id="ERR-KEYWORD-001",
                        source_tool="syntax",
                        line=line_no,
                        end_line=line_no,
                        message="Misspelled keyword 'fro' -> did you mean 'for'?",
                        severity="high",
                        confidence="high",
                        cwe="CWE-710",
                        snippet=raw_line.strip(),
                        enclosing_function=fn_lookup[line_no - 1],
                    )
                )
                emitted_this_line = True
            elif re.match(r"^\s*(?:dfe|deff)\s+[A-Za-z_][A-Za-z0-9_]*\s*\(", code_only):
                bad_kw = stripped.split()[0]
                findings.append(
                    RawFinding(
                        rule_id="ERR-KEYWORD-001",
                        source_tool="syntax",
                        line=line_no,
                        end_line=line_no,
                        message=f"Misspelled keyword '{bad_kw}' -> did you mean 'def'?",
                        severity="high",
                        confidence="high",
                        cwe="CWE-710",
                        snippet=raw_line.strip(),
                        enclosing_function=fn_lookup[line_no - 1],
                    )
                )
                emitted_this_line = True

        if emitted_this_line:
            continue

        # Explicit high-confidence typo dictionary
        for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", code_only):
            tok = m.group(1)
            low = tok.lower()
            if low in _COMMON_TYPOS:
                correct, allowed_langs = _COMMON_TYPOS[low]
                if allowed_langs is None or language in allowed_langs:
                    findings.append(
                        RawFinding(
                            rule_id="ERR-KEYWORD-001",
                            source_tool="syntax",
                            line=line_no,
                            end_line=line_no,
                            message=f"Misspelled keyword '{tok}' -> did you mean '{correct}'?",
                            severity="high",
                            confidence="high",
                            cwe="CWE-710",
                            snippet=raw_line.strip(),
                            enclosing_function=fn_lookup[line_no - 1],
                        )
                    )
                    emitted_this_line = True
                    break

        if emitted_this_line or not lang_keywords:
            continue

        # Dynamic statement-leading keyword typo check (edit distance == 1, no assignment '=')
        lead_match = re.match(r"^\s*#?\s*([A-Za-z_]{3,12})\s+[A-Za-z_(]", code_only)
        if lead_match and "=" not in code_only:
            tok = lead_match.group(1)
            low = tok.lower()
            if low not in lang_keywords and low not in _SAFE_ENGLISH_WORDS:
                for kw in lang_keywords:
                    if _edit_distance_1(low, kw):
                        findings.append(
                            RawFinding(
                                rule_id="ERR-KEYWORD-001",
                                source_tool="syntax",
                                line=line_no,
                                end_line=line_no,
                                message=f"Misspelled keyword '{tok}' -> did you mean '{kw}'?",
                                severity="high",
                                confidence="medium",
                                cwe="CWE-710",
                                snippet=raw_line.strip(),
                                enclosing_function=fn_lookup[line_no - 1],
                            )
                        )
                        break

    return findings


def _has_top_level_colon(code_only: str) -> bool:
    """Return True if a colon appears outside parentheses, brackets, or braces."""
    depth = 0
    for ch in code_only:
        if ch in "([{":
            depth += 1
        elif ch in ")]}" and depth > 0:
            depth -= 1
        elif ch == ":" and depth == 0:
            return True
    return False


def _scan_python_deep(source_code: str) -> list[RawFinding]:
    """Detect Python syntax errors, missing colons, undefined names, and unreachable code."""
    findings: list[RawFinding] = []
    lines = source_code.splitlines()

    # 1. Missing colon on single-line compound Python headers
    for line_no, raw_line in enumerate(lines, start=1):
        code_only = _strip_strings_and_comments(raw_line, "python").strip()
        if (
            not code_only
            or code_only.endswith(":")
            or code_only.endswith("\\")
            or _has_top_level_colon(code_only)
        ):
            continue
        if _PY_HEADER_RE.match(code_only):
            # Only flag if brackets on this line are balanced (not multiline header)
            if (
                code_only.count("(") == code_only.count(")")
                and code_only.count("[") == code_only.count("]")
                and code_only.count("{") == code_only.count("}")
            ):
                findings.append(
                    RawFinding(
                        rule_id="ERR-SYNTAX-001",
                        source_tool="syntax",
                        line=line_no,
                        end_line=line_no,
                        message="Missing ':' at end of Python statement header",
                        severity="high",
                        confidence="high",
                        cwe="CWE-710",
                        snippet=raw_line.strip(),
                        enclosing_function="<module>",
                    )
                )

    # 2. Iterative Python ast.parse check (up to 5 syntax errors)
    probe_lines = list(lines)
    syntax_lines_seen: set[int] = set()
    tree: ast.AST | None = None
    for _ in range(5):
        try:
            tree = ast.parse("\n".join(probe_lines))
            break
        except IndentationError as exc:
            ln = int(exc.lineno or 1)
            if ln not in syntax_lines_seen:
                syntax_lines_seen.add(ln)
                findings.append(
                    RawFinding(
                        rule_id="ERR-INDENT-001",
                        source_tool="syntax",
                        line=ln,
                        end_line=ln,
                        message=f"Indentation error: {exc.msg}",
                        severity="high",
                        confidence="high",
                        cwe="CWE-710",
                        snippet=extract_snippet(source_code, ln),
                        enclosing_function="<module>",
                    )
                )
            if 1 <= ln <= len(probe_lines):
                probe_lines[ln - 1] = ""
            else:
                break
        except SyntaxError as exc:
            ln = int(exc.lineno or 1)
            if ln not in syntax_lines_seen:
                syntax_lines_seen.add(ln)
                findings.append(
                    RawFinding(
                        rule_id="ERR-SYNTAX-001",
                        source_tool="syntax",
                        line=ln,
                        end_line=ln,
                        message=f"Python syntax error: {exc.msg}",
                        severity="high",
                        confidence="high",
                        cwe="CWE-710",
                        snippet=extract_snippet(source_code, ln),
                        enclosing_function="<module>",
                    )
                )
            if 1 <= ln <= len(probe_lines):
                probe_lines[ln - 1] = ""
            else:
                break

    if tree is None:
        return findings

    # 3. Undefined identifier check & unreachable code check via Python AST
    defined_global: set[str] = set(_BUILTIN_NAMES)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                defined_global.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            defined_global.add(node.name)
        elif isinstance(node, ast.Assign):
            for tgt in node.targets:
                _collect_target_names(tgt, defined_global)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            defined_global.add(node.target.id)
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            defined_global.add(node.target.id)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            _collect_target_names(node.target, defined_global)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    _collect_target_names(item.optional_vars, defined_global)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            defined_global.add(node.name)

    _walk_scope_for_errors(tree, defined_global, tree, source_code, findings)
    return findings


def _collect_target_names(node: ast.AST, out: set[str]) -> None:
    if isinstance(node, ast.Name):
        out.add(node.id)
    elif isinstance(node, (ast.Tuple, ast.List)):
        for elt in node.elts:
            _collect_target_names(elt, out)
    elif isinstance(node, ast.Starred):
        _collect_target_names(node.value, out)


def _walk_scope_for_errors(
    node: ast.AST,
    known: set[str],
    root_tree: ast.AST,
    source_code: str,
    findings: list[RawFinding],
) -> None:
    # Check unreachable code inside statement lists
    for field_name in ("body", "orelse", "finalbody"):
        stmts = getattr(node, field_name, None)
        if isinstance(stmts, list):
            terminated = False
            for stmt in stmts:
                if terminated and isinstance(stmt, ast.stmt):
                    ln = int(getattr(stmt, "lineno", 1))
                    findings.append(
                        RawFinding(
                            rule_id="ERR-LOGIC-001",
                            source_tool="syntax",
                            line=ln,
                            end_line=ln,
                            message="Unreachable code after return/raise/break/continue",
                            severity="medium",
                            confidence="high",
                            cwe="CWE-561",
                            snippet=extract_snippet(source_code, ln),
                            enclosing_function=find_enclosing_function(root_tree, ln),
                        )
                    )
                    break
                if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                    terminated = True

    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        local_known = set(known)
        for arg in (
            *node.args.posonlyargs,
            *node.args.args,
            *node.args.kwonlyargs,
        ):
            local_known.add(arg.arg)
        if node.args.vararg:
            local_known.add(node.args.vararg.arg)
        if node.args.kwarg:
            local_known.add(node.args.kwarg.arg)
        for sub in ast.walk(node):
            if isinstance(sub, (ast.comprehension,)):
                _collect_target_names(sub.target, local_known)
            elif isinstance(sub, ast.NamedExpr):
                local_known.add(sub.target.id)
        for body_stmt in node.body:
            _walk_scope_for_errors(body_stmt, local_known, root_tree, source_code, findings)
        return

    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
        if node.id not in known:
            ln = int(getattr(node, "lineno", 1))
            suggestion = difflib.get_close_matches(node.id, sorted(known), n=1, cutoff=0.72)
            hint = f" — did you mean '{suggestion[0]}'?" if suggestion else ""
            findings.append(
                RawFinding(
                    rule_id="ERR-NAME-001",
                    source_tool="syntax",
                    line=ln,
                    end_line=ln,
                    message=f"Undefined name '{node.id}'{hint}",
                    severity="high",
                    confidence="high",
                    cwe="CWE-710",
                    snippet=extract_snippet(source_code, ln),
                    enclosing_function=find_enclosing_function(root_tree, ln),
                )
            )
        return

    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.comprehension,)):
            comp_known = set(known)
            _collect_target_names(child.target, comp_known)
            _walk_scope_for_errors(child, comp_known, root_tree, source_code, findings)
        elif isinstance(node, ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp):
            comp_known = set(known)
            for gen in node.generators:
                _collect_target_names(gen.target, comp_known)
            _walk_scope_for_errors(child, comp_known, root_tree, source_code, findings)
        else:
            _walk_scope_for_errors(child, known, root_tree, source_code, findings)


class SyntaxAndErrorAnalyzer(Analyzer):
    """Detects syntax errors, bracket mismatches, unclosed strings, typos, and logic errors."""

    name = "syntax"

    def __init__(self, language: str = "python") -> None:
        self.language = language

    async def analyze(
        self,
        file_path: Path,
        source_code: str,
        parsed_ast: ast.AST | None = None,
    ) -> tuple[list[RawFinding], AnalyzerResult]:
        _ = (file_path, parsed_ast)
        start = time.perf_counter()
        lines = source_code.splitlines()
        fn_lookup = [
            find_generic_enclosing_function(lines, i + 1) for i in range(max(1, len(lines)))
        ]

        findings: list[RawFinding] = []
        findings.extend(_scan_brackets_and_strings(source_code, self.language, fn_lookup))
        findings.extend(_scan_keyword_typos(source_code, self.language, fn_lookup))

        if self.language == "python":
            findings.extend(_scan_python_deep(source_code))

        # Deduplicate same line when both keyword/bracket and generic SyntaxError fire on same line
        seen_line_types: set[tuple[int, str]] = set()
        deduped: list[RawFinding] = []
        # Prefer specific bracket/string/keyword findings over generic ERR-SYNTAX-001
        priority = {
            "ERR-BRACKET-001": 5,
            "ERR-STRING-001": 5,
            "ERR-KEYWORD-001": 4,
            "ERR-INDENT-001": 3,
            "ERR-NAME-001": 3,
            "ERR-LOGIC-001": 2,
            "ERR-SYNTAX-001": 1,
        }
        findings.sort(key=lambda r: (-priority.get(r.rule_id, 0), r.line))
        for f in findings:
            if f.rule_id == "ERR-SYNTAX-001" and any(
                ln == f.line and rid in {"ERR-BRACKET-001", "ERR-STRING-001", "ERR-KEYWORD-001"}
                for ln, rid in seen_line_types
            ):
                continue
            if f.rule_id == "ERR-NAME-001" and (f.line, "ERR-KEYWORD-001") in seen_line_types:
                continue
            key = (f.line, f.rule_id)
            if key not in seen_line_types:
                seen_line_types.add(key)
                deduped.append(f)

        elapsed = int((time.perf_counter() - start) * 1000)
        return deduped, AnalyzerResult(
            name=self.name,
            version="1.0",
            ok=True,
            findings_count=len(deduped),
            ms=elapsed,
        )
