"""Deterministic offline fix templates for every core rule family (docs/09 §5)."""

import ast
import re
from dataclasses import dataclass

from app.domain.models import NormalisedFinding
from app.fixes.multi_lang_templates import propose_multilang_fix
from app.fixes.patcher import build_unified_diff, insert_imports_safely
from app.fixes.syntax_fixes import propose_syntax_error_fix


@dataclass(slots=True)
class TemplateFixResult:
    """Generated deterministic fix diff and user-facing reasoning."""

    diff: str
    reasoning: list[str]
    patched_code: str


def _leading_ws(line: str) -> str:
    return line[: len(line) - len(line.lstrip())]


def _strip_inline_comment(line: str) -> str:
    # Keep code clean while preserving indentation
    in_quote: str | None = None
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quote:
            escaped = True
            continue
        if ch in ('"', "'"):
            if in_quote == ch:
                in_quote = None
            elif in_quote is None:
                in_quote = ch
        elif ch == "#" and in_quote is None:
            return line[:idx].rstrip()
    return line.rstrip()


def _fix_hardcoded_secret(
    lines: list[str], line_idx: int
) -> tuple[list[str], list[str], list[str]] | None:
    line = lines[line_idx]
    indent = _leading_ws(line)
    code_only = _strip_inline_comment(line).strip()
    m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*['\"].*['\"]$", code_only)
    if not m:
        return None
    var_name = m.group(1)
    env_name = var_name.upper()
    new_lines = list(lines)
    new_lines[line_idx] = f'{indent}{var_name} = os.environ.get("{env_name}", "")'
    return (
        new_lines,
        ["import os"],
        [
            "Secrets written in source code leak through version control and backups.",
            (
                f'Reading {env_name} via os.environ.get("{env_name}", "") '
                "keeps credentials out of code and easy to rotate."
            ),
        ],
    )


def _extract_fstring_sql(expr: ast.JoinedStr) -> tuple[str, list[str]] | None:
    sql_parts: list[str] = []
    params: list[str] = []
    for val in expr.values:
        if isinstance(val, ast.Constant) and isinstance(val.value, str):
            sql_parts.append(val.value)
        elif isinstance(val, ast.FormattedValue):
            # Remove surrounding SQL single quotes around '?' placeholder if present
            if sql_parts and sql_parts[-1].endswith("'"):
                sql_parts[-1] = sql_parts[-1][:-1]
                strip_next_quote = True
            else:
                strip_next_quote = False
            sql_parts.append("?")
            params.append(ast.unparse(val.value))
            if strip_next_quote:
                # Marker handled on next constant
                sql_parts.append("__STRIP_QUOTE__")
        else:
            return None

    cleaned_parts: list[str] = []
    skip_leading_quote = False
    for part in sql_parts:
        if part == "__STRIP_QUOTE__":
            skip_leading_quote = True
            continue
        if skip_leading_quote and part.startswith("'"):
            part = part[1:]
        skip_leading_quote = False
        cleaned_parts.append(part)
    return "".join(cleaned_parts), params


def _fix_sqli(lines: list[str], line_idx: int) -> tuple[list[str], list[str], list[str]] | None:
    indent = _leading_ws(lines[line_idx])
    code_line = _strip_inline_comment(lines[line_idx]).strip()

    # Case 1: query = f"..." followed by cursor.execute(query)
    if line_idx + 1 < len(lines):
        next_line = _strip_inline_comment(lines[line_idx + 1]).strip()
        try:
            assign_ast = ast.parse(code_line).body[0]
            exec_ast = ast.parse(next_line).body[0]
            if (
                isinstance(assign_ast, ast.Assign)
                and isinstance(assign_ast.value, ast.JoinedStr)
                and isinstance(exec_ast, ast.Expr)
                and isinstance(exec_ast.value, ast.Call)
                and isinstance(exec_ast.value.func, ast.Attribute)
                and exec_ast.value.func.attr in {"execute", "executemany"}
            ):
                extracted = _extract_fstring_sql(assign_ast.value)
                if extracted is not None:
                    sql_template, params = extracted
                    recv = ast.unparse(exec_ast.value.func.value)
                    method = exec_ast.value.func.attr
                    tuple_str = f"({params[0]},)" if len(params) == 1 else f"({', '.join(params)})"
                    new_lines = list(lines)
                    new_lines[line_idx] = f'{indent}{recv}.{method}("{sql_template}", {tuple_str})'
                    del new_lines[line_idx + 1]
                    return (
                        new_lines,
                        [],
                        [
                            (
                                "SQL placeholders (?) keep query structure fixed "
                                "and send values separately."
                            ),
                            "Typed characters in user input can no longer alter the SQL command.",
                        ],
                    )
        except (SyntaxError, IndexError):
            pass

    # Case 2: inline cursor.execute(f"...")
    try:
        stmt = ast.parse(code_line).body[0]
        if (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Call)
            and isinstance(stmt.value.func, ast.Attribute)
            and stmt.value.func.attr in {"execute", "executemany"}
            and stmt.value.args
            and isinstance(stmt.value.args[0], ast.JoinedStr)
        ):
            extracted = _extract_fstring_sql(stmt.value.args[0])
            if extracted is not None:
                sql_template, params = extracted
                recv = ast.unparse(stmt.value.func.value)
                method = stmt.value.func.attr
                tuple_str = f"({params[0]},)" if len(params) == 1 else f"({', '.join(params)})"
                new_lines = list(lines)
                new_lines[line_idx] = f'{indent}{recv}.{method}("{sql_template}", {tuple_str})'
                return (
                    new_lines,
                    [],
                    [
                        "Parameterised queries separate SQL commands from user input.",
                    ],
                )
    except (SyntaxError, IndexError):
        pass

    return None


def _fix_command_injection(
    lines: list[str], line_idx: int
) -> tuple[list[str], list[str], list[str]] | None:
    line = lines[line_idx]
    indent = _leading_ws(line)
    code_only = _strip_inline_comment(line).strip()

    # Match return subprocess.check_output("ping -c 1 " + host, shell=True)
    m = re.match(
        r"^(return\s+)?subprocess\.([a-zA-Z_]+)\(\s*[\"']([^\"']+)[\"']\s*\+\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*shell\s*=\s*True\s*\)$",
        code_only,
    )
    if m:
        ret = m.group(1) or ""
        fn = m.group(2)
        cmd_prefix = m.group(3).strip().split()
        var_name = m.group(4)
        arg_list = "[" + ", ".join(f'"{part}"' for part in cmd_prefix) + f", {var_name}]"
        new_lines = list(lines)
        new_lines[line_idx] = f"{indent}{ret}subprocess.{fn}({arg_list}, shell=False)"
        return (
            new_lines,
            [],
            [
                "Passing arguments as a list with shell=False skips the system shell entirely.",
                "Metacharacters like ';', '|', or '$()' become plain text instead of commands.",
            ],
        )

    # Generic os.system("cmd " + var) -> subprocess.run([...], shell=False, check=True)
    m_os = re.match(
        r"^os\.system\(\s*[\"']([^\"']+)[\"']\s*\+\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)$",
        code_only,
    )
    if m_os:
        cmd_prefix = m_os.group(1).strip().split()
        var_name = m_os.group(2)
        arg_list = "[" + ", ".join(f'"{part}"' for part in cmd_prefix) + f", {var_name}]"
        new_lines = list(lines)
        new_lines[line_idx] = f"{indent}subprocess.run({arg_list}, shell=False, check=True)"
        return (
            new_lines,
            ["import subprocess"],
            [
                "Replaced os.system() with subprocess.run(..., shell=False) using an arg list.",
                "Without a shell, metacharacters in user input cannot chain extra commands.",
            ],
        )
    return None


def _fix_eval(lines: list[str], line_idx: int) -> tuple[list[str], list[str], list[str]] | None:
    line = lines[line_idx]
    code_only = _strip_inline_comment(line)
    if "eval(" not in code_only or "literal_eval(" in code_only:
        return None
    new_lines = list(lines)
    new_lines[line_idx] = re.sub(r"\beval\(", "ast.literal_eval(", code_only)
    return (
        new_lines,
        ["import ast"],
        [
            "ast.literal_eval() only parses Python data literals (strings, numbers, lists, dicts).",
            "Unlike eval(), it never calls functions or executes arbitrary Python code.",
        ],
    )


def _fix_pickle_import(
    lines: list[str], line_idx: int
) -> tuple[list[str], list[str], list[str]] | None:
    line = lines[line_idx]
    indent = _leading_ws(line)
    if re.match(r"^\s*import\s+pickle\b", line):
        new_lines = list(lines)
        new_lines[line_idx] = f"{indent}# Removed unsafe pickle import; use json for untrusted data"
        return (
            new_lines,
            ["import json"],
            [
                "Removing the pickle import prevents accidental unsafe binary deserialization.",
                "Use JSON for data exchange instead of Python object serialization.",
            ],
        )
    return None


def _fix_pickle_loads(
    lines: list[str], line_idx: int
) -> tuple[list[str], list[str], list[str]] | None:
    line = lines[line_idx]
    code_only = _strip_inline_comment(line)
    if "pickle.loads(" not in code_only and "pickle.load(" not in code_only:
        return None
    new_lines = list(lines)
    replaced = code_only.replace("pickle.loads(", "json.loads(").replace(
        "pickle.load(", "json.load("
    )
    new_lines[line_idx] = replaced
    return (
        new_lines,
        ["import json"],
        [
            "pickle can execute arbitrary Python functions while decoding untrusted bytes.",
            "json.loads() parses plain data only (callers must send JSON instead of pickle).",
        ],
    )


def _fix_yaml_load(
    lines: list[str], line_idx: int
) -> tuple[list[str], list[str], list[str]] | None:
    line = lines[line_idx]
    code_only = _strip_inline_comment(line)
    if "yaml.load(" not in code_only:
        return None
    new_lines = list(lines)
    new_lines[line_idx] = code_only.replace("yaml.load(", "yaml.safe_load(")
    return (
        new_lines,
        [],
        [
            "yaml.safe_load() restricts parsing to standard YAML data types.",
            "It blocks special YAML tags that can instantiate arbitrary Python objects.",
        ],
    )


def _fix_weak_hash(
    lines: list[str], line_idx: int
) -> tuple[list[str], list[str], list[str]] | None:
    line = lines[line_idx]
    indent = _leading_ws(line)
    code_only = _strip_inline_comment(line).strip()
    m = re.match(
        r"^(return\s+)?hashlib\.(?:md5|sha1)\(\s*([A-Za-z_][A-Za-z0-9_]*)\.encode\(\)\s*\)\.hexdigest\(\)$",
        code_only,
    )
    if m:
        ret = m.group(1) or ""
        var_name = m.group(2)
        new_lines = list(lines)
        kdf = f'hashlib.pbkdf2_hmac("sha256", {var_name}.encode(), os.urandom(16), 600_000).hex()'
        new_lines[line_idx] = f"{indent}{ret}{kdf}"
        return (
            new_lines,
            ["import os"],
            [
                "MD5 and SHA-1 are too fast for passwords and can be brute-forced on GPUs.",
                (
                    "pbkdf2_hmac with SHA-256, 600,000 iterations, and a random salt slows down "
                    "guessing (consider Argon2id for new systems)."
                ),
            ],
        )
    return None


def _fix_random(lines: list[str], line_idx: int) -> tuple[list[str], list[str], list[str]] | None:
    line = lines[line_idx]
    indent = _leading_ws(line)
    code_only = _strip_inline_comment(line).strip()
    if "random." not in code_only:
        return None
    ret = "return " if code_only.startswith("return ") else ""
    new_lines = list(lines)
    if "=" in code_only and not code_only.startswith("return "):
        lhs = code_only.split("=", 1)[0].strip()
        new_lines[line_idx] = f"{indent}{lhs} = secrets.token_urlsafe(32)"
    else:
        new_lines[line_idx] = f"{indent}{ret}secrets.token_urlsafe(32)"
    return (
        new_lines,
        ["import secrets"],
        [
            "Python's random module is predictable if outputs are observed.",
            "secrets.token_urlsafe(32) uses the OS cryptographic generator for unguessable tokens.",
        ],
    )


def _fix_path_traversal(
    lines: list[str], line_idx: int
) -> tuple[list[str], list[str], list[str]] | None:
    line = lines[line_idx]
    code_only = _strip_inline_comment(line)
    m = re.search(
        r"open\(\s*([\"'][^\"']+[\"'])\s*\+\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)",
        code_only,
    )
    if not m:
        return None
    base_dir = m.group(1).rstrip("/")
    if base_dir.endswith(('"', "'")):
        quote = base_dir[-1]
        base_dir = base_dir[:-1].rstrip("/") + quote
    var_name = m.group(2)
    replacement = f"open(os.path.join({base_dir}, os.path.basename({var_name})))"
    new_lines = list(lines)
    new_lines[line_idx] = code_only[: m.start()] + replacement + code_only[m.end() :]
    return (
        new_lines,
        ["import os"],
        [
            "os.path.basename() strips directory segments such as '../' from the filename.",
            "Combining it with os.path.join() confines file reads to the intended folder.",
        ],
    )


def _fix_template_xss(
    lines: list[str], line_idx: int
) -> tuple[list[str], list[str], list[str]] | None:
    line = lines[line_idx]
    code_only = _strip_inline_comment(line)
    m = re.search(
        r"render_template_string\(\s*[\"']([^\"']*)[\"']\s*\+\s*([A-Za-z_][A-Za-z0-9_]*)\s*\+\s*[\"']([^\"']*)[\"']\s*\)",
        code_only,
    )
    if not m:
        return None
    prefix, var_name, suffix = m.group(1), m.group(2), m.group(3)
    replacement = (
        f'render_template_string("{prefix}{{{{ {var_name} }}}}{suffix}", {var_name}={var_name})'
    )
    new_lines = list(lines)
    new_lines[line_idx] = code_only[: m.start()] + replacement + code_only[m.end() :]
    return (
        new_lines,
        [],
        [
            "Static Jinja templates with named parameters enable HTML auto-escaping.",
            "User input can no longer inject template expressions or browser scripts.",
        ],
    )


def _fix_tls_and_timeout(
    lines: list[str], line_idx: int
) -> tuple[list[str], list[str], list[str]] | None:
    line = lines[line_idx]
    code_only = _strip_inline_comment(line)
    if "requests." not in code_only:
        return None
    updated = code_only.replace("verify=False", "verify=True")
    if "timeout=" not in updated:
        updated = re.sub(
            r"(requests\.[a-zA-Z_]+\([^)]*)\)",
            r"\1, timeout=10)",
            updated,
            count=1,
        )
    if updated == code_only:
        return None
    new_lines = list(lines)
    new_lines[line_idx] = updated
    return (
        new_lines,
        [],
        [
            "Setting verify=True checks the server's TLS certificate against trusted CAs.",
            "Adding timeout=10 prevents slow external endpoints from hanging application workers.",
        ],
    )


def _fix_flask_debug_host(
    lines: list[str], line_idx: int
) -> tuple[list[str], list[str], list[str]] | None:
    line = lines[line_idx]
    code_only = _strip_inline_comment(line)
    if ".run(" not in code_only:
        return None
    updated = (
        code_only.replace("debug=True", "debug=False")
        .replace('"0.0.0.0"', '"127.0.0.1"')
        .replace("'0.0.0.0'", "'127.0.0.1'")
    )
    if updated == code_only:
        return None
    new_lines = list(lines)
    new_lines[line_idx] = updated
    return (
        new_lines,
        [],
        [
            "Setting debug=False disables Flask's interactive error debugger console.",
            "Binding to 127.0.0.1 avoids exposing development servers to untrusted networks.",
        ],
    )


def propose_template_fix(
    finding: NormalisedFinding,
    source_code: str,
) -> TemplateFixResult | None:
    """Generate a deterministic unified diff and reasoning for known rule families."""
    lines = source_code.splitlines()
    line_idx = finding.line - 1
    if line_idx < 0 or line_idx >= len(lines):
        return None

    rule = finding.rule_id
    cwe = finding.cwe

    if rule.startswith("ERR-"):
        syn = propose_syntax_error_fix(rule, finding.title, finding.language, lines, line_idx)
        if syn is None:
            return None
        syn_lines, syn_reasoning = syn
        trailing_nl = "\n" if source_code.endswith("\n") else ""
        modified_code = "\n".join(syn_lines) + trailing_nl
        if modified_code == source_code:
            return None
        diff = build_unified_diff(source_code, modified_code, finding.file)
        if not diff:
            return None
        return TemplateFixResult(diff=diff, reasoning=syn_reasoning, patched_code=modified_code)

    if finding.language != "python":
        ml = propose_multilang_fix(rule, cwe, finding.language, lines, line_idx)
        if ml is None:
            return None
        ml_lines, ml_reasoning = ml
        trailing_nl = "\n" if source_code.endswith("\n") else ""
        modified_code = "\n".join(ml_lines) + trailing_nl
        if modified_code == source_code:
            return None
        diff = build_unified_diff(source_code, modified_code, finding.file)
        if not diff:
            return None
        return TemplateFixResult(diff=diff, reasoning=ml_reasoning, patched_code=modified_code)

    candidate: tuple[list[str], list[str], list[str]] | None = None
    if rule in {"tp-hardcoded-secret", "AST-002", "B105", "B106", "B107"} or cwe == "CWE-798":
        candidate = _fix_hardcoded_secret(lines, line_idx)
    elif rule in {"B608", "AST-001"} or cwe == "CWE-89":
        candidate = _fix_sqli(lines, line_idx)
    elif rule in {"B602", "B605", "AST-004"} or cwe == "CWE-78":
        candidate = _fix_command_injection(lines, line_idx)
    elif rule in {"B307", "AST-006"}:
        candidate = _fix_eval(lines, line_idx)
    elif rule == "B403":
        candidate = _fix_pickle_import(lines, line_idx)
    elif rule in {"B301", "AST-008"}:
        candidate = _fix_pickle_loads(lines, line_idx)
    elif rule in {"B506", "AST-009"}:
        candidate = _fix_yaml_load(lines, line_idx)
    elif rule in {"B324", "AST-003"} or cwe == "CWE-327":
        candidate = _fix_weak_hash(lines, line_idx)
    elif rule in {"B311", "AST-010"} or cwe == "CWE-330":
        candidate = _fix_random(lines, line_idx)
    elif rule in {"tp-path-traversal-open", "AST-013"} or cwe == "CWE-22":
        candidate = _fix_path_traversal(lines, line_idx)
    elif rule in {"tp-flask-template-string-concat", "AST-014"} or cwe == "CWE-79":
        candidate = _fix_template_xss(lines, line_idx)
    elif rule in {"B501", "AST-011", "B113"} or cwe in {"CWE-295", "CWE-400"}:
        candidate = _fix_tls_and_timeout(lines, line_idx)
    elif rule in {"B201", "AST-012", "B104"} or cwe in {"CWE-489", "CWE-605"}:
        candidate = _fix_flask_debug_host(lines, line_idx)

    if candidate is None:
        return None

    new_lines, extra_imports, reasoning = candidate
    trailing_nl = "\n" if source_code.endswith("\n") else ""
    modified_body = "\n".join(new_lines) + trailing_nl
    modified_code = insert_imports_safely(modified_body, extra_imports)
    if modified_code == source_code:
        return None

    try:
        ast.parse(modified_code)
    except SyntaxError:
        return None

    diff = build_unified_diff(source_code, modified_code, finding.file)
    if not diff:
        return None
    return TemplateFixResult(diff=diff, reasoning=reasoning, patched_code=modified_code)
