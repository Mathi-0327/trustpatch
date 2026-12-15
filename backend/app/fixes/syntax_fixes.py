"""Deterministic offline fixes for syntax, bracket, string, and typo errors."""

import re


def _split_code_and_comment(line: str, language: str) -> tuple[str, str]:
    """Split a source line into (code_part, trailing_whitespace_and_comment)."""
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
        elif in_quote is None:
            if hash_comment and ch == "#":
                code = line[:idx].rstrip()
                tail = line[len(code) :]
                return code, tail
            if slash_comment and ch == "/" and idx + 1 < len(line) and line[idx + 1] == "/":
                code = line[:idx].rstrip()
                tail = line[len(code) :]
                return code, tail
    code = line.rstrip()
    return code, line[len(code) :]


def propose_syntax_error_fix(
    rule_id: str,
    title: str,
    language: str,
    lines: list[str],
    line_idx: int,
) -> tuple[list[str], list[str]] | None:
    """Generate deterministic line replacement for ERR-* syntax/typo/bracket findings."""
    line = lines[line_idx]
    new_lines = list(lines)

    # 1. Misspelled keyword typo: "Misspelled keyword 'X' -> did you mean 'Y'?"
    if rule_id == "ERR-KEYWORD-001":
        m = re.search(r"Misspelled keyword '([^']+)' -> did you mean '([^']+)'", title)
        if m:
            bad, good = m.group(1), m.group(2)
            code, tail = _split_code_and_comment(line, language)
            replaced = re.sub(rf"\b{re.escape(bad)}\b", good, code, count=1)
            if replaced != code:
                new_lines[line_idx] = replaced + tail
                return (
                    new_lines,
                    [f"Corrected misspelled keyword '{bad}' to '{good}'."],
                )

    # 2. Undefined identifier with close match: "Undefined name 'X' — did you mean 'Y'?"
    if rule_id == "ERR-NAME-001":
        m = re.search(r"Undefined name '([^']+)' — did you mean '([^']+)'", title)
        if m:
            bad, good = m.group(1), m.group(2)
            code, tail = _split_code_and_comment(line, language)
            replaced = re.sub(rf"\b{re.escape(bad)}\b", good, code, count=1)
            if replaced != code:
                new_lines[line_idx] = replaced + tail
                return (
                    new_lines,
                    [f"Replaced undefined identifier '{bad}' with '{good}'."],
                )

    # 3. Unclosed or unexpected bracket
    if rule_id == "ERR-BRACKET-001":
        m_unclosed = re.search(r"Unclosed '([(\[{])' on line \d+ — missing '([)\]}])'", title)
        if m_unclosed:
            close_ch = m_unclosed.group(2)
            code, tail = _split_code_and_comment(line, language)
            if code.endswith((";", ":")):
                fixed_code = code[:-1] + close_ch + code[-1]
            else:
                fixed_code = code + close_ch
            new_lines[line_idx] = fixed_code + tail
            return (
                new_lines,
                [f"Added missing closing bracket '{close_ch}' to balance the expression."],
            )

        m_extra = re.search(r"Unexpected closing '([)\]}])'", title)
        if m_extra:
            extra_ch = m_extra.group(1)
            code, tail = _split_code_and_comment(line, language)
            pos = code.rfind(extra_ch)
            if pos != -1:
                new_lines[line_idx] = code[:pos] + code[pos + 1 :] + tail
                return (
                    new_lines,
                    [f"Removed unmatched closing bracket '{extra_ch}'."],
                )

    # 4. Unclosed string literal
    if rule_id == "ERR-STRING-001":
        m_str = re.search(r"Unclosed string literal \(([\"'])\)", title)
        if m_str:
            quote = m_str.group(1)
            code, tail = _split_code_and_comment(line, language)
            if code.endswith((")", "]", ";", ":")):
                # Close quote right before trailing delimiter if it appears balanced otherwise
                fixed_code = code[:-1] + quote + code[-1]
            else:
                fixed_code = code + quote
            new_lines[line_idx] = fixed_code + tail
            return (
                new_lines,
                [f"Closed the unterminated string literal with {quote}."],
            )

    # 5. Missing ':' on Python header
    if rule_id == "ERR-SYNTAX-001" and "Missing ':'" in title:
        code, tail = _split_code_and_comment(line, language)
        if not code.endswith(":"):
            new_lines[line_idx] = code + ":" + tail
            return (
                new_lines,
                ["Added required ':' at the end of the Python statement header."],
            )

    # 6. Unreachable code
    if rule_id == "ERR-LOGIC-001":
        indent = line[: len(line) - len(line.lstrip())]
        new_lines[line_idx] = f"{indent}# Removed unreachable statement: {line.strip()}"
        return (
            new_lines,
            ["Commented out unreachable code that could never execute after return/raise."],
        )

    return None
