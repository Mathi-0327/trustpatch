"""Deterministic offline fix templates for non-Python languages."""

import re


def propose_multilang_fix(
    rule_id: str,
    cwe: str,
    language: str,
    lines: list[str],
    line_idx: int,
) -> tuple[list[str], list[str]] | None:
    """Return (updated_lines, reasoning) for common non-Python vulnerabilities."""
    line = lines[line_idx]
    indent = line[: len(line) - len(line.lstrip())]
    new_lines = list(lines)

    # Hard-coded secret assignment across JS/TS/Go/Java/PHP/Ruby/C#/Rust
    if rule_id in {"GEN-SECRET-002", "GEN-SECRET-001"} or cwe == "CWE-798":
        m = re.match(
            r"^\s*(?:const|let|var|final|String|public\s+static\s+\w+\s+)?"
            r"([A-Za-z_$][A-Za-z0-9_]*)\s*(?::=|=|:)\s*[\"'][^\"']+[\"']\s*;?\s*(?://.*|#.*)?$",
            line,
        )
        if m:
            var_name = m.group(1)
            env_name = var_name.lstrip("$").upper()
            semi = ";" if line.rstrip().endswith(";") else ""
            if language in {"javascript", "typescript"}:
                prefix = "const " if "const " in line else ("let " if "let " in line else "")
                new_lines[line_idx] = (
                    f'{indent}{prefix}{var_name} = process.env.{env_name} ?? ""{semi}'
                )
            elif language == "go":
                op = ":=" if ":=" in line else "="
                new_lines[line_idx] = f'{indent}{var_name} {op} os.Getenv("{env_name}")'
            elif language == "java":
                new_lines[line_idx] = f'{indent}String {var_name} = System.getenv("{env_name}");'
            elif language == "php":
                new_lines[line_idx] = f'{indent}{var_name} = getenv("{env_name}");'
            elif language == "ruby":
                new_lines[line_idx] = f'{indent}{var_name} = ENV.fetch("{env_name}", "")'
            elif language == "csharp":
                new_lines[line_idx] = (
                    f'{indent}var {var_name} = Environment.GetEnvironmentVariable("{env_name}");'
                )
            else:
                return None
            return (
                new_lines,
                [
                    (
                        f"Reads {env_name} from environment configuration instead of storing "
                        "a secret literal in code."
                    ),
                    "Keeps credentials out of version control and allows instant rotation.",
                ],
            )

    # TLS verification disabled
    if rule_id in {"GEN-TLS-001", "tp-go-tls-insecure"} or cwe == "CWE-295":
        updated = (
            line.replace("rejectUnauthorized: false", "rejectUnauthorized: true")
            .replace("rejectUnauthorized:false", "rejectUnauthorized: true")
            .replace("InsecureSkipVerify: true", "InsecureSkipVerify: false")
            .replace("InsecureSkipVerify:true", "InsecureSkipVerify: false")
            .replace("CURLOPT_SSL_VERIFYPEER, false", "CURLOPT_SSL_VERIFYPEER, true")
        )
        updated = re.sub(r"\s+(?:-k|--insecure)\b", "", updated)
        if updated != line:
            new_lines[line_idx] = updated
            return (
                new_lines,
                [
                    "Re-enables strict TLS certificate verification so attackers cannot "
                    "impersonate servers."
                ],
            )

    # Weak hashes MD5 / SHA1
    if rule_id in {"GEN-HASH-001", "tp-js-weak-hash"} or cwe == "CWE-327":
        updated = (
            re.sub(
                r"createHash\(\s*[\"'](?:md5|sha1)[\"']\s*\)",
                'createHash("sha256")',
                line,
            )
            .replace('MessageDigest.getInstance("MD5")', 'MessageDigest.getInstance("SHA-256")')
            .replace('MessageDigest.getInstance("SHA-1")', 'MessageDigest.getInstance("SHA-256")')
            .replace("md5.New()", "sha256.New()")
            .replace("sha1.New()", "sha256.New()")
        )
        if updated != line:
            new_lines[line_idx] = updated
            return (
                new_lines,
                [
                    "Replaces broken MD5/SHA-1 with SHA-256 "
                    "(use Argon2/bcrypt/scrypt for passwords)."
                ],
            )

    # Insecure randomness
    if rule_id == "GEN-RAND-001" or cwe == "CWE-330":
        updated = line
        if language in {"javascript", "typescript"} and "Math.random()" in line:
            updated = line.replace("Math.random()", "crypto.randomUUID()")
        elif language == "java" and "new Random(" in line:
            updated = line.replace("new Random(", "new SecureRandom(")
        if updated != line:
            new_lines[line_idx] = updated
            return (
                new_lines,
                ["Replaces predictable pseudo-randomness with a cryptographic generator."],
            )

    # JS eval() -> JSON.parse()
    if rule_id in {"GEN-EVAL-001", "tp-js-eval"} and language in {"javascript", "typescript"}:
        if "eval(" in line:
            new_lines[line_idx] = re.sub(r"\beval\(", "JSON.parse(", line)
            return (
                new_lines,
                ["JSON.parse() parses structured JSON safely without executing JavaScript."],
            )

    # JS innerHTML -> textContent
    if rule_id in {"GEN-XSS-001", "tp-js-xss-innerhtml"} and ".innerHTML" in line:
        new_lines[line_idx] = line.replace(".innerHTML", ".textContent")
        return (
            new_lines,
            ["textContent inserts plain text instead of parsing HTML tags or scripts."],
        )

    # C/C++ gets(buf) -> fgets(buf, sizeof(buf), stdin)
    if rule_id in {"GEN-MEM-001", "tp-c-unsafe-gets-strcpy"}:
        m_gets = re.search(r"\bgets\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)", line)
        if m_gets:
            buf = m_gets.group(1)
            new_lines[line_idx] = re.sub(
                r"\bgets\(\s*[A-Za-z_][A-Za-z0-9_]*\s*\)",
                f"fgets({buf}, sizeof({buf}), stdin)",
                line,
            )
            return (
                new_lines,
                ["fgets() enforces buffer bounds and prevents stack buffer overflow."],
            )

    # Bind 0.0.0.0 / debug=true
    if rule_id == "GEN-BIND-001" or cwe == "CWE-605":
        updated = (
            line.replace('"0.0.0.0"', '"127.0.0.1"')
            .replace("'0.0.0.0'", "'127.0.0.1'")
            .replace("APP_DEBUG=true", "APP_DEBUG=false")
            .replace("debug: true", "debug: false")
        )
        if updated != line:
            new_lines[line_idx] = updated
            return (
                new_lines,
                ["Restricts binding to localhost and disables debug flags in production."],
            )

    return None
