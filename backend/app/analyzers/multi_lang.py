"""Multi-language deterministic static pattern analyzer (never executes submitted code)."""

import ast
import re
import time
from dataclasses import dataclass
from pathlib import Path

from app.analyzers.base import Analyzer
from app.domain.models import AnalyzerResult, RawFinding


@dataclass(frozen=True, slots=True)
class MultiLangRule:
    """Deterministic static pattern rule for one or more languages."""

    rule_id: str
    cwe: str
    owasp: str
    severity: str
    confidence: str
    message: str
    pattern: re.Pattern[str]
    languages: frozenset[str] | None = None  # None means all languages


_COMMENT_PREFIXES = ("//", "#", "/*", "*", "--")

_RULES: tuple[MultiLangRule, ...] = (
    MultiLangRule(
        rule_id="GEN-SECRET-001",
        cwe="CWE-798",
        owasp="A07:2021-Identification and Authentication Failures",
        severity="critical",
        confidence="high",
        message="Hard-coded API key, token, or private key literal",
        pattern=re.compile(
            r"(?:AKIA[0-9A-Z]{16}|sk_live_[A-Za-z0-9]{12,}|ghp_[A-Za-z0-9]{20,}|"
            r"AIza[0-9A-Za-z_-]{20,}|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|"
            r"[a-zA-Z][a-zA-Z0-9+.-]*://[^:\s/'\"]+:[^@\s/'\"]+@)"
        ),
    ),
    MultiLangRule(
        rule_id="GEN-SECRET-002",
        cwe="CWE-798",
        owasp="A07:2021-Identification and Authentication Failures",
        severity="critical",
        confidence="high",
        message="Hard-coded password, secret, or API key assignment",
        pattern=re.compile(
            r"(?i)\b[A-Za-z0-9_]*(?:api[_-]?key|secret|token|passwd|password|pwd|access[_-]?key)\b"
            r"\s*(?::=|=|:)\s*([\"'])(?:(?!\1).){8,}\1"
        ),
    ),
    MultiLangRule(
        rule_id="GEN-CMDI-001",
        cwe="CWE-78",
        owasp="A03:2021-Injection",
        severity="critical",
        confidence="high",
        message="Potentially unsafe OS command execution",
        pattern=re.compile(
            r"(?:\bchild_process\.exec(?:Sync)?\s*\(|\bexecSync\s*\(|"
            r"(?<!\.)\bexec\s*\(\s*[\"'`]|"
            r"Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\(|"
            r"exec\.Command\s*\(\s*\"(?:sh|bash|cmd)\"\s*,\s*\"(?:-c|/c)\"|"
            r"\b(?:shell_exec|passthru|proc_open|popen|system)\s*\(|"
            r"`\$\{[^}]+\}`)"
        ),
        languages=frozenset(
            {"javascript", "typescript", "java", "go", "c", "cpp", "csharp", "php", "ruby", "shell"}
        ),
    ),
    MultiLangRule(
        rule_id="GEN-SQLI-001",
        cwe="CWE-89",
        owasp="A03:2021-Injection",
        severity="high",
        confidence="medium",
        message="SQL query constructed dynamically with string concatenation or interpolation",
        pattern=re.compile(
            r"(?i)(?:\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n;]{0,80}"
            r"(?:\+\s*[A-Za-z_$]|\$\{[^}]+\}|\.\s*\$[A-Za-z_]|%[sd]))|"
            r"(?:executeQuery\s*\([^\n;]*\+|fmt\.Sprintf\s*\(\s*\"[^\"]*(?:SELECT|INSERT|UPDATE|DELETE))"
        ),
        languages=frozenset(
            {
                "javascript",
                "typescript",
                "java",
                "go",
                "csharp",
                "php",
                "ruby",
                "rust",
                "sql",
                "other",
            }
        ),
    ),
    MultiLangRule(
        rule_id="GEN-XSS-001",
        cwe="CWE-79",
        owasp="A03:2021-Injection",
        severity="high",
        confidence="high",
        message="Unescaped HTML/DOM injection sink (XSS risk)",
        pattern=re.compile(
            r"(?:\.innerHTML\s*=|\.outerHTML\s*=|\bdocument\.write(?:ln)?\s*\(|"
            r"dangerouslySetInnerHTML|\bv-html\s*=|echo\s+\$_(?:GET|POST|REQUEST))"
        ),
        languages=frozenset({"javascript", "typescript", "php", "other"}),
    ),
    MultiLangRule(
        rule_id="GEN-EVAL-001",
        cwe="CWE-95",
        owasp="A03:2021-Injection",
        severity="high",
        confidence="high",
        message="Dynamic code evaluation (eval / Function / code-exec sink)",
        pattern=re.compile(
            r"(?:\beval\s*\(|\bnew\s+Function\s*\(|"
            r"(?:setTimeout|setInterval)\s*\(\s*[\"']|"
            r"\b(?:instance_eval|class_eval|module_eval)\b)"
        ),
        languages=frozenset({"javascript", "typescript", "php", "ruby", "shell", "other"}),
    ),
    MultiLangRule(
        rule_id="GEN-DESER-001",
        cwe="CWE-502",
        owasp="A08:2021-Software and Data Integrity Failures",
        severity="high",
        confidence="high",
        message="Unsafe deserialization of untrusted data",
        pattern=re.compile(
            r"(?:\bObjectInputStream\b|\bunserialize\s*\(|\bMarshal\.load\s*\(|"
            r"\bBinaryFormatter\b|\byaml\.load\s*\()"
        ),
        languages=frozenset({"javascript", "typescript", "java", "csharp", "php", "ruby"}),
    ),
    MultiLangRule(
        rule_id="GEN-PATH-001",
        cwe="CWE-22",
        owasp="A01:2021-Broken Access Control",
        severity="high",
        confidence="medium",
        message="File path built dynamically from request/user input (path traversal risk)",
        pattern=re.compile(
            r"(?:(?:readFile(?:Sync)?|createReadStream|sendFile|Paths\.get|os\.Open|fopen)\s*\([^\n;]*(?:\+|\$\{)|"
            r"(?:include|require)(?:_once)?\s*\(?\s*\$_(?:GET|POST|REQUEST))"
        ),
        languages=frozenset({"javascript", "typescript", "java", "go", "php", "ruby", "csharp"}),
    ),
    MultiLangRule(
        rule_id="GEN-TLS-001",
        cwe="CWE-295",
        owasp="A02:2021-Cryptographic Failures",
        severity="high",
        confidence="high",
        message="TLS/SSL certificate verification disabled",
        pattern=re.compile(
            r"(?:rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|"
            r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0|"
            r"CURLOPT_SSL_VERIFYPEER\s*,\s*false|SSL_VERIFY_NONE|"
            r"\bcurl\s+(?:[^\n]*\s)?(?:-k|--insecure)\b)"
        ),
    ),
    MultiLangRule(
        rule_id="GEN-HASH-001",
        cwe="CWE-327",
        owasp="A02:2021-Cryptographic Failures",
        severity="high",
        confidence="high",
        message="Weak or broken cryptographic hash/cipher algorithm (MD5/SHA-1/DES/RC4)",
        pattern=re.compile(
            r"(?:createHash\s*\(\s*[\"'](?:md5|sha1)[\"']\s*\)|"
            r"MessageDigest\.getInstance\s*\(\s*[\"'](?:MD5|SHA-?1)[\"']\s*\)|"
            r"\b(?:md5|sha1)\.(?:New|Sum)\s*\(|\b(?:md5|sha1)\s*\(\$|"
            r"Digest::(?:MD5|SHA1)\b|\bMD5\.Create\s*\()"
        ),
        languages=frozenset(
            {"javascript", "typescript", "java", "go", "csharp", "php", "ruby", "rust", "c", "cpp"}
        ),
    ),
    MultiLangRule(
        rule_id="GEN-RAND-001",
        cwe="CWE-330",
        owasp="A02:2021-Cryptographic Failures",
        severity="medium",
        confidence="medium",
        message="Non-cryptographic pseudo-random generator used",
        pattern=re.compile(
            r"(?:\bMath\.random\s*\(\s*\)|\bnew\s+(?:java\.util\.)?Random\s*\(|"
            r"\"math/rand\"|\bmt_rand\s*\(|\brand\s*\(\s*\))"
        ),
        languages=frozenset(
            {"javascript", "typescript", "java", "go", "php", "c", "cpp", "csharp"}
        ),
    ),
    MultiLangRule(
        rule_id="GEN-MEM-001",
        cwe="CWE-120",
        owasp="A03:2021-Injection",
        severity="high",
        confidence="high",
        message="Unsafe C/C++ buffer operation without bounds checking",
        pattern=re.compile(r"\b(?:gets|strcpy|strcat|sprintf|vsprintf)\s*\("),
        languages=frozenset({"c", "cpp"}),
    ),
    MultiLangRule(
        rule_id="GEN-RUST-001",
        cwe="CWE-119",
        owasp="A05:2021-Security Misconfiguration",
        severity="medium",
        confidence="low",
        message="Rust unsafe block bypasses compiler memory safety checks",
        pattern=re.compile(r"\bunsafe\s*\{"),
        languages=frozenset({"rust"}),
    ),
    MultiLangRule(
        rule_id="GEN-BIND-001",
        cwe="CWE-605",
        owasp="A05:2021-Security Misconfiguration",
        severity="medium",
        confidence="medium",
        message="Service binds to all interfaces (0.0.0.0) or enables debug mode",
        pattern=re.compile(r"(?:0\.0\.0\.0|\bAPP_DEBUG\s*=\s*true\b|\bdebug\s*:\s*true\b)"),
    ),
)

_FN_DECL_RE = re.compile(
    r"(?:function\s+([A-Za-z_][A-Za-z0-9_]*)|"
    r"\bfunc\s+(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)|"
    r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)|"
    r"\b(?:public|private|protected|static|async)\s+(?:[A-Za-z0-9_<>\[\]]+\s+)+([A-Za-z_][A-Za-z0-9_]*)\s*\()"
)


def find_generic_enclosing_function(lines: list[str], target_line: int) -> str:
    """Best-effort scan upwards for a function/method declaration."""
    for idx in range(min(target_line - 1, len(lines) - 1), -1, -1):
        m = _FN_DECL_RE.search(lines[idx])
        if m:
            for grp in m.groups():
                if grp:
                    return grp
    return "<module>"


class GenericPatternAnalyzer(Analyzer):
    """Deterministic cross-language pattern analyzer working offline across all languages."""

    name = "pattern"

    def __init__(self, language: str = "other") -> None:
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
        findings: list[RawFinding] = []

        for line_no, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(_COMMENT_PREFIXES):
                continue

            for rule in _RULES:
                if rule.languages is not None and self.language not in rule.languages:
                    continue
                if rule.pattern.search(raw_line):
                    findings.append(
                        RawFinding(
                            rule_id=rule.rule_id,
                            source_tool=self.name,
                            line=line_no,
                            end_line=line_no,
                            message=rule.message,
                            severity=rule.severity,
                            confidence=rule.confidence,
                            cwe=rule.cwe,
                            owasp=rule.owasp,
                            snippet=stripped,
                            enclosing_function=find_generic_enclosing_function(lines, line_no),
                        )
                    )

        elapsed = int((time.perf_counter() - start) * 1000)
        return findings, AnalyzerResult(
            name=self.name,
            version="1.0",
            ok=True,
            findings_count=len(findings),
            ms=elapsed,
        )
