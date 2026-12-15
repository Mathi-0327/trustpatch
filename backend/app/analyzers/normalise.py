"""Normalisation, deduplication, and fingerprint computation (docs/06 & docs/09)."""

import hashlib
import re
from dataclasses import dataclass

from app.domain.enums import SEVERITY_RANK, Confidence, Severity
from app.domain.models import NormalisedFinding, RawFinding


@dataclass(frozen=True, slots=True)
class RuleNormSpec:
    """Canonical metadata override for a rule ID."""

    title: str
    cwe: str
    severity: Severity
    category: str
    owasp: str = "A03:2021-Injection"


# Exact normalisation table from docs/09_DETECTION_RULES.md §2
RULE_NORMALISATION_TABLE: dict[str, RuleNormSpec] = {
    "B608": RuleNormSpec(
        "SQL injection via string-built query",
        "CWE-89",
        Severity.HIGH,
        "injection",
        "A03:2021-Injection",
    ),
    "AST-001": RuleNormSpec(
        "SQL injection via string-built query",
        "CWE-89",
        Severity.HIGH,
        "injection",
        "A03:2021-Injection",
    ),
    "B602": RuleNormSpec(
        "Command injection (shell=True / os.system)",
        "CWE-78",
        Severity.CRITICAL,
        "injection",
        "A03:2021-Injection",
    ),
    "B605": RuleNormSpec(
        "Command injection (shell=True / os.system)",
        "CWE-78",
        Severity.CRITICAL,
        "injection",
        "A03:2021-Injection",
    ),
    "AST-004": RuleNormSpec(
        "Command injection (shell=True / os.system)",
        "CWE-78",
        Severity.CRITICAL,
        "injection",
        "A03:2021-Injection",
    ),
    "B307": RuleNormSpec(
        "Dangerous eval() on dynamic input",
        "CWE-95",
        Severity.HIGH,
        "injection",
        "A03:2021-Injection",
    ),
    "AST-006": RuleNormSpec(
        "Dangerous eval() on dynamic input",
        "CWE-95",
        Severity.HIGH,
        "injection",
        "A03:2021-Injection",
    ),
    "B102": RuleNormSpec(
        "exec() of dynamic code", "CWE-95", Severity.HIGH, "injection", "A03:2021-Injection"
    ),
    "AST-007": RuleNormSpec(
        "exec() of dynamic code", "CWE-95", Severity.HIGH, "injection", "A03:2021-Injection"
    ),
    "B301": RuleNormSpec(
        "Unsafe deserialization (pickle)",
        "CWE-502",
        Severity.HIGH,
        "deserialization",
        "A08:2021-Software and Data Integrity Failures",
    ),
    "B403": RuleNormSpec(
        "Unsafe deserialization (pickle)",
        "CWE-502",
        Severity.MEDIUM,
        "deserialization",
        "A08:2021-Software and Data Integrity Failures",
    ),
    "AST-008": RuleNormSpec(
        "Unsafe deserialization (pickle)",
        "CWE-502",
        Severity.HIGH,
        "deserialization",
        "A08:2021-Software and Data Integrity Failures",
    ),
    "B506": RuleNormSpec(
        "Unsafe YAML load",
        "CWE-502",
        Severity.HIGH,
        "deserialization",
        "A08:2021-Software and Data Integrity Failures",
    ),
    "AST-009": RuleNormSpec(
        "Unsafe YAML load",
        "CWE-502",
        Severity.HIGH,
        "deserialization",
        "A08:2021-Software and Data Integrity Failures",
    ),
    "B324": RuleNormSpec(
        "Weak hash (MD5/SHA-1)",
        "CWE-327",
        Severity.HIGH,
        "crypto",
        "A02:2021-Cryptographic Failures",
    ),
    "AST-003": RuleNormSpec(
        "Weak hash (MD5/SHA-1)",
        "CWE-327",
        Severity.HIGH,
        "crypto",
        "A02:2021-Cryptographic Failures",
    ),
    "B311": RuleNormSpec(
        "Predictable random for security use",
        "CWE-330",
        Severity.MEDIUM,
        "crypto",
        "A02:2021-Cryptographic Failures",
    ),
    "AST-010": RuleNormSpec(
        "Predictable random for security use",
        "CWE-330",
        Severity.MEDIUM,
        "crypto",
        "A02:2021-Cryptographic Failures",
    ),
    "B105": RuleNormSpec(
        "Hard-coded password",
        "CWE-798",
        Severity.HIGH,
        "secrets",
        "A07:2021-Identification and Authentication Failures",
    ),
    "B106": RuleNormSpec(
        "Hard-coded password",
        "CWE-798",
        Severity.HIGH,
        "secrets",
        "A07:2021-Identification and Authentication Failures",
    ),
    "B107": RuleNormSpec(
        "Hard-coded password",
        "CWE-798",
        Severity.HIGH,
        "secrets",
        "A07:2021-Identification and Authentication Failures",
    ),
    "tp-hardcoded-secret": RuleNormSpec(
        "Hard-coded secret / API key",
        "CWE-798",
        Severity.CRITICAL,
        "secrets",
        "A07:2021-Identification and Authentication Failures",
    ),
    "AST-002": RuleNormSpec(
        "Hard-coded secret / API key",
        "CWE-798",
        Severity.CRITICAL,
        "secrets",
        "A07:2021-Identification and Authentication Failures",
    ),
    "B501": RuleNormSpec(
        "TLS certificate verification disabled",
        "CWE-295",
        Severity.HIGH,
        "crypto/transport",
        "A02:2021-Cryptographic Failures",
    ),
    "AST-011": RuleNormSpec(
        "TLS certificate verification disabled",
        "CWE-295",
        Severity.HIGH,
        "crypto/transport",
        "A02:2021-Cryptographic Failures",
    ),
    "B113": RuleNormSpec(
        "HTTP request without timeout",
        "CWE-400",
        Severity.LOW,
        "availability",
        "A05:2021-Security Misconfiguration",
    ),
    "B201": RuleNormSpec(
        "Flask debug mode enabled",
        "CWE-489",
        Severity.HIGH,
        "config",
        "A05:2021-Security Misconfiguration",
    ),
    "AST-012": RuleNormSpec(
        "Flask debug mode enabled",
        "CWE-489",
        Severity.HIGH,
        "config",
        "A05:2021-Security Misconfiguration",
    ),
    "B104": RuleNormSpec(
        "Binds to all network interfaces",
        "CWE-605",
        Severity.MEDIUM,
        "config",
        "A05:2021-Security Misconfiguration",
    ),
    "tp-path-traversal-open": RuleNormSpec(
        "Path traversal via user-controlled file path",
        "CWE-22",
        Severity.HIGH,
        "access",
        "A01:2021-Broken Access Control",
    ),
    "AST-013": RuleNormSpec(
        "Path traversal via user-controlled file path",
        "CWE-22",
        Severity.HIGH,
        "access",
        "A01:2021-Broken Access Control",
    ),
    "tp-flask-template-string-concat": RuleNormSpec(
        "Template/HTML injection (XSS/SSTI)",
        "CWE-79",
        Severity.HIGH,
        "injection",
        "A03:2021-Injection",
    ),
    "AST-014": RuleNormSpec(
        "Template/HTML injection (XSS/SSTI)",
        "CWE-79",
        Severity.HIGH,
        "injection",
        "A03:2021-Injection",
    ),
    "B404": RuleNormSpec(
        "Subprocess usage to review", "CWE-78", Severity.INFO, "review", "A03:2021-Injection"
    ),
    "B603": RuleNormSpec(
        "Subprocess usage to review", "CWE-78", Severity.INFO, "review", "A03:2021-Injection"
    ),
    "B607": RuleNormSpec(
        "Subprocess usage to review", "CWE-78", Severity.INFO, "review", "A03:2021-Injection"
    ),
    "AST-005": RuleNormSpec(
        "Bare except swallows errors",
        "CWE-390",
        Severity.INFO,
        "review",
        "A09:2021-Security Logging and Monitoring Failures",
    ),
    "AST-PARSE": RuleNormSpec(
        "Could not parse Python syntax",
        "CWE-0",
        Severity.INFO,
        "parse",
        "A05:2021-Security Misconfiguration",
    ),
    # Cross-language rules (GenericPatternAnalyzer + Semgrep multi-security.yml)
    "GEN-SECRET-001": RuleNormSpec(
        "Hard-coded secret / API key",
        "CWE-798",
        Severity.CRITICAL,
        "secrets",
        "A07:2021-Identification and Authentication Failures",
    ),
    "GEN-SECRET-002": RuleNormSpec(
        "Hard-coded secret / password",
        "CWE-798",
        Severity.CRITICAL,
        "secrets",
        "A07:2021-Identification and Authentication Failures",
    ),
    "GEN-CMDI-001": RuleNormSpec(
        "Command injection / unsafe shell execution",
        "CWE-78",
        Severity.CRITICAL,
        "injection",
        "A03:2021-Injection",
    ),
    "tp-js-cmdi": RuleNormSpec(
        "Command injection via child_process.exec",
        "CWE-78",
        Severity.CRITICAL,
        "injection",
        "A03:2021-Injection",
    ),
    "GEN-SQLI-001": RuleNormSpec(
        "SQL injection via dynamic query string",
        "CWE-89",
        Severity.HIGH,
        "injection",
        "A03:2021-Injection",
    ),
    "GEN-XSS-001": RuleNormSpec(
        "Cross-Site Scripting (XSS) via unescaped HTML sink",
        "CWE-79",
        Severity.HIGH,
        "injection",
        "A03:2021-Injection",
    ),
    "tp-js-xss-innerhtml": RuleNormSpec(
        "Cross-Site Scripting (XSS) via innerHTML",
        "CWE-79",
        Severity.HIGH,
        "injection",
        "A03:2021-Injection",
    ),
    "GEN-EVAL-001": RuleNormSpec(
        "Dangerous dynamic code evaluation (eval/Function)",
        "CWE-95",
        Severity.HIGH,
        "injection",
        "A03:2021-Injection",
    ),
    "tp-js-eval": RuleNormSpec(
        "Dangerous dynamic code evaluation (eval/Function)",
        "CWE-95",
        Severity.HIGH,
        "injection",
        "A03:2021-Injection",
    ),
    "GEN-DESER-001": RuleNormSpec(
        "Unsafe deserialization of untrusted data",
        "CWE-502",
        Severity.HIGH,
        "deserialization",
        "A08:2021-Software and Data Integrity Failures",
    ),
    "GEN-PATH-001": RuleNormSpec(
        "Path traversal via dynamic file path",
        "CWE-22",
        Severity.HIGH,
        "access",
        "A01:2021-Broken Access Control",
    ),
    "GEN-TLS-001": RuleNormSpec(
        "TLS certificate verification disabled",
        "CWE-295",
        Severity.HIGH,
        "crypto/transport",
        "A02:2021-Cryptographic Failures",
    ),
    "tp-go-tls-insecure": RuleNormSpec(
        "TLS certificate verification disabled",
        "CWE-295",
        Severity.HIGH,
        "crypto/transport",
        "A02:2021-Cryptographic Failures",
    ),
    "GEN-HASH-001": RuleNormSpec(
        "Weak cryptographic hash (MD5/SHA-1)",
        "CWE-327",
        Severity.HIGH,
        "crypto",
        "A02:2021-Cryptographic Failures",
    ),
    "tp-js-weak-hash": RuleNormSpec(
        "Weak cryptographic hash (MD5/SHA-1)",
        "CWE-327",
        Severity.HIGH,
        "crypto",
        "A02:2021-Cryptographic Failures",
    ),
    "GEN-RAND-001": RuleNormSpec(
        "Predictable pseudo-random generator",
        "CWE-330",
        Severity.MEDIUM,
        "crypto",
        "A02:2021-Cryptographic Failures",
    ),
    "GEN-MEM-001": RuleNormSpec(
        "Unsafe C/C++ buffer operation (gets/strcpy/sprintf)",
        "CWE-120",
        Severity.HIGH,
        "memory",
        "A03:2021-Injection",
    ),
    "tp-c-unsafe-gets-strcpy": RuleNormSpec(
        "Unsafe C/C++ buffer operation (gets/strcpy/sprintf)",
        "CWE-120",
        Severity.HIGH,
        "memory",
        "A03:2021-Injection",
    ),
    "GEN-RUST-001": RuleNormSpec(
        "Rust unsafe block requires manual memory safety review",
        "CWE-119",
        Severity.MEDIUM,
        "memory",
        "A05:2021-Security Misconfiguration",
    ),
    "GEN-BIND-001": RuleNormSpec(
        "Service binds to all interfaces or enables debug mode",
        "CWE-605",
        Severity.MEDIUM,
        "config",
        "A05:2021-Security Misconfiguration",
    ),
    # Syntax & Code Error rules (ERR-*)
    "ERR-BRACKET-001": RuleNormSpec(
        "Bracket / parenthesis / brace mismatch",
        "CWE-710",
        Severity.HIGH,
        "syntax",
        "A05:2021-Security Misconfiguration",
    ),
    "ERR-STRING-001": RuleNormSpec(
        "Unclosed string literal",
        "CWE-710",
        Severity.HIGH,
        "syntax",
        "A05:2021-Security Misconfiguration",
    ),
    "ERR-KEYWORD-001": RuleNormSpec(
        "Misspelled language keyword or built-in",
        "CWE-710",
        Severity.HIGH,
        "syntax",
        "A05:2021-Security Misconfiguration",
    ),
    "ERR-SYNTAX-001": RuleNormSpec(
        "Syntax error",
        "CWE-710",
        Severity.HIGH,
        "syntax",
        "A05:2021-Security Misconfiguration",
    ),
    "ERR-INDENT-001": RuleNormSpec(
        "Indentation error",
        "CWE-710",
        Severity.HIGH,
        "syntax",
        "A05:2021-Security Misconfiguration",
    ),
    "ERR-NAME-001": RuleNormSpec(
        "Undefined identifier / typo",
        "CWE-710",
        Severity.HIGH,
        "code_error",
        "A05:2021-Security Misconfiguration",
    ),
    "ERR-LOGIC-001": RuleNormSpec(
        "Unreachable code",
        "CWE-561",
        Severity.MEDIUM,
        "code_error",
        "A05:2021-Security Misconfiguration",
    ),
}

_STRING_CONTENT_RE = re.compile(r'(["\'])(?:\\.|(?!\1).)*\1')
_WS_RE = re.compile(r"\s+")
_TOOL_PRIORITY = {"bandit": 3, "semgrep": 2, "ast": 1}


def normalise_snippet(snippet: str) -> str:
    """Strip whitespace and string literal contents for stable fingerprinting."""
    stripped = _STRING_CONTENT_RE.sub('""', snippet)
    return _WS_RE.sub("", stripped)


def compute_fingerprint(
    rule_id: str,
    cwe: str,
    snippet: str,
    enclosing_function: str,
    title: str = "",
) -> str:
    """Compute SHA-256 fingerprint independent of line numbers (docs/06)."""
    if rule_id in {"ERR-KEYWORD-001", "ERR-NAME-001"} and title:
        payload = f"{rule_id}|{cwe}|{title}"
    elif rule_id.startswith("ERR-"):
        payload = f"{rule_id}|{cwe}|{normalise_snippet(snippet)}"
    else:
        canonical_rule = _canonical_rule_group(rule_id, cwe)
        payload = f"{canonical_rule}|{cwe}|{enclosing_function}|{normalise_snippet(snippet)}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _canonical_rule_group(rule_id: str, cwe: str) -> str:
    """Map equivalent AST/Bandit/Semgrep rule IDs to a stable family key for fingerprinting."""
    aliases = {
        "AST-001": "B608",
        "AST-002": "CWE-798-SECRET",
        "tp-hardcoded-secret": "CWE-798-SECRET",
        "B105": "CWE-798-SECRET",
        "B106": "CWE-798-SECRET",
        "B107": "CWE-798-SECRET",
        "AST-003": "B324",
        "AST-004": "B602",
        "B605": "B602",
        "AST-006": "B307",
        "AST-007": "B102",
        "AST-008": "B301",
        "AST-009": "B506",
        "AST-010": "B311",
        "AST-011": "B501",
        "AST-012": "B201",
        "AST-013": "tp-path-traversal-open",
        "AST-014": "tp-flask-template-string-concat",
        "GEN-SECRET-001": "CWE-798-SECRET",
        "GEN-SECRET-002": "CWE-798-SECRET",
        "tp-js-eval": "GEN-EVAL-001",
        "tp-js-cmdi": "GEN-CMDI-001",
        "tp-js-xss-innerhtml": "GEN-XSS-001",
        "tp-js-weak-hash": "GEN-HASH-001",
        "tp-go-tls-insecure": "GEN-TLS-001",
        "tp-c-unsafe-gets-strcpy": "GEN-MEM-001",
    }
    return aliases.get(rule_id, rule_id)


def _parse_severity(raw: str) -> Severity:
    val = raw.lower()
    if val in {"critical", "high", "medium", "low", "info"}:
        return Severity(val)
    return Severity.MEDIUM


def _parse_confidence(raw: str) -> Confidence:
    val = raw.lower()
    if val in {"high", "medium", "low"}:
        return Confidence(val)
    return Confidence.MEDIUM


def normalise_and_dedupe(
    raw_findings: list[RawFinding],
    filename: str,
    language: str,
) -> list[NormalisedFinding]:
    """Normalise raw findings via the rule table and deduplicate by (cwe, line)."""
    grouped: dict[tuple[str, int], list[tuple[RawFinding, RuleNormSpec | None]]] = {}

    for raw in raw_findings:
        spec = RULE_NORMALISATION_TABLE.get(raw.rule_id)
        cwe = spec.cwe if spec else (raw.cwe or "CWE-0")
        group_key = f"{cwe}:{raw.rule_id}" if raw.rule_id.startswith("ERR-") else cwe
        key = (group_key, raw.line)
        grouped.setdefault(key, []).append((raw, spec))

    results: list[NormalisedFinding] = []
    for (group_key, line), entries in grouped.items():
        cwe = group_key.split(":", 1)[0]

        # Pick primary finding: highest severity, then tool priority (bandit > semgrep > ast)
        def _rank(item: tuple[RawFinding, RuleNormSpec | None]) -> tuple[int, int]:
            r, sp = item
            sev = sp.severity if sp else _parse_severity(r.severity)
            return (SEVERITY_RANK[sev], _TOOL_PRIORITY.get(r.source_tool, 0))

        entries_sorted = sorted(entries, key=_rank, reverse=True)
        primary_raw, primary_spec = entries_sorted[0]

        best_severity = Severity.INFO
        best_confidence = Confidence.LOW
        conf_rank = {Confidence.HIGH: 3, Confidence.MEDIUM: 2, Confidence.LOW: 1}
        tools: set[str] = set()
        evidence: list[str] = []

        for r, sp in entries_sorted:
            sev = sp.severity if sp else _parse_severity(r.severity)
            if SEVERITY_RANK[sev] > SEVERITY_RANK[best_severity]:
                best_severity = sev
            conf = _parse_confidence(r.confidence)
            if conf_rank[conf] > conf_rank[best_confidence]:
                best_confidence = conf
            tools.add(r.source_tool)
            if r.rule_id not in evidence:
                evidence.append(r.rule_id)

        if primary_raw.rule_id.startswith("ERR-") and primary_raw.message:
            title = primary_raw.message
        else:
            title = (
                primary_spec.title if primary_spec else (primary_raw.message or primary_raw.rule_id)
            )
        category = primary_spec.category if primary_spec else "general"
        owasp = (
            primary_spec.owasp
            if primary_spec
            else (primary_raw.owasp or "A05:2021-Security Misconfiguration")
        )
        needs_review = (
            best_confidence == Confidence.LOW
            and SEVERITY_RANK[best_severity] <= SEVERITY_RANK[Severity.MEDIUM]
        )

        fingerprint = compute_fingerprint(
            rule_id=primary_raw.rule_id,
            cwe=cwe,
            snippet=primary_raw.snippet,
            enclosing_function=primary_raw.enclosing_function,
            title=title,
        )

        results.append(
            NormalisedFinding(
                rule_id=primary_raw.rule_id,
                source_tool="+".join(sorted(tools)),
                cwe=cwe,
                owasp=owasp,
                severity=best_severity,
                confidence=best_confidence,
                file=filename,
                line=line,
                end_line=max(r.end_line for r, _ in entries_sorted),
                snippet=primary_raw.snippet,
                language=language,
                title=title,
                category=category,
                fingerprint=fingerprint,
                enclosing_function=primary_raw.enclosing_function,
                needs_review=needs_review,
                evidence=evidence,
            )
        )

    results.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.line))
    return results
