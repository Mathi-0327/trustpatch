"""Secrets redaction before any LLM call (docs/07 §5)."""

import math
import re

_AWS_KEY_RE = re.compile(r"AKIA[0-9A-Z]{16}")
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_CONN_STR_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^:\s/]+):([^@\s]+)@")
_GENERIC_ASSIGN_RE = re.compile(
    r"(?i)(\b[A-Za-z0-9_]*(?:api[_-]?key|secret|token|passwd|password|pwd|access[_-]?key)\b"
    r"\s*[:=]\s*)([\"'])([^\"'\n]{6,})\2"
)
_QUOTED_STR_RE = re.compile(r"([\"'])([^\"'\n]{20,})\1")


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def redact_secrets(code: str) -> str:
    """Mask secrets, keys, tokens, credentials, and high-entropy literals."""
    redacted = _PRIVATE_KEY_RE.sub("«REDACTED:private_key»", code)
    redacted = _AWS_KEY_RE.sub("«REDACTED:aws_key»", redacted)
    redacted = _JWT_RE.sub("«REDACTED:jwt»", redacted)
    redacted = _CONN_STR_RE.sub(r"\1«REDACTED:credentials»@", redacted)
    redacted = _GENERIC_ASSIGN_RE.sub(r"\1\2«REDACTED:secret»\2", redacted)

    def _entropy_repl(match: re.Match[str]) -> str:
        quote, inner = match.group(1), match.group(2)
        if "«REDACTED:" in inner:
            return match.group(0)
        if _shannon_entropy(inner) > 4.0 and " " not in inner.strip():
            return f"{quote}«REDACTED:high_entropy»{quote}"
        return match.group(0)

    return _QUOTED_STR_RE.sub(_entropy_repl, redacted)


def extract_redacted_context(source_code: str, target_line: int, radius: int = 8) -> str:
    """Return ±radius lines around target_line with line numbers and secrets redacted."""
    lines = source_code.splitlines()
    if not lines:
        return ""
    start = max(1, target_line - radius)
    end = min(len(lines), target_line + radius)
    numbered = [f"{idx}: {lines[idx - 1]}" for idx in range(start, end + 1)]
    joined = "\n".join(numbered)
    # Escape closing XML-like delimiter to block prompt injection breakouts (docs/08 §7)
    joined = joined.replace("</code>", r"<\/code>").replace("</finding>", r"<\/finding>")
    return redact_secrets(joined)
