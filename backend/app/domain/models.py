"""Internal domain dataclasses for pipeline execution."""

from dataclasses import dataclass, field

from app.domain.enums import Confidence, Severity, Source


@dataclass(slots=True)
class RawFinding:
    """Unnormalised finding emitted directly by an analyzer."""

    rule_id: str
    source_tool: str
    line: int
    end_line: int
    message: str
    severity: str
    confidence: str
    cwe: str = ""
    owasp: str = ""
    snippet: str = ""
    enclosing_function: str = "<module>"


@dataclass(slots=True)
class NormalisedFinding:
    """Normalised, deduplicated finding produced by the detection stage."""

    rule_id: str
    source_tool: str
    cwe: str
    owasp: str
    severity: Severity
    confidence: Confidence
    file: str
    line: int
    end_line: int
    snippet: str
    language: str
    title: str
    category: str
    fingerprint: str
    enclosing_function: str = "<module>"
    needs_review: bool = False
    evidence: list[str] = field(default_factory=list)


@dataclass(slots=True)
class AnalyzerResult:
    """Summary of one analyzer invocation."""

    name: str
    version: str
    ok: bool
    findings_count: int
    ms: int
    warning: str | None = None


@dataclass(slots=True)
class ExplanationData:
    """Structured explanation for a finding."""

    what: str
    why_it_matters: str
    how_exploited: str
    how_to_fix: str
    source: Source


@dataclass(slots=True)
class ImpactData:
    """Human-impact narrative for a finding."""

    who_is_affected: list[str]
    level: str
    story: str
