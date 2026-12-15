"""Shared ScanContext passed across pipeline stages."""

import ast
from dataclasses import dataclass, field

from app.domain.models import (
    AnalyzerResult,
    ExplanationData,
    ImpactData,
    NormalisedFinding,
)


@dataclass(slots=True)
class ProposedFixData:
    """Fix proposal data stored on ScanContext during remediation stage."""

    diff: str
    reasoning: list[str]
    source: str
    checks: dict[str, object]


@dataclass(slots=True)
class ScanContext:
    """Mutable state carried through Validate -> Parse -> Detect -> Explain -> Remediate."""

    raw_code: str
    filename: str = "submission.py"
    language: str = "python"
    use_ai: bool = True

    code_text: str = ""
    code_sha256: str = ""
    parsed_ast: ast.AST | None = None
    findings: list[NormalisedFinding] = field(default_factory=list)
    analyzers: list[AnalyzerResult] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    explanations: dict[str, ExplanationData] = field(default_factory=dict)
    impacts: dict[str, ImpactData] = field(default_factory=dict)
    fixes: dict[str, ProposedFixData] = field(default_factory=dict)
    ai_explained_count: int = 0
