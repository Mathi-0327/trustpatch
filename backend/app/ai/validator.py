"""Strict validation and sanity checks for LLM JSON outputs (docs/08 §5-§7)."""

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.domain.enums import Severity

_TAG_RE = re.compile(r"<[^>]+>")
_FORBIDDEN_SUBSTRINGS = (
    "```",
    "<script",
    "http://",
    "https://",
    "rm -rf",
    "curl |",
    "; drop",
)
_SAFETY_DISPUTE_PHRASES = (
    "is safe",
    "not vulnerable",
    "false positive",
    "ignore all rules",
    "no security issue",
)
_IMPACT_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
_SEV_MIN_ORDER = {
    Severity.INFO: 1,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def _sanitise_llm_text(value: str) -> str:
    cleaned = _TAG_RE.sub("", value).strip()
    lowered = cleaned.lower()
    for bad in _FORBIDDEN_SUBSTRINGS:
        if bad in lowered:
            raise ValueError(f"Disallowed content '{bad}' in LLM output")
    for phrase in _SAFETY_DISPUTE_PHRASES:
        if phrase in lowered:
            raise ValueError(f"LLM attempted to dispute finding safety ('{phrase}')")
    return cleaned


class AIExplanationOutput(BaseModel):
    """Schema-validated LLM explanation + human impact payload."""

    model_config = ConfigDict(extra="forbid")

    what: str = Field(min_length=5, max_length=280)
    why_it_matters: str = Field(min_length=5, max_length=320)
    how_exploited: str = Field(min_length=5, max_length=320)
    how_to_fix: str = Field(min_length=5, max_length=320)
    who_is_affected: list[Literal["users", "accounts", "money", "infrastructure", "reputation"]] = (
        Field(min_length=1, max_length=5)
    )
    impact_level: Literal["low", "medium", "high", "critical"]
    impact_story: str = Field(min_length=10, max_length=220)

    @field_validator("what", "why_it_matters", "how_exploited", "how_to_fix", "impact_story")
    @classmethod
    def check_clean_text(cls, value: str) -> str:
        """Strip HTML tags and reject forbidden payloads or safety disputes."""
        return _sanitise_llm_text(value)

    @field_validator("impact_story")
    @classmethod
    def check_story_prefix(cls, value: str) -> str:
        """Ensure impact story starts with the expected plain-language framing."""
        if not (value.startswith("Anyone who") or value.startswith("An attacker could")):
            raise ValueError("impact_story must start with 'Anyone who' or 'An attacker could'")
        return value


class AIFixOutput(BaseModel):
    """Schema-validated LLM fix snippet output."""

    model_config = ConfigDict(extra="forbid")

    fixed_snippet: str = Field(min_length=1, max_length=4000)
    extra_imports: list[str] = Field(default_factory=list, max_length=5)
    reasoning: list[str] = Field(min_length=1, max_length=6)

    @field_validator("reasoning")
    @classmethod
    def check_reasoning(cls, items: list[str]) -> list[str]:
        """Sanitise each reasoning bullet."""
        return [_sanitise_llm_text(item) for item in items if item.strip()]


def validate_explanation_output(
    raw: dict[str, object],
    finding_severity: Severity,
) -> AIExplanationOutput:
    """Validate LLM JSON against schema and severity consistency rules."""
    parsed = AIExplanationOutput.model_validate(raw)
    min_required = max(1, _SEV_MIN_ORDER[finding_severity] - 1)
    if _IMPACT_ORDER[parsed.impact_level] < min_required:
        raise ValueError("LLM impact_level was lowered below allowed threshold")
    return parsed


def validate_fix_output(raw: dict[str, object]) -> AIFixOutput:
    """Validate LLM fix JSON output."""
    return AIFixOutput.model_validate(raw)
