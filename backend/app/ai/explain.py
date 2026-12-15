"""Explanation service: LLM with schema validation + cache + deterministic fallback."""

import asyncio
import hashlib

from app.ai.prompts import EXPLAIN_SYSTEM_PROMPT, build_explain_user_prompt
from app.ai.provider import LLMProvider, LLMUnavailableError, get_llm_provider
from app.ai.templates import explain_with_template
from app.ai.validator import validate_explanation_output
from app.analyzers.normalise import normalise_snippet
from app.domain.enums import Source
from app.domain.models import ExplanationData, ImpactData, NormalisedFinding

_EXPLAIN_CACHE: dict[str, tuple[ExplanationData, ImpactData]] = {}
_EXPLAIN_SEMAPHORE = asyncio.Semaphore(4)
_MAX_AI_EXPLANATIONS_PER_SCAN = 25


def _cache_key(finding: NormalisedFinding, provider_name: str) -> str:
    raw = f"{provider_name}|{finding.rule_id}|{normalise_snippet(finding.snippet)}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class ExplainService:
    """Produces plain-language explanations and human impact cards."""

    def __init__(self, provider: LLMProvider | None = None) -> None:
        self.provider = provider or get_llm_provider()

    async def explain_one(
        self,
        finding: NormalisedFinding,
        source_code: str,
        use_ai: bool = True,
    ) -> tuple[ExplanationData, ImpactData]:
        """Explain one finding, falling back to deterministic templates on any failure."""
        if not use_ai or self.provider.name == "none":
            return explain_with_template(finding)

        key = _cache_key(finding, self.provider.name)
        if key in _EXPLAIN_CACHE:
            return _EXPLAIN_CACHE[key]

        prompt = build_explain_user_prompt(finding, source_code)
        try:
            async with _EXPLAIN_SEMAPHORE:
                raw_json = await self.provider.complete_json(
                    system=EXPLAIN_SYSTEM_PROMPT,
                    user=prompt,
                    schema={},
                    max_tokens=700,
                )
            validated = validate_explanation_output(raw_json, finding.severity)
            exp = ExplanationData(
                what=validated.what,
                why_it_matters=validated.why_it_matters,
                how_exploited=validated.how_exploited,
                how_to_fix=validated.how_to_fix,
                source=Source.AI,
            )
            imp = ImpactData(
                who_is_affected=list(validated.who_is_affected),
                level=validated.impact_level,
                story=validated.impact_story,
            )
            _EXPLAIN_CACHE[key] = (exp, imp)
            return exp, imp
        except (LLMUnavailableError, ValueError, KeyError, IndexError, TypeError):
            return explain_with_template(finding)

    async def explain_batch(
        self,
        findings: list[NormalisedFinding],
        source_code: str,
        use_ai: bool = True,
    ) -> tuple[dict[str, ExplanationData], dict[str, ImpactData], int]:
        """Explain all findings concurrently (cap AI calls at 25 per scan)."""

        async def _run(idx: int, f: NormalisedFinding) -> tuple[str, ExplanationData, ImpactData]:
            allow_ai = use_ai and idx < _MAX_AI_EXPLANATIONS_PER_SCAN
            exp, imp = await self.explain_one(f, source_code, use_ai=allow_ai)
            return f.fingerprint, exp, imp

        results = await asyncio.gather(*(_run(i, f) for i, f in enumerate(findings)))
        explanations: dict[str, ExplanationData] = {}
        impacts: dict[str, ImpactData] = {}
        ai_count = 0
        for fp, exp, imp in results:
            explanations[fp] = exp
            impacts[fp] = imp
            if exp.source == Source.AI:
                ai_count += 1
        return explanations, impacts, ai_count
