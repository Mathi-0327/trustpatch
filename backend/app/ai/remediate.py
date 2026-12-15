"""Two-tier fix proposal service (deterministic template first, AI fallback)."""

from app.ai.prompts import FIX_SYSTEM_PROMPT, build_fix_user_prompt
from app.ai.provider import LLMProvider, LLMUnavailableError, get_llm_provider
from app.ai.validator import validate_fix_output
from app.domain.enums import Source
from app.domain.models import NormalisedFinding
from app.fixes.patcher import build_unified_diff, check_patch_safety, insert_imports_safely
from app.fixes.templates import propose_template_fix
from app.pipeline.context import ProposedFixData


class RemediateService:
    """Proposes minimal, safety-checked unified diffs for findings."""

    def __init__(self, provider: LLMProvider | None = None) -> None:
        self.provider = provider or get_llm_provider()

    async def propose_fix(
        self,
        finding: NormalisedFinding,
        source_code: str,
        use_ai: bool = True,
        prefer_ai: bool = False,
    ) -> ProposedFixData | None:
        """Propose a fix via template first (unless prefer_ai), then optional LLM."""
        tpl = propose_template_fix(finding, source_code)
        is_syntax_fix = finding.rule_id.startswith("ERR-")
        if tpl is not None and not prefer_ai:
            checks, _ = check_patch_safety(
                source_code,
                tpl.diff,
                finding.line,
                finding.end_line,
                strict_ai_checks=True,
                language=finding.language,
                allow_partial_syntax=is_syntax_fix,
            )
            if checks.all_passed:
                return ProposedFixData(
                    diff=tpl.diff,
                    reasoning=tpl.reasoning,
                    source=Source.TEMPLATE.value,
                    checks={
                        "applies_cleanly": checks.applies_cleanly,
                        "parses": checks.parses,
                        "changed_line_ratio": checks.changed_line_ratio,
                    },
                )

        if use_ai and self.provider.name != "none":
            ai_fix = await self._propose_via_ai(finding, source_code)
            if ai_fix is not None:
                return ai_fix

        # Fallback to deterministic template if AI failed or was unavailable
        if tpl is not None:
            checks, _ = check_patch_safety(
                source_code,
                tpl.diff,
                finding.line,
                finding.end_line,
                strict_ai_checks=True,
                language=finding.language,
            )
            return ProposedFixData(
                diff=tpl.diff,
                reasoning=tpl.reasoning,
                source=Source.TEMPLATE.value,
                checks={
                    "applies_cleanly": checks.applies_cleanly,
                    "parses": checks.parses,
                    "changed_line_ratio": checks.changed_line_ratio,
                },
            )
        return None

    async def _propose_via_ai(
        self,
        finding: NormalisedFinding,
        source_code: str,
    ) -> ProposedFixData | None:
        lines = source_code.splitlines()
        start = max(1, finding.line)
        end = min(len(lines), max(finding.line, finding.end_line))
        if start > len(lines):
            return None
        prompt = build_fix_user_prompt(finding, source_code, start, end)
        try:
            raw = await self.provider.complete_json(
                system=FIX_SYSTEM_PROMPT,
                user=prompt,
                schema={},
                max_tokens=800,
            )
            parsed = validate_fix_output(raw)
        except (LLMUnavailableError, ValueError, KeyError, TypeError):
            return None

        replacement_lines = parsed.fixed_snippet.splitlines()
        new_lines = lines[: start - 1] + replacement_lines + lines[end:]
        trailing_nl = "\n" if source_code.endswith("\n") else ""
        candidate = "\n".join(new_lines) + trailing_nl
        candidate = insert_imports_safely(candidate, parsed.extra_imports)
        diff = build_unified_diff(source_code, candidate, finding.file)
        if not diff:
            return None

        checks, _ = check_patch_safety(
            source_code, diff, start, end, strict_ai_checks=True, language=finding.language
        )
        if not checks.all_passed:
            return None

        return ProposedFixData(
            diff=diff,
            reasoning=parsed.reasoning,
            source=Source.AI.value,
            checks={
                "applies_cleanly": checks.applies_cleanly,
                "parses": checks.parses,
                "changed_line_ratio": checks.changed_line_ratio,
            },
        )
