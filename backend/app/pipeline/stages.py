"""Pipeline stages: Validate, Parse, Detect (and Explain/Remediate hooks)."""

import ast
import asyncio
import hashlib
import re
from abc import ABC, abstractmethod
from pathlib import Path

from app.ai.explain import ExplainService
from app.ai.remediate import RemediateService
from app.analyzers.factory import LanguageAdapterFactory
from app.analyzers.normalise import normalise_and_dedupe
from app.analyzers.runner import with_private_temp_file
from app.config import get_settings
from app.core.errors import AppError
from app.domain.models import AnalyzerResult, RawFinding
from app.pipeline.context import ScanContext

_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
_MAX_LINES = 5000
_MAX_LINE_CHARS = 2000


def sanitise_filename(
    raw_name: str,
    expected_ext: str = ".py",
    allowed_exts: tuple[str, ...] | None = None,
) -> str:
    """Validate client filename strictly; fallback to submission.<ext> on traversal/invalid."""
    candidate = raw_name.strip()
    if "/" in candidate or "\\" in candidate or ".." in candidate:
        return f"submission{expected_ext}"
    valid_exts = allowed_exts or (expected_ext,)
    if not _FILENAME_RE.match(candidate) or not any(
        candidate.lower().endswith(ext) for ext in valid_exts
    ):
        return f"submission{expected_ext}"
    return candidate


class Stage(ABC):
    """Pipeline stage interface."""

    name: str

    @abstractmethod
    async def run(self, ctx: ScanContext) -> ScanContext:
        """Transform ScanContext and return it."""


class ValidateStage(Stage):
    """Validate language, size, encoding, line limits, and sanitise filename."""

    name = "validate"

    async def run(self, ctx: ScanContext) -> ScanContext:
        settings = get_settings()
        adapter = LanguageAdapterFactory.for_language(
            ctx.language, filename=ctx.filename, source_code=ctx.raw_code
        )
        ctx.language = adapter.language
        ctx.filename = sanitise_filename(
            ctx.filename, adapter.extension, adapter.allowed_extensions
        )

        raw = ctx.raw_code
        if not isinstance(raw, str):
            raise AppError("INVALID_ENCODING", "Code must be a UTF-8 string", 422)

        encoded = raw.encode("utf-8", errors="surrogateescape")
        try:
            decoded = encoded.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise AppError("INVALID_ENCODING", "Code must be valid UTF-8 text", 422) from exc

        if len(encoded) > settings.max_code_bytes:
            raise AppError(
                "PAYLOAD_TOO_LARGE",
                f"Code exceeds maximum allowed size of {settings.max_code_bytes} bytes",
                413,
            )

        if "\x00" in decoded:
            raise AppError("INVALID_ENCODING", "Binary or NUL bytes are not allowed", 422)

        # Reject non-printable control characters other than \n, \r, \t
        for ch in decoded:
            code_pt = ord(ch)
            if code_pt < 32 and ch not in ("\n", "\r", "\t"):
                raise AppError("INVALID_ENCODING", "Binary control characters are not allowed", 422)

        # Strip BOM and normalise CRLF/CR -> LF
        text = decoded.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
        lines = text.split("\n")
        if len(lines) > _MAX_LINES:
            raise AppError(
                "VALIDATION_ERROR",
                f"File exceeds maximum of {_MAX_LINES} lines",
                422,
            )
        for idx, line in enumerate(lines, start=1):
            if len(line) > _MAX_LINE_CHARS:
                raise AppError(
                    "VALIDATION_ERROR",
                    f"Line {idx} exceeds maximum of {_MAX_LINE_CHARS} characters",
                    422,
                )

        ctx.code_text = text
        ctx.code_sha256 = hashlib.sha256(text.encode("utf-8")).hexdigest()
        return ctx


class ParseStage(Stage):
    """Parse Python code as AST (or skip Python AST for other languages; never executed)."""

    name = "parse"

    async def run(self, ctx: ScanContext) -> ScanContext:
        if ctx.language != "python":
            ctx.parsed_ast = None
            return ctx
        try:
            ctx.parsed_ast = ast.parse(ctx.code_text)
        except SyntaxError as exc:
            ctx.parsed_ast = None
            ctx.warnings.append(
                f"Could not parse Python syntax on line {exc.lineno or 1}; text-based checks ran"
            )
        return ctx


class DetectStage(Stage):
    """Run all configured analyzers in parallel inside a sandboxed temp directory."""

    name = "detect"

    async def run(self, ctx: ScanContext) -> ScanContext:
        adapter = LanguageAdapterFactory.for_language(ctx.language)

        async def _execute_all(file_path: Path) -> None:
            tasks = [
                analyzer.analyze(file_path, ctx.code_text, ctx.parsed_ast)
                for analyzer in adapter.analyzers
            ]
            outcomes = await asyncio.gather(*tasks, return_exceptions=True)

            all_raw: list[RawFinding] = []
            for analyzer, outcome in zip(adapter.analyzers, outcomes, strict=True):
                if isinstance(outcome, BaseException):
                    ctx.analyzers.append(
                        AnalyzerResult(
                            name=analyzer.name,
                            version="unknown",
                            ok=False,
                            findings_count=0,
                            ms=0,
                            warning=f"{analyzer.name} failed unexpectedly",
                        )
                    )
                    ctx.warnings.append(f"{analyzer.name} failed unexpectedly")
                    continue

                raw_list, res = outcome
                ctx.analyzers.append(res)
                if res.warning:
                    ctx.warnings.append(res.warning)
                all_raw.extend(raw_list)

            ctx.findings = normalise_and_dedupe(all_raw, ctx.filename, ctx.language)

        await with_private_temp_file(ctx.code_text, adapter.extension, _execute_all)
        return ctx


class ExplainStage(Stage):
    """Attach plain-language explanations and human-impact cards to findings."""

    name = "explain"

    async def run(self, ctx: ScanContext) -> ScanContext:
        svc = ExplainService()
        explanations, impacts, ai_count = await svc.explain_batch(
            ctx.findings,
            ctx.code_text,
            use_ai=ctx.use_ai,
        )
        ctx.explanations = explanations
        ctx.impacts = impacts
        ctx.ai_explained_count = ai_count
        return ctx


class RemediateStage(Stage):
    """Generate minimal, safety-checked diff proposals per finding."""

    name = "remediate"

    async def run(self, ctx: ScanContext) -> ScanContext:
        svc = RemediateService()
        for finding in ctx.findings:
            proposal = await svc.propose_fix(finding, ctx.code_text, use_ai=ctx.use_ai)
            if proposal is not None:
                ctx.fixes[finding.fingerprint] = proposal
        return ctx
