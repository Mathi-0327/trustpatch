"""LanguageAdapterFactory choosing parser and analyzers per language."""

from dataclasses import dataclass

from app.analyzers.ast_checks import AstAnalyzer
from app.analyzers.bandit import BanditAnalyzer
from app.analyzers.base import Analyzer
from app.analyzers.languages import resolve_language
from app.analyzers.multi_lang import GenericPatternAnalyzer
from app.analyzers.semgrep import SemgrepAnalyzer
from app.analyzers.syntax_checks import SyntaxAndErrorAnalyzer
from app.core.errors import AppError


@dataclass(frozen=True, slots=True)
class LanguageAdapter:
    """Bundle of language metadata and deterministic analyzers."""

    language: str
    extension: str
    allowed_extensions: tuple[str, ...]
    analyzers: list[Analyzer]


class LanguageAdapterFactory:
    """Factory returning language-specific static analysis configuration."""

    @staticmethod
    def for_language(
        language: str,
        filename: str = "",
        source_code: str = "",
    ) -> LanguageAdapter:
        """Return adapter for any supported (or auto-detected) language, or raise 415."""
        spec = resolve_language(language, filename=filename, source_code=source_code)
        if spec is None:
            raise AppError(
                code="UNSUPPORTED_LANGUAGE",
                message=f"Unsupported language '{language}'.",
                status_code=415,
            )

        if spec.id == "python":
            analyzers: list[Analyzer] = [
                BanditAnalyzer(),
                SemgrepAnalyzer(),
                AstAnalyzer(),
                SyntaxAndErrorAnalyzer("python"),
            ]
        else:
            analyzers = [
                SemgrepAnalyzer(),
                GenericPatternAnalyzer(spec.id),
                SyntaxAndErrorAnalyzer(spec.id),
            ]

        return LanguageAdapter(
            language=spec.id,
            extension=spec.default_ext,
            allowed_extensions=spec.extensions,
            analyzers=analyzers,
        )
