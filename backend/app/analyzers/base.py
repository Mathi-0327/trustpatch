"""Analyzer abstract base class and shared AST/snippet helpers."""

import ast
from abc import ABC, abstractmethod
from pathlib import Path

from app.domain.models import AnalyzerResult, RawFinding


def extract_snippet(source_code: str, line: int, end_line: int | None = None) -> str:
    """Extract 1-based line range from source code safely."""
    lines = source_code.splitlines()
    if not lines:
        return ""
    start_idx = max(0, line - 1)
    stop_idx = min(len(lines), max(line, end_line or line))
    if start_idx >= len(lines):
        return ""
    return "\n".join(lines[start_idx:stop_idx]).strip()


def find_enclosing_function(tree: ast.AST | None, target_line: int) -> str:
    """Return the innermost function/method name enclosing target_line, or '<module>'."""
    if tree is None:
        return "<module>"
    best_name = "<module>"
    best_span = 10**9
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = getattr(node, "lineno", 0)
            end = getattr(node, "end_lineno", start) or start
            if start <= target_line <= end:
                span = end - start
                if span < best_span:
                    best_span = span
                    best_name = node.name
    return best_name


class Analyzer(ABC):
    """Strategy interface for deterministic static analyzers."""

    name: str

    @abstractmethod
    async def analyze(
        self,
        file_path: Path,
        source_code: str,
        parsed_ast: ast.AST | None = None,
    ) -> tuple[list[RawFinding], AnalyzerResult]:
        """Run static analysis on file_path without ever executing submitted code."""
