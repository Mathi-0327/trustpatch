"""Bandit static analyzer adapter."""

import ast
import json
import subprocess  # nosec B404 - fixed version probe only
import sys
from pathlib import Path

from app.analyzers.base import Analyzer, extract_snippet, find_enclosing_function
from app.analyzers.runner import run_sandboxed_subprocess
from app.config import get_settings
from app.domain.models import AnalyzerResult, RawFinding


def _bandit_version() -> str:
    try:
        proc = subprocess.run(  # noqa: S603  # nosec B603
            [sys.executable, "-m", "bandit", "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        lines = proc.stdout.strip().splitlines()
        if lines:
            return lines[0].replace("bandit", "").strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return "installed"


class BanditAnalyzer(Analyzer):
    """Runs Bandit in JSON mode inside the sandboxed subprocess runner."""

    name = "bandit"

    async def analyze(
        self,
        file_path: Path,
        source_code: str,
        parsed_ast: ast.AST | None = None,
    ) -> tuple[list[RawFinding], AnalyzerResult]:
        settings = get_settings()
        version = _bandit_version()
        cmd = [sys.executable, "-m", "bandit", "-f", "json", "-q", str(file_path)]
        outcome = await run_sandboxed_subprocess(
            cmd,
            cwd=file_path.parent,
            timeout_seconds=settings.analyzer_timeout_seconds,
        )

        if outcome.timed_out:
            return [], AnalyzerResult(
                name=self.name,
                version=version,
                ok=False,
                findings_count=0,
                ms=outcome.duration_ms,
                warning="bandit timed out",
            )

        # Bandit returns 0 (clean) or 1 (findings found). >= 2 indicates tool error.
        if outcome.returncode >= 2 or not outcome.stdout.strip():
            return [], AnalyzerResult(
                name=self.name,
                version=version,
                ok=False,
                findings_count=0,
                ms=outcome.duration_ms,
                warning=f"bandit exited with code {outcome.returncode}",
            )

        try:
            payload = json.loads(outcome.stdout)
        except json.JSONDecodeError:
            return [], AnalyzerResult(
                name=self.name,
                version=version,
                ok=False,
                findings_count=0,
                ms=outcome.duration_ms,
                warning="bandit returned invalid JSON",
            )

        findings: list[RawFinding] = []
        for item in payload.get("results", []):
            line = int(item.get("line_number", 1) or 1)
            line_range = item.get("line_range") or [line]
            end_line = int(max(line_range)) if line_range else line
            cwe_obj = item.get("issue_cwe") or {}
            cwe_id = cwe_obj.get("id")
            cwe = f"CWE-{cwe_id}" if cwe_id else ""
            findings.append(
                RawFinding(
                    rule_id=str(item.get("test_id", "BANDIT")),
                    source_tool=self.name,
                    line=line,
                    end_line=end_line,
                    message=str(item.get("issue_text", "")),
                    severity=str(item.get("issue_severity", "MEDIUM")).lower(),
                    confidence=str(item.get("issue_confidence", "MEDIUM")).lower(),
                    cwe=cwe,
                    snippet=extract_snippet(source_code, line, end_line),
                    enclosing_function=find_enclosing_function(parsed_ast, line),
                )
            )

        return findings, AnalyzerResult(
            name=self.name,
            version=version,
            ok=True,
            findings_count=len(findings),
            ms=outcome.duration_ms,
        )
