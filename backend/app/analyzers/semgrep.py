"""Semgrep static analyzer adapter (offline, local rules only)."""

import ast
import json
import shutil
import subprocess  # nosec B404 - fixed version probe only
from pathlib import Path

from app.analyzers.base import Analyzer, extract_snippet, find_enclosing_function
from app.analyzers.multi_lang import find_generic_enclosing_function
from app.analyzers.runner import run_sandboxed_subprocess
from app.config import get_settings
from app.domain.models import AnalyzerResult, RawFinding

_SEVERITY_MAP = {
    "ERROR": "high",
    "WARNING": "medium",
    "INFO": "low",
}


def _semgrep_version(exe: str) -> str:
    try:
        proc = subprocess.run(  # noqa: S603  # nosec B603
            [exe, "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        lines = proc.stdout.strip().splitlines()
        return lines[0].strip() if lines else "installed"
    except (OSError, subprocess.SubprocessError):
        return "installed"


class SemgrepAnalyzer(Analyzer):
    """Runs Semgrep with local rules/ completely offline."""

    name = "semgrep"

    async def analyze(
        self,
        file_path: Path,
        source_code: str,
        parsed_ast: ast.AST | None = None,
    ) -> tuple[list[RawFinding], AnalyzerResult]:
        settings = get_settings()
        if not settings.enable_semgrep:
            return [], AnalyzerResult(
                name=self.name,
                version="disabled",
                ok=False,
                findings_count=0,
                ms=0,
                warning="semgrep disabled: using bandit+ast only",
            )

        exe = shutil.which("semgrep")
        if not exe:
            return [], AnalyzerResult(
                name=self.name,
                version="unavailable",
                ok=False,
                findings_count=0,
                ms=0,
                warning="semgrep unavailable: using bandit+ast only",
            )

        rules_dir = settings.rules_dir
        if not rules_dir.exists():
            return [], AnalyzerResult(
                name=self.name,
                version="unavailable",
                ok=False,
                findings_count=0,
                ms=0,
                warning="semgrep rules directory missing: using bandit+ast only",
            )

        version = _semgrep_version(exe)
        cmd = [
            exe,
            "--config",
            str(rules_dir),
            "--metrics=off",
            "--disable-version-check",
            "--timeout",
            "20",
            "--json",
            "-q",
            str(file_path),
        ]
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
                warning="semgrep timed out: using bandit+ast only",
            )

        if not outcome.stdout.strip():
            return [], AnalyzerResult(
                name=self.name,
                version=version,
                ok=False,
                findings_count=0,
                ms=outcome.duration_ms,
                warning="semgrep produced no output: using bandit+ast only",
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
                warning="semgrep returned invalid JSON",
            )

        findings: list[RawFinding] = []
        for item in payload.get("results", []):
            raw_id = str(item.get("check_id", "semgrep"))
            rule_id = raw_id.split(".")[-1]  # strip rules. prefix (docs/09 §1)
            start = item.get("start") or {}
            end = item.get("end") or {}
            line = int(start.get("line", 1) or 1)
            end_line = int(end.get("line", line) or line)
            extra = item.get("extra") or {}
            metadata = extra.get("metadata") or {}
            raw_sev = str(extra.get("severity", "WARNING")).upper()
            raw_conf = str(metadata.get("confidence", "MEDIUM")).lower()
            cwe_val = metadata.get("cwe", "")
            if isinstance(cwe_val, list):
                cwe_val = cwe_val[0] if cwe_val else ""

            # Extract snippet directly from source_code (Semgrep OSS omits source lines)
            snippet = extract_snippet(source_code, line, end_line)
            enclosing = (
                find_enclosing_function(parsed_ast, line)
                if parsed_ast is not None
                else find_generic_enclosing_function(source_code.splitlines(), line)
            )
            findings.append(
                RawFinding(
                    rule_id=rule_id,
                    source_tool=self.name,
                    line=line,
                    end_line=end_line,
                    message=str(extra.get("message", "")),
                    severity=_SEVERITY_MAP.get(raw_sev, "medium"),
                    confidence=raw_conf if raw_conf in {"high", "medium", "low"} else "medium",
                    cwe=str(cwe_val),
                    owasp=str(metadata.get("owasp", "")),
                    snippet=snippet,
                    enclosing_function=enclosing,
                )
            )

        return findings, AnalyzerResult(
            name=self.name,
            version=version,
            ok=True,
            findings_count=len(findings),
            ms=outcome.duration_ms,
        )
