"""Phase 1 golden, fallback, and security tests for analyzers & pipeline."""

from pathlib import Path

import pytest
from app.analyzers.normalise import compute_fingerprint
from app.config import get_settings
from app.core.errors import AppError
from app.domain.enums import SEVERITY_RANK, Severity
from app.pipeline.context import ScanContext
from app.pipeline.pipeline import build_detection_pipeline

SAMPLES_DIR = Path(__file__).resolve().parents[2] / "samples"


@pytest.mark.asyncio
async def test_vuln_app_golden_detection() -> None:
    """samples/vuln_app.py yields >= 12 findings covering >= 8 distinct CWE classes."""
    code = (SAMPLES_DIR / "vuln_app.py").read_text(encoding="utf-8")
    ctx = ScanContext(raw_code=code, filename="vuln_app.py", language="python")
    ctx = await build_detection_pipeline().run(ctx)

    assert len(ctx.findings) >= 12
    cwes = {f.cwe for f in ctx.findings if f.cwe != "CWE-0"}
    assert len(cwes) >= 8
    # Spot-check expected CWEs from docs/09 §6
    for expected_cwe in ("CWE-89", "CWE-78", "CWE-95", "CWE-502", "CWE-327", "CWE-330", "CWE-798"):
        assert expected_cwe in cwes


@pytest.mark.asyncio
async def test_safe_app_no_medium_or_higher() -> None:
    """samples/safe_app.py yields 0 findings with severity >= medium."""
    code = (SAMPLES_DIR / "safe_app.py").read_text(encoding="utf-8")
    ctx = ScanContext(raw_code=code, filename="safe_app.py", language="python")
    ctx = await build_detection_pipeline().run(ctx)

    medium_plus = [
        f for f in ctx.findings if SEVERITY_RANK[f.severity] >= SEVERITY_RANK[Severity.MEDIUM]
    ]
    assert medium_plus == []


@pytest.mark.asyncio
async def test_semgrep_disabled_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    """With Semgrep disabled, Bandit + AST still detect all critical classes."""
    settings = get_settings()
    monkeypatch.setattr(settings, "enable_semgrep", False)

    code = (SAMPLES_DIR / "vuln_app.py").read_text(encoding="utf-8")
    ctx = ScanContext(raw_code=code, filename="vuln_app.py", language="python")
    ctx = await build_detection_pipeline().run(ctx)

    cwes = {f.cwe for f in ctx.findings}
    assert {"CWE-89", "CWE-798", "CWE-327", "CWE-78", "CWE-95", "CWE-502"}.issubset(cwes)
    assert any("semgrep" in w for w in ctx.warnings)


@pytest.mark.asyncio
async def test_code_never_executed_pwned_test(tmp_path: Path) -> None:
    """Security T1: submitted os.system code is never executed during scan."""
    pwned = tmp_path / "pwned_marker.txt"
    malicious_code = f'import os\nos.system("echo pwned > {pwned.as_posix()}")\n'
    ctx = ScanContext(raw_code=malicious_code, filename="evil.py")
    ctx = await build_detection_pipeline().run(ctx)

    assert not pwned.exists()
    assert any(f.cwe == "CWE-78" for f in ctx.findings)


@pytest.mark.asyncio
async def test_path_traversal_filename_sanitised() -> None:
    """Security T3: traversal filenames are replaced with submission.py."""
    ctx = ScanContext(raw_code="x = 1\n", filename="../../etc/passwd")
    ctx = await build_detection_pipeline().run(ctx)
    assert ctx.filename == "submission.py"


@pytest.mark.asyncio
async def test_input_validation_limits_and_binary() -> None:
    """Security T2/T3: oversized and NUL-byte inputs are rejected cleanly."""
    pipeline = build_detection_pipeline()

    with pytest.raises(AppError) as exc_big:
        await pipeline.run(ScanContext(raw_code="a = 1\n" * 50_000, filename="big.py"))
    assert exc_big.value.status_code == 413

    with pytest.raises(AppError) as exc_nul:
        await pipeline.run(ScanContext(raw_code="a = 'hi\x00'\n", filename="nul.py"))
    assert exc_nul.value.status_code == 422

    with pytest.raises(AppError) as exc_lang:
        await pipeline.run(ScanContext(raw_code="console.log(1)", language="unknown_xyz"))
    assert exc_lang.value.status_code == 415


@pytest.mark.asyncio
async def test_syntax_error_and_edge_cases() -> None:
    """Edge cases: syntax error, CRLF, BOM, empty file do not crash."""
    pipeline = build_detection_pipeline()

    # Empty file
    empty_ctx = await pipeline.run(ScanContext(raw_code="", filename="empty.py"))
    assert empty_ctx.findings == []

    # BOM + CRLF normalised
    bom_ctx = await pipeline.run(
        ScanContext(raw_code="\ufeffx = 1\r\ny = 2\r\n", filename="bom.py")
    )
    assert "\ufeff" not in bom_ctx.code_text
    assert "\r" not in bom_ctx.code_text

    # Syntax error emits info AST-PARSE without crashing
    bad_ctx = await pipeline.run(
        ScanContext(raw_code="def broken(:\n    pass\n", filename="bad.py")
    )
    assert any(f.rule_id == "AST-PARSE" and f.severity == Severity.INFO for f in bad_ctx.findings)


def test_fingerprint_invariant_to_whitespace_and_line_shift() -> None:
    """Fingerprints match across whitespace changes and quote changes."""
    fp1 = compute_fingerprint("B608", "CWE-89", 'q = f"SELECT * FROM u WHERE id={x}"', "search")
    fp2 = compute_fingerprint("AST-001", "CWE-89", "q=f'SELECT * FROM u WHERE id={x}'", "search")
    assert fp1 == fp2


@pytest.mark.asyncio
async def test_analyzer_timeout_completes_with_warning(tmp_path: Path) -> None:
    """Security T2/Test 8: timed-out subprocess is killed and recorded cleanly."""
    import sys

    from app.analyzers.runner import run_sandboxed_subprocess

    outcome = await run_sandboxed_subprocess(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        cwd=tmp_path,
        timeout_seconds=1,
    )
    assert outcome.timed_out is True
    assert outcome.returncode == -1
