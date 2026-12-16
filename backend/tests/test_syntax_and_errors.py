"""Tests for universal syntax, bracket, string, keyword-typo detection, fixes, and live check."""

from collections.abc import Generator
from pathlib import Path

import pytest
from app.db.session import create_db_engine, get_db_session, get_session_factory, init_db
from app.domain.enums import Severity, Verdict
from app.fixes.templates import propose_template_fix
from app.fixes.verify import VerificationService
from app.main import app
from app.pipeline.context import ScanContext
from app.pipeline.pipeline import build_full_pipeline
from fastapi.testclient import TestClient

CSRF_HEADERS = {"X-Requested-With": "TrustPatch"}


@pytest.fixture()
def check_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Generator[TestClient, None, None]:
    """Isolated SQLite DB for live-check & corrected-download tests."""
    db_path = tmp_path / "syntax_tp.db"
    engine = create_db_engine(f"sqlite:///{db_path.as_posix()}")
    init_db(engine)
    factory = get_session_factory(engine)

    def _override_db() -> Generator[object, None, None]:
        sess = factory()
        try:
            yield sess
        finally:
            sess.close()

    app.dependency_overrides[get_db_session] = _override_db
    monkeypatch.setattr("app.api.scans.get_session_factory", lambda: factory)

    with TestClient(app) as client:
        yield client

    app.dependency_overrides.clear()
    engine.dispose()


@pytest.mark.asyncio
async def test_python_brackets_typos_and_fixes_resolve() -> None:
    """Missing brackets, misspelled keywords, and typos are detected, fixed, and verified."""
    broken_py = 'improt os\ndef greet(name)\n    pritn("hello " + name\n    retun name\n'
    ctx = await build_full_pipeline().run(
        ScanContext(raw_code=broken_py, filename="broken.py", language="python", use_ai=False)
    )
    rules = {f.rule_id for f in ctx.findings}
    assert "ERR-KEYWORD-001" in rules
    assert "ERR-BRACKET-001" in rules
    assert "ERR-SYNTAX-001" in rules
    assert all(
        f.severity in {Severity.HIGH, Severity.CRITICAL, Severity.MEDIUM}
        for f in ctx.findings
        if f.rule_id.startswith("ERR-")
    )

    # Fix all ERR-* findings sequentially and verify clean Python!
    current = ctx.code_text
    verifier = VerificationService()
    for idx, orig in enumerate(ctx.findings):
        if not orig.rule_id.startswith("ERR-"):
            continue
        sub = await build_full_pipeline().run(
            ScanContext(raw_code=current, filename="broken.py", language="python", use_ai=False)
        )
        matched = next((f for f in sub.findings if f.fingerprint == orig.fingerprint), None)
        if matched is None:
            continue
        proposal = propose_template_fix(matched, current)
        assert proposal is not None, (
            f"Expected deterministic fix for {matched.rule_id}: {matched.title}"
        )
        ver = await verifier.verify_patch(
            original_code=current,
            diff_text=proposal.diff,
            target_finding_id=f"err-{idx}",
            target_finding=matched,
            existing_findings=[(f"e-{i}", f) for i, f in enumerate(sub.findings)],
            filename="broken.py",
            language="python",
        )
        assert ver.verdict == Verdict.RESOLVED, f"Failed to resolve {matched.title}: {ver.verdict}"
        assert ver.patched_code is not None
        current = ver.patched_code

    assert "import os" in current
    assert "def greet(name):" in current
    assert 'print("hello " + name)' in current
    assert "return name" in current


@pytest.mark.asyncio
async def test_js_and_c_brackets_strings_and_keywords_detected() -> None:
    """Missing braces/parens, unclosed strings, and typos are caught in JS and C too."""
    broken_js = 'functon calc(a, b) {\n  constt msg = "hello;\n  consol.log(msg;\n'
    ctx_js = await build_full_pipeline().run(
        ScanContext(raw_code=broken_js, filename="broken.js", language="javascript", use_ai=False)
    )
    js_rules = {f.rule_id for f in ctx_js.findings}
    assert {"ERR-KEYWORD-001", "ERR-STRING-001", "ERR-BRACKET-001"}.issubset(js_rules)

    broken_c = '#inculde <stdio.h>\nint main(void) {\n    pritnf("hi");\n'
    ctx_c = await build_full_pipeline().run(
        ScanContext(raw_code=broken_c, filename="broken.c", language="c", use_ai=False)
    )
    c_rules = {f.rule_id for f in ctx_c.findings}
    assert {"ERR-KEYWORD-001", "ERR-BRACKET-001"}.issubset(c_rules)


def test_live_check_and_download_corrected_code_api(check_client: TestClient) -> None:
    """POST /api/scans/check returns live errors; /download returns corrected code."""
    assert check_client.post("/api/auth/demo", headers=CSRF_HEADERS).status_code == 200

    js_broken = "functon add(a, b) {\n  retun a + b;\n}\n"
    live_r = check_client.post(
        "/api/scans/check",
        json={"filename": "math.js", "language": "javascript", "code": js_broken},
        headers=CSRF_HEADERS,
    )
    assert live_r.status_code == 200
    data = live_r.json()
    assert data["language"] == "javascript"
    assert data["error_count"] >= 2

    scan_id = check_client.post(
        "/api/scans",
        json={"filename": "math.js", "language": "javascript", "code": js_broken},
        headers=CSRF_HEADERS,
    ).json()["id"]
    approve_all = check_client.post(
        f"/api/scans/{scan_id}/fix/approve-all",
        headers=CSRF_HEADERS,
    )
    assert approve_all.status_code == 200
    assert approve_all.json()["resolved_count"] >= 2

    dl = check_client.get(f"/api/scans/{scan_id}/download")
    assert dl.status_code == 200
    assert 'filename="fixed_math.js"' in dl.headers["Content-Disposition"]
    assert "function add(a, b)" in dl.text
    assert "return a + b;" in dl.text


@pytest.mark.asyncio
async def test_python_inline_suite_not_flagged_as_missing_colon() -> None:
    """Single-line Python def/if with an inline suite already has a valid colon."""
    code = (
        "import sqlite3\n"
        "def get_user(name): return sqlite3.connect('db').execute('SELECT 1').fetchall()\n"
        "def run_eval(expr): return eval(expr)\n"
        "def broken(x: int)\n"
        "    return x\n"
    )
    ctx = await build_full_pipeline().run(
        ScanContext(raw_code=code, filename="inline.py", language="python", use_ai=False)
    )
    colon_errors = [
        f
        for f in ctx.findings
        if f.rule_id == "ERR-SYNTAX-001" and "Missing ':'" in f.title
    ]
    assert [f.line for f in colon_errors] == [4]
