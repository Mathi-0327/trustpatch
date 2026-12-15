"""Phase 5 tests: self-contained HTML, blocked-fetcher PDF, JSON reports, and XSS escaping."""

from collections.abc import Generator
from pathlib import Path

import pytest
from app.config import get_settings
from app.db.session import create_db_engine, get_db_session, get_session_factory, init_db
from app.main import app
from app.reports.generator import _blocked_url_fetcher
from fastapi.testclient import TestClient

CSRF_HEADERS = {"X-Requested-With": "TrustPatch"}


@pytest.fixture()
def report_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Generator[TestClient, None, None]:
    """Isolated SQLite DB + temp artifacts dir."""
    db_path = tmp_path / "rep_tp.db"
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
    monkeypatch.setattr(get_settings(), "artifacts_dir", tmp_path / "artifacts")

    with TestClient(app) as client:
        yield client

    app.dependency_overrides.clear()
    engine.dispose()


def test_blocked_url_fetcher_denies_external_and_file_urls() -> None:
    """Security T9: WeasyPrint url_fetcher refuses network and file URLs."""
    with pytest.raises(ValueError):
        _blocked_url_fetcher("https://evil.example/payload.css")
    with pytest.raises(ValueError):
        _blocked_url_fetcher("file:///etc/passwd")


def test_report_html_pdf_json_and_xss_escaping(report_client: TestClient) -> None:
    """Security Test 9 + Phase 5 gate: XSS in snippet is escaped, PDF/HTML/JSON download cleanly."""
    assert report_client.post("/api/auth/demo", headers=CSRF_HEADERS).status_code == 200

    xss_code = (
        "from flask import render_template_string\n"
        'name = "<script>alert(1)</script>"\n'
        'html = render_template_string("<h1>" + name + "</h1>")\n'
    )
    scan_id = report_client.post(
        "/api/scans",
        json={"filename": "xss_sample.py", "language": "python", "code": xss_code},
        headers=CSRF_HEADERS,
    ).json()["id"]

    # HTML export
    r_html = report_client.post(
        f"/api/scans/{scan_id}/reports",
        json={"format": "html"},
        headers=CSRF_HEADERS,
    )
    assert r_html.status_code == 201
    dl_html = report_client.get(r_html.json()["download_url"])
    assert dl_html.status_code == 200
    assert dl_html.headers["X-Content-Type-Options"] == "nosniff"
    assert "attachment;" in dl_html.headers["Content-Disposition"]
    assert "<script>alert(1)</script>" not in dl_html.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in dl_html.text
    assert "Scope &amp; Limitations" in dl_html.text

    # JSON export
    r_json = report_client.post(
        f"/api/scans/{scan_id}/reports",
        json={"format": "json"},
        headers=CSRF_HEADERS,
    )
    assert r_json.status_code == 201
    dl_json = report_client.get(r_json.json()["download_url"])
    assert dl_json.status_code == 200
    payload = dl_json.json()
    assert payload["report_version"] == "2.0"
    assert payload["scan"]["id"] == scan_id
    assert "executive_summary" in payload
    assert "verification_summary" in payload
    assert "scope_and_limitations" in payload

    # PDF export (proper multi-section fpdf2 / WeasyPrint PDF)
    r_pdf = report_client.post(
        f"/api/scans/{scan_id}/reports",
        json={"format": "pdf"},
        headers=CSRF_HEADERS,
    )
    assert r_pdf.status_code == 201
    dl_pdf = report_client.get(r_pdf.json()["download_url"])
    assert dl_pdf.status_code == 200
    assert dl_pdf.content.startswith(b"%PDF-")
    assert len(dl_pdf.content) > 1500
