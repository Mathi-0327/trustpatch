"""Tests for Supabase Postgres URL normalisation, permanent user history, and report recovery."""

from collections.abc import Generator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from app.config import get_settings
from app.core.rate_limit import limiter
from app.db.session import (
    create_db_engine,
    get_db_session,
    get_session_factory,
    init_db,
    normalize_database_url,
)
from app.main import app
from app.repositories.sql import SqlReportRepository, SqlScanRepository
from app.services.retention import run_retention_cleanup
from fastapi.testclient import TestClient

CSRF_HEADERS = {"X-Requested-With": "TrustPatch"}


@pytest.fixture()
def persist_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Generator[tuple[TestClient, object], None, None]:
    """Isolated SQLite DB + temp artifacts dir."""
    db_path = tmp_path / "persist_tp.db"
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
    limiter.reset()

    with TestClient(app) as client:
        yield client, factory

    app.dependency_overrides.clear()
    engine.dispose()


def test_normalize_supabase_postgres_urls() -> None:
    """Supabase/Render postgres:// and postgresql:// URLs convert to psycopg with SSL."""
    raw = "postgres://postgres.abc:secret@aws-0-ap-south-1.pooler.supabase.com:5432/postgres"
    norm = normalize_database_url(raw)
    assert norm.startswith("postgresql+psycopg://")
    assert "sslmode=require" in norm

    local = "postgresql://postgres:pass@localhost:5432/trustpatch"
    expected = "postgresql+psycopg://postgres:pass@localhost:5432/trustpatch"
    assert normalize_database_url(local) == expected


def test_registered_user_history_persists_and_reports_regenerate(
    persist_client: tuple[TestClient, object],
) -> None:
    """Registered users keep history permanently; missing report files regenerate cleanly."""
    client, factory = persist_client

    # Register & login
    r1 = client.post(
        "/api/auth/register",
        json={"email": "owner@example.com", "password": "OwnerPassword#2026"},
        headers=CSRF_HEADERS,
    )
    assert r1.status_code == 201
    r2 = client.post(
        "/api/auth/login",
        json={"email": "owner@example.com", "password": "OwnerPassword#2026"},
        headers=CSRF_HEADERS,
    )
    assert r2.status_code == 200

    scan_id = client.post(
        "/api/scans",
        json={"filename": "app.py", "language": "python", "code": "x = eval('1+1')\n"},
        headers=CSRF_HEADERS,
    ).json()["id"]

    # Export PDF, then delete disk artifact to simulate container restart
    rep = client.post(
        f"/api/scans/{scan_id}/reports",
        json={"format": "pdf"},
        headers=CSRF_HEADERS,
    ).json()

    artifacts_dir = get_settings().artifacts_dir
    for p in artifacts_dir.glob("*"):
        p.unlink()

    dl = client.get(rep["download_url"])
    assert dl.status_code == 200
    assert dl.content.startswith(b"%PDF-")

    # Cleanup runs: registered user's scan must NOT be purged
    sess = factory()  # type: ignore[operator]
    try:
        purged = run_retention_cleanup(SqlScanRepository(sess), SqlReportRepository(sess))
        assert purged == 0
    finally:
        sess.close()

    # Logout and sign back in: scan history is still intact
    assert client.post("/api/auth/logout", headers=CSRF_HEADERS).status_code == 204
    assert (
        client.post(
            "/api/auth/login",
            json={"email": "owner@example.com", "password": "OwnerPassword#2026"},
            headers=CSRF_HEADERS,
        ).status_code
        == 200
    )
    history = client.get("/api/scans").json()
    assert len(history) == 1
    assert history[0]["id"] == scan_id
    assert datetime.now(UTC).year < 9999
