"""Integration tests for batch multi-file scanning (folder/zip ingestion)."""

from collections.abc import Generator
from pathlib import Path

import pytest
from app.db.session import create_db_engine, get_db_session, get_session_factory, init_db
from app.main import app
from fastapi.testclient import TestClient

CSRF_HEADERS = {"X-Requested-With": "TrustPatch"}


@pytest.fixture()
def batch_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Generator[TestClient, None, None]:
    """Isolated SQLite DB for batch scan tests."""
    db_path = tmp_path / "batch_tp.db"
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


def test_batch_scan_multi_file(batch_client: TestClient) -> None:
    """Batch scan validates and enqueues multiple folder/zip files safely."""
    assert batch_client.post("/api/auth/demo", headers=CSRF_HEADERS).status_code == 200

    empty_r = batch_client.post(
        "/api/scans/batch",
        json={"files": [], "options": {"use_ai": False}},
        headers=CSRF_HEADERS,
    )
    assert empty_r.status_code == 422

    py_code = "def run(x):\n    return eval(x)\n"
    js_code = "const q = `SELECT * FROM t WHERE id=${id}`;\n"
    resp = batch_client.post(
        "/api/scans/batch",
        json={
            "files": [
                {"filename": "calc.py", "language": "python", "code": py_code},
                {"filename": "api.js", "language": "javascript", "code": js_code},
            ],
            "options": {"use_ai": False},
        },
        headers=CSRF_HEADERS,
    )
    assert resp.status_code == 202
    created = resp.json()["created"]
    assert len(created) == 2
    assert created[0]["filename"] == "calc.py"
    assert created[1]["filename"] == "api.js"

    first_scan = batch_client.get(f"/api/scans/{created[0]['id']}")
    assert first_scan.status_code == 200
    assert first_scan.json()["status"] == "completed"
    assert first_scan.json()["summary"]["total"] >= 1
