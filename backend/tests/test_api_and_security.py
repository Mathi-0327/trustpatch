"""Phase 3 API integration and security tests (docs/07 §10 & docs/11)."""

from collections.abc import Generator
from pathlib import Path

import pytest
from app.config import Settings
from app.db.session import create_db_engine, get_db_session, get_session_factory, init_db
from app.main import app
from fastapi.testclient import TestClient

CSRF_HEADERS = {"X-Requested-With": "TrustPatch"}
SAMPLES_DIR = Path(__file__).resolve().parents[2] / "samples"


@pytest.fixture()
def api_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Generator[TestClient, None, None]:
    """Isolated SQLite DB + overridden session dependency per test."""
    db_path = tmp_path / "test_tp.db"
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


def _register_and_login(client: TestClient, email: str, password: str = "StrongPass#2026") -> None:  # noqa: S107
    r1 = client.post(
        "/api/auth/register",
        json={"email": email, "password": password},
        headers=CSRF_HEADERS,
    )
    assert r1.status_code == 201
    assert "password_hash" not in r1.text

    r2 = client.post(
        "/api/auth/login",
        json={"email": email, "password": password},
        headers=CSRF_HEADERS,
    )
    assert r2.status_code == 200
    assert "tp_session" in r2.cookies


def test_csrf_required_on_post(api_client: TestClient) -> None:
    """Security Test 11: missing X-Requested-With header on POST returns 403."""
    resp = api_client.post(
        "/api/auth/login",
        json={"email": "a@example.com", "password": "SomePassword123"},
    )
    assert resp.status_code == 403
    assert resp.json()["error"]["code"] == "CSRF_FAILED"
    assert "Content-Security-Policy" in resp.headers
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["Cache-Control"] == "no-store"


def test_login_lockout_and_generic_error(api_client: TestClient) -> None:
    """Security Test 10: 6 failed logins lock out; unknown email error matches wrong password."""
    api_client.post(
        "/api/auth/register",
        json={"email": "alice@example.com", "password": "ValidPassword#99"},
        headers=CSRF_HEADERS,
    )

    unknown_resp = api_client.post(
        "/api/auth/login",
        json={"email": "nobody@example.com", "password": "WrongPassword123"},
        headers=CSRF_HEADERS,
    )
    assert unknown_resp.status_code == 401
    unknown_msg = unknown_resp.json()["error"]["message"]

    for idx in range(5):
        bad_resp = api_client.post(
            "/api/auth/login",
            json={"email": "alice@example.com", "password": "WrongPassword123"},
            headers=CSRF_HEADERS,
        )
        if idx < 4:
            assert bad_resp.status_code == 401
            assert bad_resp.json()["error"]["message"] == unknown_msg
        else:
            # 5th failure locks account
            assert bad_resp.status_code == 429

    locked_resp = api_client.post(
        "/api/auth/login",
        json={"email": "alice@example.com", "password": "ValidPassword#99"},
        headers=CSRF_HEADERS,
    )
    assert locked_resp.status_code == 429


def test_oversized_body_and_binary_rejected(api_client: TestClient) -> None:
    """Security Test 3: oversized body returns 413; NUL bytes return 422."""
    _register_and_login(api_client, "sizecheck@example.com")

    huge_payload = '{"filename":"x.py","language":"python","code":"' + ("a" * 300_000) + '"}'
    r_big = api_client.post(
        "/api/scans",
        content=huge_payload,
        headers={**CSRF_HEADERS, "Content-Type": "application/json"},
    )
    assert r_big.status_code == 413

    r_nul = api_client.post(
        "/api/scans",
        json={"filename": "bad.py", "language": "python", "code": "x = '\x00'"},
        headers=CSRF_HEADERS,
    )
    assert r_nul.status_code == 422


def test_idor_returns_404(api_client: TestClient) -> None:
    """Security Test 6: user B requesting user A scan gets 404."""
    _register_and_login(api_client, "usera@example.com")
    r_create = api_client.post(
        "/api/scans",
        json={"filename": "a.py", "language": "python", "code": "x = eval('1')\n"},
        headers=CSRF_HEADERS,
    )
    assert r_create.status_code == 202
    scan_id = r_create.json()["id"]

    api_client.post("/api/auth/logout", headers=CSRF_HEADERS)
    _register_and_login(api_client, "userb@example.com")

    assert api_client.get(f"/api/scans/{scan_id}").status_code == 404
    assert api_client.get(f"/api/scans/{scan_id}/findings").status_code == 404
    assert api_client.get(f"/api/scans/{scan_id}/code").status_code == 404
    assert api_client.delete(f"/api/scans/{scan_id}", headers=CSRF_HEADERS).status_code == 404


def test_full_api_loop_samples_and_audit(api_client: TestClient) -> None:
    """End-to-end API flow: demo -> samples -> scan -> approve -> verify -> audit -> delete."""
    demo_r = api_client.post("/api/auth/demo", headers=CSRF_HEADERS)
    assert demo_r.status_code == 200
    me_r = api_client.get("/api/auth/me")
    assert me_r.status_code == 200
    assert me_r.json()["email"] == "demo@trustpatch.local"

    samples_r = api_client.get("/api/samples")
    assert samples_r.status_code == 200
    assert any(s["id"] == "vuln_app" for s in samples_r.json())

    vuln_code = api_client.get("/api/samples/vuln_app").json()["code"]
    create_r = api_client.post(
        "/api/scans",
        json={"filename": "vuln_app.py", "language": "python", "code": vuln_code},
        headers=CSRF_HEADERS,
    )
    assert create_r.status_code == 202
    scan_id = create_r.json()["id"]

    scan_r = api_client.get(f"/api/scans/{scan_id}")
    assert scan_r.status_code == 200
    assert scan_r.json()["status"] == "completed"
    assert scan_r.json()["summary"]["total"] >= 12

    findings = api_client.get(f"/api/scans/{scan_id}/findings").json()
    eval_f = next(f for f in findings if f["rule_id"] == "B307")
    assert eval_f["explanation"]["source"] == "template"
    assert eval_f["impact"]["story"]

    # Approve proposed fix -> RESOLVED
    approve_r = api_client.post(
        f"/api/findings/{eval_f['id']}/fix/approve",
        headers=CSRF_HEADERS,
    )
    assert approve_r.status_code == 200
    assert approve_r.json()["verdict"] == "resolved"

    # Invalid transition after verified -> 409
    bad_reject = api_client.post(
        f"/api/findings/{eval_f['id']}/fix/reject",
        headers=CSRF_HEADERS,
    )
    assert bad_reject.status_code == 409

    # False positive on an info finding
    info_f = next(f for f in findings if f["severity"] == "info")
    fp_r = api_client.post(
        f"/api/findings/{info_f['id']}/false-positive",
        headers=CSRF_HEADERS,
    )
    assert fp_r.status_code == 200
    assert fp_r.json()["status"] == "false_positive"

    # Audit log contains events without code text
    audit_r = api_client.get("/api/audit")
    assert audit_r.status_code == 200
    events = [e["event"] for e in audit_r.json()]
    assert "scan_created" in events
    assert "fix_approved" in events
    assert "SELECT * FROM users" not in audit_r.text

    # Delete scan hard-removes it
    del_r = api_client.delete(f"/api/scans/{scan_id}", headers=CSRF_HEADERS)
    assert del_r.status_code == 204
    assert api_client.get(f"/api/scans/{scan_id}").status_code == 404


def test_production_refuses_default_secret_key() -> None:
    """Security Test 12: production mode refuses to start with default SECRET_KEY."""
    cfg = Settings(app_env="production", secret_key="change-me-generate-with-openssl-rand-hex-32")
    with pytest.raises(RuntimeError):
        cfg.assert_production_safe()

