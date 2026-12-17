"""Tests for Google OAuth PKCE flow and forgot/reset password lifecycle."""

from collections.abc import Generator
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from app.config import get_settings
from app.core.rate_limit import limiter
from app.db.session import create_db_engine, get_db_session, get_session_factory, init_db
from app.main import app
from fastapi.testclient import TestClient

CSRF_HEADERS = {"X-Requested-With": "TrustPatch"}


@pytest.fixture()
def auth_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Generator[TestClient, None, None]:
    """Isolated SQLite DB for OAuth & password-reset integration tests."""
    db_path = tmp_path / "oauth_reset_tp.db"
    engine = create_db_engine(f"sqlite:///{db_path.as_posix()}")
    init_db(engine)
    factory = get_session_factory(engine)

    def _override_db() -> Generator[object, None, None]:
        sess = factory()
        try:
            yield sess
        finally:
            sess.close()

    for var in (
        "GOOGLE_CLIENT_ID",
        "GOOGLE_CLIENT_SECRET",
        "GOOGLE_REDIRECT_URI",
        "FRONTEND_URL",
        "RESEND_API_KEY",
        "BREVO_API_KEY",
        "SMTP_HOST",
    ):
        monkeypatch.setenv(var, "")
    get_settings.cache_clear()

    app.dependency_overrides[get_db_session] = _override_db
    monkeypatch.setattr("app.api.scans.get_session_factory", lambda: factory)

    with TestClient(app) as client:
        yield client

    app.dependency_overrides.clear()
    limiter._storage.reset()
    get_settings.cache_clear()
    engine.dispose()


def test_forgot_and_reset_password_clears_lockout(auth_client: TestClient) -> None:
    """Forgot-password avoids user enumeration and resets password + failed-login lockout."""
    email = "reset_user@example.com"
    assert (
        auth_client.post(
            "/api/auth/register",
            json={"email": email, "password": "OldStrongPass#2026"},
            headers=CSRF_HEADERS,
        ).status_code
        == 201
    )

    # Unknown email returns same 200 anti-enumeration message without dev_reset_url
    unk = auth_client.post(
        "/api/auth/forgot-password",
        json={"email": "nobody@example.com"},
        headers=CSRF_HEADERS,
    )
    assert unk.status_code == 200
    assert unk.json()["dev_reset_url"] is None

    # Lock the registered account with 5 failed login attempts
    for _ in range(5):
        auth_client.post(
            "/api/auth/login",
            json={"email": email, "password": "WrongPassword#000"},
            headers=CSRF_HEADERS,
        )
    locked = auth_client.post(
        "/api/auth/login",
        json={"email": email, "password": "OldStrongPass#2026"},
        headers=CSRF_HEADERS,
    )
    assert locked.status_code == 429

    # Request reset link (in non-production offline mode, dev_reset_url is provided)
    fp = auth_client.post(
        "/api/auth/forgot-password",
        json={"email": email},
        headers=CSRF_HEADERS,
    )
    assert fp.status_code == 200
    dev_url = fp.json()["dev_reset_url"]
    assert dev_url and "/reset-password?token=" in dev_url
    token = parse_qs(urlparse(dev_url).query)["token"][0]

    # Complete reset
    rst = auth_client.post(
        "/api/auth/reset-password",
        json={"token": token, "new_password": "NewStrongPass#2026"},
        headers=CSRF_HEADERS,
    )
    assert rst.status_code == 200

    # Single-use token cannot be reused
    reuse = auth_client.post(
        "/api/auth/reset-password",
        json={"token": token, "new_password": "AnotherPass#2026"},
        headers=CSRF_HEADERS,
    )
    assert reuse.status_code == 400

    # New password works immediately and lockout is cleared
    ok = auth_client.post(
        "/api/auth/login",
        json={"email": email, "password": "NewStrongPass#2026"},
        headers=CSRF_HEADERS,
    )
    assert ok.status_code == 200
    assert ok.json()["email"] == email


def test_google_oauth_unconfigured_and_pkce_callback(
    auth_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Google OAuth supports PKCE start/callback and rejects CSRF state mismatch."""
    prov = auth_client.get("/api/auth/providers")
    assert prov.status_code == 200
    assert prov.json()["google_enabled"] is False

    unconf = auth_client.get("/api/auth/google/start", follow_redirects=False)
    assert unconf.status_code == 302
    assert "auth_error=" in unconf.headers["location"]

    # Configure Google client ID + secret cleanly via env and clear settings cache
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "test-google-client-id.apps.googleusercontent.com")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "test-google-secret-value")
    monkeypatch.setenv("FRONTEND_URL", "http://localhost:5173")
    get_settings.cache_clear()

    prov2 = auth_client.get("/api/auth/providers")
    assert prov2.status_code == 200
    assert prov2.json()["google_enabled"] is True

    start = auth_client.get("/api/auth/google/start?next=/history", follow_redirects=False)
    assert start.status_code == 302
    loc = start.headers["location"]
    assert loc.startswith("https://accounts.google.com/o/oauth2/v2/auth?")
    state = parse_qs(urlparse(loc).query)["state"][0]

    # CSRF mismatch check
    bad_cb = auth_client.get(
        f"/api/auth/google/callback?code=abc&state=wrong-{state}",
        follow_redirects=False,
    )
    assert bad_cb.status_code == 302
    assert "auth_error=" in bad_cb.headers["location"]

    # Mock Google token + userinfo endpoints
    class _FakeResp:
        def __init__(self, status_code: int, payload: dict[str, Any]) -> None:
            self.status_code = status_code
            self._payload = payload

        def json(self) -> dict[str, Any]:
            return self._payload

    class _FakeAsyncClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> "_FakeAsyncClient":
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def post(self, url: str, **_kwargs: Any) -> _FakeResp:
            assert "oauth2.googleapis.com/token" in url
            return _FakeResp(200, {"access_token": "google-access-token"})

        async def get(self, url: str, **_kwargs: Any) -> _FakeResp:
            assert "googleapis.com/oauth2/v3/userinfo" in url
            return _FakeResp(
                200,
                {"email": "google.dev@example.com", "email_verified": True},
            )

    monkeypatch.setattr(httpx, "AsyncClient", _FakeAsyncClient)

    start2 = auth_client.get("/api/auth/google/start?next=/history", follow_redirects=False)
    state2 = parse_qs(urlparse(start2.headers["location"]).query)["state"][0]
    cb = auth_client.get(
        f"/api/auth/google/callback?code=valid-code&state={state2}",
        follow_redirects=False,
    )
    assert cb.status_code == 302
    assert cb.headers["location"] == "http://localhost:5173/history"

    me = auth_client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.json()["email"] == "google.dev@example.com"


def test_resolved_frontend_url_prefers_non_localhost_in_production() -> None:
    """Production frontend URL skips localhost when ALLOWED_ORIGINS lists both."""
    from app.config import Settings

    cfg = Settings(
        _env_file=None,  # type: ignore[call-arg]
        app_env="production",
        secret_key="x" * 32,
        allowed_origins="http://localhost:5173,https://trustpatch-blond.vercel.app",
    )
    assert cfg.resolved_frontend_url == "https://trustpatch-blond.vercel.app"


def test_forgot_password_handles_resend_failure_and_unconfigured_prod(
    auth_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Forgot-password returns structured 502/503 errors instead of 500 on provider failure."""
    email = "mailer_err@example.com"
    assert (
        auth_client.post(
            "/api/auth/register",
            json={"email": email, "password": "StrongPass#2026"},
            headers=CSRF_HEADERS,
        ).status_code
        == 201
    )

    # 1. Production with no email provider returns 503 EMAIL_NOT_CONFIGURED (never silent 200)
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("SECRET_KEY", "x" * 32)
    get_settings.cache_clear()
    unconf = auth_client.post(
        "/api/auth/forgot-password",
        json={"email": email},
        headers=CSRF_HEADERS,
    )
    assert unconf.status_code == 503
    assert unconf.json()["error"]["code"] == "EMAIL_NOT_CONFIGURED"

    # 2. Resend 403 domain/recipient restriction returns clean 502 EMAIL_DELIVERY_FAILED
    monkeypatch.setenv("RESEND_API_KEY", "re_test_key_placeholder")
    get_settings.cache_clear()

    class _FailResendResp:
        status_code = 403

        def json(self) -> dict[str, str]:
            return {"message": "You can only send testing emails to your own email address."}

    class _FailResendClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> "_FailResendClient":
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def post(self, _url: str, **_kwargs: Any) -> _FailResendResp:
            return _FailResendResp()

    monkeypatch.setattr(httpx, "AsyncClient", _FailResendClient)
    failed = auth_client.post(
        "/api/auth/forgot-password",
        json={"email": email},
        headers=CSRF_HEADERS,
    )
    assert failed.status_code == 502
    assert failed.json()["error"]["code"] == "EMAIL_DELIVERY_FAILED"


def test_forgot_password_brevo_http_delivery(
    auth_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Brevo HTTPS API sends reset email using single-sender Gmail without custom domain."""
    email = "brevo_user@example.com"
    assert (
        auth_client.post(
            "/api/auth/register",
            json={"email": email, "password": "StrongPass#2026"},
            headers=CSRF_HEADERS,
        ).status_code
        == 201
    )

    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("SECRET_KEY", "x" * 32)
    monkeypatch.setenv("BREVO_API_KEY", "xkeysib-test-placeholder")
    monkeypatch.setenv("EMAIL_FROM", "TrustPatch <owner.gmail@gmail.com>")
    get_settings.cache_clear()

    captured: dict[str, Any] = {}

    class _OkBrevoResp:
        status_code = 201

        def json(self) -> dict[str, str]:
            return {"messageId": "<msg-123@brevo.com>"}

    class _OkBrevoClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> "_OkBrevoClient":
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def post(self, url: str, **kwargs: Any) -> _OkBrevoResp:
            captured["url"] = url
            captured["headers"] = kwargs.get("headers")
            captured["json"] = kwargs.get("json")
            return _OkBrevoResp()

    monkeypatch.setattr(httpx, "AsyncClient", _OkBrevoClient)
    ok = auth_client.post(
        "/api/auth/forgot-password",
        json={"email": email},
        headers=CSRF_HEADERS,
    )
    assert ok.status_code == 200
    assert ok.json()["dev_reset_url"] is None
    assert captured["url"] == "https://api.brevo.com/v3/smtp/email"
    assert captured["headers"]["api-key"] == "xkeysib-test-placeholder"
    assert captured["json"]["sender"] == {"name": "TrustPatch", "email": "owner.gmail@gmail.com"}
    assert captured["json"]["to"] == [{"email": email}]
