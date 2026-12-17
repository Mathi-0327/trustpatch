"""Authentication endpoints: register, login, Google OAuth, password reset, demo, logout, me."""

import asyncio
import base64
import hashlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from urllib.parse import quote, urlencode, urlparse

import httpx
from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import RedirectResponse

from app.api.deps import RepoBundle, get_current_user, get_repos
from app.config import get_settings
from app.core.errors import AppError
from app.core.rate_limit import limiter
from app.core.security import (
    SESSION_COOKIE_NAME,
    create_access_token,
    create_oauth_state_token,
    decode_oauth_state_token,
    dummy_verify_password,
    hash_password,
    hash_reset_token,
    validate_password_strength,
    verify_password,
)
from app.domain.schemas import (
    AuthProvidersOut,
    ForgotPasswordRequest,
    ForgotPasswordResponse,
    LoginRequest,
    MessageResponse,
    RegisterRequest,
    ResetPasswordRequest,
    UserOut,
)
from app.repositories.base import PasswordResetTokenRecord, UserRecord
from app.services.email_service import send_password_reset_email
from app.services.retention import record_audit_event

router = APIRouter(prefix="/auth", tags=["auth"])

_MAX_FAILED_LOGINS = 5
_LOCKOUT_MINUTES = 15
_DEMO_EMAIL = "demo@trustpatch.local"
_OAUTH_STATE_COOKIE = "tp_oauth_state"


def _set_session_cookie(
    response: Response,
    user_id: str,
    *,
    force_lax: bool = False,
) -> None:
    settings = get_settings()
    token = create_access_token(user_id)
    is_secure = settings.app_env == "production" or settings.cookie_samesite == "none"
    samesite_val = (
        "lax" if force_lax and settings.cookie_samesite == "strict" else settings.cookie_samesite
    )
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite=samesite_val,
        secure=is_secure,
        max_age=settings.access_token_expire_minutes * 60,
        path="/",
    )


def _safe_next_path(raw_next: str | None) -> str:
    if not raw_next:
        return "/"
    cleaned = raw_next.strip()
    if (
        not cleaned.startswith("/")
        or cleaned.startswith("//")
        or "\r" in cleaned
        or "\n" in cleaned
    ):
        return "/"
    return cleaned


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.post("/register", response_model=UserOut, status_code=201)
@limiter.limit("5/minute")
async def register(
    request: Request,
    body: RegisterRequest,
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> UserOut:
    """Register a new user account with Argon2id password hashing."""
    validate_password_strength(body.password)
    email = body.email.lower().strip()
    existing = repos.users.get_by_email(email)
    if existing is not None:
        raise AppError("EMAIL_EXISTS", "Unable to register with this email", 409)

    user = UserRecord(
        id=str(uuid.uuid4()),
        email=email,
        password_hash=await asyncio.to_thread(hash_password, body.password),
        created_at=datetime.now(UTC),
    )
    repos.users.create(user)
    record_audit_event(repos.audit, user.id, "register", {"email": email}, _client_ip(request))
    return UserOut(id=user.id, email=user.email)


@router.post("/login", response_model=UserOut)
@limiter.limit("10/minute")
async def login(
    request: Request,
    response: Response,
    body: LoginRequest,
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> UserOut:
    """Authenticate user with constant-time check and 5-failure lockout."""
    email = body.email.lower().strip()
    user = repos.users.get_by_email(email)
    ip = _client_ip(request)
    now = datetime.now(UTC)

    if user is None:
        await asyncio.to_thread(dummy_verify_password, body.password)
        record_audit_event(repos.audit, None, "login_failed", {"reason": "unknown"}, ip)
        raise AppError("INVALID_CREDENTIALS", "Invalid credentials", 401)

    locked_until = user.locked_until
    if locked_until is not None:
        if locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=UTC)
        if locked_until > now:
            record_audit_event(repos.audit, user.id, "login_locked", {}, ip)
            raise AppError(
                "ACCOUNT_LOCKED",
                "Too many failed login attempts. Try again later.",
                429,
            )

    if not await asyncio.to_thread(verify_password, body.password, user.password_hash):
        fails = user.failed_logins + 1
        lock_until = (
            now + timedelta(minutes=_LOCKOUT_MINUTES) if fails >= _MAX_FAILED_LOGINS else None
        )
        repos.users.update_login_state(user.id, fails, lock_until)
        record_audit_event(repos.audit, user.id, "login_failed", {"fails": fails}, ip)
        if lock_until is not None:
            raise AppError(
                "ACCOUNT_LOCKED",
                "Too many failed login attempts. Try again later.",
                429,
            )
        raise AppError("INVALID_CREDENTIALS", "Invalid credentials", 401)

    if user.failed_logins > 0 or user.locked_until is not None:
        repos.users.update_login_state(user.id, 0, None)

    _set_session_cookie(response, user.id)
    record_audit_event(repos.audit, user.id, "login_ok", {}, ip)
    return UserOut(id=user.id, email=user.email)


@router.post("/demo", response_model=UserOut)
@limiter.limit("10/minute")
async def demo_login(
    request: Request,
    response: Response,
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> UserOut:
    """Sign into a locked-down sandbox demo account for hackathon evaluation."""
    user = repos.users.get_by_email(_DEMO_EMAIL)
    if user is None:
        pw_hash = await asyncio.to_thread(hash_password, secrets.token_urlsafe(32))
        user = repos.users.create(
            UserRecord(
                id=str(uuid.uuid4()),
                email=_DEMO_EMAIL,
                password_hash=pw_hash,
                created_at=datetime.now(UTC),
            )
        )
    _set_session_cookie(response, user.id)
    record_audit_event(repos.audit, user.id, "demo_login", {}, _client_ip(request))
    return UserOut(id=user.id, email=user.email)


@router.post("/logout", status_code=204)
async def logout(response: Response) -> Response:
    """Clear session cookie."""
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    response.status_code = 204
    return response


@router.get("/me", response_model=UserOut)
async def me(current_user: UserRecord = Depends(get_current_user)) -> UserOut:  # noqa: B008
    """Return currently authenticated user."""
    return UserOut(id=current_user.id, email=current_user.email)


@router.get("/providers", response_model=AuthProvidersOut)
async def auth_providers() -> AuthProvidersOut:
    """Expose which sign-in and recovery methods are configured on this server."""
    settings = get_settings()
    return AuthProvidersOut(
        google_enabled=settings.google_oauth_enabled,
        email_delivery_mode=settings.email_delivery_mode,
    )


def _google_redirect_uri(frontend_url: str) -> str:
    settings = get_settings()
    if settings.google_redirect_uri.strip():
        return settings.google_redirect_uri.strip()
    return f"{frontend_url}/api/auth/google/callback"


def _resolve_frontend_origin(request: Request) -> str:
    settings = get_settings()
    if settings.frontend_url.strip():
        return settings.resolved_frontend_url
    allowed = {o.rstrip("/") for o in settings.cors_origins_list}
    for header_name in ("origin", "referer"):
        raw = request.headers.get(header_name, "").strip()
        if raw:
            parsed = urlparse(raw)
            if parsed.scheme and parsed.netloc:
                candidate = f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
                if candidate in allowed:
                    return candidate
    xfh = request.headers.get("x-forwarded-host", "").split(",")[0].strip()
    if xfh:
        xfp = request.headers.get("x-forwarded-proto", "https").split(",")[0].strip()
        candidate = f"{xfp}://{xfh}".rstrip("/")
        if candidate in allowed:
            return candidate
    return settings.resolved_frontend_url


@router.get("/google/start")
async def google_oauth_start(request: Request, next: str = "/") -> RedirectResponse:
    """Initiate Google OAuth 2.0 Authorization Code + PKCE flow."""
    settings = get_settings()
    frontend_url = _resolve_frontend_origin(request)
    safe_next = _safe_next_path(next)
    if not settings.google_oauth_enabled:
        msg = quote("Google Sign-In is not configured on this server yet.")
        return RedirectResponse(url=f"{frontend_url}/?auth_error={msg}", status_code=302)

    state = secrets.token_urlsafe(24)
    code_verifier = secrets.token_urlsafe(48)
    challenge_digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    code_challenge = base64.urlsafe_b64encode(challenge_digest).rstrip(b"=").decode("ascii")

    params = urlencode(
        {
            "client_id": settings.google_client_id.strip(),
            "redirect_uri": _google_redirect_uri(frontend_url),
            "response_type": "code",
            "scope": "openid email profile",
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "prompt": "select_account",
        }
    )
    resp = RedirectResponse(
        url=f"https://accounts.google.com/o/oauth2/v2/auth?{params}",
        status_code=302,
    )
    is_secure = settings.app_env == "production" or settings.cookie_samesite == "none"
    resp.set_cookie(
        key=_OAUTH_STATE_COOKIE,
        value=create_oauth_state_token(state, code_verifier, safe_next),
        httponly=True,
        samesite="lax",
        secure=is_secure,
        max_age=600,
        path="/api/auth/google/callback",
    )
    return resp


@router.get("/google/callback")
async def google_oauth_callback(
    request: Request,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> RedirectResponse:
    """Verify Google OAuth callback, link/create user by verified email, and issue session."""
    settings = get_settings()
    frontend_url = _resolve_frontend_origin(request)

    def _fail_redirect(msg: str) -> RedirectResponse:
        fail_url = f"{frontend_url}/?auth_error={quote(msg)}"
        fail_resp = RedirectResponse(url=fail_url, status_code=302)
        fail_resp.delete_cookie(key=_OAUTH_STATE_COOKIE, path="/api/auth/google/callback")
        return fail_resp

    if not settings.google_oauth_enabled:
        return _fail_redirect("Google Sign-In is not configured on this server.")
    if error or not code or not state:
        return _fail_redirect("Google sign-in was cancelled or incomplete.")

    state_cookie = request.cookies.get(_OAUTH_STATE_COOKIE)
    if not state_cookie:
        return _fail_redirect("OAuth session expired. Please try Google Sign-In again.")

    try:
        expected_state, code_verifier, safe_next = decode_oauth_state_token(state_cookie)
    except AppError:
        return _fail_redirect("Invalid or expired OAuth state. Please try again.")

    if not secrets.compare_digest(state, expected_state):
        return _fail_redirect("Invalid OAuth state verification.")

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            tok_resp = await client.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "code": code,
                    "client_id": settings.google_client_id.strip(),
                    "client_secret": settings.google_client_secret.strip(),
                    "redirect_uri": _google_redirect_uri(frontend_url),
                    "grant_type": "authorization_code",
                    "code_verifier": code_verifier,
                },
            )
            if tok_resp.status_code != 200:
                return _fail_redirect("Failed to verify Google authorization code.")
            tok_data = tok_resp.json()
            access_token = str(tok_data.get("access_token", ""))
            if not access_token:
                return _fail_redirect("Google did not return an access token.")

            info_resp = await client.get(
                "https://www.googleapis.com/oauth2/v3/userinfo",
                headers={"Authorization": f"Bearer {access_token}"},
            )
            if info_resp.status_code != 200:
                return _fail_redirect("Could not read Google profile email.")
            userinfo = info_resp.json()
    except httpx.HTTPError:
        return _fail_redirect("Network error reaching Google sign-in services.")

    email = str(userinfo.get("email", "")).lower().strip()
    email_verified = bool(userinfo.get("email_verified"))
    if not email or not email_verified or email == _DEMO_EMAIL:
        return _fail_redirect("Google account must have a verified email address.")

    ip = _client_ip(request)
    user = repos.users.get_by_email(email)
    if user is None:
        pw_hash = await asyncio.to_thread(hash_password, secrets.token_urlsafe(32))
        user = repos.users.create(
            UserRecord(
                id=str(uuid.uuid4()),
                email=email,
                password_hash=pw_hash,
                created_at=datetime.now(UTC),
            )
        )
        record_audit_event(repos.audit, user.id, "google_register", {"email": email}, ip)
    else:
        record_audit_event(repos.audit, user.id, "google_login", {}, ip)

    ok_resp = RedirectResponse(url=f"{frontend_url}{_safe_next_path(safe_next)}", status_code=302)
    ok_resp.delete_cookie(key=_OAUTH_STATE_COOKIE, path="/api/auth/google/callback")
    _set_session_cookie(ok_resp, user.id, force_lax=True)
    return ok_resp


@router.post("/forgot-password", response_model=ForgotPasswordResponse)
@limiter.limit("5/minute")
async def forgot_password(
    request: Request,
    body: ForgotPasswordRequest,
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> ForgotPasswordResponse:
    """Request a single-use password reset link without revealing whether the email exists."""
    settings = get_settings()
    if settings.app_env == "production" and settings.email_delivery_mode == "dev":
        raise AppError(
            "EMAIL_NOT_CONFIGURED",
            "Password reset email is not configured on this server yet. Please sign in with "
            "Google or contact the administrator.",
            503,
        )

    email = body.email.lower().strip()
    generic_msg = "If an account exists for that email, a password reset link has been sent."
    user = repos.users.get_by_email(email)
    if user is None or user.email == _DEMO_EMAIL:
        return ForgotPasswordResponse(message=generic_msg, dev_reset_url=None)

    now = datetime.now(UTC)
    repos.password_resets.invalidate_for_user(user.id, now)
    raw_token = secrets.token_urlsafe(32)
    repos.password_resets.create(
        PasswordResetTokenRecord(
            id=str(uuid.uuid4()),
            user_id=user.id,
            token_hash=hash_reset_token(raw_token),
            expires_at=now + timedelta(minutes=settings.password_reset_expire_minutes),
            used_at=None,
            created_at=now,
        )
    )
    reset_url = f"{_resolve_frontend_origin(request)}/reset-password?token={quote(raw_token)}"
    try:
        mode = await send_password_reset_email(user.email, reset_url)
    except AppError:
        repos.password_resets.invalidate_for_user(user.id, datetime.now(UTC))
        raise
    record_audit_event(
        repos.audit, user.id, "password_reset_requested", {"mode": mode}, _client_ip(request)
    )
    dev_url = reset_url if (mode == "dev" and settings.app_env != "production") else None
    return ForgotPasswordResponse(message=generic_msg, dev_reset_url=dev_url)


@router.post("/reset-password", response_model=MessageResponse)
@limiter.limit("5/minute")
async def reset_password(
    request: Request,
    body: ResetPasswordRequest,
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> MessageResponse:
    """Validate single-use reset token, update Argon2id password hash, and clear lockouts."""
    validate_password_strength(body.new_password)
    now = datetime.now(UTC)
    token_rec = repos.password_resets.get_active_by_hash(hash_reset_token(body.token.strip()), now)
    if token_rec is None:
        raise AppError("INVALID_RESET_TOKEN", "Invalid or expired password reset link", 400)

    pw_hash = await asyncio.to_thread(hash_password, body.new_password)
    repos.users.update_password(token_rec.user_id, pw_hash)
    repos.password_resets.mark_used(token_rec.id, now)
    repos.password_resets.invalidate_for_user(token_rec.user_id, now)
    record_audit_event(
        repos.audit, token_rec.user_id, "password_reset_completed", {}, _client_ip(request)
    )
    return MessageResponse(message="Password updated successfully. You can now sign in.")
