"""Authentication endpoints: register, login, demo login, logout, me."""

import secrets
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Request, Response

from app.api.deps import RepoBundle, get_current_user, get_repos
from app.config import get_settings
from app.core.errors import AppError
from app.core.rate_limit import limiter
from app.core.security import (
    SESSION_COOKIE_NAME,
    create_access_token,
    dummy_verify_password,
    hash_password,
    validate_password_strength,
    verify_password,
)
from app.domain.schemas import LoginRequest, RegisterRequest, UserOut
from app.repositories.base import UserRecord
from app.services.retention import record_audit_event

router = APIRouter(prefix="/auth", tags=["auth"])

_MAX_FAILED_LOGINS = 5
_LOCKOUT_MINUTES = 15
_DEMO_EMAIL = "demo@trustpatch.local"


def _set_session_cookie(response: Response, user_id: str) -> None:
    settings = get_settings()
    token = create_access_token(user_id)
    is_secure = settings.app_env == "production" or settings.cookie_samesite == "none"
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite=settings.cookie_samesite,
        secure=is_secure,
        max_age=settings.access_token_expire_minutes * 60,
        path="/",
    )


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
        password_hash=hash_password(body.password),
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
        dummy_verify_password(body.password)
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

    if not verify_password(body.password, user.password_hash):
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
        user = repos.users.create(
            UserRecord(
                id=str(uuid.uuid4()),
                email=_DEMO_EMAIL,
                password_hash=hash_password(secrets.token_urlsafe(32)),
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
