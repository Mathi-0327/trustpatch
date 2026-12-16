"""Authentication, Argon2id password hashing, and JWT session cookie helpers."""

import hashlib
import uuid
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from app.config import get_settings
from app.core.errors import AppError

_PH = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
# Precomputed dummy hash for constant-time resistance on unknown emails
_DUMMY_HASH = _PH.hash("dummy-timing-guard-password-0000")

_COMMON_PASSWORDS = frozenset(
    {
        "password12",
        "password123",
        "1234567890",
        "qwerty1234",
        "letmein123",
        "admin12345",
        "trustpatch",
        "changeme12",
    }
)

SESSION_COOKIE_NAME = "tp_session"


def validate_password_strength(password: str) -> None:
    """Enforce minimum length and reject trivial common passwords."""
    if len(password) < 10:
        raise AppError("WEAK_PASSWORD", "Password must be at least 10 characters", 422)
    if password.lower().strip() in _COMMON_PASSWORDS:
        raise AppError("WEAK_PASSWORD", "Password is too common; choose a stronger one", 422)


def hash_password(password: str) -> str:
    """Hash password with Argon2id."""
    return _PH.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify password against Argon2id hash."""
    try:
        return bool(_PH.verify(password_hash, password))
    except VerifyMismatchError:
        return False


def dummy_verify_password(password: str) -> None:
    """Run Argon2id verify against dummy hash to mitigate user-enumeration timing."""
    try:
        _PH.verify(_DUMMY_HASH, password)
    except VerifyMismatchError:
        pass


def create_access_token(user_id: str) -> str:
    """Issue signed HS256 JWT with sub, iat, exp, jti claims."""
    settings = get_settings()
    now = datetime.now(UTC)
    payload = {
        "sub": user_id,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.access_token_expire_minutes)).timestamp()),
        "jti": str(uuid.uuid4()),
    }
    return jwt.encode(payload, settings.secret_key, algorithm="HS256")


def decode_access_token(token: str) -> str:
    """Decode and validate HS256 JWT, returning subject user_id."""
    settings = get_settings()
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=["HS256"])
        sub = payload.get("sub")
        if not isinstance(sub, str) or not sub:
            raise AppError("UNAUTHORIZED", "Invalid session", 401)
        return sub
    except jwt.PyJWTError as exc:
        raise AppError("UNAUTHORIZED", "Invalid or expired session", 401) from exc


def hash_client_ip(ip: str) -> str:
    """Hash client IP with server key so raw IPs are not stored in audit logs."""
    settings = get_settings()
    return hashlib.sha256(f"{settings.secret_key}:{ip}".encode()).hexdigest()[:24]


def hash_reset_token(raw_token: str) -> str:
    """Return SHA-256 hex digest of a raw password reset token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def create_oauth_state_token(state: str, code_verifier: str, next_path: str) -> str:
    """Issue short-lived signed JWT binding OAuth CSRF state, PKCE verifier, and next path."""
    settings = get_settings()
    now = datetime.now(UTC)
    payload = {
        "purpose": "google_oauth_state",
        "state": state,
        "cv": code_verifier,
        "next": next_path,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=10)).timestamp()),
    }
    return jwt.encode(payload, settings.secret_key, algorithm="HS256")


def decode_oauth_state_token(token: str) -> tuple[str, str, str]:
    """Verify signed OAuth state JWT and return (state, code_verifier, next_path)."""
    settings = get_settings()
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=["HS256"])
        if payload.get("purpose") != "google_oauth_state":
            raise AppError("OAUTH_STATE_INVALID", "Invalid OAuth state", 400)
        state = payload.get("state")
        cv = payload.get("cv")
        nxt = payload.get("next")
        if not (isinstance(state, str) and isinstance(cv, str) and isinstance(nxt, str)):
            raise AppError("OAUTH_STATE_INVALID", "Invalid OAuth state payload", 400)
        return state, cv, nxt
    except jwt.PyJWTError as exc:
        raise AppError("OAUTH_STATE_INVALID", "Expired or invalid OAuth state", 400) from exc
