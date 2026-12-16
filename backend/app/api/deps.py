"""FastAPI dependency providers for repositories and authenticated user."""

from dataclasses import dataclass

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.core.security import SESSION_COOKIE_NAME, decode_access_token
from app.db.session import get_db_session
from app.repositories.base import (
    AuditRepository,
    FindingRepository,
    FixRepository,
    PasswordResetRepository,
    ReportRepository,
    ScanRepository,
    UserRecord,
    UserRepository,
    VerificationRepository,
)
from app.repositories.sql import (
    SqlAuditRepository,
    SqlFindingRepository,
    SqlFixRepository,
    SqlPasswordResetRepository,
    SqlReportRepository,
    SqlScanRepository,
    SqlUserRepository,
    SqlVerificationRepository,
)


@dataclass(slots=True)
class RepoBundle:
    """Unit-of-work repository bundle injected per request."""

    users: UserRepository
    scans: ScanRepository
    findings: FindingRepository
    fixes: FixRepository
    verifications: VerificationRepository
    reports: ReportRepository
    audit: AuditRepository
    password_resets: PasswordResetRepository


def get_repos(db: Session = Depends(get_db_session)) -> RepoBundle:  # noqa: B008
    """Provide SQLAlchemy-backed repositories."""
    return RepoBundle(
        users=SqlUserRepository(db),
        scans=SqlScanRepository(db),
        findings=SqlFindingRepository(db),
        fixes=SqlFixRepository(db),
        verifications=SqlVerificationRepository(db),
        reports=SqlReportRepository(db),
        audit=SqlAuditRepository(db),
        password_resets=SqlPasswordResetRepository(db),
    )


def get_current_user(
    request: Request,
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> UserRecord:
    """Authenticate caller from httpOnly tp_session cookie."""
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        raise AppError("UNAUTHORIZED", "Authentication required", 401)
    user_id = decode_access_token(token)
    user = repos.users.get_by_id(user_id)
    if user is None:
        raise AppError("UNAUTHORIZED", "Session user no longer exists", 401)
    return user
