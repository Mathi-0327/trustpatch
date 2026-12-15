"""Audit log read endpoint (P1, own events only)."""

import json

from fastapi import APIRouter, Depends, Query

from app.api.deps import RepoBundle, get_current_user, get_repos
from app.domain.schemas import AuditEventOut
from app.repositories.base import UserRecord

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("", response_model=list[AuditEventOut])
async def list_audit_events(
    limit: int = Query(default=50, ge=1, le=200),
    current_user: UserRecord = Depends(get_current_user),  # noqa: B008
    repos: RepoBundle = Depends(get_repos),  # noqa: B008
) -> list[AuditEventOut]:
    """Return current user's security audit events."""
    rows = repos.audit.list_own(current_user.id, limit=limit)
    return [
        AuditEventOut(
            id=r.id,
            event=r.event,
            detail=json.loads(r.detail_json or "{}"),
            created_at=r.created_at,
        )
        for r in rows
    ]
